#!/usr/bin/env python3
"""
meraki_web.py - Local web UI for the Meraki MSP Toolkit (needs the other meraki_*.py files in the same folder).

The API key is never hard-coded, never written to disk, and never sent back to
the browser. It can be supplied via:
    1. MERAKI_DASHBOARD_API_KEY in the environment
    2. --key-cmd CMD       (command printing key to stdout, e.g. 1Password CLI)
    3. --keychain SERVICE  (macOS Keychain: security find-generic-password -s SERVICE -w)
    4. --ask-key           (typed in the terminal at startup, hidden)
    5. The web UI itself   (kept in server memory only until "Forget")

The server binds to 127.0.0.1 by default and prints a one-time URL with a random
token. Plan files share the exact same format as the CLI so you can switch
between terminal and browser at any time.

    ./meraki_web.py                       # http://127.0.0.1:8765/?token=...
    ./meraki_web.py --keychain meraki-api --plans-dir ~/meraki-plans
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import secrets
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import meraki_common as mc  # noqa: E402
import meraki_lifecycle as ml  # noqa: E402
import meraki_patch as mp  # noqa: E402

PLAN_RE = re.compile(r"[A-Za-z0-9][\w.-]*\.json")


class S:  # server state (process memory only)
    key: str | None = None
    key_source: str = ""
    token: str = secrets.token_urlsafe(24)
    plans_dir: str = "plans"
    base_url: str = mc.DEFAULT_BASE_URL
    workers: int = 6
    rate_limit: float = 8.0
    allowed_hosts: set = set()
    jobs: dict = {}
    lock = threading.Lock()
    plan_locks: dict[str, threading.Lock] = {}
    reports: dict = {}  # lifecycle reports, id -> list[ml.OrgReport]; never written to disk


def _plan_lock(name: str) -> threading.Lock:
    with S.lock:
        if name not in S.plan_locks:
            S.plan_locks[name] = threading.Lock()
        return S.plan_locks[name]


class HttpError(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code = code


# ═══════════════════════════════════════════════════════════════════════════
# Background jobs (with live log, progress bar & cancellation)
# ═══════════════════════════════════════════════════════════════════════════
def start_job(kind: str, fn, *args) -> str:
    jid = uuid.uuid4().hex[:12]
    cancel_event = threading.Event()
    job = {
        "id": jid,
        "kind": kind,
        "done": False,
        "cancelled": False,
        "progress": {"done": 0, "total": 0},
        "log": [],
        "result": None,
        "error": None,
        "started": time.time(),
        "_cancel": cancel_event,
    }

    def log(msg: str) -> None:
        job["log"].append(f"{datetime.now():%H:%M:%S}  {msg}")

    def set_progress(done: int, total: int) -> None:
        job["progress"] = {"done": done, "total": total}

    def run() -> None:
        try:
            job["result"] = fn(log, set_progress, cancel_event, *args)
            if cancel_event.is_set():
                job["cancelled"] = True
        except HttpError as e:
            job["error"] = str(e)
        except SystemExit as e:
            job["error"] = str(e.code)
        except Exception as e:  # noqa: BLE001
            job["error"] = f"{type(e).__name__}: {e}"
        finally:
            if job["error"]:
                print(f"  ERROR ({kind}): {job['error']}", file=sys.stderr, flush=True)
            job["done"] = True

    with S.lock:
        S.jobs[jid] = job
        for old in sorted(S.jobs.values(), key=lambda j: j["started"])[:-30]:
            if old["done"]:
                S.jobs.pop(old["id"], None)
    threading.Thread(target=run, daemon=True).start()
    return jid


def api() -> mc.Meraki:
    if not S.key:
        raise HttpError(400, "No API key configured. Click 'API Key' in the header to connect.")
    return mc.Meraki(S.key, S.base_url, rate_limit=S.rate_limit)


def plan_path(name: str, must_exist: bool = True) -> str:
    if not PLAN_RE.fullmatch(name) or name.endswith("-audit.json"):
        raise HttpError(400, "Invalid plan file name")
    path = os.path.join(S.plans_dir, name)
    if must_exist and not os.path.isfile(path):
        raise HttpError(404, f"Plan '{name}' not found")
    return path


def plan_payload(name: str, doc: dict, orgs: list) -> dict:
    return {
        "name": name,
        "created": doc.get("created"),
        "updated": doc.get("updated"),
        "policy": doc.get("policy"),
        "applied": doc.get("applied", []),
        "orgs": [asdict(o) for o in orgs],
    }


# ═══════════════════════════════════════════════════════════════════════════
# Operations
# ═══════════════════════════════════════════════════════════════════════════
def _scope(body: dict) -> SimpleNamespace:
    scope = SimpleNamespace(
        org_ids=None,
        network_ids=None,
        org_include=(body.get("org_include") or "").strip() or None,
        org_exclude=(body.get("org_exclude") or "").strip() or None,
        tag_include=(body.get("tag_include") or "").strip() or None,
        tag_exclude=(body.get("tag_exclude") or "").strip() or None,
    )
    for rx in (scope.org_include, scope.org_exclude):
        if rx:
            try:
                re.compile(rx)
            except re.error as e:
                raise HttpError(400, f"Invalid regex '{rx}': {e}")
    return scope


def policy_from_body(body: dict) -> mp.Policy:
    raw = {
        "advisory": str(body.get("advisory", ""))[:120].strip(),
        "release_types": body.get("release_types") or ["stable"],
        "prefer": "max" if body.get("prefer") == "max" else "min",
        "allow_train_change": bool(body.get("allow_train_change")),
        "products": {},
    }
    split = lambda s: [x.strip() for x in str(s or "").split(",") if x.strip()]  # noqa: E731
    for key, spec in (body.get("products") or {}).items():
        if key not in mp.PRODUCTS or not spec.get("enabled"):
            continue
        models = split(spec.get("models")) or list(mp.PRODUCTS[key].models)
        mode = spec.get("mode", "fixed")
        if mode == "target" and str(spec.get("target") or "").strip():
            raw["products"][key] = {"models": models, "target": str(spec.get("target")).strip(), "fixed": []}
        else:
            raw["products"][key] = {"models": models, "fixed": split(spec.get("fixed"))}
    pol = mp.Policy.from_json(raw)
    if not pol.rules:
        raise HttpError(400, "Select at least one product family to scan")
    empty = [mp.PRODUCTS[k].label for k, r in pol.rules.items() if not r.fixed and not r.target]
    if empty:
        raise HttpError(400, f"Enter fixed or target firmware version(s) for: {', '.join(empty)}")
    return pol


def job_scan(log, set_progress, cancel_event: threading.Event, body: dict) -> dict:
    pol = policy_from_body(body)
    scope = _scope(body)
    a = api()
    orgs_raw = mc.select_orgs(a, scope)
    set_progress(0, len(orgs_raw))
    log(f"Scanning {len(orgs_raw)} organization(s) · {pol.describe()}")

    orgs = []
    with ThreadPoolExecutor(max_workers=S.workers) as ex:
        futs = {ex.submit(mp.scan_org, a, o, pol, scope, cancel_event): o for o in orgs_raw}
        for i, f in enumerate(as_completed(futs), 1):
            o = futs[f]
            if cancel_event.is_set():
                continue
            try:
                org = f.result()
            except mc.ApiError as e:
                org = mp.Org(o["id"], o["name"], error=str(e))
            orgs.append(org)
            set_progress(i, len(orgs_raw))
            todo = len(org.items("AFFECTED"))
            blk = len(org.items("NO_TARGET", "TEMPLATE", "UNKNOWN"))
            mark = (
                f"ERROR: {org.error}"
                if org.error
                else ", ".join(filter(None, [todo and f"{todo} to patch", blk and f"{blk} blocked"])) or "clean"
            )
            log(f"[{i}/{len(orgs_raw)}] {org.name}: {mark}")

    if cancel_event.is_set():
        log("Scan cancelled by user.")
        return {"cancelled": True}

    keep = sorted(
        (o for o in orgs if o.needs_upgrade() or o.error or o.items("NO_TARGET", "TEMPLATE", "UNKNOWN", "SCHEDULED")),
        key=lambda o: o.name.lower(),
    )
    os.makedirs(S.plans_dir, exist_ok=True)
    name = f"patch-{datetime.now():%Y%m%d-%H%M%S}.json"
    doc = {
        "format": mp.PLAN_FORMAT,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "policy": pol.to_json(),
        "orgs": [],
    }
    mp.save_plan(os.path.join(S.plans_dir, name), doc, keep)
    log(f"Done: {len(keep)} org(s) with findings out of {len(orgs)} · {a.calls} API calls · saved {name}")
    return plan_payload(name, doc, keep)


def _days(body: dict, key: str, default: int) -> int:
    try:
        n = int(body.get(key) or default)
    except (TypeError, ValueError):
        raise HttpError(400, "Enter the horizon as a whole number of days")
    if not 1 <= n <= 3650:
        raise HttpError(400, "The horizon must be between 1 and 3650 days")
    return n


def job_lifecycle(log, set_progress, cancel_event: threading.Event, body: dict) -> dict:
    """License, end-of-support and spare-inventory report. Read-only."""
    scope, a = _scope(body), api()
    lic_days, eos_days = _days(body, "license_days", 180), _days(body, "eos_days", 730)
    orgs = mc.select_orgs(a, scope)
    set_progress(0, len(orgs))
    log(f"Reading licenses and inventory for {len(orgs)} organization(s), read-only")
    reps = []

    def one(o):
        return None if cancel_event.is_set() else ml.scan_org(a, o, lic_days, eos_days)

    with ThreadPoolExecutor(max_workers=S.workers) as ex:
        futs = {ex.submit(one, o): o for o in orgs}
        for i, f in enumerate(as_completed(futs), 1):
            r = f.result()
            if r is None:
                continue
            reps.append(r)
            set_progress(i, len(orgs))
            log(f"[{i}/{len(orgs)}] {r.name}: {ml.one_line(r)}")
    if cancel_event.is_set():
        log("Cancelled by user.")
        return {"cancelled": True}
    reps.sort(key=lambda r: r.name.lower())
    rid = uuid.uuid4().hex[:12]
    with S.lock:
        S.reports[rid] = reps
        for old in list(S.reports)[:-5]:
            S.reports.pop(old)
    log(f"Done: {len(reps)} organization(s) · {a.calls} API calls")
    return {"id": rid, "html": ml.html_fragment(reps, bool(body.get("include_ok")))}


def job_versions(log, set_progress, cancel_event: threading.Event, body: dict) -> dict:
    """Inventory: per product and release train, what is running now and what Meraki offers."""
    specs = body.get("products") or {}
    keys = [k for k in mp.PRODUCTS if (specs.get(k) or {}).get("enabled")]
    if not keys:
        raise HttpError(400, "Select at least one product family")
    split = lambda s: [x.strip() for x in str(s or "").split(",") if x.strip()]  # noqa: E731
    globs = {k: split(specs[k].get("models")) or list(mp.PRODUCTS[k].models) for k in keys}
    types = sorted({mp.PRODUCTS[k].device_type for k in keys})
    a, scope = api(), _scope(body)
    orgs = mc.select_orgs(a, scope)
    set_progress(0, len(orgs))
    log(f"Fetching live firmware inventory from {len(orgs)} organization(s)…")
    agg: dict = {k: {} for k in keys}  # product -> train -> entry
    lock = threading.Lock()
    tag_inc = mp._parse_tag_patterns(scope.tag_include)
    tag_exc = mp._parse_tag_patterns(scope.tag_exclude)

    def org_job(o):
        if cancel_event.is_set():
            return 0
        nets: dict = {}
        for d in a.get_all(
            f"/organizations/{o['id']}/devices",
            {"productTypes[]": types, "perPage": 1000},
            org_id=o["id"],
        ):
            for k in keys:
                if d.get("networkId") and d.get("productType") == mp.PRODUCTS[k].device_type and any(
                    mp.fnmatch.fnmatch(d.get("model", ""), g) for g in globs[k]
                ):
                    nets.setdefault(d["networkId"], set()).add(k)
                    break
        if nets and (tag_inc or tag_exc):
            nmeta = {
                n["id"]: n
                for n in a.get_all(f"/organizations/{o['id']}/networks", {"perPage": 1000}, org_id=o["id"])
            }
            nets = {
                nid: ks
                for nid, ks in nets.items()
                if mp._network_matches_tags(nmeta.get(nid, {}).get("tags") or [], tag_inc, tag_exc)
            }
        for nid, ks in nets.items():
            if cancel_event.is_set():
                break
            prods = (a.get(f"/networks/{nid}/firmwareUpgrades", org_id=o["id"]) or {}).get("products") or {}
            for k in ks:
                fw = prods.get(k) or {}
                cur = mp.version_of(fw.get("currentVersion"))
                if not cur:
                    continue
                train = mp.PRODUCTS[k].train
                with lock:
                    e = agg[k].setdefault(train(cur), {"nets": 0, "orgs": set(), "current": {}, "avail": {}})
                    e["nets"] += 1
                    e["orgs"].add(o["id"])
                    e["current"][cur] = e["current"].get(cur, 0) + 1
                    for av in (fw.get("availableVersions") or []) + [fw["currentVersion"]]:
                        v = mp.version_of(av)
                        if v and train(v) == train(cur):
                            e["avail"][v] = av.get("releaseType", "?")
        return len(nets)

    with ThreadPoolExecutor(max_workers=S.workers) as ex:
        futs = {ex.submit(org_job, o): o for o in orgs}
        for i, f in enumerate(as_completed(futs), 1):
            if cancel_event.is_set():
                continue
            set_progress(i, len(orgs))
            try:
                log(f"[{i}/{len(orgs)}] {futs[f]['name']}: {f.result()} network(s)")
            except mc.ApiError as e:
                log(f"[{i}/{len(orgs)}] {futs[f]['name']}: ERROR {e}")

    if cancel_event.is_set():
        log("Version fetch cancelled by user.")
        return {"cancelled": True, "products": {}}

    out = {}
    for k in keys:
        rows = []
        for t, e in sorted(agg[k].items(), reverse=True):
            newest = {
                rt: mp.fmt(max((v for v, r in e["avail"].items() if r == rt), default=None))
                for rt in ("stable", "candidate", "beta")
            }
            stable = mp.parse_version(newest["stable"])
            rows.append(
                {
                    "train": ".".join(map(str, t)),
                    "nets": e["nets"],
                    "orgs": len(e["orgs"]),
                    "current": [f"{mp.fmt(v)} ×{n}" for v, n in sorted(e["current"].items(), reverse=True)],
                    "behind": sum(n for v, n in e["current"].items() if stable and v < stable),
                    **newest,
                }
            )
        out[k] = {"label": mp.PRODUCTS[k].label, "trains": rows}
    log(f"Done · {a.calls} API calls")
    return {"products": out}


def parse_schedule(body: dict) -> dict:
    mode = "now" if body.get("mode") == "now" else "at"
    strategy = body.get("wave_strategy") or "sequential"
    if strategy not in ("sequential", "spread", "canary"):
        raise HttpError(400, f"Invalid wave strategy '{strategy}'")
    sched = {
        "mode": mode,
        "at": None,
        "tz": "network",
        "now_delay": 5,
        "batch_size": max(0, int(body.get("batch_size") or 0)),
        "batch_interval": max(1, int(body.get("batch_interval") or 15)),
        "wave_strategy": strategy,
    }
    if mode == "at":
        at = str(body.get("at") or "").replace("T", " ")[:16]
        if not re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d", at):
            raise HttpError(400, "Select a valid date and time (YYYY-MM-DD HH:MM)")
        sched["at"] = at
    tz = str(body.get("tz") or "network").strip()
    if tz != "network":
        try:
            ZoneInfo(tz)
        except Exception:  # noqa: BLE001
            raise HttpError(400, f"Unknown IANA time zone '{tz}'")
    sched["tz"] = tz
    return sched


def job_apply(log, set_progress, cancel_event: threading.Event, name: str, body: dict, execute: bool) -> dict:
    path = plan_path(name)
    with _plan_lock(name):
        doc, pol, orgs = mp.load_plan(path)
        sched = parse_schedule(body)
        approved = [o for o in orgs if o.approved and o.approved_networks()]
        if not approved:
            raise HttpError(400, "No approved organizations or networks in this plan")
        a = api()
        org_nets = [(o.id, n) for o in approved for n in o.approved_networks()]
        nets = [n for _, n in org_nets]
        org_map = {n.id: oid for oid, n in org_nets}
        set_progress(0, len(nets))
        log(f"Re-checking live Dashboard state for {len(nets)} network(s) in {len(approved)} org(s)…")

        ready: dict[str, list] = {}
        with ThreadPoolExecutor(max_workers=S.workers) as ex:
            futs = {
                ex.submit(mp.recheck, a, n, bool(body.get("overwrite")), pol, org_map[n.id]): n for n in nets
            }
            for i, f in enumerate(as_completed(futs), 1):
                n = futs[f]
                ready[n.id] = f.result()
                set_progress(i, len(nets))

        mp.plan_times([n for n in nets if ready[n.id]], sched, org_map=org_map)
        earliest = (datetime.now(timezone.utc) + timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for n in nets:
            if ready[n.id] and n.planned_utc < earliest:
                for it in ready[n.id]:
                    it.result = "SKIPPED: planned time is in the past"
                ready[n.id] = []

        todo = [n for n in nets if ready[n.id]]
        count = sum(len(ready[n.id]) for n in todo)
        log(f"{count} upgrade(s) across {len(todo)} network(s) ready")

        if execute and todo:
            audit = os.path.splitext(path)[0] + "-audit.jsonl"
            set_progress(0, len(todo))
            log(f"Scheduling {len(todo)} network(s)…")
            done_cnt = 0
            prog_lock = threading.Lock()

            def run_sched(n, fh):
                nonlocal done_cnt
                mp.schedule(a, n, ready[n.id], fh, log=log, org_id=org_map[n.id])
                with prog_lock:
                    done_cnt += 1
                    set_progress(done_cnt, len(todo))

            with open(audit, "a", encoding="utf-8") as fh, ThreadPoolExecutor(max_workers=S.workers) as ex:
                list(ex.map(lambda n: run_sched(n, fh), todo))
            doc.setdefault("applied", []).append(
                {
                    **sched,
                    "action": "schedule",
                    "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "orgs": [o.id for o in approved],
                    "via": "web",
                }
            )
            mp.save_plan(path, doc, orgs)
            failed = sum(1 for n in todo for i in ready[n.id] if i.result.startswith("FAILED"))
            log(f"Scheduled {count - failed}, failed {failed} · audit: {os.path.basename(audit)}")
            webhook = (body.get("webhook") or "").strip()
            if webhook:
                mc.send_webhook(
                    webhook,
                    f"Meraki Patch Scheduled ({pol.advisory or name})",
                    f"Scheduled: {count - failed}, Failed: {failed} across {len(todo)} network(s) in {len(approved)} org(s).",
                )

        rows = []
        for o in approved:
            for n in o.approved_networks():
                for it in n.actionable():
                    state, _, note = it.result.partition(": ")
                    rows.append(
                        {
                            "org": o.name,
                            "network": n.name,
                            "product": mp.PRODUCTS[it.product].label,
                            "models": it.models,
                            "from": it.current,
                            "to": it.target,
                            "when": mp.local_time(n) if n.planned_utc and state in ("READY", "SCHEDULED") else "",
                            "when_utc": n.planned_utc if state in ("READY", "SCHEDULED") else "",
                            "state": state,
                            "note": note,
                            "offline": it.offline,
                        }
                    )
        return {
            "executed": bool(execute and todo),
            "action": "schedule",
            "count": count,
            "networks": len(todo),
            "rows": rows,
            "left_out": [o.name for o in orgs if o.needs_upgrade() and not o.approved],
        }


def job_cancel(log, set_progress, cancel_event: threading.Event, name: str, body: dict, execute: bool) -> dict:
    path = plan_path(name)
    with _plan_lock(name):
        doc, pol, orgs = mp.load_plan(path)
        approved = [o for o in orgs if o.approved and o.approved_networks()]
        if not approved:
            raise HttpError(400, "No approved organizations or networks in this plan")

        mode = "postpone" if body.get("mode") == "postpone" else "cancel"
        all_sched = bool(body.get("all_scheduled"))
        defer_days = int(body.get("defer_days") or 0)
        at_str = str(body.get("at") or "").replace("T", " ")[:16]
        tz = str(body.get("tz") or "network").strip()
        if mode == "postpone":
            if defer_days <= 0 and not re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d", at_str):
                raise HttpError(400, "Choose a new date/time or positive number of days to postpone")
            if tz != "network":
                try:
                    ZoneInfo(tz)
                except Exception:  # noqa: BLE001
                    raise HttpError(400, f"Unknown IANA time zone '{tz}'")

        a = api()
        org_nets = [(o.id, n) for o in approved for n in o.approved_networks()]
        nets = [n for _, n in org_nets]
        org_map = {n.id: oid for oid, n in org_nets}
        set_progress(0, len(nets))
        log(f"Checking pending upgrades across {len(nets)} network(s)…")

        found: dict[str, list] = {}
        with ThreadPoolExecutor(max_workers=S.workers) as ex:
            futs = {ex.submit(mp.recheck_cancel, a, n, all_sched, org_map[n.id]): n for n in nets}
            for i, f in enumerate(as_completed(futs), 1):
                n = futs[f]
                found[n.id] = f.result()
                set_progress(i, len(nets))

        new_utc_by_net: dict[str, str] = {}
        if mode == "postpone":
            active = [n for n in nets if found[n.id]]
            if at_str and defer_days <= 0:
                mp.plan_times(active, {"mode": "at", "at": at_str, "tz": tz, "batch_size": 0, "batch_interval": 15})
                new_utc_by_net = {n.id: n.planned_utc for n in active}
            else:
                target_utc = (datetime.now(timezone.utc) + timedelta(days=defer_days)).replace(
                    second=0, microsecond=0
                ).strftime("%Y-%m-%dT%H:%M:%SZ")
                new_utc_by_net = {n.id: target_utc for n in active}

        todo = [n for n in nets if found[n.id]]
        count = sum(len(found[n.id]) for n in todo)
        log(f"Found {count} pending upgrade(s) in {len(todo)} network(s)")

        if execute and todo:
            audit = os.path.splitext(path)[0] + "-audit.jsonl"
            set_progress(0, len(todo))
            log(f"{'Postponing' if mode == 'postpone' else 'Cancelling'} {len(todo)} network(s)…")
            done_cnt = 0
            prog_lock = threading.Lock()

            def run_cancel(n, fh):
                nonlocal done_cnt
                mp.cancel_or_postpone(
                    a,
                    n,
                    found[n.id],
                    fh,
                    mode=mode,
                    new_utc=new_utc_by_net.get(n.id, ""),
                    log=log,
                    org_id=org_map[n.id],
                )
                with prog_lock:
                    done_cnt += 1
                    set_progress(done_cnt, len(todo))

            with open(audit, "a", encoding="utf-8") as fh, ThreadPoolExecutor(max_workers=S.workers) as ex:
                list(ex.map(lambda n: run_cancel(n, fh), todo))

            doc.setdefault("applied", []).append(
                {
                    "action": mode,
                    "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "orgs": [o.id for o in approved],
                    "via": "web",
                    **({"defer_days": defer_days} if defer_days else {}),
                    **({"at": at_str, "tz": tz} if at_str and not defer_days else {}),
                }
            )
            mp.save_plan(path, doc, orgs)
            failed = sum(1 for n in todo for it, _, _ in found[n.id] if it.result.startswith("FAILED"))
            log(f"Processed {count - failed}, failed {failed} · audit: {os.path.basename(audit)}")

        rows = []
        for o in approved:
            for n in o.approved_networks():
                for it in n.actionable():
                    state, _, note = it.result.partition(": ")
                    when_txt = (
                        mp.local_time_from_utc(new_utc_by_net.get(n.id, ""), n.time_zone)
                        if mode == "postpone" and state in ("READY", "POSTPONED")
                        else ""
                    )
                    rows.append(
                        {
                            "org": o.name,
                            "network": n.name,
                            "product": mp.PRODUCTS[it.product].label,
                            "models": it.models,
                            "from": it.current,
                            "to": it.target,
                            "when": when_txt,
                            "state": state,
                            "note": note,
                            "offline": it.offline,
                        }
                    )
        return {
            "executed": bool(execute and todo),
            "action": mode,
            "count": count,
            "networks": len(todo),
            "rows": rows,
        }


def job_status(log, set_progress, cancel_event: threading.Event, name: str) -> dict:
    _doc, pol, orgs = mp.load_plan(plan_path(name))
    approved = [o for o in orgs if o.approved and o.approved_networks()]
    a = api()
    log(f"Checking live upgrade status across {len(approved)} approved organization(s)…")
    rows = mp.check_status(a, orgs, pol, workers=S.workers)
    done = sum(1 for r in rows if r["state"] == "DONE")
    set_progress(done, len(rows))
    log(f"Status: {done} of {len(rows)} upgrade(s) DONE")
    return {"rows": rows}


def set_key(key: str) -> dict:
    key = key.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", key):
        raise HttpError(400, "That does not look like a valid Meraki API key")
    print(f"  Verifying API key …{key[-4:]} against {S.base_url}", file=sys.stderr, flush=True)
    try:
        orgs = mc.Meraki(key, S.base_url, timeout=15, retries=1, rate_limit=S.rate_limit).get(
            "/organizations", {"perPage": 9000}
        )
    except mc.ApiError as e:
        msg = (
            f"API key rejected: {e}"
            if e.status in (401, 403)
            else f"Could not reach Meraki API: {e}"
        )
        print(f"  ERROR: {msg}", file=sys.stderr, flush=True)
        raise HttpError(400, msg)
    print(f"  OK: {len(orgs)} organization(s)", file=sys.stderr, flush=True)
    S.key, S.key_source = key, "browser (memory only)"
    return {"ok": True, "orgs": len(orgs)}


def key_status() -> dict:
    return {
        "set": bool(S.key),
        "source": S.key_source,
        "hint": f"…{S.key[-4:]}" if S.key else "",
    }


def list_plans() -> list:
    if not os.path.isdir(S.plans_dir):
        return []
    out = []
    for f in sorted(os.listdir(S.plans_dir), reverse=True):
        if PLAN_RE.fullmatch(f) and not f.endswith(".tmp"):
            try:
                with open(os.path.join(S.plans_dir, f), encoding="utf-8") as fh:
                    d = json.load(fh)
                if d.get("format") != mp.PLAN_FORMAT:
                    continue
                orgs = d.get("orgs", [])
                out.append(
                    {
                        "name": f,
                        "created": d.get("created", ""),
                        "advisory": d.get("policy", {}).get("advisory", ""),
                        "orgs": len(orgs),
                        "approved": sum(1 for o in orgs if o.get("approved")),
                        "applied": len(d.get("applied", [])),
                    }
                )
            except (OSError, ValueError):
                continue
    return out[:60]


def read_audit(name: str) -> list[dict]:
    path = plan_path(name)
    audit_path = os.path.splitext(path)[0] + "-audit.jsonl"
    if not os.path.isfile(audit_path):
        return []
    entries = []
    with open(audit_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
    return list(reversed(entries[-200:]))


# ═══════════════════════════════════════════════════════════════════════════
# HTTP Handler
# ═══════════════════════════════════════════════════════════════════════════
class Handler(BaseHTTPRequestHandler):
    server_version = "MerakiMspToolkit"

    def log_message(self, fmt, *args):  # quiet; never logs request bodies
        pass

    def reply(
        self,
        code: int,
        obj=None,
        ctype: str = "application/json",
        body: bytes | None = None,
        headers: dict | None = None,
    ):
        data = body if body is not None else json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
            "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
        )
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authed(self) -> bool:
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return "mpw" in c and secrets.compare_digest(c["mpw"].value, S.token)

    def body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1_000_000:
            raise HttpError(413, "Request payload too large")
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            raise HttpError(400, "Invalid JSON payload")

    def guard(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        if S.allowed_hosts and host not in S.allowed_hosts:  # DNS-rebinding guard
            self.reply(421, {"error": "Unknown Host header"})
            return False
        return True

    def do_GET(self):
        if not self.guard():
            return
        u = urlparse(self.path)
        if u.path == "/favicon.ico":
            svg = (
                b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#0b63ce">'
                b'<path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm-1.5 '
                b'13.5l-3-3 1.41-1.41L10.5 12.67l4.59-4.58L16.5 9.5l-6 6z"/></svg>'
            )
            return self.reply(200, body=svg, ctype="image/svg+xml")
        if u.path == "/":
            tok = parse_qs(u.query).get("token", [""])[0]
            if tok and secrets.compare_digest(tok, S.token):
                return self.reply(
                    303,
                    {},
                    headers={
                        "Location": "/",
                        "Set-Cookie": f"mpw={S.token}; HttpOnly; SameSite=Strict; Path=/",
                    },
                )
            if not self.authed():
                return self.reply(
                    401,
                    body=b"<div style='font-family:system-ui;padding:40px'><h3>Authentication required</h3>"
                    b"<p>Open the one-time URL with the token printed in your terminal.</p></div>",
                    ctype="text/html",
                )
            page = PAGE.replace("/*LEVEL_CSS*/", ml.LEVEL_CSS)
            return self.reply(200, body=page.encode("utf-8"), ctype="text/html")
        if not self.authed():
            return self.reply(401, {"error": "Not authenticated"})
        try:
            if u.path == "/api/state":
                names = {
                    "appliance": "Appliances",
                    "switch": "Switches",
                    "switchCatalyst": "Catalyst Switches",
                    "wireless": "Wireless APs",
                    "cellularGateway": "Cellular Gateways",
                }
                return self.reply(
                    200,
                    {
                        "key": key_status(),
                        "plans": list_plans(),
                        "products": {
                            k: {"label": p.label, "name": names.get(k, k), "models": ",".join(p.models)}
                            for k, p in mp.PRODUCTS.items()
                        },
                        "base_url": S.base_url,
                    },
                )
            if m := re.fullmatch(r"/api/jobs/(\w+)", u.path):
                job = S.jobs.get(m[1])
                if not job:
                    raise HttpError(404, "Job not found")
                since = int(parse_qs(u.query).get("since", ["0"])[0])
                public = {k: v for k, v in job.items() if not k.startswith("_")}
                return self.reply(
                    200,
                    {**public, "log": job["log"][since:], "log_total": len(job["log"])},
                )
            if m := re.fullmatch(r"/api/lifecycle/(\w+)/(findings\.csv|devices\.csv|report\.html)", u.path):
                reps = S.reports.get(m[1])
                if reps is None:
                    raise HttpError(404, "This report is gone from memory. Run it again.")
                text = {"findings.csv": ml.findings_csv, "devices.csv": ml.devices_csv,
                        "report.html": ml.html_page}[m[2]](reps)
                return self.reply(
                    200,
                    body=text.encode("utf-8"),
                    ctype="text/html" if m[2].endswith("html") else "text/csv",
                    headers={"Content-Disposition":
                             f'attachment; filename="meraki-lifecycle-{datetime.now():%Y%m%d}-{m[2]}"'},
                )
            if m := re.fullmatch(r"/api/plans/([\w.-]+)/export", u.path):
                name = m[1]
                fmt_type = parse_qs(u.query).get("format", ["csv"])[0].lower()
                doc, pol, orgs = mp.load_plan(plan_path(name))
                stem = os.path.splitext(name)[0]
                if fmt_type == "markdown":
                    md = mp.plan_to_markdown(orgs, pol).encode("utf-8")
                    return self.reply(
                        200,
                        body=md,
                        ctype="text/markdown",
                        headers={"Content-Disposition": f'attachment; filename="{stem}-report.md"'},
                    )
                csv_data = mp.plan_to_csv(orgs, pol.advisory).encode("utf-8")
                return self.reply(
                    200,
                    body=csv_data,
                    ctype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{stem}-report.csv"'},
                )
            if m := re.fullmatch(r"/api/plans/([\w.-]+)/audit", u.path):
                return self.reply(200, {"entries": read_audit(m[1])})
            if m := re.fullmatch(r"/api/plans/([\w.-]+)", u.path):
                doc, _p, orgs = mp.load_plan(plan_path(m[1]))
                return self.reply(200, plan_payload(m[1], doc, orgs))
            raise HttpError(404, "Unknown route")
        except HttpError as e:
            self.reply(e.code, {"error": str(e)})
        except SystemExit as e:
            self.reply(400, {"error": str(e.code)})

    def do_POST(self):
        self._write("POST")

    def do_DELETE(self):
        self._write("DELETE")

    def _write(self, method: str):
        if not self.guard():
            return
        if not self.authed() or self.headers.get("X-MPW") != "1":
            return self.reply(403, {"error": "Forbidden"})
        p = urlparse(self.path).path
        try:
            if p == "/api/key" and method == "POST":
                return self.reply(200, {**set_key(str(self.body().get("key", ""))), "key": key_status()})
            if p == "/api/key" and method == "DELETE":
                S.key, S.key_source = None, ""
                return self.reply(200, {"key": key_status()})
            if m := re.fullmatch(r"/api/jobs/(\w+)/cancel", p):
                if method != "POST":
                    raise HttpError(405, "Method not allowed")
                job = S.jobs.get(m[1])
                if not job:
                    raise HttpError(404, "Job not found")
                job["_cancel"].set()
                return self.reply(200, {"ok": True})
            if m := re.fullmatch(r"/api/plans/([\w.-]+)", p):
                if method == "DELETE":
                    path = plan_path(m[1])
                    with _plan_lock(m[1]):
                        os.remove(path)
                    return self.reply(200, {"ok": True, "plans": list_plans()})
                raise HttpError(405, "Method not allowed")
            if method != "POST":
                raise HttpError(405, "Method not allowed")
            if p == "/api/versions":
                return self.reply(202, {"job": start_job("versions", job_versions, self.body())})
            if p == "/api/lifecycle":
                return self.reply(202, {"job": start_job("lifecycle", job_lifecycle, self.body())})
            if p == "/api/scan":
                return self.reply(202, {"job": start_job("scan", job_scan, self.body())})
            if m := re.fullmatch(r"/api/plans/([\w.-]+)/approve", p):
                name = m[1]
                path = plan_path(name)
                body = self.body()
                with _plan_lock(name):
                    doc, _p, orgs = mp.load_plan(path)
                    if "org_ids" in body:
                        ids = set(map(str, body.get("org_ids") or []))
                        for o in orgs:
                            o.approved = o.id in ids and o.needs_upgrade()
                            if o.approved and not any(n.approved and n.actionable() for n in o.networks):
                                for n in o.networks:
                                    n.approved = True
                    net_map = body.get("network_approvals")
                    if isinstance(net_map, dict):
                        for o in orgs:
                            changed = False
                            for n in o.networks:
                                if n.id in net_map:
                                    n.approved = bool(net_map[n.id])
                                    changed = True
                            if changed:
                                o.approved = any(n.approved and n.actionable() for n in o.networks)
                    mp.save_plan(path, doc, orgs)
                    return self.reply(200, plan_payload(name, doc, orgs))
            if m := re.fullmatch(r"/api/plans/([\w.-]+)/(preview|apply|cancel_preview|cancel|status)", p):
                name, action = m[1], m[2]
                plan_path(name)
                if action == "status":
                    return self.reply(202, {"job": start_job("status", job_status, name)})
                body = self.body()
                if action in ("preview", "apply"):
                    parse_schedule(body)
                    if action == "apply" and body.get("confirm") != "UPGRADE":
                        raise HttpError(400, "Type UPGRADE to confirm scheduling")
                    return self.reply(
                        202, {"job": start_job(action, job_apply, name, body, action == "apply")}
                    )
                if action in ("cancel_preview", "cancel"):
                    mode = "postpone" if body.get("mode") == "postpone" else "cancel"
                    expected = "POSTPONE" if mode == "postpone" else "CANCEL"
                    if action == "cancel" and body.get("confirm") != expected:
                        raise HttpError(400, f"Type {expected} to confirm")
                    return self.reply(
                        202, {"job": start_job(action, job_cancel, name, body, action == "cancel")}
                    )
            raise HttpError(404, "Unknown route")
        except HttpError as e:
            self.reply(e.code, {"error": str(e)})
        except SystemExit as e:
            self.reply(400, {"error": str(e.code)})


# ═══════════════════════════════════════════════════════════════════════════
# Web UI (English, zero external dependencies)
# ═══════════════════════════════════════════════════════════════════════════
PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Meraki MSP Toolkit</title>
<meta name="description" content="Firmware patching, license and lifecycle tools for Cisco Meraki MSP accounts.">
<style>
:root {
  --bg: #f3f5f8;
  --surface: #ffffff;
  --surface-2: #f8fafc;
  --ink: #0f172a;
  --ink-2: #334155;
  --mute: #64748b;
  --line: #e2e8f0;
  --line-2: #cbd5e1;
  --acc: #0b63ce;
  --acc-hover: #094fa6;
  --acc-soft: #e8f1fc;
  --ok: #137333;
  --ok-bg: #e6f4ea;
  --warn: #9a5b00;
  --warn-bg: #fef3d6;
  --bad: #b42318;
  --bad-bg: #fde8e6;
  --info: #0b63ce;
  --info-bg: #e8f1fc;
  --shadow: 0 1px 2px rgba(15, 23, 42, .05), 0 4px 14px rgba(15, 23, 42, .03);
  --shadow-lg: 0 12px 32px rgba(15, 23, 42, .14);
  --radius: 12px;
}
html[data-theme="dark"] {
  --bg: #0d1117;
  --surface: #161b22;
  --surface-2: #1c222b;
  --ink: #e6edf3;
  --ink-2: #c9d1d9;
  --mute: #8b949e;
  --line: #2b313a;
  --line-2: #3b434f;
  --acc: #4493f8;
  --acc-hover: #67a8fa;
  --acc-soft: #13253d;
  --ok: #56d364;
  --ok-bg: #122d1b;
  --warn: #e3b341;
  --warn-bg: #31250d;
  --bad: #ff7b72;
  --bad-bg: #3b1715;
  --info: #58a6ff;
  --info-bg: #13253d;
  --shadow: 0 1px 2px rgba(0, 0, 0, .35);
  --shadow-lg: 0 14px 36px rgba(0, 0, 0, .55);
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
  background: var(--bg);
  color: var(--ink);
  -webkit-font-smoothing: antialiased;
}
a { color: var(--acc); text-decoration: none; }

/* Header */
header {
  position: sticky;
  top: 0;
  z-index: 30;
  background: var(--surface);
  border-bottom: 1px solid var(--line);
  padding: 12px 24px;
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
}
.brand-icon {
  width: 32px;
  height: 32px;
  border-radius: 9px;
  background: var(--acc);
  color: #fff;
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
header h1 {
  font-size: 15px;
  margin: 0;
  font-weight: 700;
  letter-spacing: -.015em;
  line-height: 1.2;
}
.host-tag {
  font-size: 11px;
  color: var(--mute);
  font-family: ui-monospace, "SF Mono", Menlo, monospace;
}
.sp { flex: 1; }
.hdr-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

/* Main container */
main {
  max-width: 1280px;
  margin: 0 auto;
  padding: 20px 24px 88px;
  display: grid;
  gap: 18px;
}

/* Overview / Intro Banner */
.intro-card {
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  padding: 18px 22px;
  box-shadow: var(--shadow);
}
.intro-top {
  display: flex;
  align-items: flex-start;
  gap: 14px;
}
.intro-top h2 {
  font-size: 15px;
  margin: 0 0 4px;
  font-weight: 700;
  letter-spacing: -.01em;
}
.intro-lead {
  margin: 0;
  color: var(--ink-2);
  font-size: 13.5px;
  max-width: 880px;
}
.intro-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
  margin-top: 14px;
}
@media (max-width: 960px) { .intro-grid { grid-template-columns: repeat(2, 1fr); } }
@media (max-width: 600px) { .intro-grid { grid-template-columns: 1fr; } }
.intro-step {
  background: var(--surface-2);
  border: 1px solid var(--line);
  border-radius: 10px;
  padding: 11px 13px;
}
.intro-step-hdr {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  font-weight: 650;
  margin-bottom: 4px;
}
.intro-step p {
  margin: 0;
  font-size: 12px;
  color: var(--mute);
  line-height: 1.45;
}
.intro-foot {
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--line);
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 12px;
  color: var(--mute);
  flex-wrap: wrap;
}

/* 4-step workflow bar */
.stepper {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 8px;
}
@media (max-width: 820px) { .stepper { grid-template-columns: repeat(2, 1fr); } }
.step-tab {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 10px;
  color: var(--ink-2);
  cursor: pointer;
  text-align: left;
  transition: border-color .15s, background .15s, transform .1s;
}
.step-tab:hover { border-color: var(--line-2); background: var(--surface-2); }
.step-tab.active { border-color: var(--acc); background: var(--acc-soft); color: var(--ink); }
.step-tab.done .step-num { background: var(--ok); color: #fff; }
.step-tab.disabled { opacity: .55; cursor: not-allowed; }
.step-num {
  width: 24px;
  height: 24px;
  border-radius: 50%;
  background: var(--line);
  color: var(--ink-2);
  font-size: 12px;
  font-weight: 700;
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
.step-tab.active .step-num { background: var(--acc); color: #fff; }
.step-meta { display: flex; flex-direction: column; min-width: 0; }
.step-meta strong { font-size: 12.5px; font-weight: 650; }
.step-meta span { font-size: 11px; color: var(--mute); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* Cards */
.card {
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  padding: 20px 22px;
  box-shadow: var(--shadow);
  scroll-margin-top: 76px;
}
.card-hdr {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 14px;
  flex-wrap: wrap;
}
.card-hdr h2 {
  font-size: 15px;
  margin: 0;
  font-weight: 700;
  display: flex;
  align-items: center;
  gap: 9px;
}
.step-dot {
  display: inline-grid;
  place-items: center;
  width: 24px;
  height: 24px;
  border-radius: 50%;
  background: var(--acc);
  color: #fff;
  font-size: 12px;
  font-weight: 700;
}
.help { font-size: 12.5px; color: var(--mute); margin: -4px 0 14px; }
.muted { color: var(--mute); }
.mono { font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: 12px; }

/* Forms & controls */
label.field {
  display: flex;
  flex-direction: column;
  gap: 5px;
  font-size: 12px;
  font-weight: 550;
  color: var(--ink-2);
}
.field-lbl {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}
label.check {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 13px;
  color: var(--ink);
  cursor: pointer;
  user-select: none;
}
input[type="text"], input[type="password"], input[type="number"], input[type="datetime-local"], input:not([type]), select {
  font: inherit;
  color: var(--ink);
  background: var(--surface-2);
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 7px 10px;
  min-width: 0;
  transition: border-color .15s, box-shadow .15s;
}
input:focus, select:focus {
  outline: none;
  border-color: var(--acc);
  box-shadow: 0 0 0 3px var(--acc-soft);
}
input::placeholder { color: var(--mute); opacity: .7; }

/* Buttons */
button, .btn {
  font: inherit;
  font-size: 13px;
  font-weight: 550;
  border: 1px solid var(--line-2);
  background: var(--surface);
  color: var(--ink);
  border-radius: 8px;
  padding: 7px 13px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  transition: background .12s, border-color .12s, opacity .12s;
}
button:hover:not(:disabled), .btn:hover { background: var(--surface-2); border-color: var(--mute); }
button.primary { background: var(--acc); border-color: var(--acc); color: #fff; }
button.primary:hover:not(:disabled) { background: var(--acc-hover); border-color: var(--acc-hover); }
button.danger { background: var(--bad); border-color: var(--bad); color: #fff; }
button.danger:hover:not(:disabled) { opacity: .9; }
button.ghost { border-color: transparent; background: transparent; color: var(--mute); padding: 5px 9px; }
button.ghost:hover:not(:disabled) { background: var(--surface-2); color: var(--ink); border-color: transparent; }
button.sm { font-size: 12px; padding: 5px 10px; border-radius: 7px; }
button:disabled { opacity: .45; cursor: not-allowed; }

/* Tooltips (?) */
.tip {
  display: inline-grid;
  place-items: center;
  width: 16px;
  height: 16px;
  border-radius: 50%;
  border: 1px solid var(--line-2);
  background: var(--surface-2);
  color: var(--mute);
  font-size: 10.5px;
  font-weight: 700;
  padding: 0;
  position: relative;
  cursor: help;
}
.tip:hover, .tip:focus { color: var(--acc); border-color: var(--acc); background: var(--acc-soft); }
#tooltip-box {
  position: fixed;
  z-index: 200;
  max-width: 300px;
  background: var(--ink);
  color: var(--surface);
  padding: 8px 11px;
  border-radius: 8px;
  font-size: 12px;
  line-height: 1.45;
  box-shadow: var(--shadow-lg);
  pointer-events: none;
  display: none;
}

/* Grids & helpers */
.grid { display: grid; gap: 12px; }
.g2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.g3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
.g4 { grid-template-columns: repeat(4, minmax(0, 1fr)); }
.g5 { grid-template-columns: repeat(5, minmax(0, 1fr)); }
@media (max-width: 1000px) { .g4, .g5 { grid-template-columns: repeat(2, minmax(0, 1fr)); } .g3 { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 640px) { .g2, .g3, .g4, .g5 { grid-template-columns: 1fr; } }
.flex { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }

/* Product cards */
.prod {
  border: 1px solid var(--line);
  border-radius: 10px;
  padding: 13px 14px;
  background: var(--surface-2);
  display: grid;
  gap: 9px;
  transition: opacity .15s, border-color .15s;
}
.prod.on { border-color: var(--line-2); background: var(--surface); }
.prod.off { opacity: .55; }
.prod-hdr { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.mode-sel { font-size: 11.5px; padding: 3px 7px; border-radius: 6px; }

/* KPI strip */
.kpis {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}
@media (max-width: 960px) { .kpis { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 540px) { .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.kpi {
  background: var(--surface-2);
  border: 1px solid var(--line);
  border-radius: 10px;
  padding: 10px 12px;
}
.kpi .k-val { font-size: 20px; font-weight: 700; font-variant-numeric: tabular-nums; line-height: 1.2; }
.kpi .k-lbl { font-size: 11px; color: var(--mute); text-transform: uppercase; letter-spacing: .04em; margin-top: 2px; }
.kpi.ok .k-val { color: var(--ok); }
.kpi.warn .k-val { color: var(--warn); }
.kpi.bad .k-val { color: var(--bad); }

/* Pills, chips, badges */
.pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 11px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 550;
  border: 1px solid var(--line-2);
  background: var(--surface);
  color: var(--ink);
  cursor: pointer;
}
.pill:hover { background: var(--surface-2); }
.dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
.chip {
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 12px;
  border: 1px solid var(--line);
  background: var(--surface-2);
  color: var(--ink-2);
  cursor: pointer;
}
.chip.active { background: var(--acc-soft); border-color: var(--acc); color: var(--acc); font-weight: 600; }
.tag-chip {
  display: inline-block;
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 10.5px;
  background: var(--surface-2);
  border: 1px solid var(--line);
  color: var(--mute);
  margin-left: 4px;
}
.b {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 650;
  letter-spacing: .02em;
  white-space: nowrap;
}
.AFFECTED, .READY, .PENDING { background: var(--warn-bg); color: var(--warn); }
.OK, .DONE, .CANCELLED { background: var(--ok-bg); color: var(--ok); }
.SCHEDULED, .SCHEDULE, .POSTPONED, .POSTPONE { background: var(--info-bg); color: var(--info); }
.NO_TARGET, .TEMPLATE, .UNKNOWN, .ERROR, .FAILED, .STALE, .OVERDUE, .CANCEL { background: var(--bad-bg); color: var(--bad); }
.SKIPPED { background: var(--line); color: var(--mute); }

/* Tables */
.tbl-wrap { width: 100%; overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th {
  text-align: left;
  font-weight: 650;
  color: var(--mute);
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: .04em;
  padding: 9px 8px;
  border-bottom: 1px solid var(--line);
  white-space: nowrap;
}
td {
  padding: 8px;
  border-bottom: 1px solid var(--line);
  vertical-align: middle;
}
td.n, th.n { text-align: right; font-variant-numeric: tabular-nums; }
tr.org { cursor: pointer; transition: background .1s; }
tr.org:hover td { background: var(--surface-2); }
tr.detail td { background: var(--surface-2); padding: 6px 12px 12px 34px; }
.chev { display: inline-block; width: 14px; color: var(--mute); font-size: 11px; transition: transform .15s; }
.chev.open { transform: rotate(90deg); }

/* Tabs (Schedule / Cancel, Status / Audit) */
.tabs {
  display: inline-flex;
  background: var(--surface-2);
  border: 1px solid var(--line);
  border-radius: 9px;
  padding: 3px;
  gap: 3px;
}
.tab {
  border: 0;
  background: transparent;
  color: var(--mute);
  padding: 5px 12px;
  border-radius: 7px;
  font-size: 12.5px;
  font-weight: 600;
}
.tab.active { background: var(--surface); color: var(--ink); box-shadow: 0 1px 2px rgba(0,0,0,.07); }

/* Progress bar & log */
.prog-wrap {
  margin-top: 12px;
  background: var(--surface-2);
  border: 1px solid var(--line);
  border-radius: 10px;
  padding: 10px 12px;
}
.prog-bar {
  height: 7px;
  border-radius: 999px;
  background: var(--line);
  overflow: hidden;
  margin: 7px 0 0;
}
.prog-fill {
  height: 100%;
  background: var(--acc);
  width: 0%;
  transition: width .25s ease;
}
.prog-fill.ok { background: var(--ok); }
pre.log {
  max-height: 190px;
  overflow: auto;
  background: var(--bg);
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 10px 12px;
  margin: 10px 0 0;
  font: 11.5px/1.5 ui-monospace, "SF Mono", Menlo, monospace;
  white-space: pre-wrap;
  color: var(--ink-2);
}

/* Callouts */
.callout {
  padding: 11px 14px;
  border-radius: 9px;
  border: 1px solid var(--line);
  background: var(--surface-2);
  font-size: 13px;
  margin: 12px 0;
}
.callout.warn { background: var(--warn-bg); border-color: transparent; color: var(--warn); }
.callout.info { background: var(--info-bg); border-color: transparent; color: var(--info); }
.err { color: var(--bad); font-size: 13px; margin-top: 8px; font-weight: 500; }
.legend {
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
  font-size: 11.5px;
  color: var(--mute);
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--line);
}
.legend span { display: inline-flex; align-items: center; gap: 5px; }

/* Popover & Modal */
.modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, .45);
  z-index: 60;
  display: grid;
  place-items: center;
  padding: 20px;
}
.modal {
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 14px;
  box-shadow: var(--shadow-lg);
  width: 100%;
  max-width: 680px;
  max-height: 82vh;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.modal-hdr {
  padding: 14px 18px;
  border-bottom: 1px solid var(--line);
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.modal-hdr h3 { margin: 0; font-size: 15px; }
.modal-body { padding: 16px 18px; overflow: auto; }
.key-popover {
  position: fixed;
  top: 58px;
  right: 24px;
  z-index: 50;
  width: 340px;
  max-width: calc(100vw - 32px);
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 14px 16px;
  box-shadow: var(--shadow-lg);
}
.hidden { display: none !important; }
/*LEVEL_CSS*/
</style>
</head>
<body>

<header>
  <div class="brand">
    <div class="brand-icon" aria-hidden="true">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        <path d="m9 12 2 2 4-4"/>
      </svg>
    </div>
    <div>
      <h1>Meraki MSP Toolkit</h1>
      <div class="host-tag" id="baseurl">api.meraki.com</div>
    </div>
  </div>
  <div class="tabs" role="tablist" aria-label="Tool">
    <button class="tab active" id="viewPatchBtn" role="tab">Firmware patching</button>
    <button class="tab" id="viewLifeBtn" role="tab">Licenses &amp; lifecycle</button>
  </div>
  <span class="sp"></span>
  <div class="hdr-actions">
    <button id="guideToggle" class="ghost sm">Hide guide</button>
    <button id="plansBtn" class="sm">Saved Plans <span class="tag-chip" id="plansCount">0</span></button>
    <button class="pill" id="keyBtn" title="Configure Meraki Dashboard API key">
      <span class="dot" id="keydot"></span>
      <span id="keytext">Checking key…</span>
    </button>
    <button id="themeBtn" class="sm" title="Toggle light / dark theme" aria-label="Toggle theme">Theme</button>
  </div>
</header>

<!-- API Key Popover -->
<div id="keyPop" class="key-popover hidden" role="dialog" aria-label="API Key Settings">
  <div class="flex" style="margin-bottom:8px">
    <strong style="font-size:13.5px">Meraki Dashboard API Key</strong>
    <span class="sp"></span>
    <button class="ghost sm" id="keyPopClose" aria-label="Close">✕</button>
  </div>
  <p class="muted" style="font-size:12px;margin:0 0 10px">
    Stored in local server memory only—never written to disk and never sent back to the browser.
  </p>
  <div id="keySourceInfo" class="muted mono" style="font-size:11.5px;margin-bottom:10px"></div>
  <div class="flex">
    <input type="password" id="keyin" placeholder="Paste Meraki API key" autocomplete="off" style="flex:1">
    <button class="primary sm" id="keyset">Verify</button>
  </div>
  <div id="keyerr" class="err"></div>
  <div class="flex" style="margin-top:10px;justify-content:space-between">
    <span class="muted" style="font-size:11.5px">Tip: Use <code>--keychain</code> or <code>--key-cmd</code> at startup.</span>
    <button class="sm" id="keyforget">Forget key</button>
  </div>
</div>

<!-- Saved Plans Modal -->
<div id="plansModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-label="Saved Plans">
  <div class="modal">
    <div class="modal-hdr">
      <h3>Saved Patch Plans</h3>
      <button class="ghost sm" id="plansModalClose">✕</button>
    </div>
    <div class="modal-body" id="plansList"></div>
  </div>
</div>

<!-- Global Tooltip -->
<div id="tooltip-box" role="tooltip"></div>

<!-- Licenses & lifecycle view -->
<main id="viewLife" class="hidden">
  <section class="card">
    <div class="card-hdr"><h2>Licenses &amp; lifecycle</h2></div>
    <p class="help">Licenses about to expire, hardware near end of support, and spare devices, across every organization. Read-only: nothing is changed in Dashboard.</p>
    <div class="grid g4">
      <label class="field"><span class="field-lbl">Include orgs (regex)</span><input id="lifeInc" placeholder="All organizations"></label>
      <label class="field"><span class="field-lbl">Exclude orgs (regex)</span><input id="lifeExc"></label>
      <label class="field"><span class="field-lbl">License horizon (days)</span><input type="number" id="lifeLic" min="1" max="3650" value="180"></label>
      <label class="field"><span class="field-lbl">End-of-support horizon (days)</span><input type="number" id="lifeEos" min="1" max="3650" value="730"></label>
    </div>
    <div class="flex" style="margin-top:14px">
      <label class="check"><input type="checkbox" id="lifeOk">Also list what is beyond the horizon</label>
      <span class="sp"></span>
      <button class="primary" id="lifeRun">Run report</button>
    </div>
    <div id="lifeErr" class="err"></div>
    <div id="lifeProg" class="prog-wrap hidden">
      <div class="flex"><strong id="lifeProgText" style="font-size:12.5px"></strong><span class="sp"></span>
        <button class="sm" id="lifeCancel">Cancel</button></div>
      <div class="prog-bar"><div class="prog-fill" id="lifeProgFill"></div></div>
      <pre class="log" id="lifeLog"></pre>
    </div>
  </section>
  <section class="card hidden" id="lifeCard">
    <div class="flex" style="margin-bottom:14px">
      <input id="lifeFilter" placeholder="Filter by customer, model or serial" aria-label="Filter report" style="width:270px">
      <span class="sp"></span>
      <button class="sm life-exp" data-f="findings.csv">Findings CSV</button>
      <button class="sm life-exp" data-f="devices.csv">All devices CSV</button>
      <button class="sm life-exp" data-f="report.html">HTML report</button>
    </div>
    <div id="lifeOut"></div>
  </section>
</main>

<main id="viewPatch">
  <!-- Overview Banner -->
  <section class="intro-card" id="introCard">
    <div class="intro-top">
      <div>
        <h2>Safely audit and patch Meraki firmware across your entire MSP fleet</h2>
        <p class="intro-lead">
          This tool scans all organizations in your Cisco Meraki MSP account to identify MX/Z appliances, MS &amp; Catalyst switches,
          MR/CW access points, and MG cellular gateways running vulnerable firmware—matching each network to the right fixed release
          on its own release train before scheduling controlled maintenance windows.
        </p>
      </div>
    </div>
    <div class="intro-grid">
      <div class="intro-step">
        <div class="intro-step-hdr"><span class="step-num" style="width:20px;height:20px;font-size:11px;background:var(--acc-soft);color:var(--acc)">1</span>Read-Only Scan</div>
        <p>Enter Cisco advisory fixed releases (or fetch live versions from Meraki). Nothing is modified during scanning.</p>
      </div>
      <div class="intro-step">
        <div class="intro-step-hdr"><span class="step-num" style="width:20px;height:20px;font-size:11px;background:var(--acc-soft);color:var(--acc)">2</span>Approve Orgs &amp; Sites</div>
        <p>Inspect offline devices, tags, and template-bound networks. Approve per organization or fine-tune individual networks.</p>
      </div>
      <div class="intro-step">
        <div class="intro-step-hdr"><span class="step-num" style="width:20px;height:20px;font-size:11px;background:var(--acc-soft);color:var(--acc)">3</span>Dry-Run &amp; Rollout Waves</div>
        <p>Re-checks live Dashboard state right before scheduling. Supports local site time zones, canary/spread waves, and cancellation.</p>
      </div>
      <div class="intro-step">
        <div class="intro-step-hdr"><span class="step-num" style="width:20px;height:20px;font-size:11px;background:var(--acc-soft);color:var(--acc)">4</span>Monitor &amp; Report</div>
        <p>Track live status until every network reaches DONE, export CSV/Markdown reports for customers, and inspect the audit trail.</p>
      </div>
    </div>
    <div class="intro-foot">
      <span><strong>Safety:</strong> API key stays in local server memory only · Every write is verified via live GET and logged to JSONL · Plan files are CLI-compatible.</span>
    </div>
  </section>

  <!-- Stepper -->
  <nav class="stepper" aria-label="Workflow Steps">
    <button class="step-tab active" data-target="#step1" id="st1">
      <span class="step-num">1</span>
      <span class="step-meta"><strong>Advisory &amp; Scan</strong><span>Define policy &amp; scope</span></span>
    </button>
    <button class="step-tab disabled" data-target="#orgcard" id="st2">
      <span class="step-num">2</span>
      <span class="step-meta"><strong>Review &amp; Approve</strong><span id="st2sub">Run or open a plan</span></span>
    </button>
    <button class="step-tab disabled" data-target="#schedcard" id="st3">
      <span class="step-num">3</span>
      <span class="step-meta"><strong>Schedule / Cancel</strong><span id="st3sub">Dry-run &amp; execute</span></span>
    </button>
    <button class="step-tab disabled" data-target="#statuscard" id="st4">
      <span class="step-num">4</span>
      <span class="step-meta"><strong>Monitor &amp; Export</strong><span id="st4sub">Live status &amp; audit</span></span>
    </button>
  </nav>

  <!-- STEP 1: Advisory & Scope -->
  <section class="card" id="step1">
    <div class="card-hdr">
      <h2><span class="step-dot">1</span>Advisory &amp; Scan Scope</h2>
      <span class="sp"></span>
      <label class="btn sm" style="cursor:pointer">
        <input type="file" id="polfile" accept=".json" class="hidden">Load Policy JSON
      </label>
      <button id="savePolBtn" class="sm">Save Policy JSON</button>
    </div>
    <p class="help">
      Any network running below the listed fixed release in its release train is flagged as <b>AFFECTED</b>.
      Paste fixed versions from Cisco's security advisory, or click <b>Fetch Versions from Meraki</b> to discover what your fleet runs right now.
    </p>

    <div class="grid g5" style="margin-bottom:14px">
      <label class="field">
        <span class="field-lbl">Advisory ID <button type="button" class="tip" data-tip="Reference label (e.g. cisco-sa-meraki-… or CVE ID) stored in the plan, exports, and audit log for customer traceability.">?</button></span>
        <input id="advisory" placeholder="cisco-sa-meraki-…">
      </label>
      <label class="field">
        <span class="field-lbl">Org include (regex) <button type="button" class="tip" data-tip="Optional case-insensitive regex matched against organization names. Example: Acme|Contoso to scan only matching customers.">?</button></span>
        <input id="orginc" placeholder="e.g. Acme|Lab">
      </label>
      <label class="field">
        <span class="field-lbl">Org exclude (regex) <button type="button" class="tip" data-tip="Optional case-insensitive regex to skip matching organization names during scanning.">?</button></span>
        <input id="orgexc" placeholder="e.g. Sandbox|Decomm">
      </label>
      <label class="field">
        <span class="field-lbl">Network tags include <button type="button" class="tip" data-tip="Comma-separated Meraki network tag globs. Only networks carrying at least one matching tag are scanned (e.g. canary,branch-*).">?</button></span>
        <input id="taginc" placeholder="e.g. canary,prod">
      </label>
      <label class="field">
        <span class="field-lbl">Network tags exclude <button type="button" class="tip" data-tip="Comma-separated Meraki network tag globs to exclude from scanning (e.g. no-auto-patch,24-7).">?</button></span>
        <input id="tagexc" placeholder="e.g. no-auto-patch,24-7">
      </label>
    </div>

    <div class="grid g3" id="prods"></div>

    <div class="flex" style="margin-top:14px;padding-top:12px;border-top:1px solid var(--line)">
      <label class="field" style="flex-direction:row;align-items:center;gap:8px">
        <span class="field-lbl">Version pick <button type="button" class="tip" data-tip="'Lowest fixed release' (min) picks the smallest change that patches the CVE (recommended for emergencies). 'Newest in train' (max) picks the latest release in the same train.">?</button></span>
        <select id="prefer">
          <option value="min">Lowest fixed release (min)</option>
          <option value="max">Newest in train (max)</option>
        </select>
      </label>

      <div class="flex" style="gap:8px;margin-left:8px">
        <span class="muted" style="font-size:12px;font-weight:550">Channels <button type="button" class="tip" data-tip="Which Meraki firmware release channels are allowed when choosing a target version. Enable 'candidate' only if Cisco published the fix as a Release Candidate.">?</button></span>
        <label class="check"><input type="checkbox" class="rt" value="stable" checked>stable</label>
        <label class="check"><input type="checkbox" class="rt" value="candidate">candidate</label>
        <label class="check"><input type="checkbox" class="rt" value="beta">beta</label>
      </div>

      <label class="check" style="margin-left:8px">
        <input type="checkbox" id="trainchg">Allow train change
        <button type="button" class="tip" data-tip="When OFF, networks on an older/EoL train with no listed fix are flagged as NO_TARGET (blocked). Turn ON to allow upgrading them to the lowest newer fixed train.">?</button>
      </label>

      <span class="sp"></span>
      <button id="versions">Fetch Versions from Meraki</button>
      <button class="primary" id="scan">Scan Organizations</button>
    </div>

    <div id="scanerr" class="err"></div>

    <div id="scanProg" class="prog-wrap hidden">
      <div class="flex">
        <strong id="scanProgText" style="font-size:12.5px">Working…</strong>
        <span class="sp"></span>
        <button id="cancelJobBtn" class="sm">Cancel</button>
      </div>
      <div class="prog-bar"><div class="prog-fill" id="scanProgFill"></div></div>
      <pre class="log" id="log"></pre>
    </div>

    <div id="vers" class="hidden" style="margin-top:16px"></div>
  </section>

  <!-- STEP 2: Review & Approve -->
  <section class="card hidden" id="orgcard">
    <div class="card-hdr">
      <h2><span class="step-dot">2</span>Review &amp; Approve Targets <span class="muted mono" id="planname"></span></h2>
      <span class="sp"></span>
      <button id="exportCsvBtn" class="sm">Export CSV</button>
      <button id="copyMdBtn" class="sm">Copy Markdown</button>
      <button id="selall" class="sm">Approve All</button>
      <button id="selnone" class="sm">Clear All</button>
    </div>

    <div class="kpis" id="kpis"></div>

    <div class="flex" style="margin-bottom:12px">
      <input id="orgSearch" placeholder="Search organizations, networks, or tags…" style="width:280px">
      <div class="flex" style="gap:6px" id="orgFilters">
        <button class="chip active" data-f="all">All</button>
        <button class="chip" data-f="actionable">Needs action</button>
        <button class="chip" data-f="approved">Approved</button>
        <button class="chip" data-f="blocked">Blocked / Template</button>
        <button class="chip" data-f="offline">Has offline</button>
        <button class="chip" data-f="error">Errors</button>
      </div>
      <span class="sp"></span>
      <span class="muted" style="font-size:12px">Click any organization to inspect or toggle individual networks.</span>
    </div>

    <div class="tbl-wrap">
      <table>
        <thead>
          <tr>
            <th style="width:34px"></th>
            <th>Organization</th>
            <th class="n">Nets</th>
            <th class="n">MX/Z</th>
            <th class="n">MS</th>
            <th class="n">MR</th>
            <th class="n">Other</th>
            <th class="n">Blocked</th>
            <th class="n">Sched</th>
            <th class="n">Offline</th>
          </tr>
        </thead>
        <tbody id="orgrows"></tbody>
      </table>
    </div>

    <div class="legend">
      <span><span class="b AFFECTED">AFFECTED</span> Vulnerable, valid fix available</span>
      <span><span class="b SCHEDULED">SCHEDULED</span> Fix already scheduled in Dashboard</span>
      <span><span class="b TEMPLATE">TEMPLATE</span> Managed by Config Template (upgrade on template)</span>
      <span><span class="b NO_TARGET">NO_TARGET</span> No allowed fix offered (EoS / train / channel)</span>
      <span><span class="b OK">OK</span> Already patched</span>
    </div>
  </section>

  <!-- STEP 3: Schedule / Cancel -->
  <section class="card hidden" id="schedcard">
    <div class="card-hdr">
      <h2><span class="step-dot">3</span>Schedule or Cancel Upgrades</h2>
      <span class="sp"></span>
      <div class="tabs" role="tablist">
        <button class="tab active" id="tabSched" role="tab">Schedule Upgrades</button>
        <button class="tab" id="tabCancel" role="tab">Cancel / Postpone</button>
      </div>
    </div>

    <div id="scopeCallout" class="callout info"></div>

    <!-- Schedule Panel -->
    <div id="panelSched">
      <div class="grid g4">
        <label class="field">
          <span class="field-lbl">When <button type="button" class="tip" data-tip="Choose 'At date & time' for a planned maintenance window, or 'Now (+5 min)' for immediate emergency rollout.">?</button></span>
          <select id="mode">
            <option value="at">At date &amp; time</option>
            <option value="now">Now (+5 min)</option>
          </select>
        </label>
        <label class="field" id="atwrap">
          <span class="field-lbl">Date &amp; time</span>
          <input type="datetime-local" id="at">
        </label>
        <label class="field">
          <span class="field-lbl">Time zone <button type="button" class="tip" data-tip="'Each network's own' schedules 02:00 in every site's local Meraki time zone. A fixed IANA zone triggers all sites at the same global instant.">?</button></span>
          <select id="tz">
            <option value="network">Each network's own time zone</option>
            <option value="UTC">UTC</option>
            <option value="Europe/Oslo">Europe/Oslo</option>
            <option value="Europe/London">Europe/London</option>
            <option value="America/New_York">America/New_York</option>
            <option value="__custom">Custom IANA zone…</option>
          </select>
        </label>
        <label class="field hidden" id="tzcwrap">
          <span class="field-lbl">IANA time zone</span>
          <input id="tzc" placeholder="e.g. America/Chicago">
        </label>
        <label class="field">
          <span class="field-lbl">Networks per wave <button type="button" class="tip" data-tip="Split upgrades into staggered batches (e.g. 10 networks per wave). Set to 0 to schedule all networks in one wave.">?</button></span>
          <input type="number" id="bsize" min="0" value="0">
        </label>
        <label class="field">
          <span class="field-lbl">Minutes between waves</span>
          <input type="number" id="bint" min="1" value="15">
        </label>
        <label class="field">
          <span class="field-lbl">Wave strategy <button type="button" class="tip" data-tip="Sequential: org by org. Spread: round-robin across orgs so one customer does not reboot all sites together. Canary first: 1 site per org (preferring 'canary'/'test' tags) in Wave 1, rest after.">?</button></span>
          <select id="wstrat">
            <option value="sequential">Sequential (org by org)</option>
            <option value="spread">Spread across orgs (round-robin)</option>
            <option value="canary">Canary first (1 per org in Wave 1)</option>
          </select>
        </label>
        <label class="field">
          <span class="field-lbl">Webhook URL (optional) <button type="button" class="tip" data-tip="Optional Slack, Microsoft Teams, or JSON webhook URL to notify when scheduling completes.">?</button></span>
          <input id="webhook" placeholder="https://hooks.slack.com/…">
        </label>
      </div>
      <div class="flex" style="margin-top:12px">
        <label class="check">
          <input type="checkbox" id="overwrite">Overwrite existing scheduled upgrade
          <button type="button" class="tip" data-tip="When OFF, networks that already have a different upgrade scheduled are skipped safely. Turn ON to replace existing schedules with this emergency patch.">?</button>
        </label>
      </div>
      <div class="flex" style="margin-top:16px;padding-top:14px;border-top:1px solid var(--line)">
        <button id="preview">Preview (Dry-Run)</button>
        <span class="sp"></span>
        <input id="confirm" placeholder="Type UPGRADE" style="width:155px" autocomplete="off">
        <button class="danger" id="apply" disabled>Schedule Upgrades</button>
      </div>
    </div>

    <!-- Cancel / Postpone Panel -->
    <div id="panelCancel" class="hidden">
      <p class="help">
        Cancel pending upgrades or postpone them to a later date for the approved organizations/networks.
        Note: some Meraki backends ignore empty cancellation payloads—if so, the live post-check will tell you and you can use <b>Postpone</b> instead.
      </p>
      <div class="grid g4">
        <label class="field">
          <span class="field-lbl">Action</span>
          <select id="cmode">
            <option value="cancel">Cancel pending upgrades</option>
            <option value="postpone">Postpone pending upgrades</option>
          </select>
        </label>
        <label class="field hidden" id="cdeferwrap">
          <span class="field-lbl">Postpone by (days, 0 = use date)</span>
          <input type="number" id="cdefer" min="0" max="28" value="7">
        </label>
        <label class="field hidden" id="catwrap">
          <span class="field-lbl">Or new date &amp; time</span>
          <input type="datetime-local" id="cat">
        </label>
        <label class="check" style="align-self:end;padding-bottom:6px">
          <input type="checkbox" id="callsched">Include non-plan pending upgrades
        </label>
      </div>
      <div class="flex" style="margin-top:16px;padding-top:14px;border-top:1px solid var(--line)">
        <button id="cpreview">Preview (Dry-Run)</button>
        <span class="sp"></span>
        <input id="cconfirm" placeholder="Type CANCEL" style="width:155px" autocomplete="off">
        <button class="danger" id="capply" disabled>Cancel Scheduled</button>
      </div>
    </div>

    <div id="applyerr" class="err"></div>
    <div id="applyProg" class="prog-wrap hidden">
      <div class="flex"><strong id="applyProgText" style="font-size:12.5px">Checking live state…</strong></div>
      <div class="prog-bar"><div class="prog-fill" id="applyProgFill"></div></div>
      <pre class="log" id="applyLog"></pre>
    </div>
    <div class="flex" id="applysum" style="margin:12px 0"></div>
    <div class="tbl-wrap" id="applytable"></div>
  </section>

  <!-- STEP 4: Monitor, Export & Audit -->
  <section class="card hidden" id="statuscard">
    <div class="card-hdr">
      <h2><span class="step-dot">4</span>Monitor Progress &amp; Audit Trail</h2>
      <span class="sp"></span>
      <div class="tabs" role="tablist">
        <button class="tab active" id="tabStatus" role="tab">Live Status</button>
        <button class="tab" id="tabAudit" role="tab">Audit Log</button>
      </div>
    </div>

    <div id="panelStatus">
      <div class="flex" style="margin-bottom:12px">
        <button class="primary sm" id="statusBtn">Refresh Status</button>
        <label class="field" style="flex-direction:row;align-items:center;gap:6px">
          <span class="muted" style="font-size:12px">Auto-refresh</span>
          <select id="autoRef" style="padding:4px 8px;font-size:12px">
            <option value="0">Off</option>
            <option value="30">Every 30s</option>
            <option value="60">Every 60s</option>
          </select>
        </label>
        <span class="muted" id="autoRefNote" style="font-size:12px"></span>
        <span class="sp"></span>
        <button id="statCsvBtn" class="sm hidden">Export Status CSV</button>
      </div>
      <div id="statProgWrap" class="prog-wrap hidden" style="margin-top:0;margin-bottom:12px">
        <div class="flex">
          <strong id="statProgText" style="font-size:12.5px">0 of 0 DONE</strong>
          <span class="sp"></span>
          <span id="statsum" class="flex" style="gap:6px"></span>
        </div>
        <div class="prog-bar"><div class="prog-fill ok" id="statProgFill"></div></div>
      </div>
      <div id="staterr" class="err"></div>
      <div class="tbl-wrap" id="stattable"></div>
    </div>

    <div id="panelAudit" class="hidden">
      <div class="flex" style="margin-bottom:10px">
        <span class="muted" style="font-size:12.5px">Recorded schedule, cancel, and postpone operations from the local JSONL audit file.</span>
        <span class="sp"></span>
        <button id="refreshAuditBtn" class="sm">Reload Audit</button>
      </div>
      <div class="tbl-wrap" id="auditTable"></div>
    </div>
  </section>
</main>

<script>
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let PRODUCTS = {}, PLAN = null, OPEN = new Set(), FILTER = "all", LAST_STATUS_ROWS = [], ACTIVE_JOB = null, AUTO_TIMER = null;

/* ---------- Theme & Guide persistence ---------- */
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  localStorage.setItem("mpw_theme", t);
  $("#themeBtn").textContent = t === "dark" ? "Light mode" : "Dark mode";
}
applyTheme(localStorage.getItem("mpw_theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
$("#themeBtn").onclick = () => applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");

function applyGuide(hidden) {
  $("#introCard").classList.toggle("hidden", hidden);
  $("#guideToggle").textContent = hidden ? "Show guide" : "Hide guide";
  localStorage.setItem("mpw_guide_hidden", hidden ? "1" : "0");
}
applyGuide(localStorage.getItem("mpw_guide_hidden") === "1");
$("#guideToggle").onclick = () => applyGuide(!$("#introCard").classList.contains("hidden"));

/* ---------- Accessible global tooltips ---------- */
const tipBox = $("#tooltip-box");
function showTip(el) {
  tipBox.textContent = el.dataset.tip || "";
  tipBox.style.display = "block";
  const r = el.getBoundingClientRect();
  const bw = tipBox.offsetWidth, bh = tipBox.offsetHeight;
  let left = Math.min(Math.max(10, r.left + r.width / 2 - bw / 2), innerWidth - bw - 10);
  let top = r.top - bh - 8;
  if (top < 10) top = r.bottom + 8;
  tipBox.style.left = left + "px";
  tipBox.style.top = top + "px";
}
function hideTip() { tipBox.style.display = "none"; }
document.addEventListener("mouseover", e => { if (e.target.classList?.contains("tip")) showTip(e.target); });
document.addEventListener("mouseout", e => { if (e.target.classList?.contains("tip")) hideTip(); });
document.addEventListener("focusin", e => { if (e.target.classList?.contains("tip")) showTip(e.target); });
document.addEventListener("focusout", e => { if (e.target.classList?.contains("tip")) hideTip(); });

/* ---------- Stepper ---------- */
$$(".step-tab").forEach(btn => btn.onclick = () => {
  if (btn.classList.contains("disabled")) return;
  const el = $(btn.dataset.target);
  if (el && !el.classList.contains("hidden")) el.scrollIntoView({behavior: "smooth", block: "start"});
});
function updateStepper() {
  const hasPlan = !!PLAN;
  const apprOrgs = PLAN ? PLAN.orgs.filter(o => o.approved && o.networks.some(n => n.approved && n.items.some(i => i.state === "AFFECTED"))) : [];
  const hasAppr = apprOrgs.length > 0;
  const hasApplied = PLAN && (PLAN.applied || []).length > 0;
  $("#st1").classList.toggle("done", hasPlan);
  $("#st2").classList.toggle("disabled", !hasPlan);
  $("#st2").classList.toggle("active", hasPlan && !hasAppr);
  $("#st2").classList.toggle("done", hasAppr);
  $("#st2sub").textContent = hasPlan ? `${apprOrgs.length} org(s) approved` : "Run or open a plan";
  $("#st3").classList.toggle("disabled", !hasPlan);
  $("#st3").classList.toggle("active", hasAppr && !hasApplied);
  $("#st3").classList.toggle("done", hasApplied);
  $("#st3sub").textContent = hasApplied ? `${PLAN.applied.length} run(s) logged` : "Dry-run & execute";
  $("#st4").classList.toggle("disabled", !hasPlan);
  $("#st4").classList.toggle("active", hasApplied);
}

/* ---------- API & Jobs ---------- */
async function call(path, method = "GET", body) {
  const headers = {"X-MPW": "1"};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const r = await fetch(path, {
    method,
    credentials: "same-origin",
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const j = await r.json().catch(() => ({error: r.statusText}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}
async function runJob(startPromise, ui) {
  const {job} = await startPromise;
  ACTIVE_JOB = job;
  let since = 0;
  if (ui?.wrap) {
    ui.wrap.classList.remove("hidden");
    ui.log.textContent = "";
    ui.fill.style.width = "4%";
    ui.text.textContent = "Starting…";
  }
  try {
    for (;;) {
      const j = await call(`/api/jobs/${job}?since=${since}`);
      since = j.log_total;
      if (ui?.log && j.log.length) {
        ui.log.textContent += j.log.join("\n") + "\n";
        ui.log.scrollTop = 1e9;
      }
      if (ui?.fill && j.progress && j.progress.total > 0) {
        const pct = Math.round((j.progress.done / j.progress.total) * 100);
        ui.fill.style.width = pct + "%";
        ui.text.textContent = `${j.progress.done} / ${j.progress.total} (${pct}%)`;
      }
      if (j.done) {
        if (ui?.text) ui.text.textContent = j.cancelled ? "Cancelled" : (j.error ? "Failed" : "Completed");
        if (ui?.fill && !j.error && !j.cancelled) ui.fill.style.width = "100%";
        if (j.error) throw new Error(j.error);
        return j.result;
      }
      await new Promise(r => setTimeout(r, 600));
    }
  } finally {
    if (ACTIVE_JOB === job) ACTIVE_JOB = null;
  }
}
$("#cancelJobBtn").onclick = async () => {
  if (ACTIVE_JOB) {
    try { await call(`/api/jobs/${ACTIVE_JOB}/cancel`, "POST", {}); } catch {}
  }
};

const badge = s => `<span class="b ${esc(s)}">${esc(s)}</span>`;
function countsHtml(rows, key = "state") {
  const c = {};
  rows.forEach(r => c[r[key]] = (c[r[key]] || 0) + 1);
  return Object.entries(c).sort().map(([k, v]) => `${badge(k)} <span class="muted" style="margin-right:8px">${v}</span>`).join("");
}
async function busy(btn, fn, label = "Working…") {
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = label;
  try { await fn(); } finally {
    btn.disabled = false;
    btn.textContent = orig;
    updateActionBtns();
  }
}

/* ---------- API Key Popover ---------- */
function showKey(k) {
  $("#keydot").style.background = k.set ? "var(--ok)" : "var(--bad)";
  $("#keytext").textContent = k.set ? `Key ${k.hint}` : "Set API Key";
  $("#keySourceInfo").textContent = k.set ? `Connected (${k.hint}) · source: ${k.source}` : "No API key configured yet.";
  $("#keyforget").disabled = !k.set || (k.source || "").startsWith("env ");
}
$("#keyBtn").onclick = () => { $("#keyPop").classList.toggle("hidden"); if (!$("#keyPop").classList.contains("hidden")) $("#keyin").focus(); };
$("#keyPopClose").onclick = () => $("#keyPop").classList.add("hidden");
$("#keyset").onclick = () => busy($("#keyset"), async () => {
  $("#keyerr").textContent = "";
  try {
    const r = await call("/api/key", "POST", {key: $("#keyin").value});
    $("#keyin").value = "";
    showKey(r.key);
    $("#keySourceInfo").textContent += ` · ${r.orgs} org(s) accessible`;
  } catch (e) {
    $("#keyerr").textContent = e.message;
  }
}, "Checking…");
$("#keyin").onkeydown = e => { if (e.key === "Enter") $("#keyset").click(); };
$("#keyforget").onclick = async () => showKey((await call("/api/key", "DELETE")).key);

/* ---------- Saved Plans Modal ---------- */
let PLANS_CACHE = [];
async function refreshPlans() {
  const s = await call("/api/state");
  PLANS_CACHE = s.plans || [];
  $("#plansCount").textContent = PLANS_CACHE.length;
  renderPlansModal();
}
function renderPlansModal() {
  const el = $("#plansList");
  if (!PLANS_CACHE.length) {
    el.innerHTML = `<p class="muted">No saved plans yet. Run a scan in Step 1 to create your first plan.</p>`;
    return;
  }
  el.innerHTML = `<table><thead><tr><th>Plan File</th><th>Advisory</th><th class="n">Approved</th><th>Status</th><th></th></tr></thead><tbody>` +
    PLANS_CACHE.map(p => `<tr>
      <td class="mono"><b>${esc(p.name)}</b><div class="muted" style="font-size:11px">${esc((p.created || "").replace("T", " ").slice(0, 16))}</div></td>
      <td>${esc(p.advisory || "—")}</td>
      <td class="n">${p.approved} / ${p.orgs}</td>
      <td>${p.applied ? badge("SCHEDULED") : badge("PENDING")}</td>
      <td style="text-align:right;white-space:nowrap">
        <button class="sm primary open-plan" data-name="${esc(p.name)}">Open</button>
        <button class="sm ghost del-plan" data-name="${esc(p.name)}" title="Delete plan file">Delete</button>
      </td>
    </tr>`).join("") + `</tbody></table>`;
  $$(".open-plan").forEach(b => b.onclick = async () => {
    try {
      const p = await call(`/api/plans/${encodeURIComponent(b.dataset.name)}`);
      fillPolicy(p.policy);
      showPlan(p);
      $("#plansModal").classList.add("hidden");
    } catch (e) { alert(e.message); }
  });
  $$(".del-plan").forEach(b => b.onclick = async () => {
    if (!confirm(`Delete plan file ${b.dataset.name}? (Audit logs are preserved.)`)) return;
    try {
      await call(`/api/plans/${encodeURIComponent(b.dataset.name)}`, "DELETE");
      if (PLAN && PLAN.name === b.dataset.name) PLAN = null;
      refreshPlans();
    } catch (e) { alert(e.message); }
  });
}
$("#plansBtn").onclick = () => { refreshPlans(); $("#plansModal").classList.remove("hidden"); };
$("#plansModalClose").onclick = () => $("#plansModal").classList.add("hidden");
$("#plansModal").onclick = e => { if (e.target.id === "plansModal") $("#plansModal").classList.add("hidden"); };

/* ---------- Step 1: Policy Form ---------- */
function renderProducts() {
  const defaults = {appliance: true, switch: true, wireless: true};
  $("#prods").innerHTML = Object.entries(PRODUCTS).map(([k, p]) => `
    <div class="prod ${defaults[k] ? "on" : "off"}" data-k="${k}">
      <div class="prod-hdr">
        <label class="check"><input type="checkbox" class="en" ${defaults[k] ? "checked" : ""}>
          <b>${esc(p.label)}</b> <span class="muted" style="font-size:12px">${esc(p.name || k)}</span></label>
        <select class="mode-sel" title="Match fixed releases per train or one single target version">
          <option value="fixed">Fixed per train</option>
          <option value="target">Single target</option>
        </select>
      </div>
      <label class="field fx-wrap">
        <span class="field-lbl">Fixed versions (one per train)</span>
        <input class="fx mono" placeholder="e.g. 18.107.13, 18.211.6">
      </label>
      <label class="field tg-wrap hidden">
        <span class="field-lbl">Single target version</span>
        <input class="tg mono" placeholder="e.g. 19.1.8">
      </label>
      <label class="field">
        <span class="field-lbl">Model globs</span>
        <input class="md mono" value="${esc(p.models)}">
      </label>
    </div>`).join("");
  $$(".prod").forEach(d => {
    const en = d.querySelector(".en"), ms = d.querySelector(".mode-sel");
    en.onchange = () => { d.classList.toggle("on", en.checked); d.classList.toggle("off", !en.checked); };
    ms.onchange = () => {
      d.querySelector(".fx-wrap").classList.toggle("hidden", ms.value === "target");
      d.querySelector(".tg-wrap").classList.toggle("hidden", ms.value !== "target");
    };
  });
}

function readPolicy() {
  const products = {};
  $$(".prod").forEach(d => products[d.dataset.k] = {
    enabled: d.querySelector(".en").checked,
    mode: d.querySelector(".mode-sel").value,
    fixed: d.querySelector(".fx").value,
    target: d.querySelector(".tg").value,
    models: d.querySelector(".md").value,
  });
  return {
    advisory: $("#advisory").value,
    products,
    prefer: $("#prefer").value,
    release_types: $$(".rt:checked").map(c => c.value),
    allow_train_change: $("#trainchg").checked,
    org_include: $("#orginc").value,
    org_exclude: $("#orgexc").value,
    tag_include: $("#taginc").value,
    tag_exclude: $("#tagexc").value,
  };
}

function fillPolicy(p) {
  if (!p) return;
  $("#advisory").value = p.advisory || "";
  $("#prefer").value = p.prefer || "min";
  $("#trainchg").checked = !!p.allow_train_change;
  $$(".rt").forEach(c => c.checked = (p.release_types || ["stable"]).includes(c.value));
  $$(".prod").forEach(d => {
    const s = (p.products || {})[d.dataset.k] ||
      Object.entries(p.products || {}).find(([k]) => k.toLowerCase() === PRODUCTS[d.dataset.k].label.toLowerCase())?.[1];
    d.querySelector(".en").checked = !!s;
    d.classList.toggle("on", !!s);
    d.classList.toggle("off", !s);
    const hasTarget = !!(s && s.target);
    const ms = d.querySelector(".mode-sel");
    ms.value = hasTarget ? "target" : "fixed";
    ms.onchange();
    d.querySelector(".fx").value = s ? (s.fixed || []).join(", ") : "";
    d.querySelector(".tg").value = hasTarget ? s.target : "";
    if (s?.models) d.querySelector(".md").value = s.models.join(",");
  });
}

$("#polfile").onchange = async e => {
  try { fillPolicy(JSON.parse(await e.target.files[0].text())); }
  catch (x) { alert("Invalid JSON file: " + x.message); }
  e.target.value = "";
};
$("#savePolBtn").onclick = () => {
  const raw = readPolicy();
  const out = {advisory: raw.advisory, release_types: raw.release_types, prefer: raw.prefer, allow_train_change: raw.allow_train_change, products: {}};
  Object.entries(raw.products).forEach(([k, v]) => {
    if (!v.enabled) return;
    const models = v.models.split(",").map(x => x.trim()).filter(Boolean);
    if (v.mode === "target" && v.target.trim()) out.products[k] = {models, target: v.target.trim()};
    else out.products[k] = {models, fixed: v.fixed.split(",").map(x => x.trim()).filter(Boolean)};
  });
  const blob = new Blob([JSON.stringify(out, null, 2) + "\n"], {type: "application/json"});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = (raw.advisory || "advisory-policy").replace(/[^\w.-]+/g, "_") + ".json";
  a.click();
};

const scanUi = {wrap: $("#scanProg"), log: $("#log"), fill: $("#scanProgFill"), text: $("#scanProgText")};
$("#versions").onclick = () => busy($("#versions"), async () => {
  $("#scanerr").textContent = "";
  try {
    const res = await runJob(call("/api/versions", "POST", readPolicy()), scanUi);
    if (!res.cancelled) showVersions(res.products);
  } catch (e) { $("#scanerr").textContent = e.message; }
}, "Fetching…");

function showVersions(prods) {
  const el = $("#vers");
  el.classList.remove("hidden");
  el.innerHTML = `<div class="flex" style="margin-bottom:8px"><strong>Live Fleet Firmware Inventory</strong><span class="sp"></span>
    <button class="sm primary" id="useAllStable">Apply latest stable to all products</button></div>` +
    Object.entries(prods).map(([k, p]) => `
    <div style="margin-top:12px">
      <div class="flex" style="margin-bottom:6px">
        <b>${esc(p.label)}</b> <span class="muted" style="font-size:12px">${p.trains.reduce((s, t) => s + t.nets, 0)} network(s)</span>
        <span class="sp"></span>
        ${p.trains.some(t => t.stable) ? `<button data-k="${k}" class="sm usestable">Use latest stable for ${esc(p.label)}</button>` : ""}
      </div>
      ${p.trains.length ? `<div class="tbl-wrap"><table><thead><tr><th>Train</th><th class="n">Nets</th><th class="n">Orgs</th><th>Currently Running</th>
        <th>Latest Stable</th><th class="n">Behind</th><th>Candidate</th><th>Beta</th></tr></thead><tbody>
        ${p.trains.map(t => `<tr><td class="mono">${esc(t.train)}</td><td class="n">${t.nets}</td><td class="n">${t.orgs}</td>
          <td class="mono">${esc(t.current.join(", "))}</td>
          <td class="mono">${t.stable ? `<b>${esc(t.stable)}</b>` : '<span class="b NO_TARGET">none</span>'}</td>
          <td class="n">${t.behind ? `<span class="b AFFECTED">${t.behind}</span>` : ""}</td>
          <td class="mono muted">${esc(t.candidate)}</td><td class="mono muted">${esc(t.beta)}</td></tr>`).join("")}
        </tbody></table></div>` : '<p class="muted">No matching devices found.</p>'}
    </div>`).join("") +
    `<p class="help" style="margin-top:10px">A train showing <b>none</b> under Latest Stable receives no further updates—enable <b>Allow train change</b> to upgrade those sites.</p>`;
  const applyFor = k => {
    const d = $(`.prod[data-k="${k}"]`);
    if (!d || !prods[k]) return;
    const vals = prods[k].trains.map(t => t.stable).filter(Boolean);
    if (!vals.length) return;
    d.querySelector(".mode-sel").value = "fixed";
    d.querySelector(".mode-sel").onchange();
    d.querySelector(".fx").value = vals.join(", ");
    d.querySelector(".en").checked = true;
    d.classList.add("on"); d.classList.remove("off");
  };
  $$(".usestable").forEach(b => b.onclick = () => applyFor(b.dataset.k));
  $("#useAllStable").onclick = () => Object.keys(prods).forEach(applyFor);
}

$("#scan").onclick = () => busy($("#scan"), async () => {
  $("#scanerr").textContent = "";
  try {
    const res = await runJob(call("/api/scan", "POST", readPolicy()), scanUi);
    if (!res.cancelled) {
      showPlan(res);
      refreshPlans();
      $("#orgcard").scrollIntoView({behavior: "smooth", block: "start"});
    }
  } catch (e) { $("#scanerr").textContent = e.message; }
}, "Scanning…");

/* ---------- Step 2: Review & Approve ---------- */
const netActionable = n => n.items.some(i => i.state === "AFFECTED");
const orgNeeds = o => o.networks.some(netActionable);
const orgItems = (o, ...st) => o.networks.flatMap(n => n.items).filter(i => !st.length || st.includes(i.state));
const netsWith = (o, pred) => new Set(o.networks.filter(n => n.items.some(i => i.state === "AFFECTED" && pred(i.product))).map(n => n.id)).size || "";

function showPlan(p) {
  PLAN = p;
  OPEN.clear();
  LAST_STATUS_ROWS = [];
  $("#planname").textContent = p.name;
  ["#orgcard", "#schedcard", "#statuscard"].forEach(s => $(s).classList.remove("hidden"));
  $("#applytable").innerHTML = $("#applysum").innerHTML = $("#stattable").innerHTML = $("#statsum").innerHTML = "";
  $("#statProgWrap").classList.add("hidden");
  $("#statCsvBtn").classList.add("hidden");
  renderOrgs();
  loadAudit();
}

function renderKpis() {
  const all = PLAN.orgs.flatMap(o => orgItems(o));
  const actOrgs = PLAN.orgs.filter(orgNeeds);
  const apprOrgs = actOrgs.filter(o => o.approved && o.networks.some(n => n.approved && netActionable(n)));
  const affNets = PLAN.orgs.reduce((s, o) => s + o.networks.filter(netActionable).length, 0);
  const apprNets = apprOrgs.reduce((s, o) => s + o.networks.filter(n => n.approved && netActionable(n)).length, 0);
  const totalDevs = all.filter(i => i.state === "AFFECTED").reduce((s, i) => s + i.devices, 0);
  const offDevs = all.filter(i => i.state === "AFFECTED").reduce((s, i) => s + i.offline, 0);
  const blocked = all.filter(i => ["NO_TARGET", "TEMPLATE", "UNKNOWN"].includes(i.state)).length;
  $("#kpis").innerHTML = `
    <div class="kpi"><div class="k-val">${PLAN.orgs.length}</div><div class="k-lbl">Orgs in Plan</div></div>
    <div class="kpi ok"><div class="k-val">${apprOrgs.length} <span class="muted" style="font-size:13px">/ ${actOrgs.length}</span></div><div class="k-lbl">Approved Orgs</div></div>
    <div class="kpi warn"><div class="k-val">${apprNets} <span class="muted" style="font-size:13px">/ ${affNets}</span></div><div class="k-lbl">Approved Nets</div></div>
    <div class="kpi"><div class="k-val">${totalDevs}</div><div class="k-lbl">Affected Devices</div></div>
    <div class="kpi ${offDevs ? "bad" : ""}"><div class="k-val">${offDevs}</div><div class="k-lbl">Offline Devices</div></div>
    <div class="kpi ${blocked ? "bad" : ""}"><div class="k-val">${blocked}</div><div class="k-lbl">Blocked / Template</div></div>`;

  const upgCount = apprOrgs.reduce((s, o) => s + o.networks.filter(n => n.approved).reduce((ns, n) => ns + n.items.filter(i => i.state === "AFFECTED").length, 0), 0);
  if (apprNets > 0) {
    $("#scopeCallout").className = "callout info";
    $("#scopeCallout").innerHTML = `Ready scope: <b>${upgCount}</b> product upgrade(s) across <b>${apprNets}</b> approved network(s) in <b>${apprOrgs.length}</b> organization(s). Only approved networks will be touched.`;
  } else {
    $("#scopeCallout").className = "callout warn";
    $("#scopeCallout").innerHTML = `No organizations or networks are approved yet. Select at least one target in Step 2 to enable Preview &amp; Schedule.`;
  }
}

function matchesFilter(o, q) {
  if (FILTER === "actionable" && !orgNeeds(o)) return false;
  if (FILTER === "approved" && !o.approved) return false;
  if (FILTER === "blocked" && !orgItems(o, "NO_TARGET", "TEMPLATE", "UNKNOWN").length) return false;
  if (FILTER === "offline" && !orgItems(o, "AFFECTED").some(i => i.offline > 0)) return false;
  if (FILTER === "error" && !o.error) return false;
  if (!q) return true;
  if (o.name.toLowerCase().includes(q)) return true;
  return o.networks.some(n => n.name.toLowerCase().includes(q) || (n.tags || []).some(t => t.toLowerCase().includes(q)));
}

function renderOrgs() {
  if (!PLAN) return;
  renderKpis();
  const q = ($("#orgSearch").value || "").trim().toLowerCase();
  const list = PLAN.orgs.filter(o => matchesFilter(o, q));
  if (!list.length) {
    $("#orgrows").innerHTML = `<tr><td colspan="10" class="muted" style="text-align:center;padding:24px">No organizations match the current filter.</td></tr>`;
    updateActionBtns();
    updateStepper();
    return;
  }
  $("#orgrows").innerHTML = list.map(o => {
    const a = orgNeeds(o);
    const actNets = o.networks.filter(netActionable);
    const apprNets = actNets.filter(n => n.approved);
    const other = netsWith(o, p => !["appliance", "switch", "wireless"].includes(p));
    const isOpen = OPEN.has(o.id);
    const partial = o.approved && apprNets.length > 0 && apprNets.length < actNets.length;
    const row = `<tr class="org" data-id="${esc(o.id)}">
      <td>${a ? `<input type="checkbox" class="appr" data-partial="${partial ? "1" : "0"}" ${o.approved && apprNets.length ? "checked" : ""}>` : ""}</td>
      <td><span class="chev ${isOpen ? "open" : ""}">▸</span> <b>${esc(o.name)}</b>
        ${partial ? `<span class="tag-chip">${apprNets.length}/${actNets.length} nets</span>` : ""}
        ${o.error ? ` ${badge("ERROR")} <span class="muted">${esc(o.error)}</span>` : ""}</td>
      <td class="n">${actNets.length || ""}</td>
      <td class="n">${netsWith(o, p => p === "appliance")}</td>
      <td class="n">${netsWith(o, p => p === "switch")}</td>
      <td class="n">${netsWith(o, p => p === "wireless")}</td>
      <td class="n">${other}</td>
      <td class="n">${orgItems(o, "NO_TARGET", "TEMPLATE", "UNKNOWN").length || ""}</td>
      <td class="n">${orgItems(o, "SCHEDULED").length || ""}</td>
      <td class="n">${orgItems(o, "AFFECTED").reduce((s, i) => s + i.offline, 0) || ""}</td>
    </tr>`;
    if (!isOpen) return row;
    const det = o.networks.flatMap(n => {
      const canToggle = netActionable(n);
      const tagsHtml = (n.tags || []).map(t => `<span class="tag-chip">${esc(t)}</span>`).join("");
      const tplHtml = n.template_bound ? ` <span class="b TEMPLATE" title="${esc(n.template_id || "")}">template: ${esc(n.template_name || n.template_id || "bound")}</span>` : "";
      const stgHtml = n.staged_upgrades ? ` <span class="tag-chip">staged</span>` : "";
      return n.items.map((i, idx) => `<tr>
        <td style="width:28px">${idx === 0 && canToggle ? `<input type="checkbox" class="net-appr" data-nid="${esc(n.id)}" ${o.approved && n.approved ? "checked" : ""}>` : ""}</td>
        <td>${idx === 0 ? `<b>${esc(n.name)}</b>${tplHtml}${stgHtml}${tagsHtml}<div class="muted" style="font-size:11px">${esc(n.time_zone || "UTC")}</div>` : ""}</td>
        <td>${esc(PRODUCTS[i.product]?.label || i.product)}</td>
        <td class="mono">${esc(i.models)}</td>
        <td class="n">${i.devices}${i.offline ? ` <span class="muted">(${i.offline} off)</span>` : ""}</td>
        <td class="mono">${esc(i.current)}</td>
        <td>${badge(i.state)}</td>
        <td class="mono">${esc(i.target)}</td>
        <td class="muted">${esc(i.note)}</td>
      </tr>`);
    }).join("");
    return row + `<tr class="detail"><td colspan="10"><div class="tbl-wrap"><table><thead><tr>
      <th></th><th>Network</th><th>Prod</th><th>Models</th><th class="n">Devices</th><th>Current</th><th>State</th><th>Target</th><th>Note</th>
    </tr></thead><tbody>${det}</tbody></table></div></td></tr>`;
  }).join("");

  $$(".appr").forEach(c => {
    if (c.dataset.partial === "1") c.indeterminate = true;
    c.onchange = () => {
      const oid = c.closest("tr").dataset.id;
      const ids = PLAN.orgs.filter(o => o.id === oid ? c.checked : o.approved).map(o => o.id);
      const netMap = {};
      const org = PLAN.orgs.find(o => o.id === oid);
      if (org) org.networks.forEach(n => netMap[n.id] = c.checked);
      saveApproval({org_ids: ids, network_approvals: netMap});
    };
  });
  $$(".net-appr").forEach(c => c.onchange = () => {
    saveApproval({network_approvals: {[c.dataset.nid]: c.checked}});
  });
  $$("tr.org").forEach(tr => tr.onclick = e => {
    if (e.target.tagName === "INPUT") return;
    OPEN.has(tr.dataset.id) ? OPEN.delete(tr.dataset.id) : OPEN.add(tr.dataset.id);
    renderOrgs();
  });
  updateActionBtns();
  updateStepper();
}

async function saveApproval(payload) {
  try {
    PLAN = await call(`/api/plans/${encodeURIComponent(PLAN.name)}/approve`, "POST", payload);
    renderOrgs();
    refreshPlans();
  } catch (e) { alert(e.message); }
}

$("#orgSearch").oninput = renderOrgs;
$$("#orgFilters .chip").forEach(c => c.onclick = () => {
  $$("#orgFilters .chip").forEach(x => x.classList.remove("active"));
  c.classList.add("active");
  FILTER = c.dataset.f;
  renderOrgs();
});
$("#selall").onclick = () => {
  const ids = PLAN.orgs.filter(orgNeeds).map(o => o.id);
  const netMap = {};
  PLAN.orgs.forEach(o => o.networks.forEach(n => netMap[n.id] = true));
  saveApproval({org_ids: ids, network_approvals: netMap});
};
$("#selnone").onclick = () => saveApproval({org_ids: []});
$("#exportCsvBtn").onclick = () => {
  if (PLAN) location.href = `/api/plans/${encodeURIComponent(PLAN.name)}/export?format=csv`;
};
$("#copyMdBtn").onclick = async () => {
  if (!PLAN) return;
  const r = await fetch(`/api/plans/${encodeURIComponent(PLAN.name)}/export?format=markdown`);
  const text = await r.text();
  await navigator.clipboard.writeText(text);
  const orig = $("#copyMdBtn").textContent;
  $("#copyMdBtn").textContent = "Copied!";
  setTimeout(() => $("#copyMdBtn").textContent = orig, 1800);
};

/* ---------- Step 3: Schedule & Cancel ---------- */
$("#tabSched").onclick = () => {
  $("#tabSched").classList.add("active"); $("#tabCancel").classList.remove("active");
  $("#panelSched").classList.remove("hidden"); $("#panelCancel").classList.add("hidden");
};
$("#tabCancel").onclick = () => {
  $("#tabCancel").classList.add("active"); $("#tabSched").classList.remove("active");
  $("#panelCancel").classList.remove("hidden"); $("#panelSched").classList.add("hidden");
};
$("#mode").onchange = () => $("#atwrap").classList.toggle("hidden", $("#mode").value === "now");
$("#tz").onchange = () => $("#tzcwrap").classList.toggle("hidden", $("#tz").value !== "__custom");
$("#cmode").onchange = () => {
  const post = $("#cmode").value === "postpone";
  $("#cdeferwrap").classList.toggle("hidden", !post);
  $("#catwrap").classList.toggle("hidden", !post);
  $("#cconfirm").placeholder = post ? "Type POSTPONE" : "Type CANCEL";
  $("#capply").textContent = post ? "Postpone Upgrades" : "Cancel Scheduled";
  updateActionBtns();
};

function readSchedule() {
  return {
    mode: $("#mode").value,
    at: $("#at").value,
    tz: $("#tz").value === "__custom" ? $("#tzc").value : $("#tz").value,
    batch_size: +$("#bsize").value,
    batch_interval: +$("#bint").value,
    wave_strategy: $("#wstrat").value,
    overwrite: $("#overwrite").checked,
    webhook: $("#webhook").value.trim(),
  };
}
function readCancel() {
  return {
    mode: $("#cmode").value,
    defer_days: +$("#cdefer").value,
    at: $("#cat").value,
    tz: "network",
    all_scheduled: $("#callsched").checked,
  };
}
function hasApprovedTargets() {
  return !!(PLAN && PLAN.orgs.some(o => o.approved && o.networks.some(n => n.approved && netActionable(n))));
}
function updateActionBtns() {
  const ok = hasApprovedTargets();
  $("#preview").disabled = !ok;
  $("#apply").disabled = !ok || $("#confirm").value.trim() !== "UPGRADE";
  $("#cpreview").disabled = !ok;
  const want = $("#cmode").value === "postpone" ? "POSTPONE" : "CANCEL";
  $("#capply").disabled = !ok || $("#cconfirm").value.trim() !== want;
}
$("#confirm").oninput = updateActionBtns;
$("#cconfirm").oninput = updateActionBtns;

const applyUi = {wrap: $("#applyProg"), log: $("#applyLog"), fill: $("#applyProgFill"), text: $("#applyProgText")};
function renderActionResult(r) {
  const verb = r.action === "postpone" ? "postponed" : (r.action === "cancel" ? "cancelled" : "scheduled");
  $("#applysum").innerHTML = countsHtml(r.rows) +
    ` <span class="muted">· <b>${r.count}</b> item(s) in <b>${r.networks}</b> network(s)${r.executed ? ` — <b>${verb}</b>` : " (dry-run)"}</span>` +
    (r.left_out?.length ? `<div class="muted" style="width:100%;font-size:12px">Not approved (untouched): ${esc(r.left_out.join(", "))}</div>` : "");
  $("#applytable").innerHTML = `<table><thead><tr><th>Organization</th><th>Network</th><th>Prod</th><th>Version</th>
    <th>Scheduled (Local)</th><th>State</th><th>Note</th></tr></thead><tbody>${r.rows.map(x => `<tr>
    <td>${esc(x.org)}</td><td>${esc(x.network)}</td><td>${esc(x.product || "")}</td>
    <td class="mono">${esc(x.from || "")} → ${esc(x.to || "")}</td>
    <td class="mono">${esc(x.when || "")}</td>
    <td>${badge(x.state)}</td>
    <td class="muted">${esc(x.note || "")}${x.offline ? ` · ${x.offline} offline` : ""}</td></tr>`).join("")}</tbody></table>`;
}

$("#preview").onclick = () => busy($("#preview"), async () => {
  $("#applyerr").textContent = "";
  try {
    renderActionResult(await runJob(call(`/api/plans/${encodeURIComponent(PLAN.name)}/preview`, "POST", readSchedule()), applyUi));
  } catch (e) { $("#applyerr").textContent = e.message; }
}, "Previewing…");

$("#apply").onclick = () => busy($("#apply"), async () => {
  $("#applyerr").textContent = "";
  try {
    const r = await runJob(call(`/api/plans/${encodeURIComponent(PLAN.name)}/apply`, "POST", {...readSchedule(), confirm: $("#confirm").value.trim()}), applyUi);
    $("#confirm").value = "";
    renderActionResult(r);
    PLAN = await call(`/api/plans/${encodeURIComponent(PLAN.name)}`);
    refreshPlans(); updateStepper(); loadAudit();
  } catch (e) { $("#applyerr").textContent = e.message; }
}, "Scheduling…");

$("#cpreview").onclick = () => busy($("#cpreview"), async () => {
  $("#applyerr").textContent = "";
  try {
    renderActionResult(await runJob(call(`/api/plans/${encodeURIComponent(PLAN.name)}/cancel_preview`, "POST", readCancel()), applyUi));
  } catch (e) { $("#applyerr").textContent = e.message; }
}, "Previewing…");

$("#capply").onclick = () => busy($("#capply"), async () => {
  $("#applyerr").textContent = "";
  try {
    const r = await runJob(call(`/api/plans/${encodeURIComponent(PLAN.name)}/cancel`, "POST", {...readCancel(), confirm: $("#cconfirm").value.trim()}), applyUi);
    $("#cconfirm").value = "";
    renderActionResult(r);
    PLAN = await call(`/api/plans/${encodeURIComponent(PLAN.name)}`);
    refreshPlans(); updateStepper(); loadAudit();
  } catch (e) { $("#applyerr").textContent = e.message; }
}, "Executing…");

/* ---------- Step 4: Live Status & Audit ---------- */
$("#tabStatus").onclick = () => {
  $("#tabStatus").classList.add("active"); $("#tabAudit").classList.remove("active");
  $("#panelStatus").classList.remove("hidden"); $("#panelAudit").classList.add("hidden");
};
$("#tabAudit").onclick = () => {
  $("#tabAudit").classList.add("active"); $("#tabStatus").classList.remove("active");
  $("#panelAudit").classList.remove("hidden"); $("#panelStatus").classList.add("hidden");
  loadAudit();
};

async function fetchStatus() {
  if (!PLAN) return;
  $("#staterr").textContent = "";
  try {
    const r = await runJob(call(`/api/plans/${encodeURIComponent(PLAN.name)}/status`, "POST", {}));
    const rows = r.rows || [];
    LAST_STATUS_ROWS = rows;
    const done = rows.filter(x => x.state === "DONE").length;
    const pct = rows.length ? Math.round((done / rows.length) * 100) : 0;
    $("#statProgWrap").classList.remove("hidden");
    $("#statProgText").textContent = `${done} of ${rows.length} DONE (${pct}%)`;
    $("#statProgFill").style.width = pct + "%";
    $("#statsum").innerHTML = countsHtml(rows);
    $("#statCsvBtn").classList.toggle("hidden", !rows.length);
    $("#stattable").innerHTML = rows.length ? `<table><thead><tr><th>Organization</th><th>Network</th><th>Prod</th>
      <th>Running → Target</th><th>Scheduled (Local / UTC)</th><th>State</th><th>Note</th></tr></thead><tbody>${rows.map(x => `<tr>
      <td>${esc(x.org)}</td><td>${esc(x.network)}</td><td>${esc(x.product || "")}</td>
      <td class="mono">${esc(x.from || "")} → ${esc(x.to || "")}</td>
      <td class="mono">${x.when_local ? `${esc(x.when_local)}<div class="muted" style="font-size:11px">${esc(x.when_utc)}</div>` : esc(x.when_utc || "")}</td>
      <td>${badge(x.state)}</td><td class="muted">${esc(x.note || "")}</td></tr>`).join("")}</tbody></table>`
      : `<p class="muted">No approved upgrades to monitor.</p>`;
    if (rows.length && done === rows.length && AUTO_TIMER) {
      $("#autoRef").value = "0";
      setAutoRefresh(0);
      $("#autoRefNote").textContent = "All upgrades DONE — auto-refresh stopped.";
    }
  } catch (e) { $("#staterr").textContent = e.message; }
}
$("#statusBtn").onclick = () => busy($("#statusBtn"), fetchStatus, "Refreshing…");

function setAutoRefresh(secs) {
  if (AUTO_TIMER) { clearInterval(AUTO_TIMER); AUTO_TIMER = null; }
  $("#autoRefNote").textContent = secs > 0 ? `Polling every ${secs}s` : "";
  if (secs > 0) AUTO_TIMER = setInterval(fetchStatus, secs * 1000);
}
$("#autoRef").onchange = () => setAutoRefresh(+$("#autoRef").value);

$("#statCsvBtn").onclick = () => {
  if (!LAST_STATUS_ROWS.length) return;
  const cols = ["Organization", "Network", "Product", "Running", "Target", "Scheduled Local", "Scheduled UTC", "State", "Note"];
  const q = v => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = [cols.map(q).join(",")].concat(LAST_STATUS_ROWS.map(r =>
    [r.org, r.network, r.product, r.from, r.to, r.when_local, r.when_utc, r.state, r.note].map(q).join(",")));
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], {type: "text/csv"}));
  a.download = `${(PLAN?.name || "status").replace(/\.json$/, "")}-status.csv`;
  a.click();
};

async function loadAudit() {
  if (!PLAN) return;
  try {
    const r = await call(`/api/plans/${encodeURIComponent(PLAN.name)}/audit`);
    const entries = r.entries || [];
    if (!entries.length) {
      $("#auditTable").innerHTML = `<p class="muted">No audit entries recorded for this plan yet.</p>`;
      return;
    }
    $("#auditTable").innerHTML = `<table><thead><tr><th>Timestamp (UTC)</th><th>Action</th><th>Network</th><th>Results</th></tr></thead><tbody>` +
      entries.map(e => `<tr>
        <td class="mono">${esc((e.ts || "").replace("T", " "))}</td>
        <td>${badge((e.action || "schedule").toUpperCase())}</td>
        <td><b>${esc(e.network || "")}</b> <span class="muted mono" style="font-size:11px">${esc(e.networkId || "")}</span></td>
        <td class="mono" style="font-size:11.5px">${Object.entries(e.results || {}).map(([k, v]) => `<div><b>${esc(PRODUCTS[k]?.label || k)}:</b> ${esc(v)}</div>`).join("")}${e.error ? `<div class="err">${esc(e.error)}</div>` : ""}</td>
      </tr>`).join("") + `</tbody></table>`;
  } catch (e) {
    $("#auditTable").innerHTML = `<p class="err">${esc(e.message)}</p>`;
  }
}
$("#refreshAuditBtn").onclick = loadAudit;

/* ---------- Licenses & lifecycle ---------- */
let LIFE_ID = null, LIFE_JOB = null;
function showView(life) {
  $("#viewLife").classList.toggle("hidden", !life);
  $("#viewPatch").classList.toggle("hidden", life);
  $("#viewLifeBtn").classList.toggle("active", life);
  $("#viewPatchBtn").classList.toggle("active", !life);
  $("#guideToggle").classList.toggle("hidden", life);
  $("#plansBtn").classList.toggle("hidden", life);
  history.replaceState(null, "", life ? "#lifecycle" : location.pathname);
}
$("#viewLifeBtn").onclick = () => showView(true);
$("#viewPatchBtn").onclick = () => showView(false);
if (location.hash === "#lifecycle") showView(true);

$("#lifeRun").onclick = () => busy($("#lifeRun"), async () => {
  $("#lifeErr").textContent = "";
  $("#lifeCancel").classList.remove("hidden");
  const start = call("/api/lifecycle", "POST", {
    org_include: $("#lifeInc").value, org_exclude: $("#lifeExc").value,
    license_days: $("#lifeLic").value, eos_days: $("#lifeEos").value, include_ok: $("#lifeOk").checked});
  start.then(r => LIFE_JOB = r.job, () => {});
  try {
    const r = await runJob(start, {wrap: $("#lifeProg"), text: $("#lifeProgText"), fill: $("#lifeProgFill"), log: $("#lifeLog")});
    if (!r || r.cancelled) return;
    LIFE_ID = r.id;
    $("#lifeOut").innerHTML = r.html;            // escaped on the server
    $("#lifeCard").classList.remove("hidden");
    filterLife();
  } catch (e) { $("#lifeErr").textContent = e.message; }
  finally { $("#lifeCancel").classList.add("hidden"); }
}, "Reading…");
$("#lifeCancel").onclick = async () => {
  if (LIFE_JOB) { try { await call(`/api/jobs/${LIFE_JOB}/cancel`, "POST", {}); } catch {} }
};
function filterLife() {
  const q = $("#lifeFilter").value.trim().toLowerCase();
  $$("#lifeOut tbody tr").forEach(tr => tr.classList.toggle("hidden", !!q && !tr.textContent.toLowerCase().includes(q)));
}
$("#lifeFilter").oninput = filterLife;
$$(".life-exp").forEach(b => b.onclick = async () => {
  $("#lifeErr").textContent = "";
  try {
    const r = await fetch(`/api/lifecycle/${LIFE_ID}/${b.dataset.f}`, {credentials: "same-origin"});
    if (!r.ok) throw new Error((await r.json()).error || r.statusText);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(await r.blob());
    a.download = (r.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/)?.[1] || b.dataset.f;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  } catch (e) { $("#lifeErr").textContent = e.message; }
});

/* ---------- Init ---------- */
(async () => {
  const s = await call("/api/state");
  PRODUCTS = s.products;
  renderProducts();
  showKey(s.key);
  $("#baseurl").textContent = s.base_url.replace(/^https?:\/\//, "");
  const d = new Date(Date.now() + 864e5);
  d.setHours(2, 0, 0, 0);
  const defAt = new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 16);
  $("#at").value = defAt;
  $("#cat").value = defAt;
  refreshPlans();
  updateStepper();
})();
</script>
</body>
</html>
"""


# ═══════════════════════════════════════════════════════════════════════════
def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument(
        "--host",
        default="127.0.0.1",
        help="bind address (default 127.0.0.1; anything else only behind a reverse proxy with authentication)",
    )
    ap.add_argument(
        "--public-host",
        action="append",
        default=[],
        help="extra Host header value to accept, e.g. patch.example.com",
    )
    ap.add_argument("--plans-dir", default=os.environ.get("MERAKI_PLANS_DIR", "plans"))
    ap.add_argument("--base-url", default=os.environ.get("MERAKI_BASE_URL", mc.DEFAULT_BASE_URL))
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--rate-limit", type=float, default=8.0, help="max API calls/sec per org (default 8, 0 disables)")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--ask-key", action="store_true", help="enter the API key interactively at startup")
    src.add_argument("--keychain", metavar="SERVICE", help="read key from macOS Keychain")
    src.add_argument("--key-cmd", metavar="CMD", help="command printing the API key to stdout")
    args = ap.parse_args()

    S.plans_dir = os.path.expanduser(args.plans_dir)
    S.base_url, S.workers, S.rate_limit = args.base_url, args.workers, args.rate_limit
    if args.ask_key:
        S.key, S.key_source = getpass.getpass("Meraki API key: ").strip() or None, "terminal"
    else:
        S.key, S.key_source = mc.resolve_api_key(key_cmd=args.key_cmd, keychain=args.keychain)

    S.allowed_hosts = {f"{h}:{args.port}" for h in ("127.0.0.1", "localhost")} | {
        h.lower() for h in args.public_host
    }
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"WARNING: listening on {args.host}. Only expose behind a reverse proxy with its own login.",
            file=sys.stderr,
        )
        if not args.public_host:
            S.allowed_hosts = set()

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    print(f"\n  Meraki MSP Toolkit  ·  key: {S.key_source or 'enter in browser'}  ·  plans: {S.plans_dir}")
    print(f"  Open:  http://{host}:{args.port}/?token={S.token}\n", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
