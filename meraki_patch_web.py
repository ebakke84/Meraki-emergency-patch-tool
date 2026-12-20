#!/usr/bin/env python3
"""
meraki_patch_web.py - local web UI for meraki_patch.py (same folder).

The API key is never hard-coded, never written to disk and never sent to the
browser. It comes from one of:
    1. MERAKI_DASHBOARD_API_KEY in the environment
    2. --ask-key            (typed in the terminal at start-up, hidden)
    3. --keychain SERVICE   (macOS Keychain: security find-generic-password -s SERVICE -w)
    4. the page itself      (password field; kept in server memory until "Glem")

The server listens on 127.0.0.1 only and prints a one-time URL with a random
token (like Jupyter). Plan files are the same format as the CLI uses, so you
can switch between web and terminal at any point.

    ./meraki_patch_web.py                       # http://127.0.0.1:8765/?token=...
    ./meraki_patch_web.py --keychain meraki-api --plans-dir ~/meraki-plans
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import secrets
import subprocess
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
import meraki_patch as mp  # noqa: E402

PLAN_RE = re.compile(r"[\w.-]+\.json")


class S:                                  # server state (process memory only)
    key: str | None = None
    key_source: str = ""
    token: str = secrets.token_urlsafe(24)
    plans_dir: str = "plans"
    base_url: str = mp.DEFAULT_BASE_URL
    workers: int = 6
    allowed_hosts: set = set()
    jobs: dict = {}
    lock = threading.Lock()


class HttpError(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code = code


# ═══════════════════════════════════════════════════════════════════════════
# Background jobs (scan / preview / apply / status can take minutes)
# ═══════════════════════════════════════════════════════════════════════════
def start_job(kind: str, fn, *args) -> str:
    jid = uuid.uuid4().hex[:12]
    job = {"id": jid, "kind": kind, "done": False, "log": [], "result": None,
           "error": None, "started": time.time()}

    def log(msg: str) -> None:
        job["log"].append(f"{datetime.now():%H:%M:%S}  {msg}")

    def run() -> None:
        try:
            job["result"] = fn(log, *args)
        except HttpError as e:
            job["error"] = str(e)
        except SystemExit as e:                 # mp helpers exit on bad input
            job["error"] = str(e.code)
        except Exception as e:                  # noqa: BLE001
            job["error"] = f"{type(e).__name__}: {e}"
        finally:
            if job["error"]:
                print(f"  FEIL ({kind}): {job['error']}", file=sys.stderr, flush=True)
            job["done"] = True

    with S.lock:
        S.jobs[jid] = job
        for old in sorted(S.jobs.values(), key=lambda j: j["started"])[:-30]:
            S.jobs.pop(old["id"], None)
    threading.Thread(target=run, daemon=True).start()
    return jid


def api() -> mp.Meraki:
    if not S.key:
        raise HttpError(400, "Ingen API-nøkkel er lagt inn")
    return mp.Meraki(S.key, S.base_url)


def plan_path(name: str) -> str:
    if not PLAN_RE.fullmatch(name) or name.endswith("-audit.json"):
        raise HttpError(400, "Ugyldig plan-navn")
    path = os.path.join(S.plans_dir, name)
    if not os.path.isfile(path):
        raise HttpError(404, f"Fant ikke {name}")
    return path


def plan_payload(name: str, doc: dict, orgs: list) -> dict:
    return {"name": name, "created": doc.get("created"), "policy": doc.get("policy"),
            "applied": doc.get("applied", []), "orgs": [asdict(o) for o in orgs]}


# ═══════════════════════════════════════════════════════════════════════════
# Operations
# ═══════════════════════════════════════════════════════════════════════════
def policy_from_body(body: dict) -> mp.Policy:
    raw = {"advisory": str(body.get("advisory", ""))[:120],
           "release_types": body.get("release_types") or ["stable"],
           "prefer": "max" if body.get("prefer") == "max" else "min",
           "allow_train_change": bool(body.get("allow_train_change")),
           "products": {}}
    for key, spec in (body.get("products") or {}).items():
        if key not in mp.PRODUCTS or not spec.get("enabled"):
            continue
        split = lambda s: [x.strip() for x in str(s or "").split(",") if x.strip()]  # noqa: E731
        raw["products"][key] = {"models": split(spec.get("models")) or list(mp.PRODUCTS[key].models),
                                "fixed": split(spec.get("fixed"))}
    pol = mp.Policy.from_json(raw)
    if not pol.rules:
        raise HttpError(400, "Velg minst ett produkt")
    empty = [mp.PRODUCTS[k].label for k, r in pol.rules.items() if not r.fixed]
    if empty:
        raise HttpError(400, f"Mangler fiksede versjoner for {', '.join(empty)}")
    return pol


def job_scan(log, body: dict) -> dict:
    pol = policy_from_body(body)
    a = api()
    scope = SimpleNamespace(org_ids=None, network_ids=None,
                            org_include=body.get("org_include") or None,
                            org_exclude=body.get("org_exclude") or None)
    for rx in (scope.org_include, scope.org_exclude):
        if rx:
            try:
                re.compile(rx)
            except re.error as e:
                raise HttpError(400, f"Ugyldig regex '{rx}': {e}")
    orgs_raw = mp.select_orgs(a, scope)
    log(f"Skanner {len(orgs_raw)} organisasjon(er) · {pol.describe()}")

    orgs = []
    with ThreadPoolExecutor(max_workers=S.workers) as ex:
        futs = {ex.submit(mp.scan_org, a, o, pol, scope): o for o in orgs_raw}
        for i, f in enumerate(as_completed(futs), 1):
            o = futs[f]
            try:
                org = f.result()
            except mp.ApiError as e:
                org = mp.Org(o["id"], o["name"], error=str(e))
            orgs.append(org)
            todo, blk = len(org.items("AFFECTED")), len(org.items("NO_TARGET", "UNKNOWN"))
            mark = ("FEIL" if org.error else
                    ", ".join(filter(None, [todo and f"{todo} å patche", blk and f"{blk} blokkert"]))
                    or "ren")
            log(f"[{i}/{len(orgs_raw)}] {org.name}: {mark}")

    keep = sorted((o for o in orgs if o.needs_upgrade() or o.error or
                   o.items("NO_TARGET", "UNKNOWN", "SCHEDULED")), key=lambda o: o.name.lower())
    os.makedirs(S.plans_dir, exist_ok=True)
    name = f"patch-{datetime.now():%Y%m%d-%H%M%S}.json"
    doc = {"format": mp.PLAN_FORMAT,
           "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "policy": pol.to_json(), "orgs": []}
    mp.save_plan(os.path.join(S.plans_dir, name), doc, keep)
    log(f"Ferdig: {len(keep)} org med funn av {len(orgs)} · {a.calls} API-kall · lagret {name}")
    return plan_payload(name, doc, keep)


def _scope(body: dict) -> SimpleNamespace:
    scope = SimpleNamespace(org_ids=None, network_ids=None,
                            org_include=body.get("org_include") or None,
                            org_exclude=body.get("org_exclude") or None)
    for rx in (scope.org_include, scope.org_exclude):
        if rx:
            try:
                re.compile(rx)
            except re.error as e:
                raise HttpError(400, f"Ugyldig regex '{rx}': {e}")
    return scope


def job_versions(log, body: dict) -> dict:
    """Inventory: per product and release train, what runs now and what Meraki
    offers. No advisory needed - this is what fills the 'fixed' fields."""
    specs = body.get("products") or {}
    keys = [k for k in mp.PRODUCTS if (specs.get(k) or {}).get("enabled")]
    if not keys:
        raise HttpError(400, "Velg minst ett produkt")
    split = lambda s: [x.strip() for x in str(s or "").split(",") if x.strip()]  # noqa: E731
    globs = {k: split(specs[k].get("models")) or list(mp.PRODUCTS[k].models) for k in keys}
    types = sorted({mp.PRODUCTS[k].device_type for k in keys})
    a, scope = api(), _scope(body)
    orgs = mp.select_orgs(a, scope)
    log(f"Henter versjoner fra {len(orgs)} organisasjon(er) …")
    agg: dict = {k: {} for k in keys}            # product -> train -> entry
    lock = threading.Lock()

    def org_job(o):
        nets: dict = {}
        for d in a.get_all(f"/organizations/{o['id']}/devices",
                           {"productTypes[]": types, "perPage": 1000}):
            for k in keys:
                if d.get("networkId") and d.get("productType") == mp.PRODUCTS[k].device_type and \
                        any(mp.fnmatch.fnmatch(d.get("model", ""), g) for g in globs[k]):
                    nets.setdefault(d["networkId"], set()).add(k)
                    break
        for nid, ks in nets.items():
            prods = (a.get(f"/networks/{nid}/firmwareUpgrades") or {}).get("products") or {}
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
            try:
                log(f"[{i}/{len(orgs)}] {futs[f]['name']}: {f.result()} nettverk")
            except mp.ApiError as e:
                log(f"[{i}/{len(orgs)}] {futs[f]['name']}: FEIL {e}")

    out = {}
    for k in keys:
        rows = []
        for t, e in sorted(agg[k].items(), reverse=True):
            newest = {rt: mp.fmt(max((v for v, r in e["avail"].items() if r == rt), default=None))
                      for rt in ("stable", "candidate", "beta")}
            stable = mp.parse_version(newest["stable"])
            rows.append({
                "train": ".".join(map(str, t)),
                "nets": e["nets"], "orgs": len(e["orgs"]),
                "current": [f"{mp.fmt(v)} ×{n}" for v, n in sorted(e["current"].items(), reverse=True)],
                "behind": sum(n for v, n in e["current"].items() if stable and v < stable),
                **newest})
        out[k] = {"label": mp.PRODUCTS[k].label, "trains": rows}
    log(f"Ferdig · {a.calls} API-kall")
    return {"products": out}


def parse_schedule(body: dict) -> dict:
    mode = "now" if body.get("mode") == "now" else "at"
    sched = {"mode": mode, "at": None, "tz": "network", "now_delay": 5,
             "batch_size": max(0, int(body.get("batch_size") or 0)),
             "batch_interval": max(1, int(body.get("batch_interval") or 15))}
    if mode == "at":
        at = str(body.get("at") or "").replace("T", " ")[:16]
        if not re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d", at):
            raise HttpError(400, "Velg dato og klokkeslett")
        sched["at"] = at
    tz = str(body.get("tz") or "network").strip()
    if tz != "network":
        try:
            ZoneInfo(tz)
        except Exception:                       # noqa: BLE001
            raise HttpError(400, f"Ukjent tidssone '{tz}'")
    sched["tz"] = tz
    return sched


def job_apply(log, name: str, body: dict, execute: bool) -> dict:
    path = plan_path(name)
    doc, _pol, orgs = mp.load_plan(path)
    sched = parse_schedule(body)
    approved = [o for o in orgs if o.approved and o.needs_upgrade()]
    if not approved:
        raise HttpError(400, "Ingen org er godkjent i planen")
    a = api()
    nets = [n for o in approved for n in o.networks if n.actionable()]
    log(f"Sjekker live-status for {len(nets)} nettverk i {len(approved)} org …")
    with ThreadPoolExecutor(max_workers=S.workers) as ex:
        ready = dict(zip((n.id for n in nets),
                         ex.map(lambda n: mp.recheck(a, n, bool(body.get("overwrite"))), nets)))

    mp.plan_times([n for n in nets if ready[n.id]], sched)
    earliest = (datetime.now(timezone.utc) + timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for n in nets:
        if ready[n.id] and n.planned_utc < earliest:
            for it in ready[n.id]:
                it.result = "SKIPPED: tidspunktet har passert"
            ready[n.id] = []
    todo = [n for n in nets if ready[n.id]]
    count = sum(len(ready[n.id]) for n in todo)
    log(f"{count} oppgradering(er) i {len(todo)} nettverk er klare")

    if execute and todo:
        audit = os.path.splitext(path)[0] + "-audit.jsonl"
        log("Planlegger …")
        with open(audit, "a", encoding="utf-8") as fh, \
                ThreadPoolExecutor(max_workers=S.workers) as ex:
            list(ex.map(lambda n: mp.schedule(a, n, ready[n.id], fh), todo))
        doc.setdefault("applied", []).append({
            **sched, "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "orgs": [o.id for o in approved], "via": "web"})
        mp.save_plan(path, doc, orgs)
        failed = sum(1 for n in todo for i in ready[n.id] if i.result.startswith("FAILED"))
        log(f"Planlagt {count - failed}, feilet {failed} · audit: {os.path.basename(audit)}")

    rows = []
    for o in approved:
        for n in o.networks:
            for it in n.actionable():
                state, _, note = it.result.partition(": ")
                rows.append({"org": o.name, "network": n.name, "product": mp.PRODUCTS[it.product].label,
                             "models": it.models, "from": it.current, "to": it.target,
                             "when": mp.local_time(n) if n.planned_utc and state in ("READY", "SCHEDULED") else "",
                             "state": state, "note": note, "offline": it.offline})
    return {"executed": bool(execute and todo), "count": count, "networks": len(todo), "rows": rows,
            "left_out": [o.name for o in orgs if o.needs_upgrade() and not o.approved]}


def job_status(log, name: str) -> dict:
    _doc, _pol, orgs = mp.load_plan(plan_path(name))
    approved = [o for o in orgs if o.approved and o.needs_upgrade()]
    a = api()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    log(f"Henter status for {len(approved)} org …")

    def check(o):
        out = []
        for n in (n for n in o.networks if n.actionable()):
            try:
                prods = (a.get(f"/networks/{n.id}/firmwareUpgrades") or {}).get("products") or {}
            except mp.ApiError as e:
                out.append({"org": o.name, "network": n.name, "state": "ERROR", "note": str(e)})
                continue
            for it in n.actionable():
                fw = prods.get(it.product) or {}
                cur = mp.version_of(fw.get("currentVersion"))
                nxt = fw.get("nextUpgrade") or {}
                nid = str((nxt.get("toVersion") or {}).get("id") or "")
                when = nxt.get("time", "")
                if cur and cur >= mp.parse_version(it.target):
                    st, note = "DONE", ""
                elif nid == it.target_id:
                    st, note = ("OVERDUE", "tiden har passert, ikke på mål ennå") if when and when < now \
                        else ("SCHEDULED", "")
                else:
                    st, note = "PENDING", "ikke planlagt" + (f" (annen versjon: {nid})" if nid else "")
                out.append({"org": o.name, "network": n.name, "product": mp.PRODUCTS[it.product].label,
                            "from": mp.fmt(cur), "to": it.target, "when": when, "state": st, "note": note})
        return out

    with ThreadPoolExecutor(max_workers=S.workers) as ex:
        rows = [r for chunk in ex.map(check, approved) for r in chunk]
    log(f"{sum(r['state'] == 'DONE' for r in rows)} av {len(rows)} ferdig")
    return {"rows": rows}


def set_key(key: str) -> dict:
    key = key.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", key):
        raise HttpError(400, "Det ser ikke ut som en Meraki API-nøkkel")
    print(f"  Sjekker API-nøkkel …{key[-4:]} mot {S.base_url}", file=sys.stderr, flush=True)
    try:
        orgs = mp.Meraki(key, S.base_url, timeout=15, retries=1).get(
            "/organizations", {"perPage": 9000})
    except mp.ApiError as e:
        msg = (f"Nøkkelen ble avvist: {e}" if e.status in (401, 403)
               else f"Får ikke kontakt med Meraki: {e}")
        print(f"  FEIL: {msg}", file=sys.stderr, flush=True)
        raise HttpError(400, msg)
    print(f"  OK: {len(orgs)} organisasjoner", file=sys.stderr, flush=True)
    S.key, S.key_source = key, "nettleser (kun i minnet)"
    return {"ok": True, "orgs": len(orgs)}


def key_status() -> dict:
    return {"set": bool(S.key), "source": S.key_source,
            "hint": f"…{S.key[-4:]}" if S.key else ""}


def list_plans() -> list:
    if not os.path.isdir(S.plans_dir):
        return []
    out = []
    for f in sorted(os.listdir(S.plans_dir), reverse=True):
        if PLAN_RE.fullmatch(f) and not f.endswith(".tmp"):
            try:
                with open(os.path.join(S.plans_dir, f), encoding="utf-8") as fh:
                    d = json.load(fh)
                out.append({"name": f, "advisory": d.get("policy", {}).get("advisory", ""),
                            "orgs": len(d.get("orgs", [])),
                            "approved": sum(1 for o in d.get("orgs", []) if o.get("approved")),
                            "applied": len(d.get("applied", []))})
            except (OSError, ValueError):
                continue
    return out[:50]


# ═══════════════════════════════════════════════════════════════════════════
# HTTP
# ═══════════════════════════════════════════════════════════════════════════
class Handler(BaseHTTPRequestHandler):
    server_version = "MerakiPatchWeb"

    def log_message(self, fmt, *args):         # quiet; never logs bodies
        pass

    # -- plumbing ---------------------------------------------------------
    def reply(self, code: int, obj=None, ctype="application/json", body: bytes | None = None,
              headers: dict | None = None):
        data = body if body is not None else json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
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
            raise HttpError(413, "For stor forespørsel")
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            raise HttpError(400, "Ugyldig JSON")

    def guard(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        if S.allowed_hosts and host not in S.allowed_hosts:     # DNS-rebinding guard
            self.reply(421, {"error": "Ukjent Host"})
            return False
        return True

    # -- routes -----------------------------------------------------------
    def do_GET(self):
        if not self.guard():
            return
        u = urlparse(self.path)
        if u.path == "/":
            tok = parse_qs(u.query).get("token", [""])[0]
            if tok and secrets.compare_digest(tok, S.token):
                return self.reply(303, {}, headers={
                    "Location": "/",
                    "Set-Cookie": f"mpw={S.token}; HttpOnly; SameSite=Strict; Path=/"})
            if not self.authed():
                return self.reply(401, body=b"<h3>Bruk lenken med token som ble skrevet ut i terminalen.</h3>",
                                  ctype="text/html")
            return self.reply(200, body=PAGE.encode(), ctype="text/html")
        if not self.authed():
            return self.reply(401, {"error": "Ikke innlogget"})
        try:
            if u.path == "/api/state":
                return self.reply(200, {"key": key_status(), "plans": list_plans(),
                                        "products": {k: {"label": p.label, "models": ",".join(p.models)}
                                                     for k, p in mp.PRODUCTS.items()},
                                        "base_url": S.base_url})
            if m := re.fullmatch(r"/api/jobs/(\w+)", u.path):
                job = S.jobs.get(m[1])
                if not job:
                    raise HttpError(404, "Ukjent jobb")
                since = int(parse_qs(u.query).get("since", ["0"])[0])
                return self.reply(200, {**job, "log": job["log"][since:], "log_total": len(job["log"])})
            if m := re.fullmatch(r"/api/plans/([\w.-]+)", u.path):
                doc, _p, orgs = mp.load_plan(plan_path(m[1]))
                return self.reply(200, plan_payload(m[1], doc, orgs))
            raise HttpError(404, "Ukjent sti")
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
        # Cookie is SameSite=Strict, and the custom header forces a CORS
        # preflight that this server never answers -> no cross-site writes.
        if not self.authed() or self.headers.get("X-MPW") != "1":
            return self.reply(403, {"error": "Forbudt"})
        p = urlparse(self.path).path
        try:
            if p == "/api/key" and method == "POST":
                return self.reply(200, {**set_key(str(self.body().get("key", ""))), "key": key_status()})
            if p == "/api/key" and method == "DELETE":
                S.key, S.key_source = None, ""
                return self.reply(200, {"key": key_status()})
            if p == "/api/versions":
                return self.reply(202, {"job": start_job("versions", job_versions, self.body())})
            if p == "/api/scan":
                return self.reply(202, {"job": start_job("scan", job_scan, self.body())})
            if m := re.fullmatch(r"/api/plans/([\w.-]+)/approve", p):
                path = plan_path(m[1])
                ids = set(map(str, self.body().get("org_ids") or []))
                doc, _p, orgs = mp.load_plan(path)
                for o in orgs:
                    o.approved = o.id in ids and o.needs_upgrade()
                mp.save_plan(path, doc, orgs)
                return self.reply(200, plan_payload(m[1], doc, orgs))
            if m := re.fullmatch(r"/api/plans/([\w.-]+)/(preview|apply|status)", p):
                name, action = m[1], m[2]
                plan_path(name)
                if action == "status":
                    return self.reply(202, {"job": start_job("status", job_status, name)})
                body = self.body()
                parse_schedule(body)                       # fail fast on bad input
                if action == "apply" and body.get("confirm") != "UPGRADE":
                    raise HttpError(400, "Skriv UPGRADE for å bekrefte")
                return self.reply(202, {"job": start_job(action, job_apply, name, body,
                                                         action == "apply")})
            raise HttpError(404, "Ukjent sti")
        except HttpError as e:
            self.reply(e.code, {"error": str(e)})
        except SystemExit as e:
            self.reply(400, {"error": str(e.code)})


# ═══════════════════════════════════════════════════════════════════════════
# Page
# ═══════════════════════════════════════════════════════════════════════════
PAGE = r"""<!doctype html>
<html lang="no"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Meraki patch</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#1b1f24;--mute:#667085;--line:#e4e7ec;--acc:#0b6bcb;
 --ok:#16794c;--okb:#e6f4ec;--warn:#9a6700;--warnb:#fff4d6;--bad:#b42318;--badb:#fde8e6;--info:#0b6bcb;--infob:#e5f0fb}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#171a21;--ink:#e6e8ec;--mute:#98a2b3;--line:#2a2f3a;
 --acc:#5aa2ff;--okb:#12301f;--ok:#5fd08f;--warnb:#33290f;--warn:#f2c14e;--badb:#3a1512;--bad:#ff8a80;--infob:#13263f;--info:#7db6ff}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif;background:var(--bg);color:var(--ink)}
header{display:flex;align-items:center;gap:16px;padding:14px 28px;border-bottom:1px solid var(--line);background:var(--card);position:sticky;top:0;z-index:5}
header h1{font-size:16px;margin:0;font-weight:650;letter-spacing:-.01em}
main{max-width:1240px;margin:0 auto;padding:22px 28px 80px;display:grid;gap:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px}
.card h2{font-size:14px;margin:0 0 14px;display:flex;align-items:center;gap:10px}
.step{display:inline-grid;place-items:center;width:22px;height:22px;border-radius:50%;background:var(--acc);color:#fff;font-size:12px}
.muted{color:var(--mute)}.sp{flex:1}
input::placeholder{color:var(--mute);opacity:.6;font-style:italic;font-family:-apple-system,BlinkMacSystemFont,sans-serif}
.help{font-size:12px;color:var(--mute);margin:-4px 0 12px}
label{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--mute)}
label.row{flex-direction:row;align-items:center;gap:6px;color:var(--ink);font-size:13px}
input,select{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:7px 9px}
input:focus,select:focus{outline:2px solid var(--acc);outline-offset:-1px}
button{font:inherit;border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:8px;padding:7px 14px;cursor:pointer}
button.primary{background:var(--acc);border-color:var(--acc);color:#fff}button.danger{background:var(--bad);border-color:var(--bad);color:#fff}
button:disabled{opacity:.5;cursor:default}
.grid{display:grid;gap:12px}.g3{grid-template-columns:repeat(3,1fr)}.g4{grid-template-columns:repeat(4,1fr)}
@media (max-width:900px){.g3,.g4{grid-template-columns:1fr}}
.prod{border:1px solid var(--line);border-radius:10px;padding:12px;display:grid;gap:8px}
.prod.off{opacity:.55}.flex{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;border:1px solid var(--line)}
.dot{width:8px;height:8px;border-radius:50%}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-weight:600;color:var(--mute);font-size:11px;text-transform:uppercase;letter-spacing:.04em;padding:8px;border-bottom:1px solid var(--line)}
td{padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
tr.org{cursor:pointer}tr.org:hover td{background:var(--bg)}
tr.detail td{background:var(--bg);padding:0 8px 10px 40px}
.b{display:inline-block;padding:1px 8px;border-radius:6px;font-size:11px;font-weight:600}
.AFFECTED,.READY,.PENDING{background:var(--warnb);color:var(--warn)}
.OK,.DONE{background:var(--okb);color:var(--ok)}
.SCHEDULED{background:var(--infob);color:var(--info)}
.NO_TARGET,.UNKNOWN,.ERROR,.FAILED,.STALE,.OVERDUE{background:var(--badb);color:var(--bad)}
.SKIPPED{background:var(--line);color:var(--mute)}
pre.log{max-height:180px;overflow:auto;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px;margin:12px 0 0;font:12px ui-monospace,Menlo,monospace;white-space:pre-wrap}
.err{color:var(--bad);margin-top:8px}.hidden{display:none}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px}
.summary{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
</style></head><body>
<header>
  <h1>Meraki patch</h1><span class="muted" id="baseurl"></span><span class="sp"></span>
  <span class="pill" id="keypill"><span class="dot"></span><span id="keytext">…</span></span>
  <input type="password" id="keyin" placeholder="API-nøkkel" autocomplete="off" style="width:230px">
  <button id="keyset">Bruk</button><button id="keyforget">Glem</button>
</header>
<main>

<section class="card">
  <h2><span class="step">1</span>Advisory og omfang<span class="sp"></span>
    <select id="planpick"><option value="">Åpne lagret plan …</option></select>
    <label class="row" style="cursor:pointer"><input type="file" id="polfile" accept=".json" class="hidden">
      <span class="pill">Last policy-fil</span></label></h2>
  <p class="help">Alt under målversjonen i sitt tog blir markert for oppgradering. Lim inn «fixed releases» fra Ciscos advisory,
    eller trykk <b>Hent versjoner fra Meraki</b> og velg nyeste stable per tog. Skanningen endrer ingenting.</p>
  <div class="grid g4" style="margin-bottom:12px">
    <label>Advisory-ID<input id="advisory" placeholder="cisco-sa-meraki-…"></label>
    <label>Org inkluder (regex)<input id="orginc" placeholder="f.eks. Kunde|Foodman"></label>
    <label>Org ekskluder (regex)<input id="orgexc"></label>
    <label>Velg versjon<select id="prefer"><option value="min">Fiksen (laveste som retter)</option>
      <option value="max">Nyeste i toget</option></select></label>
  </div>
  <div class="grid g3" id="prods"></div>
  <div class="flex" style="margin-top:12px">
    <span class="muted">Release-typer:</span>
    <label class="row"><input type="checkbox" class="rt" value="stable" checked>stable</label>
    <label class="row"><input type="checkbox" class="rt" value="candidate">candidate</label>
    <label class="row"><input type="checkbox" class="rt" value="beta">beta</label>
    <label class="row" style="margin-left:14px"><input type="checkbox" id="trainchg">Tillat togbytte</label>
    <span class="sp"></span><button id="versions">Hent versjoner fra Meraki</button>
    <button class="primary" id="scan">Skann alle org</button>
  </div>
  <div id="scanerr" class="err"></div>
  <pre class="log hidden" id="log"></pre>
  <div id="vers" class="hidden"></div>
</section>

<section class="card hidden" id="orgcard">
  <h2><span class="step">2</span>Velg organisasjoner<span class="muted mono" id="planname"></span><span class="sp"></span>
    <button id="selall">Alle</button><button id="selnone">Ingen</button></h2>
  <div class="summary" id="summary"></div>
  <table><thead><tr><th style="width:30px"></th><th>Organisasjon</th><th class="n">Nett</th>
    <th class="n">MX</th><th class="n">MS</th><th class="n">MR</th><th class="n">Andre</th>
    <th class="n">Blokkert</th><th class="n">Planlagt</th><th class="n">Offline</th></tr></thead>
    <tbody id="orgrows"></tbody></table>
  <p class="muted" style="margin:10px 0 0">Klikk en rad for detaljer. Valget lagres i plan-filen med en gang.
    Bare godkjente org blir rørt.</p>
</section>

<section class="card hidden" id="schedcard">
  <h2><span class="step">3</span>Planlegg</h2>
  <div class="grid g4">
    <label>Når<select id="mode"><option value="at">Tidspunkt</option><option value="now">Nå (+5 min)</option></select></label>
    <label id="atwrap">Dato og tid<input type="datetime-local" id="at"></label>
    <label>Tidssone<select id="tz"><option value="network">Hvert nettverks egen</option>
      <option>Europe/Oslo</option><option>UTC</option><option value="__custom">Annen …</option></select></label>
    <label id="tzcwrap" class="hidden">IANA-sone<input id="tzc" placeholder="America/New_York"></label>
    <label>Nettverk per bølge (0 = alle)<input type="number" id="bsize" min="0" value="0"></label>
    <label>Minutter mellom bølger<input type="number" id="bint" min="1" value="15"></label>
    <label class="row" style="align-self:end"><input type="checkbox" id="overwrite">Overskriv annen planlagt oppgradering</label>
  </div>
  <div class="flex" style="margin-top:14px">
    <button id="preview">Forhåndsvis (dry-run)</button>
    <span class="sp"></span>
    <input id="confirm" placeholder="Skriv UPGRADE" style="width:150px" autocomplete="off">
    <button class="danger" id="apply" disabled>Planlegg oppgradering</button>
  </div>
  <div id="applyerr" class="err"></div>
  <div class="summary" id="applysum"></div>
  <div id="applytable"></div>
</section>

<section class="card hidden" id="statuscard">
  <h2><span class="step">4</span>Status<span class="sp"></span><button id="status">Oppdater status</button></h2>
  <div class="summary" id="statsum"></div><div id="stattable"></div>
</section>
</main>

<script>
const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let PRODUCTS = {}, PLAN = null, OPEN = new Set();

async function call(path, method = "GET", body) {
  const r = await fetch(path, {method, headers: {"X-MPW": "1", "Content-Type": "application/json"},
                               body: body ? JSON.stringify(body) : undefined});
  const j = await r.json().catch(() => ({error: r.statusText}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}
async function runJob(start, logEl) {
  const {job} = await start;
  let since = 0;
  if (logEl) { logEl.textContent = ""; logEl.classList.remove("hidden"); }
  for (;;) {
    const j = await call(`/api/jobs/${job}?since=${since}`);
    since = j.log_total;
    if (logEl && j.log.length) { logEl.textContent += j.log.join("\n") + "\n"; logEl.scrollTop = 1e9; }
    if (j.done) { if (j.error) throw new Error(j.error); return j.result; }
    await new Promise(r => setTimeout(r, 700));
  }
}
const badge = s => `<span class="b ${esc(s)}">${esc(s)}</span>`;
function counts(rows, key = "state") {
  const c = {}; rows.forEach(r => c[r[key]] = (c[r[key]] || 0) + 1);
  return Object.entries(c).sort().map(([k, v]) => `${badge(k)} <span class="muted">${v}</span>`).join(" &nbsp; ");
}
async function busy(btn, fn) {
  btn.disabled = true; const t = btn.textContent; btn.textContent = "Jobber …";
  try { await fn(); } finally { btn.disabled = false; btn.textContent = t; updateApplyBtn(); }
}

/* ---------- key ---------- */
function showKey(k) {
  $("#keypill .dot").style.background = k.set ? "var(--ok)" : "var(--bad)";
  $("#keytext").textContent = k.set ? `Nøkkel ${k.hint} · ${k.source}` : "Ingen API-nøkkel";
  $("#keyforget").disabled = !k.set || k.source.startsWith("miljø") ;
}
$("#keyset").onclick = () => busy($("#keyset"), async () => {
  $("#keytext").textContent = "Sjekker nøkkel …";
  try { const r = await call("/api/key", "POST", {key: $("#keyin").value}); $("#keyin").value = "";
        showKey(r.key); $("#keytext").textContent += ` · ${r.orgs} org`; }
  catch (e) { showKey({set: false}); $("#keytext").textContent = "Feil – se melding";
              $("#scanerr").textContent = e.message; }
});
$("#keyin").onkeydown = e => { if (e.key === "Enter") $("#keyset").click(); };
$("#keyforget").onclick = async () => showKey((await call("/api/key", "DELETE")).key);

/* ---------- policy form ---------- */
function renderProducts() {
  const defaults = {appliance: true, switch: true, wireless: true};
  $("#prods").innerHTML = Object.entries(PRODUCTS).map(([k, p]) => `
    <div class="prod ${defaults[k] ? "" : "off"}" data-k="${k}">
      <label class="row"><input type="checkbox" class="en" ${defaults[k] ? "checked" : ""}>
        <b>${esc(p.label)}</b> <span class="muted">${esc(k)}</span></label>
      <label>Målversjoner, én per tog<input class="fx mono" placeholder="fra advisory, eller «Hent versjoner»"></label>
      <label>Modeller (glob)<input class="md mono" value="${esc(p.models)}"></label>
    </div>`).join("");
  $$(".prod .en").forEach(c => c.onchange = () => c.closest(".prod").classList.toggle("off", !c.checked));
}
function readPolicy() {
  const products = {};
  $$(".prod").forEach(d => products[d.dataset.k] = {
    enabled: d.querySelector(".en").checked, fixed: d.querySelector(".fx").value, models: d.querySelector(".md").value});
  return {advisory: $("#advisory").value, products, prefer: $("#prefer").value,
          release_types: $$(".rt:checked").map(c => c.value), allow_train_change: $("#trainchg").checked,
          org_include: $("#orginc").value, org_exclude: $("#orgexc").value};
}
function fillPolicy(p) {
  if (!p) return;
  $("#advisory").value = p.advisory || ""; $("#prefer").value = p.prefer || "min";
  $("#trainchg").checked = !!p.allow_train_change;
  $$(".rt").forEach(c => c.checked = (p.release_types || ["stable"]).includes(c.value));
  $$(".prod").forEach(d => {
    const s = (p.products || {})[d.dataset.k] ||
              Object.entries(p.products || {}).find(([k]) => k.toLowerCase() === PRODUCTS[d.dataset.k].label.toLowerCase())?.[1];
    d.querySelector(".en").checked = !!s; d.classList.toggle("off", !s);
    d.querySelector(".fx").value = s ? (s.fixed || []).join(", ") : "";
    if (s?.models) d.querySelector(".md").value = s.models.join(",");
  });
}
$("#polfile").onchange = async e => {
  try { fillPolicy(JSON.parse(await e.target.files[0].text())); } catch (x) { alert("Ugyldig JSON: " + x.message); }
  e.target.value = "";
};

/* ---------- scan & plan ---------- */
$("#versions").onclick = () => busy($("#versions"), async () => {
  $("#scanerr").textContent = "";
  try { showVersions((await runJob(call("/api/versions", "POST", readPolicy()), $("#log"))).products); }
  catch (e) { $("#scanerr").textContent = e.message; }
});
function showVersions(prods) {
  const el = $("#vers"); el.classList.remove("hidden");
  el.innerHTML = Object.entries(prods).map(([k, p]) => `
    <div style="margin-top:16px"><div class="flex"><b>${esc(p.label)}</b>
      <span class="muted">${p.trains.reduce((s, t) => s + t.nets, 0)} nettverk</span><span class="sp"></span>
      ${p.trains.some(t => t.stable) ? `<button data-k="${k}" class="usestable">Bruk nyeste stable per tog</button>` : ""}</div>
    ${p.trains.length ? `<table><thead><tr><th>Tog</th><th class="n">Nettverk</th><th class="n">Org</th><th>Kjører nå</th>
      <th>Nyeste stable</th><th class="n">Under stable</th><th>Candidate</th><th>Beta</th></tr></thead><tbody>
      ${p.trains.map(t => `<tr><td class="mono">${esc(t.train)}</td><td class="n">${t.nets}</td><td class="n">${t.orgs}</td>
        <td class="mono">${esc(t.current.join(", "))}</td>
        <td class="mono">${t.stable ? `<b>${esc(t.stable)}</b>` : '<span class="b NO_TARGET">ingen</span>'}</td>
        <td class="n">${t.behind ? `<span class="b AFFECTED">${t.behind}</span>` : ""}</td>
        <td class="mono muted">${esc(t.candidate)}</td><td class="mono muted">${esc(t.beta)}</td></tr>`).join("")}
      </tbody></table>` : '<p class="muted">Ingen enheter funnet.</p>'}</div>`).join("") +
    `<p class="help" style="margin-top:12px">«Ingen» stable i et tog betyr at toget ikke får flere oppdateringer – da trengs togbytte.</p>`;
  $$(".usestable").forEach(b => b.onclick = () => {
    const d = $(`.prod[data-k="${b.dataset.k}"]`);
    d.querySelector(".fx").value = prods[b.dataset.k].trains.map(t => t.stable).filter(Boolean).join(", ");
    d.querySelector(".en").checked = true; d.classList.remove("off");
    d.querySelector(".fx").focus();
  });
}
$("#scan").onclick = () => busy($("#scan"), async () => {
  $("#scanerr").textContent = "";
  try { showPlan(await runJob(call("/api/scan", "POST", readPolicy()), $("#log"))); refreshPlans(); }
  catch (e) { $("#scanerr").textContent = e.message; }
});
$("#planpick").onchange = async e => {
  if (!e.target.value) return;
  try { const p = await call(`/api/plans/${encodeURIComponent(e.target.value)}`); fillPolicy(p.policy); showPlan(p); }
  catch (x) { alert(x.message); }
};
async function refreshPlans() {
  const s = await call("/api/state");
  $("#planpick").innerHTML = `<option value="">Åpne lagret plan …</option>` + s.plans.map(p =>
    `<option value="${esc(p.name)}">${esc(p.name)} · ${esc(p.advisory || "–")} · ${p.approved}/${p.orgs} godkjent${p.applied ? " · kjørt" : ""}</option>`).join("");
}

const needs = o => o.networks.some(n => n.items.some(i => i.state === "AFFECTED"));
const items = (o, ...st) => o.networks.flatMap(n => n.items).filter(i => !st.length || st.includes(i.state));
const netsWith = (o, prods) => new Set(o.networks.filter(n => n.items.some(i => i.state === "AFFECTED" && prods(i.product))).map(n => n.id)).size || "";

function showPlan(p) {
  PLAN = p; OPEN.clear();
  $("#planname").textContent = p.name;
  ["#orgcard", "#schedcard", "#statuscard"].forEach(s => $(s).classList.remove("hidden"));
  $("#applytable").innerHTML = $("#applysum").innerHTML = $("#stattable").innerHTML = $("#statsum").innerHTML = "";
  renderOrgs();
}
function renderOrgs() {
  const all = PLAN.orgs.flatMap(o => items(o));
  const act = PLAN.orgs.filter(needs);
  $("#summary").innerHTML = counts(all) + ` &nbsp;·&nbsp; <b>${act.filter(o => o.approved).length}</b> av ${act.length} org godkjent`;
  $("#orgrows").innerHTML = PLAN.orgs.map(o => {
    const a = needs(o), other = netsWith(o, p => !["appliance", "switch", "wireless"].includes(p));
    const row = `<tr class="org" data-id="${esc(o.id)}">
      <td>${a ? `<input type="checkbox" class="appr" ${o.approved ? "checked" : ""}>` : ""}</td>
      <td><b>${esc(o.name)}</b>${o.error ? ` ${badge("ERROR")} <span class="muted">${esc(o.error)}</span>` : ""}</td>
      <td class="n">${o.networks.filter(n => n.items.some(i => i.state === "AFFECTED")).length || ""}</td>
      <td class="n">${netsWith(o, p => p === "appliance")}</td><td class="n">${netsWith(o, p => p === "switch")}</td>
      <td class="n">${netsWith(o, p => p === "wireless")}</td><td class="n">${other}</td>
      <td class="n">${items(o, "NO_TARGET", "UNKNOWN").length || ""}</td>
      <td class="n">${items(o, "SCHEDULED").length || ""}</td>
      <td class="n">${items(o, "AFFECTED").reduce((s, i) => s + i.offline, 0) || ""}</td></tr>`;
    if (!OPEN.has(o.id)) return row;
    const det = o.networks.flatMap(n => n.items.map(i => `<tr><td>${esc(n.name)}${n.template_bound ? ' <span class="muted">(template)</span>' : ""}</td>
      <td>${esc(PRODUCTS[i.product]?.label || i.product)}</td><td class="mono">${esc(i.models)}</td>
      <td class="n">${i.devices}${i.offline ? ` <span class="muted">(${i.offline} off)</span>` : ""}</td>
      <td class="mono">${esc(i.current)}</td><td>${badge(i.state)}</td><td class="mono">${esc(i.target)}</td>
      <td class="muted">${esc(i.note)}</td></tr>`)).join("");
    return row + `<tr class="detail"><td colspan="10"><table><thead><tr><th>Nettverk</th><th>Prod</th><th>Modeller</th>
      <th class="n">Enheter</th><th>Nå</th><th>Status</th><th>Mål</th><th>Notat</th></tr></thead><tbody>${det}</tbody></table></td></tr>`;
  }).join("");
  $$("tr.org").forEach(tr => tr.onclick = e => {
    if (e.target.classList.contains("appr")) return;
    OPEN.has(tr.dataset.id) ? OPEN.delete(tr.dataset.id) : OPEN.add(tr.dataset.id); renderOrgs();
  });
  $$(".appr").forEach(c => c.onchange = () => saveApproval());
  updateApplyBtn();
}
async function saveApproval(ids) {
  ids = ids ?? $$(".appr:checked").map(c => c.closest("tr").dataset.id);
  try { const p = await call(`/api/plans/${encodeURIComponent(PLAN.name)}/approve`, "POST", {org_ids: ids});
        PLAN = p; renderOrgs(); refreshPlans(); }
  catch (e) { alert(e.message); }
}
$("#selall").onclick = () => saveApproval(PLAN.orgs.filter(needs).map(o => o.id));
$("#selnone").onclick = () => saveApproval([]);

/* ---------- schedule / apply ---------- */
$("#mode").onchange = () => $("#atwrap").classList.toggle("hidden", $("#mode").value === "now");
$("#tz").onchange = () => $("#tzcwrap").classList.toggle("hidden", $("#tz").value !== "__custom");
function schedule() {
  return {mode: $("#mode").value, at: $("#at").value,
          tz: $("#tz").value === "__custom" ? $("#tzc").value : $("#tz").value,
          batch_size: +$("#bsize").value, batch_interval: +$("#bint").value, overwrite: $("#overwrite").checked};
}
function updateApplyBtn() {
  const ok = PLAN && PLAN.orgs.some(o => o.approved && needs(o));
  $("#apply").disabled = !ok || $("#confirm").value.trim() !== "UPGRADE";
  $("#preview").disabled = !ok;
}
$("#confirm").oninput = updateApplyBtn;
function showApply(r, target, sum) {
  const cols = r.rows[0]?.from !== undefined;
  $(sum).innerHTML = counts(r.rows) + (r.count !== undefined ?
    ` &nbsp;·&nbsp; <b>${r.count}</b> oppgradering(er) i <b>${r.networks}</b> nettverk${r.executed ? " – <b>planlagt</b>" : " (dry-run)"}` : "") +
    (r.left_out?.length ? `<div class="muted" style="width:100%">Ikke godkjent (røres ikke): ${esc(r.left_out.join(", "))}</div>` : "");
  $(target).innerHTML = `<table><thead><tr><th>Organisasjon</th><th>Nettverk</th><th>Prod</th><th>Fra → til</th>
    <th>Når</th><th>Status</th><th>Notat</th></tr></thead><tbody>${r.rows.map(x => `<tr>
    <td>${esc(x.org)}</td><td>${esc(x.network)}</td><td>${esc(x.product || "")}</td>
    <td class="mono">${esc(x.from || "")} → ${esc(x.to || "")}</td><td class="mono">${esc(x.when || "")}</td>
    <td>${badge(x.state)}</td><td class="muted">${esc(x.note || "")}${x.offline ? ` · ${x.offline} offline` : ""}</td></tr>`).join("")}</tbody></table>`;
}
$("#preview").onclick = () => busy($("#preview"), async () => {
  $("#applyerr").textContent = "";
  try { showApply(await runJob(call(`/api/plans/${encodeURIComponent(PLAN.name)}/preview`, "POST", schedule()), $("#log")), "#applytable", "#applysum"); }
  catch (e) { $("#applyerr").textContent = e.message; }
});
$("#apply").onclick = () => busy($("#apply"), async () => {
  $("#applyerr").textContent = "";
  try {
    const r = await runJob(call(`/api/plans/${encodeURIComponent(PLAN.name)}/apply`, "POST", {...schedule(), confirm: $("#confirm").value.trim()}), $("#log"));
    $("#confirm").value = ""; showApply(r, "#applytable", "#applysum"); refreshPlans();
  } catch (e) { $("#applyerr").textContent = e.message; }
});
$("#status").onclick = () => busy($("#status"), async () => {
  try { showApply(await runJob(call(`/api/plans/${encodeURIComponent(PLAN.name)}/status`, "POST", {}), $("#log")), "#stattable", "#statsum"); }
  catch (e) { $("#statsum").innerHTML = `<span class="err">${esc(e.message)}</span>`; }
});

/* ---------- init ---------- */
(async () => {
  const s = await call("/api/state");
  PRODUCTS = s.products; renderProducts(); showKey(s.key);
  $("#baseurl").textContent = s.base_url.replace(/^https?:\/\//, "");
  const d = new Date(Date.now() + 864e5); d.setHours(2, 0, 0, 0);
  $("#at").value = new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 16);
  refreshPlans();
})();
</script></body></html>
"""


# ═══════════════════════════════════════════════════════════════════════════
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address (default 127.0.0.1; anything else only behind a "
                         "reverse proxy with its own login)")
    ap.add_argument("--public-host", action="append", default=[],
                    help="extra Host header value to accept, e.g. patch.example.no")
    ap.add_argument("--plans-dir", default=os.environ.get("MERAKI_PLANS_DIR", "plans"))
    ap.add_argument("--base-url", default=os.environ.get("MERAKI_BASE_URL", mp.DEFAULT_BASE_URL))
    ap.add_argument("--workers", type=int, default=6)
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--ask-key", action="store_true", help="type the API key at start-up")
    src.add_argument("--keychain", metavar="SERVICE", help="read key from macOS Keychain")
    args = ap.parse_args()

    S.plans_dir = os.path.expanduser(args.plans_dir)
    S.base_url, S.workers = args.base_url, args.workers
    if args.keychain:
        try:
            S.key = subprocess.run(["security", "find-generic-password", "-s", args.keychain, "-w"],
                                   check=True, capture_output=True, text=True).stdout.strip()
            S.key_source = f"Keychain ({args.keychain})"
        except (OSError, subprocess.CalledProcessError):
            sys.exit(f"Fant ikke '{args.keychain}' i Keychain. Legg den inn med:\n"
                     f"  security add-generic-password -s {args.keychain} -a meraki -w")
    elif args.ask_key:
        S.key, S.key_source = getpass.getpass("Meraki API-nøkkel: ").strip() or None, "terminal"
    elif os.environ.get(mp.API_KEY_ENV):
        S.key, S.key_source = os.environ[mp.API_KEY_ENV], f"miljøvariabel {mp.API_KEY_ENV}"

    S.allowed_hosts = {f"{h}:{args.port}" for h in ("127.0.0.1", "localhost")} | \
                      {h.lower() for h in args.public_host}
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"ADVARSEL: lytter på {args.host}. Bruk kun bak en reverse proxy med egen innlogging.",
              file=sys.stderr)
        if not args.public_host:
            S.allowed_hosts = set()                     # behind proxy: proxy decides

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    print(f"\n  Meraki patch web  ·  nøkkel: {S.key_source or 'legges inn på siden'}  ·  planer: {S.plans_dir}")
    print(f"  Åpne:  http://{host}:{args.port}/?token={S.token}\n", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
