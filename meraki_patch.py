#!/usr/bin/env python3
"""
meraki_patch.py - emergency firmware patching across a Meraki MSP account.

Covers MX (appliance), MS (switch), MR/CW (wireless), Catalyst switches
(switchCatalyst) and MG (cellularGateway). Standard library only.

    scan     read-only: which orgs and networks run vulnerable firmware
    plan     scan, pick the fixed release per network, write a plan file and
             choose which orgs to approve
    approve  change which orgs in a plan file are approved
    apply    re-check every network against live state, then schedule
             upgrades for approved orgs only (dry-run unless --execute)
    status   follow progress of an applied plan

Typical run
    export MERAKI_DASHBOARD_API_KEY=...
    ./meraki_patch.py plan --policy advisory.json -o patch.json   # pick orgs
    ./meraki_patch.py apply patch.json --at "2026-11-14 02:00"    # dry-run
    ./meraki_patch.py apply patch.json --at "2026-11-14 02:00" --execute
    ./meraki_patch.py status patch.json

Quick policy without a file
    ./meraki_patch.py scan --mx 18.107.13,18.211.6,19.1.8 --ms 17.1.4 --mr 31.1.6

Exit codes: 0 ok, 1 error/failed, 2 scan found unpatched networks.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

DEFAULT_BASE_URL = "https://api.meraki.com/api/v1"
API_KEY_ENV = "MERAKI_DASHBOARD_API_KEY"
USER_AGENT = "MerakiPatch/2.0 MSP"
PLAN_FORMAT = 2


# ═══════════════════════════════════════════════════════════════════════════
# Terminal output
# ═══════════════════════════════════════════════════════════════════════════
_lock = threading.Lock()
_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _paint(code: str):
    return lambda s: f"\033[{code}m{s}\033[0m" if _COLOR else s


bold, dim, red, green, yellow, cyan = (_paint(c) for c in ("1", "2", "31", "32", "33", "36"))

STATE_COLOR = {
    "AFFECTED": yellow, "NO_TARGET": red, "ERROR": red, "UNKNOWN": red, "FAILED": red,
    "OK": green, "DONE": green, "SCHEDULED": cyan, "READY": yellow,
    "SKIPPED": dim, "STALE": red, "PENDING": yellow, "OVERDUE": red,
}


def info(msg: str = "") -> None:
    with _lock:
        print(msg, file=sys.stderr, flush=True)


def table(headers: list[str], rows: list[list], state_col: str | None = None,
          max_width: dict | None = None) -> None:
    """Plain-text table; widths from raw text, colour applied after padding."""
    if not rows:
        print(dim("  (none)"))
        return
    max_width = max_width or {}
    data = [[str(c) for c in r] for r in rows]
    widths = [min(max(len(h), *(len(r[i]) for r in data)), max_width.get(h, 44))
              for i, h in enumerate(headers)]
    print("  " + bold("  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))))
    si = headers.index(state_col) if state_col in headers else -1
    for r in data:
        cells = []
        for i, c in enumerate(r):
            c = c if len(c) <= widths[i] else c[:widths[i] - 1] + "…"
            c = c.ljust(widths[i])
            if i == si:
                c = STATE_COLOR.get(r[i].strip(), str)(c)
            cells.append(c)
        print("  " + "  ".join(cells).rstrip())


# ═══════════════════════════════════════════════════════════════════════════
# Dashboard API client
# ═══════════════════════════════════════════════════════════════════════════
class ApiError(Exception):
    def __init__(self, status: int, method: str, path: str, body: str):
        self.status = status
        try:
            body = "; ".join(map(str, json.loads(body).get("errors") or [body]))
        except (ValueError, AttributeError):
            pass
        super().__init__(f"HTTP {status} {method} {path}: {body[:240]}")


class Meraki:
    """Retries 429 (Retry-After) and 5xx, follows redirects for every
    method, walks Link-header pagination."""

    def __init__(self, key: str, base_url: str, verbose: bool = False,
                 timeout: int = 30, retries: int = 6):
        self.key, self.base = key, base_url.rstrip("/")
        self.verbose, self.timeout, self.retries = verbose, timeout, retries
        self.calls = 0

    def request(self, method: str, path: str, params: dict | None = None,
                body: dict | None = None):
        url = path if path.startswith("http") else self.base + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(1, self.retries + 2):
            req = urllib.request.Request(url, data=data, method=method, headers={
                "Authorization": f"Bearer {self.key}", "Accept": "application/json",
                "Content-Type": "application/json", "User-Agent": USER_AGENT})
            self.calls += 1
            if self.verbose:
                info(dim(f"    {method} {url}"))
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return json.loads(r.read().decode() or "null"), r.headers
            except urllib.error.HTTPError as e:
                text = e.read().decode(errors="replace")
                hdr = e.headers or {}
                if e.code in (301, 302, 307, 308) and hdr.get("Location"):
                    url = urllib.parse.urljoin(url, hdr["Location"])
                    continue
                if e.code == 429 and attempt <= self.retries:
                    time.sleep(float(hdr.get("Retry-After") or 1) + 0.25 * attempt)
                    continue
                if e.code >= 500 and attempt <= self.retries:
                    time.sleep(min(2 ** attempt, 30))
                    continue
                raise ApiError(e.code, method, path, text) from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                reason = getattr(e, "reason", e)
                if isinstance(reason, ssl.SSLError):           # retrying never fixes TLS
                    hint = ""
                    if isinstance(reason, ssl.SSLCertVerificationError) and sys.platform == "darwin":
                        hint = (" - Python mangler rotsertifikater. Kjør: open \"/Applications/Python "
                                f"{sys.version_info.major}.{sys.version_info.minor}/Install Certificates.command\"")
                    raise ApiError(0, method, path, f"TLS-feil: {reason}{hint}") from None
                if attempt <= self.retries:
                    time.sleep(min(2 ** attempt, 30))
                    continue
                raise ApiError(0, method, path, str(e)) from None
        raise ApiError(0, method, path, "retries exhausted")

    def get(self, path, params=None):
        return self.request("GET", path, params)[0]

    def get_all(self, path, params=None) -> list:
        out, url = [], path
        while url:
            page, headers = self.request("GET", url, params)
            out.extend(page if isinstance(page, list) else [page])
            nxt = re.search(r'<([^>]+)>;\s*rel="?next"?', headers.get("Link") or "")
            url, params = (nxt.group(1), None) if nxt else (None, None)
        return out

    def put(self, path, body):
        return self.request("PUT", path, body=body)[0]


# ═══════════════════════════════════════════════════════════════════════════
# Products, versions and policy
# ═══════════════════════════════════════════════════════════════════════════
Version = tuple  # (18, 211, 6)


def mx_train(v: Version) -> tuple:
    """MX encodes the train in the hundreds: 18.107.x -> (18,1), 18.211.x -> (18,2)."""
    return (v[0], v[1] // 100) if v[1] >= 100 else (v[0], v[1])


def major_minor_train(v: Version) -> tuple:
    """MS 17.1.4 -> (17,1), MR 31.1.6 -> (31,1), MR 30.7 -> (30,7)."""
    return v[:2]


@dataclass(frozen=True)
class Product:
    key: str            # key in /networks/{id}/firmwareUpgrades "products"
    label: str          # short name in tables and CLI
    device_type: str    # productType in /organizations/{id}/devices
    models: tuple       # default model globs
    train: object


PRODUCTS = {p.key: p for p in (
    Product("appliance", "MX", "appliance", ("MX*",), mx_train),
    Product("switch", "MS", "switch", ("MS*",), major_minor_train),
    Product("switchCatalyst", "CAT", "switch", ("C9*",), major_minor_train),
    Product("wireless", "MR", "wireless", ("MR*", "CW*"), major_minor_train),
    Product("cellularGateway", "MG", "cellularGateway", ("MG*",), major_minor_train),
)}
BY_LABEL = {p.label.lower(): p for p in PRODUCTS.values()}

_VER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?")


def parse_version(text) -> Version | None:
    m = _VER_RE.search(str(text or ""))
    return tuple(int(x) for x in m.groups() if x is not None) if m else None


def version_of(obj: dict | None) -> Version | None:
    # shortName ("MX 18.211.2") is reliable; 'firmware' ("wired-18-2-11-2") is not.
    return parse_version((obj or {}).get("shortName"))


def fmt(v: Version | None) -> str:
    return ".".join(map(str, v)) if v else ""


@dataclass
class Rule:
    product: str
    models: tuple
    fixed: tuple = ()
    target: Version | None = None


@dataclass
class Policy:
    advisory: str = ""
    rules: dict = field(default_factory=dict)          # product key -> Rule
    release_types: tuple = ("stable",)
    prefer: str = "min"                                # min = the fix, max = newest in train
    allow_train_change: bool = False

    def describe(self) -> str:
        parts = []
        for r in self.rules.values():
            what = f"target {fmt(r.target)}" if r.target else "fixed " + ", ".join(map(fmt, r.fixed))
            parts.append(f"{PRODUCTS[r.product].label} [{','.join(r.models)}] {what}")
        return " | ".join(parts)

    def to_json(self) -> dict:
        return {"advisory": self.advisory, "release_types": list(self.release_types),
                "prefer": self.prefer, "allow_train_change": self.allow_train_change,
                "products": {k: {"models": list(r.models), "fixed": [fmt(f) for f in r.fixed],
                                 **({"target": fmt(r.target)} if r.target else {})}
                             for k, r in self.rules.items()}}

    @classmethod
    def from_json(cls, raw: dict) -> "Policy":
        pol = cls(advisory=raw.get("advisory", ""),
                  release_types=tuple(raw.get("release_types", ["stable"])),
                  prefer=raw.get("prefer", "min"),
                  allow_train_change=bool(raw.get("allow_train_change", False)))
        for key, spec in (raw.get("products") or {}).items():
            prod = PRODUCTS.get(key) or BY_LABEL.get(key.lower())
            if not prod:
                sys.exit(f"Unknown product '{key}' in policy (use {', '.join(PRODUCTS)})")
            pol.rules[prod.key] = Rule(
                prod.key, tuple(spec.get("models") or prod.models),
                tuple(sorted(filter(None, map(parse_version, spec.get("fixed", []))))),
                parse_version(spec.get("target")))
        return pol


def evaluate(cur: Version | None, available: list, rule: Rule, pol: Policy):
    """-> (state, target_version_obj | None, note); state OK|AFFECTED|NO_TARGET|UNKNOWN."""
    if cur is None:
        return "UNKNOWN", None, "current version unreadable"
    train = PRODUCTS[rule.product].train
    offered = [(version_of(a), a) for a in available if version_of(a)]
    allowed = [(v, a) for v, a in offered if a.get("releaseType") in pol.release_types]

    def pick(match):
        pool = sorted((x for x in allowed if match(x[0])), key=lambda x: x[0])
        return (pool[0] if pol.prefer == "min" else pool[-1])[1] if pool else None

    def why_missing(match, what):
        kinds = sorted({a.get("releaseType", "?") for v, a in offered if match(v)})
        if kinds:
            return f"{what} only offered as {'/'.join(kinds)} (see --release-types)"
        return f"{what} not offered here (model EoS / unsupported?)"

    if rule.target:
        t = rule.target
        if cur >= t:
            return "OK", None, f"≥ target {fmt(t)}"
        hit = pick(lambda v: v == t)
        return ("AFFECTED", hit, f"target {fmt(t)}") if hit else \
            ("NO_TARGET", None, why_missing(lambda v: v == t, f"target {fmt(t)}"))

    same = [f for f in rule.fixed if train(f) == train(cur)]
    if same:
        fix = min(same)
        if cur >= fix:
            return "OK", None, f"≥ fix {fmt(fix)}"
        match = lambda v: train(v) == train(cur) and v >= fix   # noqa: E731
        hit = pick(match)
        return ("AFFECTED", hit, f"fix {fmt(fix)}") if hit else \
            ("NO_TARGET", None, why_missing(match, f"fix {fmt(fix)}"))

    if rule.fixed and train(cur) > max(train(f) for f in rule.fixed):
        return "OK", None, "newer train than any listed fix - verify vs advisory"

    for fix in (f for f in rule.fixed if f > cur):
        hit = pick(lambda v, fix=fix: train(v) == train(fix) and v >= fix)
        if hit:
            to = fmt(version_of(hit))
            if pol.allow_train_change:
                return "AFFECTED", hit, f"TRAIN CHANGE → {to}"
            return "NO_TARGET", None, f"needs train change → {to} (--allow-train-change)"
    return "NO_TARGET", None, "no fixed release offered"


# ═══════════════════════════════════════════════════════════════════════════
# Plan model
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class Item:                      # one product in one network
    product: str
    models: str
    devices: int
    offline: int
    current: str
    state: str                   # OK | AFFECTED | SCHEDULED | NO_TARGET | UNKNOWN
    target: str = ""
    target_id: str = ""
    scheduled: str = ""          # existing nextUpgrade "x.y.z @ time"
    note: str = ""
    result: str = ""             # filled by apply


@dataclass
class Net:
    id: str
    name: str
    time_zone: str = ""
    template_bound: bool = False
    items: list = field(default_factory=list)
    planned_utc: str = ""
    result: str = ""

    def actionable(self) -> list[Item]:
        return [i for i in self.items if i.state == "AFFECTED"]


@dataclass
class Org:
    id: str
    name: str
    approved: bool = False
    error: str = ""
    networks: list = field(default_factory=list)

    def items(self, *states) -> list[Item]:
        return [i for n in self.networks for i in n.items if not states or i.state in states]

    def needs_upgrade(self) -> bool:
        return bool(self.items("AFFECTED"))


def org_from_dict(d: dict) -> Org:
    nets = [Net(**{**n, "items": [Item(**i) for i in n.get("items", [])]})
            for n in d.get("networks", [])]
    return Org(**{**d, "networks": nets})


def load_plan(path: str) -> tuple[dict, Policy, list[Org]]:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if doc.get("format") != PLAN_FORMAT:
        sys.exit(f"{path}: not a format-{PLAN_FORMAT} plan file")
    return doc, Policy.from_json(doc["policy"]), [org_from_dict(o) for o in doc["orgs"]]


def save_plan(path: str, doc: dict, orgs: list[Org]) -> None:
    doc["orgs"] = [asdict(o) for o in orgs]
    doc["updated"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


# ═══════════════════════════════════════════════════════════════════════════
# Discovery
# ═══════════════════════════════════════════════════════════════════════════
def select_orgs(api: Meraki, args) -> list[dict]:
    keep = []
    for o in api.get_all("/organizations", {"perPage": 9000}):
        if args.org_ids and o["id"] not in args.org_ids:
            continue
        if args.org_include and not re.search(args.org_include, o["name"], re.I):
            continue
        if args.org_exclude and re.search(args.org_exclude, o["name"], re.I):
            continue
        if not (o.get("api") or {}).get("enabled", True):
            info(dim(f"  skip {o['name']}: API disabled in org"))
            continue
        keep.append(o)
    return keep


def scan_org(api: Meraki, o: dict, pol: Policy, args) -> Org:
    org = Org(o["id"], o["name"])
    types = sorted({PRODUCTS[p].device_type for p in pol.rules})
    devices = api.get_all(f"/organizations/{org.id}/devices",
                          {"productTypes[]": types, "perPage": 1000})

    buckets: dict[tuple, list] = {}            # (networkId, product) -> devices
    for d in devices:
        nid = d.get("networkId")
        if not nid or (args.network_ids and nid not in args.network_ids):
            continue
        for key, rule in pol.rules.items():
            if d.get("productType") == PRODUCTS[key].device_type and \
                    any(fnmatch.fnmatch(d.get("model", ""), g) for g in rule.models):
                buckets.setdefault((nid, key), []).append(d)
                break
    if not buckets:
        return org

    nets = {n["id"]: n for n in api.get_all(f"/organizations/{org.id}/networks",
                                            {"perPage": 1000})}
    try:
        online = {s["serial"]: s.get("status") for s in api.get_all(
            f"/organizations/{org.id}/devices/statuses",
            {"productTypes[]": types, "perPage": 1000})}
    except ApiError:
        online = {}

    for nid in sorted({n for n, _ in buckets}, key=lambda n: nets.get(n, {}).get("name", n)):
        meta = nets.get(nid, {})
        net = Net(nid, meta.get("name", nid), meta.get("timeZone", ""),
                  bool(meta.get("isBoundToConfigTemplate")))
        org.networks.append(net)
        try:
            products = (api.get(f"/networks/{nid}/firmwareUpgrades") or {}).get("products") or {}
        except ApiError as e:
            net.result = f"ERROR {e}"
            continue
        for key in pol.rules:
            devs = buckets.get((nid, key))
            if devs:
                net.items.append(assess(products.get(key) or {}, devs, online, pol.rules[key], pol))
    return org


def assess(fw: dict, devs: list, online: dict, rule: Rule, pol: Policy) -> Item:
    cur = version_of(fw.get("currentVersion"))
    available = list(fw.get("availableVersions") or [])
    if fw.get("currentVersion"):
        available.append(fw["currentVersion"])
    item = Item(rule.product, ",".join(sorted({d.get("model", "?") for d in devs})),
                len(devs), sum(1 for d in devs if online.get(d["serial"]) == "offline"),
                fmt(cur), "UNKNOWN")
    state, target, item.note = evaluate(cur, available, rule, pol)
    item.state = state
    if target:
        item.target, item.target_id = fmt(version_of(target)), str(target.get("id"))

    nxt = fw.get("nextUpgrade") or {}
    nv = nxt.get("toVersion") or {}
    if nv.get("id"):
        if not nv.get("shortName"):
            nv = next((a for a in available if str(a.get("id")) == str(nv["id"])), nv)
        item.scheduled = f"{fmt(version_of(nv)) or nv.get('id')} @ {nxt.get('time', '')}"
        if state == "AFFECTED" and version_of(nv):
            if evaluate(version_of(nv), available, rule, pol)[0] == "OK":
                item.state, item.note = "SCHEDULED", "fix already scheduled"
            else:
                item.note += "; existing schedule is NOT a fix"
    return item


def scan(api: Meraki, pol: Policy, args) -> list[Org]:
    orgs_raw = select_orgs(api, args)
    info(f"Scanning {len(orgs_raw)} org(s)  ·  {pol.describe()}")
    done = 0

    def job(o):
        nonlocal done
        try:
            org = scan_org(api, o, pol, args)
        except ApiError as e:
            org = Org(o["id"], o["name"], error=str(e))
        with _lock:
            done += 1
            todo, blocked = len(org.items("AFFECTED")), len(org.items("NO_TARGET", "UNKNOWN"))
            mark = red(f"error: {org.error}") if org.error else ", ".join(filter(None, [
                todo and yellow(f"{todo} to patch"), blocked and red(f"{blocked} blocked")])) \
                or dim("clean")
            print(f"  [{done:>3}/{len(orgs_raw)}] {org.name}: {mark}", file=sys.stderr, flush=True)
        return org

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        orgs = list(ex.map(job, orgs_raw))
    return sorted(orgs, key=lambda o: o.name.lower())


# ═══════════════════════════════════════════════════════════════════════════
# Reports
# ═══════════════════════════════════════════════════════════════════════════
def org_summary(orgs: list[Org], products: list[str], numbered: bool = True) -> None:
    labels = [PRODUCTS[p].label for p in products]
    rows = []
    for i, o in enumerate(orgs, 1):
        per = [len({n.id for n in o.networks for it in n.items
                    if it.product == p and it.state == "AFFECTED"}) or "" for p in products]
        rows.append([i if numbered else "", "✔" if o.approved else "", o.name,
                     sum(1 for n in o.networks if n.actionable()), *per,
                     len(o.items("NO_TARGET", "UNKNOWN")) or "",
                     len(o.items("SCHEDULED")) or "",
                     sum(i.offline for i in o.items("AFFECTED")) or ""])
    table(["#", "OK?", "ORGANIZATION", "NETS", *labels, "BLOCKED", "SCHED", "OFFLINE"], rows,
          max_width={"ORGANIZATION": 40})


def detail(orgs: list[Org], states: tuple | None = None) -> None:
    rows = []
    for o in orgs:
        for n in o.networks:
            for it in n.items:
                if states and it.state not in states:
                    continue
                rows.append([o.name, n.name, PRODUCTS[it.product].label, it.models,
                             f"{it.devices}" + (f" ({it.offline} off)" if it.offline else ""),
                             it.current, it.state, it.target, it.note])
    table(["ORGANIZATION", "NETWORK", "PROD", "MODELS", "DEVICES", "CURRENT", "STATE",
           "TARGET", "NOTE"], rows, state_col="STATE",
          max_width={"NOTE": 60, "MODELS": 20, "ORGANIZATION": 28, "NETWORK": 28})


def totals(orgs: list[Org]) -> str:
    c: dict = {}
    for i in (i for o in orgs for i in o.items()):
        c[i.state] = c.get(i.state, 0) + 1
    errs = sum(1 for o in orgs if o.error)
    s = "  ".join(STATE_COLOR.get(k, str)(f"{k}={v}") for k, v in sorted(c.items()))
    return (s or "nothing in scope") + (red(f"  ORG_ERRORS={errs}") if errs else "")


# ═══════════════════════════════════════════════════════════════════════════
# Org selection
# ═══════════════════════════════════════════════════════════════════════════
def parse_selection(spec: str, orgs: list[Org]) -> set[str] | None:
    """'all' | 'none' | '1,3-5' (row numbers) | org IDs | /regex/ on name."""
    spec = spec.strip()
    if spec.lower() == "all":
        return {o.id for o in orgs}
    if spec.lower() in ("none", ""):
        return set()
    if spec.startswith("/") and spec.endswith("/") and len(spec) > 2:
        return {o.id for o in orgs if re.search(spec[1:-1], o.name, re.I)}
    chosen, ids = set(), {o.id for o in orgs}
    for part in (p.strip() for p in spec.split(",") if p.strip()):
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", part)
        if m and 1 <= int(m[1]) <= len(orgs) and int(m[2] or m[1]) <= len(orgs):
            chosen |= {orgs[n - 1].id for n in range(int(m[1]), int(m[2] or m[1]) + 1)}
        elif part in ids:                       # org IDs are far larger than row numbers
            chosen.add(part)
        else:
            return None
    return chosen


def choose_orgs(orgs: list[Org], spec: str | None, products: list[str]) -> None:
    """Sets Org.approved. Interactive when no spec and stdin is a TTY."""
    if spec is None and not sys.stdin.isatty():
        info(dim("Not a TTY and no --approve given: no org approved yet "
                 "(use `approve` later or edit 'approved' in the plan)."))
        return
    while True:
        if spec is None:
            print()
            org_summary(orgs, products)
            print(dim("\n  Select orgs to approve:  all | none | 1,3-5 | /regex/ | org IDs"))
            spec = input("  > ")
        sel = parse_selection(spec, orgs)
        if sel is not None:
            for o in orgs:
                o.approved = o.id in sel
            return
        print(red(f"  Could not parse '{spec}'"))
        if not sys.stdin.isatty():
            sys.exit(1)
        spec = None


# ═══════════════════════════════════════════════════════════════════════════
# Scheduling
# ═══════════════════════════════════════════════════════════════════════════
def tz_or_none(name: str):
    try:
        return ZoneInfo(name) if name else None
    except Exception:
        return None


def plan_times(nets: list[Net], sched: dict) -> None:
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    at = None
    if sched.get("mode") == "at":
        try:
            at = datetime.strptime(sched["at"].replace("T", " "), "%Y-%m-%d %H:%M")
        except (KeyError, ValueError):
            sys.exit(f"Bad time {sched.get('at')!r}; use 'YYYY-MM-DD HH:MM'")
    fixed_tz = None
    if sched.get("tz", "network") != "network":
        fixed_tz = tz_or_none(sched["tz"]) or sys.exit(f"Unknown time zone {sched['tz']!r}")
    size, gap = sched.get("batch_size") or 0, sched.get("batch_interval") or 15

    for i, n in enumerate(nets):
        wave = timedelta(minutes=(i // size) * gap) if size else timedelta(0)
        if at is None:
            t = now + timedelta(minutes=sched.get("now_delay", 5))
        else:
            t = at.replace(tzinfo=fixed_tz or tz_or_none(n.time_zone) or timezone.utc)
        n.planned_utc = (t.astimezone(timezone.utc) + wave).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_time(n: Net) -> str:
    t = datetime.strptime(n.planned_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return t.astimezone(tz_or_none(n.time_zone) or timezone.utc).strftime("%a %d.%m %H:%M %Z")


def recheck(api: Meraki, net: Net, overwrite: bool) -> list[Item]:
    """Re-read live firmware state; returns items still needing a schedule.
    Sets item.result to READY or the reason it is skipped."""
    try:
        products = (api.get(f"/networks/{net.id}/firmwareUpgrades") or {}).get("products") or {}
    except ApiError as e:
        for it in net.actionable():
            it.result = f"FAILED: {e}"
        return []
    ready = []
    for it in net.actionable():
        fw = products.get(it.product) or {}
        cur = version_of(fw.get("currentVersion"))
        ids = {str(a.get("id")) for a in fw.get("availableVersions") or []}
        nxt = str(((fw.get("nextUpgrade") or {}).get("toVersion") or {}).get("id") or "")
        if cur and cur >= parse_version(it.target):
            it.result = f"DONE: already on {fmt(cur)}"
        elif nxt == it.target_id:
            it.result = "SCHEDULED: target already scheduled"
        elif it.target_id not in ids:
            it.result = "STALE: target no longer offered - re-run plan"
        elif nxt and not overwrite:
            it.result = "SKIPPED: other upgrade scheduled (--overwrite-existing)"
        else:
            it.result = "READY"
            ready.append(it)
    return ready


def schedule(api: Meraki, net: Net, items: list[Item], audit) -> None:
    body = {"products": {it.product: {"nextUpgrade": {
        "time": net.planned_utc, "toVersion": {"id": it.target_id}}} for it in items}}
    entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "network": net.name, "networkId": net.id, "request": body}
    try:
        api.put(f"/networks/{net.id}/firmwareUpgrades", body)
        live = (api.get(f"/networks/{net.id}/firmwareUpgrades") or {}).get("products") or {}
        for it in items:
            got = str((((live.get(it.product) or {}).get("nextUpgrade") or {})
                       .get("toVersion") or {}).get("id") or "")
            it.result = (f"SCHEDULED: {it.target} @ {net.planned_utc}" if got == it.target_id
                         else f"FAILED: PUT accepted but nextUpgrade shows '{got}'")
        net.result = "ok"
    except ApiError as e:
        hint = " (template-bound: schedule on the template)" if net.template_bound else ""
        for it in items:
            it.result = f"FAILED: {e}{hint}"
        net.result = "failed"
        entry["error"] = str(e)
    entry["results"] = {it.product: it.result for it in items}
    with _lock:
        audit.write(json.dumps(entry, ensure_ascii=False) + "\n")
        audit.flush()
    state = green("✔") if net.result == "ok" else red("✘")
    info(f"  {state} {net.name}: " + "; ".join(
        f"{PRODUCTS[i.product].label} {i.result}" for i in items))


# ═══════════════════════════════════════════════════════════════════════════
# Commands
# ═══════════════════════════════════════════════════════════════════════════
def products_in(orgs: list[Org]) -> list[str]:
    used = {i.product for o in orgs for i in o.items()}
    return [p for p in PRODUCTS if p in used]


def cmd_scan(api, pol, args) -> int:
    orgs = scan(api, pol, args)
    hit = [o for o in orgs if o.needs_upgrade() or o.items("NO_TARGET", "UNKNOWN") or o.error]
    print(bold(f"\nOrganizations needing action ({len(hit)} of {len(orgs)}):"))
    org_summary(hit, products_in(orgs), numbered=False)
    print(bold("\nDetails:"))
    detail(hit if not args.all else orgs, None if args.all else
           ("AFFECTED", "NO_TARGET", "UNKNOWN", "SCHEDULED"))
    for o in (o for o in orgs if o.error):
        print(red(f"  {o.name}: {o.error}"))
    print(f"\n  {totals(orgs)}   {dim(f'({api.calls} API calls)')}")
    if any(o.error for o in orgs):
        return 1
    return 2 if any(o.needs_upgrade() or o.items("NO_TARGET") for o in orgs) else 0


def cmd_plan(api, pol, args) -> int:
    orgs = [o for o in scan(api, pol, args)
            if o.needs_upgrade() or o.items("NO_TARGET", "UNKNOWN", "SCHEDULED") or o.error]
    products = products_in(orgs)
    if not orgs:
        print(green("\nNothing to patch in scope."))
        return 0
    print(bold("\nAffected networks:"))
    detail(orgs, ("AFFECTED", "NO_TARGET", "UNKNOWN", "SCHEDULED"))
    actionable = [o for o in orgs if o.needs_upgrade()]
    choose_orgs(actionable, args.approve, products)

    out = args.output or f"patch-{datetime.now():%Y%m%d-%H%M}.json"
    doc = {"format": PLAN_FORMAT,
           "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "policy": pol.to_json(), "orgs": []}
    save_plan(out, doc, orgs)
    print(bold("\nPlan:"))
    org_summary(actionable, products)
    n_ok = sum(o.approved for o in actionable)
    print(f"\n  {totals(orgs)}")
    print(f"  {bold(str(n_ok))} of {len(actionable)} org(s) approved → {cyan(out)}")
    print(dim(f"  Next: {sys.argv[0]} apply {out} --at 'YYYY-MM-DD HH:MM' | --now"))
    return 0


def cmd_approve(args) -> int:
    doc, pol, orgs = load_plan(args.plan)
    actionable = [o for o in orgs if o.needs_upgrade()]
    choose_orgs(actionable, args.approve, products_in(orgs))
    save_plan(args.plan, doc, orgs)
    print(bold("\nPlan:"))
    org_summary(actionable, products_in(orgs))
    print(f"\n  {sum(o.approved for o in actionable)} of {len(actionable)} org(s) approved")
    return 0


def cmd_apply(api, args) -> int:
    doc, pol, orgs = load_plan(args.plan)
    approved = [o for o in orgs if o.approved and o.needs_upgrade()]
    left_out = [o for o in orgs if not o.approved and o.needs_upgrade()]
    if not approved:
        print(yellow("No approved orgs in plan. Run `approve` first."))
        return 1

    sched = {"mode": "now" if args.now else "at", "at": args.at, "tz": args.tz,
             "now_delay": args.now_delay, "batch_size": args.batch_size,
             "batch_interval": args.batch_interval}
    nets = [n for o in approved for n in o.networks if n.actionable()]
    info(f"Re-checking {len(nets)} network(s) against live state…")
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        ready = dict(zip((n.id for n in nets),
                         ex.map(lambda n: recheck(api, n, args.overwrite_existing), nets)))

    # Times (and waves) only for networks that still need something
    plan_times([n for n in nets if ready[n.id]], sched)
    now = datetime.now(timezone.utc)
    earliest = (now + timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for n in nets:
        if ready[n.id] and n.planned_utc < earliest:
            for it in ready[n.id]:
                it.result = "SKIPPED: planned time is in the past"
            ready[n.id] = []
    count = sum(1 for n in nets if ready[n.id])
    if args.max_networks and count > args.max_networks:
        print(red(f"ABORT: {count} networks > --max-networks {args.max_networks}"))
        return 1

    rows = []
    for o in approved:
        for n in o.networks:
            for it in n.actionable():
                status = it.result.split(":")[0]
                rows.append([o.name, n.name, PRODUCTS[it.product].label, it.models,
                             f"{it.current} → {it.target}",
                             local_time(n) if status == "READY" else "", status,
                             it.result.partition(": ")[2]])
    print(bold(f"\nApproved orgs ({len(approved)}):"))
    table(["ORGANIZATION", "NETWORK", "PROD", "MODELS", "UPGRADE", "WHEN (local)", "STATE",
           "NOTE"], rows, state_col="STATE", max_width={"NOTE": 50, "MODELS": 20})
    if left_out:
        print(dim(f"\n  Not approved (untouched): {', '.join(o.name for o in left_out)}"))

    todo = [n for n in nets if ready[n.id]]
    n_items = sum(len(ready[n.id]) for n in todo)
    print(f"\n  {bold(str(n_items))} upgrade(s) in {bold(str(len(todo)))} network(s), "
          f"{len(approved)} org(s)")
    if not todo:
        return 0
    if not args.execute:
        print(yellow("\n  DRY-RUN - nothing changed. Add --execute to schedule."))
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            sys.exit("Not a TTY: add --yes to confirm.")
        if input(f"\n  Type {bold('UPGRADE')} to schedule {len(todo)} network(s): ").strip() != "UPGRADE":
            print("  Aborted.")
            return 1

    audit_path = os.path.splitext(args.plan)[0] + "-audit.jsonl"
    with open(audit_path, "a", encoding="utf-8") as audit, \
            ThreadPoolExecutor(max_workers=args.workers) as ex:
        list(ex.map(lambda n: schedule(api, n, ready[n.id], audit), todo))
    doc.setdefault("applied", []).append({**sched, "ts": now.isoformat(timespec="seconds"),
                                          "orgs": [o.id for o in approved]})
    save_plan(args.plan, doc, orgs)
    failed = [i for n in todo for i in ready[n.id] if i.result.startswith("FAILED")]
    print(f"\n  {green(f'{n_items - len(failed)} scheduled')}"
          + (f", {red(f'{len(failed)} failed')}" if failed else "")
          + dim(f"   plan updated: {args.plan}  audit: {audit_path}"))
    return 1 if failed else 0


def cmd_status(api, args) -> int:
    doc, pol, orgs = load_plan(args.plan)
    approved = [o for o in orgs if o.approved and o.needs_upgrade()]
    now = datetime.now(timezone.utc)

    def check(o: Org):
        out = []
        for n in o.networks:
            if not n.actionable():
                continue
            try:
                prods = (api.get(f"/networks/{n.id}/firmwareUpgrades") or {}).get("products") or {}
            except ApiError as e:
                out.append([o.name, n.name, "", "", "", "ERROR", str(e)])
                continue
            for it in n.actionable():
                fw = prods.get(it.product) or {}
                cur = version_of(fw.get("currentVersion"))
                nxt = fw.get("nextUpgrade") or {}
                nid = str((nxt.get("toVersion") or {}).get("id") or "")
                when = nxt.get("time", "")
                if cur and cur >= parse_version(it.target):
                    st, note = "DONE", ""
                elif nid == it.target_id:
                    late = when and when < now.strftime("%Y-%m-%dT%H:%M:%SZ")
                    st, note = ("OVERDUE", "time passed, not yet on target") if late else ("SCHEDULED", "")
                else:
                    st, note = "PENDING", "not scheduled" + (f" (other: {nid})" if nid else "")
                out.append([o.name, n.name, PRODUCTS[it.product].label, fmt(cur), it.target,
                            when, st, note])
        return out

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        rows = [r for chunk in ex.map(check, approved) for r in chunk]
    table(["ORGANIZATION", "NETWORK", "PROD", "NOW", "TARGET", "SCHEDULED (UTC)", "STATE",
           "NOTE"], rows, state_col="STATE")
    c: dict = {}
    for r in rows:
        c[r[6]] = c.get(r[6], 0) + 1
    print("\n  " + "  ".join(STATE_COLOR.get(k, str)(f"{k}={v}") for k, v in sorted(c.items())))
    return 0 if set(c) <= {"DONE"} else 2


# ═══════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════
def policy_from_args(args) -> Policy:
    raw = {}
    if args.policy:
        with open(args.policy, encoding="utf-8") as f:
            raw = json.load(f)
    raw.setdefault("products", {})
    for p in PRODUCTS.values():
        versions = getattr(args, p.label.lower(), None)
        if versions:
            raw["products"][p.key] = {**raw["products"].get(p.key, {}),
                                      "fixed": versions.split(",")}
    if args.release_types:
        raw["release_types"] = args.release_types.split(",")
    if args.prefer:
        raw["prefer"] = args.prefer
    if args.allow_train_change:
        raw["allow_train_change"] = True
    pol = Policy.from_json(raw)
    if not pol.rules or any(not r.fixed and not r.target for r in pol.rules.values()):
        sys.exit("Policy needs fixed versions per product (--policy file or --mx/--ms/--mr …).")
    return pol


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    run = argparse.ArgumentParser(add_help=False)
    r = run.add_argument_group("runtime")
    r.add_argument("--base-url", default=os.environ.get("MERAKI_BASE_URL", DEFAULT_BASE_URL))
    r.add_argument("--workers", type=int, default=6, help="parallel orgs/networks (default 6)")
    r.add_argument("-v", "--verbose", action="store_true")

    pol = argparse.ArgumentParser(add_help=False)
    g = pol.add_argument_group("policy (file and/or flags; flags win)")
    g.add_argument("--policy", help="advisory policy JSON")
    for p in PRODUCTS.values():
        g.add_argument(f"--{p.label.lower()}", metavar="VER,…",
                       help=f"{p.label} fixed versions, one per train")
    g.add_argument("--release-types", help="allowed release types (default: stable)")
    g.add_argument("--prefer", choices=["min", "max"], help="min = the fix (default), max = newest")
    g.add_argument("--allow-train-change", action="store_true")
    s = pol.add_argument_group("scope")
    s.add_argument("--org-ids", type=lambda x: set(x.split(",")))
    s.add_argument("--org-include", metavar="REGEX")
    s.add_argument("--org-exclude", metavar="REGEX")
    s.add_argument("--network-ids", type=lambda x: set(x.split(",")))

    p_scan = sub.add_parser("scan", parents=[pol, run], help="read-only report")
    p_scan.add_argument("--all", action="store_true", help="include OK networks")

    p_plan = sub.add_parser("plan", parents=[pol, run], help="scan + write plan, choose orgs")
    p_plan.add_argument("-o", "--output", help="plan file (default patch-<time>.json)")
    p_plan.add_argument("--approve", metavar="SEL",
                        help="all | none | 1,3-5 | /regex/ | org IDs (default: ask)")

    p_appr = sub.add_parser("approve", help="change approved orgs in a plan")
    p_appr.add_argument("plan")
    p_appr.add_argument("--approve", metavar="SEL", help="all | none | 1,3-5 | /regex/ | org IDs")

    p_apply = sub.add_parser("apply", parents=[run], help="schedule upgrades for approved orgs")
    p_apply.add_argument("plan")
    when = p_apply.add_mutually_exclusive_group(required=True)
    when.add_argument("--now", action="store_true", help="now + --now-delay minutes")
    when.add_argument("--at", metavar="'YYYY-MM-DD HH:MM'")
    p_apply.add_argument("--tz", default="network",
                         help="'network' = each network's own zone (default), or IANA name")
    p_apply.add_argument("--now-delay", type=int, default=5)
    p_apply.add_argument("--batch-size", type=int, default=0, help="networks per wave")
    p_apply.add_argument("--batch-interval", type=int, default=15, help="minutes between waves")
    p_apply.add_argument("--overwrite-existing", action="store_true")
    p_apply.add_argument("--max-networks", type=int, default=0, help="abort above this count")
    p_apply.add_argument("--execute", action="store_true", help="really schedule")
    p_apply.add_argument("--yes", action="store_true", help="skip confirmation")

    sub.add_parser("status", parents=[run], help="progress of an applied plan").add_argument("plan")

    args = ap.parse_args()
    if args.cmd == "approve":
        return cmd_approve(args)

    key = os.environ.get(API_KEY_ENV) or sys.exit(f"Set {API_KEY_ENV}.")
    api = Meraki(key, args.base_url, args.verbose)
    if args.cmd == "apply":
        return cmd_apply(api, args)
    if args.cmd == "status":
        return cmd_status(api, args)
    policy = policy_from_args(args)
    if policy.advisory:
        info(bold(f"Advisory {policy.advisory}"))
    return cmd_scan(api, policy, args) if args.cmd == "scan" else cmd_plan(api, policy, args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
