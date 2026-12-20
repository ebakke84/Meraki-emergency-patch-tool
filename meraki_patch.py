#!/usr/bin/env python3
"""
meraki_patch.py - Emergency firmware patching across a Cisco Meraki MSP account.

Covers MX/Z (appliance), MS (switch), Catalyst switches (switchCatalyst),
MR/CW (wireless), and MG (cellularGateway). Python 3.9+ standard library only.

    scan     read-only: find organizations and networks running vulnerable firmware
    plan     scan, pick the fixed release per network, write a plan file, and
             choose which organizations/networks to approve
    approve  update approved organizations or networks in an existing plan
    apply    re-check live state, then schedule upgrades for approved targets
             (dry-run unless --execute is passed)
    cancel   cancel or postpone pending scheduled upgrades for approved targets
             (dry-run unless --execute is passed)
    status   monitor upgrade progress of an applied plan (supports --watch)

Typical workflow:
    export MERAKI_DASHBOARD_API_KEY=...
    ./meraki_patch.py plan --policy advisory.json -o patch.json
    ./meraki_patch.py apply patch.json --at "2026-12-22 02:00"           # dry-run
    ./meraki_patch.py apply patch.json --at "2026-12-22 02:00" --execute
    ./meraki_patch.py status patch.json --watch 60

Quick policy without a file:
    ./meraki_patch.py scan --mx 18.107.13,18.211.6,19.1.8 --ms 17.1.4 --mr 31.1.6

Exit codes: 0 ok, 1 error/failed, 2 unpatched networks found / status incomplete.
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import fnmatch
import io
import json
import os
import random
import re
import shlex
import ssl
import subprocess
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
API_KEY_CMD_ENV = "MERAKI_API_KEY_CMD"
USER_AGENT = "MerakiPatch/3.0 MSP"
PLAN_FORMAT = 2
TRUSTED_MERAKI_SUFFIXES = (
    ".meraki.com",
    ".meraki.ca",
    ".meraki.cn",
    ".meraki.in",
    ".gov-meraki.com",
)


# ═══════════════════════════════════════════════════════════════════════════
# Terminal output
# ═══════════════════════════════════════════════════════════════════════════
_lock = threading.Lock()
_file_lock = threading.Lock()
_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _paint(code: str):
    return lambda s: f"\033[{code}m{s}\033[0m" if _COLOR else s


bold, dim, red, green, yellow, cyan = (_paint(c) for c in ("1", "2", "31", "32", "33", "36"))

STATE_COLOR = {
    "AFFECTED": yellow,
    "NO_TARGET": red,
    "TEMPLATE": red,
    "ERROR": red,
    "UNKNOWN": red,
    "FAILED": red,
    "OK": green,
    "DONE": green,
    "CANCELLED": green,
    "POSTPONED": cyan,
    "SCHEDULED": cyan,
    "READY": yellow,
    "SKIPPED": dim,
    "STALE": red,
    "PENDING": yellow,
    "OVERDUE": red,
}


def info(msg: str = "") -> None:
    with _lock:
        print(msg, file=sys.stderr, flush=True)


def table(
    headers: list[str],
    rows: list[list],
    state_col: str | None = None,
    max_width: dict | None = None,
) -> None:
    """Plain-text table; widths from raw text, colour applied after padding."""
    if not rows:
        print(dim("  (none)"))
        return
    max_width = max_width or {}
    n_cols = len(headers)
    data = [
        [str(r[i]) if i < len(r) else "" for i in range(n_cols)]
        for r in rows
    ]
    widths = [
        min(max(len(headers[i]), *(len(r[i]) for r in data)), max_width.get(headers[i], 44))
        for i in range(n_cols)
    ]
    print("  " + bold("  ".join(headers[i].ljust(widths[i]) for i in range(n_cols))))
    si = headers.index(state_col) if state_col in headers else -1
    for r in data:
        cells = []
        for i, c in enumerate(r):
            c = c if len(c) <= widths[i] else c[: widths[i] - 1] + "…"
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Disable automatic redirects so Meraki.request validates hosts and keeps method/headers."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _trusted_redirect(base_url: str, target_url: str) -> bool:
    """Only allow redirects to the same host or an official Meraki shard domain."""
    b = urllib.parse.urlparse(base_url)
    t = urllib.parse.urlparse(target_url)
    if t.scheme not in ("https", "http"):
        return False
    if b.scheme == "https" and t.scheme != "https":
        return False
    bh = (b.hostname or "").lower()
    th = (t.hostname or "").lower()
    if not th:
        return False
    if th == bh:
        return True
    return any(th.endswith(suf) or th == suf.lstrip(".") for suf in TRUSTED_MERAKI_SUFFIXES)


class _OrgLimiter:
    """Lightweight per-organization token bucket (Meraki allows 10 req/s per org)."""

    def __init__(self, rate: float = 8.0, burst: float = 8.0):
        self.rate = rate
        self.burst = burst
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}  # key -> (tokens, last_ts)

    def acquire(self, key: str) -> None:
        if self.rate <= 0:
            return
        while True:
            with self._lock:
                now = time.monotonic()
                tokens, last = self._buckets.get(key, (self.burst, now))
                tokens = min(self.burst, tokens + (now - last) * self.rate)
                if tokens >= 1.0:
                    self._buckets[key] = (tokens - 1.0, now)
                    return
                wait = (1.0 - tokens) / self.rate
                self._buckets[key] = (tokens, now)
            time.sleep(min(wait, 0.5))


_ORG_PATH_RE = re.compile(r"/organizations/([^/]+)/")


class Meraki:
    """Retries 429 (Retry-After) and 5xx, safely follows shard redirects for
    every HTTP method, enforces per-org rate limits, and walks Link pagination."""

    def __init__(
        self,
        key: str,
        base_url: str,
        verbose: bool = False,
        timeout: int = 30,
        retries: int = 6,
        rate_limit: float = 8.0,
    ):
        self.key, self.base = key, base_url.rstrip("/")
        self.verbose, self.timeout, self.retries = verbose, timeout, retries
        self.calls = 0
        self._calls_lock = threading.Lock()
        self._limiter = _OrgLimiter(rate=rate_limit, burst=max(1.0, rate_limit))

    def _bucket_key(self, path: str, org_id: str | None) -> str:
        if org_id:
            return f"org:{org_id}"
        m = _ORG_PATH_RE.search(path)
        return f"org:{m.group(1)}" if m else "_global"

    def request(
        self,
        method: str,
        path: str,
        params: dict | None = None,
        body: dict | None = None,
        org_id: str | None = None,
    ):
        url = path if path.startswith("http") else self.base + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        bucket = self._bucket_key(path, org_id)
        attempt = 0
        redirects = 0

        while True:
            self._limiter.acquire(bucket)
            req = urllib.request.Request(
                url,
                data=data,
                method=method,
                headers={
                    "Authorization": f"Bearer {self.key}",
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "User-Agent": USER_AGENT,
                },
            )
            with self._calls_lock:
                self.calls += 1
            if self.verbose:
                info(dim(f"    {method} {url}"))
            try:
                with _OPENER.open(req, timeout=self.timeout) as r:
                    return json.loads(r.read().decode() or "null"), r.headers
            except urllib.error.HTTPError as e:
                text = e.read().decode(errors="replace")
                hdr = e.headers or {}
                if e.code in (301, 302, 307, 308) and hdr.get("Location"):
                    redirects += 1
                    if redirects > 5:
                        raise ApiError(e.code, method, path, "too many redirects") from None
                    nxt = urllib.parse.urljoin(url, hdr["Location"])
                    if not _trusted_redirect(self.base, nxt):
                        raise ApiError(
                            e.code,
                            method,
                            path,
                            f"refused redirect to untrusted host: {urllib.parse.urlparse(nxt).hostname}",
                        ) from None
                    url = nxt
                    continue
                attempt += 1
                if e.code == 429 and attempt <= self.retries:
                    try:
                        delay = float(hdr.get("Retry-After") or 1)
                    except ValueError:
                        delay = 1.0
                    time.sleep(delay + 0.2 * attempt + random.uniform(0.05, 0.25))
                    continue
                if e.code >= 500 and attempt <= self.retries:
                    time.sleep(min(2 ** attempt, 30))
                    continue
                raise ApiError(e.code, method, path, text) from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                reason = getattr(e, "reason", e)
                if isinstance(reason, ssl.SSLError):  # retrying never fixes TLS
                    hint = ""
                    if isinstance(reason, ssl.SSLCertVerificationError) and sys.platform == "darwin":
                        hint = (
                            ' - Python is missing root certificates. Run: open "/Applications/Python '
                            f'{sys.version_info.major}.{sys.version_info.minor}/Install Certificates.command"'
                        )
                    raise ApiError(0, method, path, f"TLS error: {reason}{hint}") from None
                attempt += 1
                if attempt <= self.retries:
                    time.sleep(min(2 ** attempt, 30))
                    continue
                raise ApiError(0, method, path, str(e)) from None

    def get(self, path: str, params=None, org_id: str | None = None):
        return self.request("GET", path, params, org_id=org_id)[0]

    def get_all(self, path: str, params=None, org_id: str | None = None) -> list:
        out, url = [], path
        while url:
            page, headers = self.request("GET", url, params, org_id=org_id)
            out.extend(page if isinstance(page, list) else [page])
            nxt = re.search(r'<([^>]+)>;\s*rel="?next"?', headers.get("Link") or "")
            url, params = (nxt.group(1), None) if nxt else (None, None)
        return out

    def put(self, path: str, body: dict, org_id: str | None = None):
        return self.request("PUT", path, body=body, org_id=org_id)[0]

    def post(self, path: str, body: dict, org_id: str | None = None):
        return self.request("POST", path, body=body, org_id=org_id)[0]


def resolve_api_key(key_cmd: str | None = None, keychain: str | None = None) -> tuple[str | None, str]:
    """Resolve API key from --keychain, --key-cmd, MERAKI_API_KEY_CMD, or MERAKI_DASHBOARD_API_KEY."""
    if keychain:
        try:
            val = subprocess.run(
                ["security", "find-generic-password", "-s", keychain, "-w"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            return val or None, f"Keychain ({keychain})"
        except (OSError, subprocess.CalledProcessError):
            sys.exit(
                f"Could not find '{keychain}' in macOS Keychain. Add it with:\n"
                f"  security add-generic-password -s {keychain} -a meraki -w"
            )
    cmd = key_cmd or os.environ.get(API_KEY_CMD_ENV)
    if cmd:
        try:
            val = subprocess.run(
                shlex.split(cmd),
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            return val or None, "command (--key-cmd)"
        except (OSError, subprocess.CalledProcessError) as e:
            sys.exit(f"Failed to read API key via command: {e}")
    env_val = os.environ.get(API_KEY_ENV)
    if env_val:
        return env_val.strip(), f"env {API_KEY_ENV}"
    return None, ""


# ═══════════════════════════════════════════════════════════════════════════
# Products, versions and policy
# ═══════════════════════════════════════════════════════════════════════════
Version = tuple  # e.g. (18, 211, 6)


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


PRODUCTS = {
    p.key: p
    for p in (
        Product("appliance", "MX", "appliance", ("MX*", "Z*"), mx_train),
        Product("switch", "MS", "switch", ("MS*",), major_minor_train),
        Product("switchCatalyst", "CAT", "switch", ("C9*",), major_minor_train),
        Product("wireless", "MR", "wireless", ("MR*", "CW*"), major_minor_train),
        Product("cellularGateway", "MG", "cellularGateway", ("MG*",), major_minor_train),
    )
}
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
    rules: dict = field(default_factory=dict)  # product key -> Rule
    release_types: tuple = ("stable",)
    prefer: str = "min"  # min = lowest fix, max = newest in train
    allow_train_change: bool = False

    def describe(self) -> str:
        parts = []
        for r in self.rules.values():
            what = f"target {fmt(r.target)}" if r.target else "fixed " + ", ".join(map(fmt, r.fixed))
            parts.append(f"{PRODUCTS[r.product].label} [{','.join(r.models)}] {what}")
        return " | ".join(parts)

    def to_json(self) -> dict:
        return {
            "advisory": self.advisory,
            "release_types": list(self.release_types),
            "prefer": self.prefer,
            "allow_train_change": self.allow_train_change,
            "products": {
                k: {
                    "models": list(r.models),
                    "fixed": [fmt(f) for f in r.fixed],
                    **({"target": fmt(r.target)} if r.target else {}),
                }
                for k, r in self.rules.items()
            },
        }

    @classmethod
    def from_json(cls, raw: dict) -> "Policy":
        pol = cls(
            advisory=raw.get("advisory", ""),
            release_types=tuple(raw.get("release_types", ["stable"])),
            prefer=raw.get("prefer", "min"),
            allow_train_change=bool(raw.get("allow_train_change", False)),
        )
        for key, spec in (raw.get("products") or {}).items():
            prod = PRODUCTS.get(key) or BY_LABEL.get(key.lower())
            if not prod:
                sys.exit(f"Unknown product '{key}' in policy (use {', '.join(PRODUCTS)})")
            pol.rules[prod.key] = Rule(
                prod.key,
                tuple(spec.get("models") or prod.models),
                tuple(sorted(filter(None, map(parse_version, spec.get("fixed", []))))),
                parse_version(spec.get("target")),
            )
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
        return (
            ("AFFECTED", hit, f"target {fmt(t)}")
            if hit
            else ("NO_TARGET", None, why_missing(lambda v: v == t, f"target {fmt(t)}"))
        )

    same = [f for f in rule.fixed if train(f) == train(cur)]
    if same:
        fix = min(same)
        if cur >= fix:
            return "OK", None, f"≥ fix {fmt(fix)}"
        match = lambda v: train(v) == train(cur) and v >= fix  # noqa: E731
        hit = pick(match)
        return (
            ("AFFECTED", hit, f"fix {fmt(fix)}")
            if hit
            else ("NO_TARGET", None, why_missing(match, f"fix {fmt(fix)}"))
        )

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


def is_patched(cur: Version | None, available: list, item: "Item", pol: Policy | None = None) -> bool:
    """Accurate compliance check that avoids false DONE after a cross-train move."""
    if cur is None:
        return False
    if pol and item.product in pol.rules:
        return evaluate(cur, available, pol.rules[item.product], pol)[0] == "OK"
    target = parse_version(item.target)
    if not target:
        return False
    prod = PRODUCTS.get(item.product)
    if prod and prod.train(cur) != prod.train(target):
        return False
    return cur >= target


# ═══════════════════════════════════════════════════════════════════════════
# Plan model
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class Item:  # one product in one network
    product: str
    models: str
    devices: int
    offline: int
    current: str
    state: str  # OK | AFFECTED | SCHEDULED | NO_TARGET | TEMPLATE | UNKNOWN
    target: str = ""
    target_id: str = ""
    scheduled: str = ""  # existing nextUpgrade "x.y.z @ time"
    note: str = ""
    result: str = ""  # filled by apply/cancel


@dataclass
class Net:
    id: str
    name: str
    time_zone: str = ""
    template_bound: bool = False
    template_id: str = ""
    template_name: str = ""
    staged_upgrades: bool = False
    tags: list = field(default_factory=list)
    approved: bool = True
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

    def approved_networks(self) -> list[Net]:
        if not self.approved:
            return []
        return [n for n in self.networks if n.approved and n.actionable()]


_ITEM_FIELDS = {f.name for f in dataclasses.fields(Item)}
_NET_FIELDS = {f.name for f in dataclasses.fields(Net)}
_ORG_FIELDS = {f.name for f in dataclasses.fields(Org)}


def org_from_dict(d: dict) -> Org:
    nets = []
    for n in d.get("networks", []):
        itms = [Item(**{k: v for k, v in i.items() if k in _ITEM_FIELDS}) for i in n.get("items", [])]
        nf = {k: v for k, v in n.items() if k in _NET_FIELDS and k != "items"}
        nets.append(Net(**nf, items=itms))
    of = {k: v for k, v in d.items() if k in _ORG_FIELDS and k != "networks"}
    return Org(**of, networks=nets)


def load_plan(path: str) -> tuple[dict, Policy, list[Org]]:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if doc.get("format") != PLAN_FORMAT:
        sys.exit(f"{path}: not a format-{PLAN_FORMAT} plan file")
    return doc, Policy.from_json(doc["policy"]), [org_from_dict(o) for o in doc["orgs"]]


def save_plan(path: str, doc: dict, orgs: list[Org]) -> None:
    doc["orgs"] = [asdict(o) for o in orgs]
    doc["updated"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    with _file_lock:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)


# ═══════════════════════════════════════════════════════════════════════════
# Discovery
# ═══════════════════════════════════════════════════════════════════════════
def _parse_tag_patterns(spec) -> list[str]:
    if not spec:
        return []
    if isinstance(spec, (list, tuple, set)):
        return [str(x).strip().lower() for x in spec if str(x).strip()]
    return [x.strip().lower() for x in str(spec).split(",") if x.strip()]


def _network_matches_tags(tags: list[str], inc: list[str], exc: list[str]) -> bool:
    low = [str(t).strip().lower() for t in (tags or []) if str(t).strip()]
    if inc and not any(any(fnmatch.fnmatch(t, p) for p in inc) for t in low):
        return False
    if exc and any(any(fnmatch.fnmatch(t, p) for p in exc) for t in low):
        return False
    return True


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


def scan_org(api: Meraki, o: dict, pol: Policy, args, cancel_event: threading.Event | None = None) -> Org:
    org = Org(o["id"], o["name"])
    if cancel_event and cancel_event.is_set():
        return org
    types = sorted({PRODUCTS[p].device_type for p in pol.rules})
    devices = api.get_all(
        f"/organizations/{org.id}/devices",
        {"productTypes[]": types, "perPage": 1000},
        org_id=org.id,
    )

    buckets: dict[tuple, list] = {}  # (networkId, product) -> devices
    for d in devices:
        nid = d.get("networkId")
        if not nid or (args.network_ids and nid not in args.network_ids):
            continue
        for key, rule in pol.rules.items():
            if d.get("productType") == PRODUCTS[key].device_type and any(
                fnmatch.fnmatch(d.get("model", ""), g) for g in rule.models
            ):
                buckets.setdefault((nid, key), []).append(d)
                break
    if not buckets:
        return org

    nets = {
        n["id"]: n
        for n in api.get_all(f"/organizations/{org.id}/networks", {"perPage": 1000}, org_id=org.id)
    }
    tag_inc = _parse_tag_patterns(getattr(args, "tag_include", None))
    tag_exc = _parse_tag_patterns(getattr(args, "tag_exclude", None))
    if tag_inc or tag_exc:
        buckets = {
            (nid, k): devs
            for (nid, k), devs in buckets.items()
            if _network_matches_tags(nets.get(nid, {}).get("tags") or [], tag_inc, tag_exc)
        }
        if not buckets:
            return org

    try:
        online = {
            s["serial"]: s.get("status")
            for s in api.get_all(
                f"/organizations/{org.id}/devices/statuses",
                {"productTypes[]": types, "perPage": 1000},
                org_id=org.id,
            )
        }
    except ApiError:
        online = {}

    # Resolve config template names once per org if any matched network is template-bound.
    matched_nids = sorted({n for n, _ in buckets}, key=lambda n: nets.get(n, {}).get("name", n))
    templates: dict[str, str] = {}
    if any(nets.get(nid, {}).get("isBoundToConfigTemplate") for nid in matched_nids):
        try:
            for tpl in api.get_all(f"/organizations/{org.id}/configTemplates", org_id=org.id):
                if tpl.get("id"):
                    templates[str(tpl["id"])] = tpl.get("name") or str(tpl["id"])
        except ApiError:
            pass

    for nid in matched_nids:
        if cancel_event and cancel_event.is_set():
            break
        meta = nets.get(nid, {})
        tpl_id = str(meta.get("configTemplateId") or "")
        tpl_bound = bool(meta.get("isBoundToConfigTemplate") or tpl_id)
        tpl_name = templates.get(tpl_id, "") if tpl_id else ""
        net = Net(
            id=nid,
            name=meta.get("name", nid),
            time_zone=meta.get("timeZone", ""),
            template_bound=tpl_bound,
            template_id=tpl_id,
            template_name=tpl_name,
            tags=list(meta.get("tags") or []),
            approved=True,
        )
        org.networks.append(net)
        try:
            products = (api.get(f"/networks/{nid}/firmwareUpgrades", org_id=org.id) or {}).get("products") or {}
        except ApiError as e:
            net.result = f"ERROR {e}"
            continue

        # Best-effort detection of staged upgrades for switch networks.
        has_switches = any((nid, k) in buckets for k in ("switch", "switchCatalyst"))
        if has_switches:
            try:
                stages = api.get(f"/networks/{nid}/firmwareUpgrades/staged/stages", org_id=org.id)
                if isinstance(stages, list) and len(stages) > 0:
                    net.staged_upgrades = True
            except ApiError:
                pass

        for key in pol.rules:
            devs = buckets.get((nid, key))
            if devs:
                item = assess(products.get(key) or {}, devs, online, pol.rules[key], pol)
                if net.template_bound and item.state == "AFFECTED":
                    item.state = "TEMPLATE"
                    tlabel = net.template_name or net.template_id or "config template"
                    item.note = f"template-bound ({tlabel}) - upgrade via template"
                if net.staged_upgrades and key in ("switch", "switchCatalyst"):
                    item.note = (item.note + "; " if item.note else "") + "staged upgrades configured"
                net.items.append(item)
    return org


def assess(fw: dict, devs: list, online: dict, rule: Rule, pol: Policy) -> Item:
    cur = version_of(fw.get("currentVersion"))
    available = list(fw.get("availableVersions") or [])
    if fw.get("currentVersion"):
        available.append(fw["currentVersion"])
    item = Item(
        rule.product,
        ",".join(sorted({d.get("model", "?") for d in devs})),
        len(devs),
        sum(1 for d in devs if online.get(d["serial"]) == "offline"),
        fmt(cur),
        "UNKNOWN",
    )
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
            todo = len(org.items("AFFECTED"))
            blocked = len(org.items("NO_TARGET", "TEMPLATE", "UNKNOWN"))
            mark = (
                red(f"error: {org.error}")
                if org.error
                else ", ".join(
                    filter(
                        None,
                        [todo and yellow(f"{todo} to patch"), blocked and red(f"{blocked} blocked")],
                    )
                )
                or dim("clean")
            )
            print(f"  [{done:>3}/{len(orgs_raw)}] {org.name}: {mark}", file=sys.stderr, flush=True)
        return org

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        orgs = list(ex.map(job, orgs_raw))
    return sorted(orgs, key=lambda o: o.name.lower())


# ═══════════════════════════════════════════════════════════════════════════
# Reports, CSV & Markdown export, Webhooks
# ═══════════════════════════════════════════════════════════════════════════
def products_in(orgs: list[Org]) -> list[str]:
    used = {i.product for o in orgs for i in o.items()}
    return [p for p in PRODUCTS if p in used]


def org_summary(orgs: list[Org], products: list[str], numbered: bool = True) -> None:
    labels = [PRODUCTS[p].label for p in products]
    rows = []
    for i, o in enumerate(orgs, 1):
        per = [
            len(
                {
                    n.id
                    for n in o.networks
                    for it in n.items
                    if it.product == p and it.state == "AFFECTED"
                }
            )
            or ""
            for p in products
        ]
        appr_nets = sum(1 for n in o.networks if n.approved and n.actionable())
        total_nets = sum(1 for n in o.networks if n.actionable())
        ok_mark = ""
        if o.approved:
            ok_mark = "✔" if appr_nets == total_nets else f"{appr_nets}/{total_nets}"
        rows.append(
            [
                i if numbered else "",
                ok_mark,
                o.name,
                total_nets,
                *per,
                len(o.items("NO_TARGET", "TEMPLATE", "UNKNOWN")) or "",
                len(o.items("SCHEDULED")) or "",
                sum(i.offline for i in o.items("AFFECTED")) or "",
            ]
        )
    table(
        ["#", "OK?", "ORGANIZATION", "NETS", *labels, "BLOCKED", "SCHED", "OFFLINE"],
        rows,
        max_width={"ORGANIZATION": 40},
    )


def detail(orgs: list[Org], states: tuple | None = None) -> None:
    rows = []
    for o in orgs:
        for n in o.networks:
            for it in n.items:
                if states and it.state not in states:
                    continue
                tags = f" [{','.join(n.tags)}]" if n.tags else ""
                rows.append(
                    [
                        o.name,
                        n.name + tags,
                        PRODUCTS[it.product].label,
                        it.models,
                        f"{it.devices}" + (f" ({it.offline} off)" if it.offline else ""),
                        it.current,
                        it.state,
                        it.target,
                        it.note,
                    ]
                )
    table(
        ["ORGANIZATION", "NETWORK", "PROD", "MODELS", "DEVICES", "CURRENT", "STATE", "TARGET", "NOTE"],
        rows,
        state_col="STATE",
        max_width={"NOTE": 60, "MODELS": 20, "ORGANIZATION": 28, "NETWORK": 32},
    )


def totals(orgs: list[Org]) -> str:
    c: dict = {}
    for i in (i for o in orgs for i in o.items()):
        c[i.state] = c.get(i.state, 0) + 1
    errs = sum(1 for o in orgs if o.error)
    s = "  ".join(STATE_COLOR.get(k, str)(f"{k}={v}") for k, v in sorted(c.items()))
    return (s or "nothing in scope") + (red(f"  ORG_ERRORS={errs}") if errs else "")


def plan_to_csv(orgs: list[Org], advisory: str = "") -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(
        [
            "Advisory",
            "Organization",
            "Org Approved",
            "Network",
            "Network Approved",
            "Tags",
            "Time Zone",
            "Template",
            "Product",
            "Models",
            "Devices",
            "Offline",
            "Current",
            "State",
            "Target",
            "Planned UTC",
            "Scheduled",
            "Result",
            "Note",
        ]
    )
    for o in orgs:
        if o.error and not o.networks:
            w.writerow([advisory, o.name, o.approved, "", "", "", "", "", "", "", "", "", "", "ERROR", "", "", "", "", o.error])
            continue
        for n in o.networks:
            tpl = n.template_name or n.template_id or ("yes" if n.template_bound else "")
            for it in n.items:
                w.writerow(
                    [
                        advisory,
                        o.name,
                        "yes" if o.approved else "no",
                        n.name,
                        "yes" if n.approved else "no",
                        ",".join(n.tags),
                        n.time_zone,
                        tpl,
                        PRODUCTS.get(it.product, Product(it.product, it.product, "", (), None)).label,
                        it.models,
                        it.devices,
                        it.offline,
                        it.current,
                        it.state,
                        it.target,
                        n.planned_utc,
                        it.scheduled,
                        it.result,
                        it.note,
                    ]
                )
    return buf.getvalue()


def rows_to_csv(headers: list[str], rows: list[list]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(headers)
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def plan_to_markdown(orgs: list[Org], pol: Policy | None = None) -> str:
    adv = (pol.advisory if pol else "") or "Firmware Patch Report"
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts: dict[str, int] = {}
    for o in orgs:
        for i in o.items():
            counts[i.state] = counts.get(i.state, 0) + 1
    lines = [
        f"# {adv}",
        f"_Generated {ts}_",
        "",
        "## Summary",
        "",
        "- **Organizations in report:** " + str(len(orgs)),
        "- **Approved organizations:** " + str(sum(1 for o in orgs if o.approved)),
        "- **State totals:** " + (", ".join(f"`{k}`: {v}" for k, v in sorted(counts.items())) or "none"),
        "",
        "## Networks",
        "",
        "| Organization | Network | Product | Models | Devices | Current | State | Target | Note |",
        "|---|---|---|---|---:|---|---|---|---|",
    ]
    for o in orgs:
        for n in o.networks:
            for it in n.items:
                devs = f"{it.devices}" + (f" ({it.offline} off)" if it.offline else "")
                prod = PRODUCTS[it.product].label if it.product in PRODUCTS else it.product
                note = it.result or it.note
                lines.append(
                    f"| {o.name} | {n.name} | {prod} | `{it.models}` | {devs} | `{it.current}` | **{it.state}** | `{it.target}` | {note} |"
                )
    return "\n".join(lines) + "\n"


def send_webhook(url: str, title: str, text: str) -> None:
    """Send a notification to Slack, Microsoft Teams, or a generic JSON webhook."""
    if not url:
        return
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http"):
        info(yellow(f"  Webhook skipped: unsupported scheme '{parsed.scheme}'"))
        return
    # Compatible with Slack ("text"), Teams MessageCard ("title"+"text"), and generic consumers.
    payload = {"title": title, "text": f"**{title}**\n{text}"}
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read()
        info(dim(f"  Webhook notification sent to {parsed.hostname}"))
    except Exception as e:  # noqa: BLE001
        info(yellow(f"  Webhook failed: {e}"))


# ═══════════════════════════════════════════════════════════════════════════
# Organization & network selection
# ═══════════════════════════════════════════════════════════════════════════
def parse_selection(spec: str, orgs: list[Org]) -> set[str] | None:
    """'all' | 'none' | '1,3-5' (row numbers) | org IDs | /regex/ on name."""
    spec = spec.strip()
    if spec.lower() == "all":
        return {o.id for o in orgs}
    if spec.lower() in ("none", ""):
        return set()
    if spec.startswith("/") and spec.endswith("/") and len(spec) > 2:
        try:
            rx = re.compile(spec[1:-1], re.I)
        except re.error:
            return None
        return {o.id for o in orgs if rx.search(o.name)}
    chosen, ids = set(), {o.id for o in orgs}
    for part in (p.strip() for p in spec.split(",") if p.strip()):
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", part)
        if m and 1 <= int(m[1]) <= len(orgs) and int(m[2] or m[1]) <= len(orgs):
            chosen |= {orgs[n - 1].id for n in range(int(m[1]), int(m[2] or m[1]) + 1)}
        elif part in ids:  # org IDs are far larger than row numbers
            chosen.add(part)
        else:
            return None
    return chosen


def apply_network_filter(orgs: list[Org], include: str | None = None, exclude: str | None = None) -> None:
    """Adjust Net.approved for networks in approved orgs using regex or comma-separated IDs."""
    def match(net: Net, spec: str) -> bool:
        spec = spec.strip()
        if spec.startswith("/") and spec.endswith("/") and len(spec) > 2:
            return bool(re.search(spec[1:-1], net.name, re.I))
        tokens = {x.strip() for x in spec.split(",") if x.strip()}
        return net.id in tokens or any(re.search(t, net.name, re.I) for t in tokens)

    for o in orgs:
        if not o.approved:
            continue
        for n in o.networks:
            if include:
                n.approved = match(n, include)
            if exclude and match(n, exclude):
                n.approved = False


def choose_orgs(orgs: list[Org], spec: str | None, products: list[str]) -> None:
    """Sets Org.approved. Interactive when no spec and stdin is a TTY."""
    if spec is None and not sys.stdin.isatty():
        info(
            dim(
                "Not a TTY and no --approve given: no org approved yet "
                "(use `approve` later or edit 'approved' in the plan)."
            )
        )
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
# Scheduling, Waves & Cancellation
# ═══════════════════════════════════════════════════════════════════════════
def tz_or_none(name: str):
    try:
        return ZoneInfo(name) if name else None
    except Exception:
        return None


def order_for_waves(org_nets: list[tuple[str, Net]], strategy: str = "sequential") -> list[Net]:
    """Order networks before assigning waves:
    - sequential: org by org (default)
    - spread:     round-robin across orgs so one customer does not reboot all sites together
    - canary:     1 site per org first (preferring 'canary'/'test' tags), then remaining round-robin
    """
    if strategy not in ("spread", "canary") or not org_nets:
        return [n for _, n in org_nets]

    groups: dict[str, list[Net]] = {}
    order: list[str] = []
    for oid, net in org_nets:
        if oid not in groups:
            groups[oid] = []
            order.append(oid)
        groups[oid].append(net)

    if strategy == "canary":
        for oid in order:
            groups[oid].sort(
                key=lambda n: (
                    0 if any(t.lower() in ("canary", "pilot", "test") for t in n.tags) else 1,
                    n.name.lower(),
                )
            )

    out: list[Net] = []
    while any(groups[oid] for oid in order):
        for oid in order:
            if groups[oid]:
                out.append(groups[oid].pop(0))
    return out


def plan_times(nets: list[Net], sched: dict, org_map: dict[str, str] | None = None) -> None:
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    at = None
    if sched.get("mode") == "at":
        try:
            at = datetime.strptime(sched["at"].replace("T", " "), "%Y-%m-%d %H:%M")
        except (KeyError, ValueError):
            sys.exit(f"Invalid time {sched.get('at')!r}; use 'YYYY-MM-DD HH:MM'")
    fixed_tz = None
    if sched.get("tz", "network") != "network":
        fixed_tz = tz_or_none(sched["tz"]) or sys.exit(f"Unknown time zone {sched['tz']!r}")
    size = sched.get("batch_size") or 0
    gap = sched.get("batch_interval") or 15
    strategy = sched.get("wave_strategy") or "sequential"

    ordered = (
        order_for_waves([(org_map.get(n.id, ""), n) for n in nets], strategy)
        if org_map and strategy in ("spread", "canary")
        else list(nets)
    )

    if strategy == "canary" and org_map and ordered:
        # Place 1 canary per unique org in wave 0, then spread remaining waves.
        n_orgs = len({org_map.get(n.id, "") for n in ordered})
        for i, n in enumerate(ordered):
            if i < n_orgs:
                wave_idx = 0
            else:
                rem = i - n_orgs
                wave_idx = 1 + (rem // size if size else 0)
            wave = timedelta(minutes=wave_idx * gap)
            if at is None:
                t = now + timedelta(minutes=sched.get("now_delay", 5))
            else:
                t = at.replace(tzinfo=fixed_tz or tz_or_none(n.time_zone) or timezone.utc)
            n.planned_utc = (t.astimezone(timezone.utc) + wave).strftime("%Y-%m-%dT%H:%M:%SZ")
        return

    for i, n in enumerate(ordered):
        wave = timedelta(minutes=(i // size) * gap) if size else timedelta(0)
        if at is None:
            t = now + timedelta(minutes=sched.get("now_delay", 5))
        else:
            t = at.replace(tzinfo=fixed_tz or tz_or_none(n.time_zone) or timezone.utc)
        n.planned_utc = (t.astimezone(timezone.utc) + wave).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_time_from_utc(utc_str: str, tz_name: str = "") -> str:
    if not utc_str:
        return ""
    try:
        t = datetime.strptime(utc_str[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return utc_str
    return t.astimezone(tz_or_none(tz_name) or timezone.utc).strftime("%a %d.%m %H:%M %Z")


def local_time(n: Net) -> str:
    return local_time_from_utc(n.planned_utc, n.time_zone)


def recheck(
    api: Meraki,
    net: Net,
    overwrite: bool,
    pol: Policy | None = None,
    org_id: str | None = None,
) -> list[Item]:
    """Re-read live firmware state; returns items still needing a schedule.
    Sets item.result to READY or the reason it is skipped."""
    if net.template_bound:
        tlabel = net.template_name or net.template_id or "config template"
        for it in net.actionable():
            it.result = f"SKIPPED: template-bound ({tlabel}) - upgrade via template"
        return []
    try:
        products = (api.get(f"/networks/{net.id}/firmwareUpgrades", org_id=org_id) or {}).get("products") or {}
    except ApiError as e:
        for it in net.actionable():
            it.result = f"FAILED: {e}"
        return []
    ready = []
    for it in net.actionable():
        fw = products.get(it.product) or {}
        cur = version_of(fw.get("currentVersion"))
        avail = list(fw.get("availableVersions") or [])
        if fw.get("currentVersion"):
            avail.append(fw["currentVersion"])
        ids = {str(a.get("id")) for a in fw.get("availableVersions") or []}
        nxt = str(((fw.get("nextUpgrade") or {}).get("toVersion") or {}).get("id") or "")
        if is_patched(cur, avail, it, pol):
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


def schedule(
    api: Meraki,
    net: Net,
    items: list[Item],
    audit,
    log=None,
    org_id: str | None = None,
) -> None:
    emit = log or info
    body = {
        "products": {
            it.product: {"nextUpgrade": {"time": net.planned_utc, "toVersion": {"id": it.target_id}}}
            for it in items
        }
    }
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "action": "schedule",
        "network": net.name,
        "networkId": net.id,
        "request": body,
    }
    try:
        api.put(f"/networks/{net.id}/firmwareUpgrades", body, org_id=org_id)
        live = (api.get(f"/networks/{net.id}/firmwareUpgrades", org_id=org_id) or {}).get("products") or {}
        for it in items:
            got = str((((live.get(it.product) or {}).get("nextUpgrade") or {}).get("toVersion") or {}).get("id") or "")
            it.result = (
                f"SCHEDULED: {it.target} @ {net.planned_utc}"
                if got == it.target_id
                else f"FAILED: PUT accepted but nextUpgrade shows '{got}'"
            )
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
    mark = green("✔") if net.result == "ok" else red("✘")
    plain = "OK" if net.result == "ok" else "FAIL"
    summary = "; ".join(f"{PRODUCTS[i.product].label} {i.result}" for i in items)
    if log:
        emit(f"{plain} {net.name}: {summary}")
    else:
        emit(f"  {mark} {net.name}: {summary}")


def recheck_cancel(
    api: Meraki,
    net: Net,
    all_scheduled: bool = False,
    org_id: str | None = None,
) -> list[tuple[Item, str, str]]:
    """Inspect live pending upgrades on a network for cancel/postpone.
    Returns list of (item, current_scheduled_version_id, current_scheduled_time)."""
    if net.template_bound:
        for it in net.actionable():
            it.result = "SKIPPED: template-bound (manage on template)"
        return []
    try:
        products = (api.get(f"/networks/{net.id}/firmwareUpgrades", org_id=org_id) or {}).get("products") or {}
    except ApiError as e:
        for it in net.actionable():
            it.result = f"FAILED: {e}"
        return []
    found: list[tuple[Item, str, str]] = []
    for it in net.actionable():
        fw = products.get(it.product) or {}
        nxt = fw.get("nextUpgrade") or {}
        nid = str((nxt.get("toVersion") or {}).get("id") or "")
        when = str(nxt.get("time") or "")
        if not nid:
            it.result = "SKIPPED: no pending upgrade"
        elif not all_scheduled and nid != it.target_id:
            it.result = f"SKIPPED: different version scheduled (id {nid})"
        else:
            it.result = f"READY: scheduled @ {local_time_from_utc(when, net.time_zone) or when}"
            found.append((it, nid, when))
    return found


def cancel_or_postpone(
    api: Meraki,
    net: Net,
    targets: list[tuple[Item, str, str]],
    audit,
    mode: str = "cancel",
    new_utc: str = "",
    log=None,
    org_id: str | None = None,
) -> None:
    """Cancel pending nextUpgrade or postpone it to a new UTC timestamp, then verify live."""
    emit = log or info
    if mode == "postpone":
        body = {
            "products": {
                it.product: {"nextUpgrade": {"time": new_utc, "toVersion": {"id": nid}}}
                for it, nid, _ in targets
            }
        }
    else:
        body = {
            "products": {
                it.product: {"nextUpgrade": {"time": "", "toVersion": {}}}
                for it, _, _ in targets
            }
        }
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "action": mode,
        "network": net.name,
        "networkId": net.id,
        "request": body,
    }
    try:
        api.put(f"/networks/{net.id}/firmwareUpgrades", body, org_id=org_id)
        live = (api.get(f"/networks/{net.id}/firmwareUpgrades", org_id=org_id) or {}).get("products") or {}
        all_ok = True
        for it, nid, _ in targets:
            nxt = (live.get(it.product) or {}).get("nextUpgrade") or {}
            got_id = str((nxt.get("toVersion") or {}).get("id") or "")
            got_time = str(nxt.get("time") or "")
            if mode == "postpone":
                if got_id == nid and got_time[:16] == new_utc[:16]:
                    it.result = f"POSTPONED: {it.target} @ {new_utc}"
                else:
                    all_ok = False
                    it.result = f"FAILED: PUT accepted but nextUpgrade shows '{got_id}' @ '{got_time}'"
            else:
                if not got_id:
                    it.result = "CANCELLED: pending upgrade cleared"
                else:
                    all_ok = False
                    it.result = (
                        f"FAILED: Meraki kept nextUpgrade (id {got_id} @ {got_time}) - "
                        "use postpone or cancel in Dashboard"
                    )
        net.result = "ok" if all_ok else "failed"
    except ApiError as e:
        for it, _, _ in targets:
            it.result = f"FAILED: {e}"
        net.result = "failed"
        entry["error"] = str(e)

    entry["results"] = {it.product: it.result for it, _, _ in targets}
    with _lock:
        audit.write(json.dumps(entry, ensure_ascii=False) + "\n")
        audit.flush()
    mark = green("✔") if net.result == "ok" else red("✘")
    plain = "OK" if net.result == "ok" else "FAIL"
    summary = "; ".join(f"{PRODUCTS[it.product].label} {it.result}" for it, _, _ in targets)
    if log:
        emit(f"{plain} {net.name}: {summary}")
    else:
        emit(f"  {mark} {net.name}: {summary}")


# ═══════════════════════════════════════════════════════════════════════════
# Commands
# ═══════════════════════════════════════════════════════════════════════════
def _maybe_export(args, orgs: list[Org], pol: Policy | None = None, headers=None, rows=None) -> None:
    csv_path = getattr(args, "csv", None)
    if csv_path:
        content = rows_to_csv(headers, rows) if headers and rows is not None else plan_to_csv(orgs, pol.advisory if pol else "")
        with open(csv_path, "w", encoding="utf-8", newline="") as f:
            f.write(content)
        info(dim(f"  CSV exported → {csv_path}"))
    md_path = getattr(args, "markdown", None)
    if md_path:
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(plan_to_markdown(orgs, pol))
        info(dim(f"  Markdown exported → {md_path}"))


def cmd_scan(api: Meraki, pol: Policy, args) -> int:
    orgs = scan(api, pol, args)
    hit = [o for o in orgs if o.needs_upgrade() or o.items("NO_TARGET", "TEMPLATE", "UNKNOWN") or o.error]
    print(bold(f"\nOrganizations needing action ({len(hit)} of {len(orgs)}):"))
    org_summary(hit, products_in(orgs), numbered=False)
    print(bold("\nDetails:"))
    detail(
        hit if not args.all else orgs,
        None if args.all else ("AFFECTED", "NO_TARGET", "TEMPLATE", "UNKNOWN", "SCHEDULED"),
    )
    for o in (o for o in orgs if o.error):
        print(red(f"  {o.name}: {o.error}"))
    print(f"\n  {totals(orgs)}   {dim(f'({api.calls} API calls)')}")
    _maybe_export(args, orgs if args.all else hit, pol)
    if any(o.error for o in orgs):
        return 1
    return 2 if any(o.needs_upgrade() or o.items("NO_TARGET", "TEMPLATE") for o in orgs) else 0


def cmd_plan(api: Meraki, pol: Policy, args) -> int:
    orgs = [
        o
        for o in scan(api, pol, args)
        if o.needs_upgrade() or o.items("NO_TARGET", "TEMPLATE", "UNKNOWN", "SCHEDULED") or o.error
    ]
    products = products_in(orgs)
    if not orgs:
        print(green("\nNothing to patch in scope."))
        return 0
    print(bold("\nAffected networks:"))
    detail(orgs, ("AFFECTED", "NO_TARGET", "TEMPLATE", "UNKNOWN", "SCHEDULED"))
    actionable = [o for o in orgs if o.needs_upgrade()]
    choose_orgs(actionable, args.approve, products)

    out = args.output or f"patch-{datetime.now():%Y%m%d-%H%M}.json"
    doc = {
        "format": PLAN_FORMAT,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "policy": pol.to_json(),
        "orgs": [],
    }
    save_plan(out, doc, orgs)
    print(bold("\nPlan:"))
    org_summary(actionable, products)
    n_ok = sum(o.approved for o in actionable)
    print(f"\n  {totals(orgs)}")
    print(f"  {bold(str(n_ok))} of {len(actionable)} org(s) approved → {cyan(out)}")
    print(dim(f"  Next: {sys.argv[0]} apply {out} --at 'YYYY-MM-DD HH:MM' | --now"))
    _maybe_export(args, orgs, pol)
    return 0


def cmd_approve(args) -> int:
    doc, pol, orgs = load_plan(args.plan)
    actionable = [o for o in orgs if o.needs_upgrade()]
    if args.approve is not None or (not args.include_networks and not args.exclude_networks):
        choose_orgs(actionable, args.approve, products_in(orgs))
    if args.include_networks or args.exclude_networks:
        apply_network_filter(actionable, args.include_networks, args.exclude_networks)
    save_plan(args.plan, doc, orgs)
    print(bold("\nPlan:"))
    org_summary(actionable, products_in(orgs))
    print(f"\n  {sum(o.approved for o in actionable)} of {len(actionable)} org(s) approved")
    return 0


def cmd_apply(api: Meraki, args) -> int:
    doc, pol, orgs = load_plan(args.plan)
    approved = [o for o in orgs if o.approved and o.approved_networks()]
    left_out = [o for o in orgs if not o.approved and o.needs_upgrade()]
    if not approved:
        print(yellow("No approved orgs/networks in plan. Run `approve` first."))
        return 1

    sched = {
        "mode": "now" if args.now else "at",
        "at": args.at,
        "tz": args.tz,
        "now_delay": args.now_delay,
        "batch_size": args.batch_size,
        "batch_interval": args.batch_interval,
        "wave_strategy": args.wave_strategy,
    }
    org_nets = [(o.id, n) for o in approved for n in o.approved_networks()]
    nets = [n for _, n in org_nets]
    org_map = {n.id: oid for oid, n in org_nets}
    info(f"Re-checking {len(nets)} network(s) against live state…")
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        ready = dict(
            zip(
                (n.id for n in nets),
                ex.map(
                    lambda n: recheck(api, n, args.overwrite_existing, pol=pol, org_id=org_map[n.id]),
                    nets,
                ),
            )
        )

    plan_times([n for n in nets if ready[n.id]], sched, org_map=org_map)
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

    headers = ["ORGANIZATION", "NETWORK", "PROD", "MODELS", "UPGRADE", "WHEN (local)", "STATE", "NOTE"]
    rows = []
    for o in approved:
        for n in o.approved_networks():
            for it in n.actionable():
                status = it.result.split(":")[0]
                rows.append(
                    [
                        o.name,
                        n.name,
                        PRODUCTS[it.product].label,
                        it.models,
                        f"{it.current} → {it.target}",
                        local_time(n) if status == "READY" else "",
                        status,
                        it.result.partition(": ")[2],
                    ]
                )
    print(bold(f"\nApproved orgs ({len(approved)}):"))
    table(headers, rows, state_col="STATE", max_width={"NOTE": 50, "MODELS": 20})
    if left_out:
        print(dim(f"\n  Not approved (untouched): {', '.join(o.name for o in left_out)}"))

    todo = [n for n in nets if ready[n.id]]
    n_items = sum(len(ready[n.id]) for n in todo)
    print(f"\n  {bold(str(n_items))} upgrade(s) in {bold(str(len(todo)))} network(s), {len(approved)} org(s)")
    if not todo:
        _maybe_export(args, approved, pol, headers, rows)
        return 0
    if not args.execute:
        print(yellow("\n  DRY-RUN - nothing changed. Add --execute to schedule."))
        _maybe_export(args, approved, pol, headers, rows)
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            sys.exit("Not a TTY: add --yes to confirm.")
        if input(f"\n  Type {bold('UPGRADE')} to schedule {len(todo)} network(s): ").strip() != "UPGRADE":
            print("  Aborted.")
            return 1

    audit_path = os.path.splitext(args.plan)[0] + "-audit.jsonl"
    with open(audit_path, "a", encoding="utf-8") as audit, ThreadPoolExecutor(max_workers=args.workers) as ex:
        list(ex.map(lambda n: schedule(api, n, ready[n.id], audit, org_id=org_map[n.id]), todo))
    doc.setdefault("applied", []).append(
        {
            **sched,
            "action": "schedule",
            "ts": now.isoformat(timespec="seconds"),
            "orgs": [o.id for o in approved],
        }
    )
    save_plan(args.plan, doc, orgs)
    failed = [i for n in todo for i in ready[n.id] if i.result.startswith("FAILED")]
    print(
        f"\n  {green(f'{n_items - len(failed)} scheduled')}"
        + (f", {red(f'{len(failed)} failed')}" if failed else "")
        + dim(f"   plan updated: {args.plan}  audit: {audit_path}")
    )
    _maybe_export(args, approved, pol)
    if args.webhook:
        send_webhook(
            args.webhook,
            f"Meraki Patch Scheduled ({pol.advisory or os.path.basename(args.plan)})",
            f"Scheduled: {n_items - len(failed)}, Failed: {len(failed)} across {len(todo)} network(s) in {len(approved)} org(s).",
        )
    return 1 if failed else 0


def cmd_cancel(api: Meraki, args) -> int:
    doc, pol, orgs = load_plan(args.plan)
    approved = [o for o in orgs if o.approved and o.approved_networks()]
    if not approved:
        print(yellow("No approved orgs/networks in plan. Run `approve` first."))
        return 1

    mode = "postpone" if (args.at or args.defer_days) else "cancel"
    org_nets = [(o.id, n) for o in approved for n in o.approved_networks()]
    nets = [n for _, n in org_nets]
    org_map = {n.id: oid for oid, n in org_nets}

    info(f"Checking live pending upgrades for {len(nets)} network(s)…")
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        found = dict(
            zip(
                (n.id for n in nets),
                ex.map(
                    lambda n: recheck_cancel(api, n, all_scheduled=args.all_scheduled, org_id=org_map[n.id]),
                    nets,
                ),
            )
        )

    new_utc_by_net: dict[str, str] = {}
    if mode == "postpone":
        if args.at:
            sched = {"mode": "at", "at": args.at, "tz": args.tz, "batch_size": 0, "batch_interval": 15}
            plan_times([n for n in nets if found[n.id]], sched)
            new_utc_by_net = {n.id: n.planned_utc for n in nets if found[n.id]}
        else:
            for n in nets:
                if not found[n.id]:
                    continue
                base = datetime.now(timezone.utc) + timedelta(days=args.defer_days)
                new_utc_by_net[n.id] = base.replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")

    headers = ["ORGANIZATION", "NETWORK", "PROD", "TARGET", "ACTION", "STATE", "NOTE"]
    rows = []
    for o in approved:
        for n in o.approved_networks():
            for it in n.actionable():
                st = it.result.split(":")[0]
                act = f"postpone → {local_time_from_utc(new_utc_by_net.get(n.id, ''), n.time_zone)}" if mode == "postpone" and st == "READY" else ("cancel" if st == "READY" else "")
                rows.append([o.name, n.name, PRODUCTS[it.product].label, it.target, act, st, it.result.partition(": ")[2]])
    print(bold(f"\nPending upgrades ({mode}):"))
    table(headers, rows, state_col="STATE", max_width={"NOTE": 50})

    todo = [n for n in nets if found[n.id]]
    n_items = sum(len(found[n.id]) for n in todo)
    print(f"\n  {bold(str(n_items))} pending upgrade(s) in {bold(str(len(todo)))} network(s)")
    if not todo:
        return 0
    if not args.execute:
        print(yellow(f"\n  DRY-RUN - nothing changed. Add --execute to {mode}."))
        return 0
    confirm_word = "POSTPONE" if mode == "postpone" else "CANCEL"
    if not args.yes:
        if not sys.stdin.isatty():
            sys.exit("Not a TTY: add --yes to confirm.")
        if input(f"\n  Type {bold(confirm_word)} to {mode} {len(todo)} network(s): ").strip() != confirm_word:
            print("  Aborted.")
            return 1

    audit_path = os.path.splitext(args.plan)[0] + "-audit.jsonl"
    with open(audit_path, "a", encoding="utf-8") as audit, ThreadPoolExecutor(max_workers=args.workers) as ex:
        list(
            ex.map(
                lambda n: cancel_or_postpone(
                    api,
                    n,
                    found[n.id],
                    audit,
                    mode=mode,
                    new_utc=new_utc_by_net.get(n.id, ""),
                    org_id=org_map[n.id],
                ),
                todo,
            )
        )
    doc.setdefault("applied", []).append(
        {
            "action": mode,
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "orgs": [o.id for o in approved],
            **({"defer_days": args.defer_days} if args.defer_days else {}),
            **({"at": args.at, "tz": args.tz} if args.at else {}),
        }
    )
    save_plan(args.plan, doc, orgs)
    failed = [it for n in todo for it, _, _ in found[n.id] if it.result.startswith("FAILED")]
    verb = "postponed" if mode == "postpone" else "cancelled"
    print(
        f"\n  {green(f'{n_items - len(failed)} {verb}')}"
        + (f", {red(f'{len(failed)} failed')}" if failed else "")
        + dim(f"   audit: {audit_path}")
    )
    if args.webhook:
        send_webhook(
            args.webhook,
            f"Meraki Patch {mode.title()} ({pol.advisory or os.path.basename(args.plan)})",
            f"Processed: {n_items - len(failed)}, Failed: {len(failed)} across {len(todo)} network(s).",
        )
    return 1 if failed else 0


def check_status(api: Meraki, orgs: list[Org], pol: Policy | None, workers: int = 6) -> list[dict]:
    """Fetch live firmware upgrade progress for all approved orgs/networks."""
    approved = [o for o in orgs if o.approved and o.approved_networks()]
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def check(o: Org):
        out = []
        for n in o.approved_networks():
            try:
                prods = (api.get(f"/networks/{n.id}/firmwareUpgrades", org_id=o.id) or {}).get("products") or {}
            except ApiError as e:
                out.append(
                    {
                        "org": o.name,
                        "network": n.name,
                        "product": "",
                        "from": "",
                        "to": "",
                        "when_utc": "",
                        "when_local": "",
                        "state": "ERROR",
                        "note": str(e),
                    }
                )
                continue
            for it in n.actionable():
                fw = prods.get(it.product) or {}
                cur = version_of(fw.get("currentVersion"))
                avail = list(fw.get("availableVersions") or [])
                if fw.get("currentVersion"):
                    avail.append(fw["currentVersion"])
                nxt = fw.get("nextUpgrade") or {}
                nid = str((nxt.get("toVersion") or {}).get("id") or "")
                when = str(nxt.get("time") or "")
                if is_patched(cur, avail, it, pol):
                    st, note = "DONE", ""
                elif nid == it.target_id:
                    late = bool(when and when < now_iso)
                    st, note = ("OVERDUE", "scheduled time passed, not yet on target") if late else ("SCHEDULED", "")
                else:
                    st, note = "PENDING", "not scheduled" + (f" (other version id: {nid})" if nid else "")
                out.append(
                    {
                        "org": o.name,
                        "network": n.name,
                        "product": PRODUCTS[it.product].label,
                        "from": fmt(cur),
                        "to": it.target,
                        "when_utc": when,
                        "when_local": local_time_from_utc(when, n.time_zone) if when else "",
                        "state": st,
                        "note": note,
                    }
                )
        return out

    with ThreadPoolExecutor(max_workers=workers) as ex:
        return [r for chunk in ex.map(check, approved) for r in chunk]


def cmd_status(api: Meraki, args) -> int:
    doc, pol, orgs = load_plan(args.plan)
    headers = ["ORGANIZATION", "NETWORK", "PROD", "NOW", "TARGET", "SCHEDULED (local / UTC)", "STATE", "NOTE"]

    while True:
        status_rows = check_status(api, orgs, pol, workers=args.workers)
        rows = [
            [
                r["org"],
                r["network"],
                r["product"],
                r["from"],
                r["to"],
                f"{r['when_local']} ({r['when_utc']})" if r["when_utc"] else "",
                r["state"],
                r["note"],
            ]
            for r in status_rows
        ]
        if args.watch:
            print(dim(f"\n── Status @ {datetime.now():%Y-%m-%d %H:%M:%S} ──"))
        table(headers, rows, state_col="STATE", max_width={"SCHEDULED (local / UTC)": 42, "NOTE": 48})
        c: dict = {}
        for r in status_rows:
            c[r["state"]] = c.get(r["state"], 0) + 1
        print("\n  " + ("  ".join(STATE_COLOR.get(k, str)(f"{k}={v}") for k, v in sorted(c.items())) or "nothing approved"))
        all_done = bool(status_rows) and set(c) <= {"DONE"}
        if not args.watch or all_done:
            _maybe_export(args, orgs, pol, headers, rows)
            if args.webhook and (all_done or "OVERDUE" in c or "ERROR" in c):
                send_webhook(
                    args.webhook,
                    f"Meraki Patch Status ({pol.advisory or os.path.basename(args.plan)})",
                    ", ".join(f"{k}={v}" for k, v in sorted(c.items())),
                )
            return 0 if all_done else 2
        info(dim(f"  Refreshing in {args.watch}s (Ctrl+C to stop)…"))
        time.sleep(args.watch)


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
            raw["products"][p.key] = {**raw["products"].get(p.key, {}), "fixed": versions.split(",")}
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
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    run = argparse.ArgumentParser(add_help=False)
    r = run.add_argument_group("runtime")
    r.add_argument("--base-url", default=os.environ.get("MERAKI_BASE_URL", DEFAULT_BASE_URL))
    r.add_argument("--workers", type=int, default=6, help="parallel orgs/networks (default 6)")
    r.add_argument("--rate-limit", type=float, default=8.0, help="max API calls/sec per org (default 8, 0 disables)")
    r.add_argument("--keychain", metavar="SERVICE", help="read API key from macOS Keychain")
    r.add_argument("--key-cmd", metavar="CMD", help="command that prints the API key to stdout (e.g. 'op read ...')")
    r.add_argument("-v", "--verbose", action="store_true")

    exp = argparse.ArgumentParser(add_help=False)
    eg = exp.add_argument_group("export & notifications")
    eg.add_argument("--csv", metavar="FILE", help="export results to CSV file")
    eg.add_argument("--markdown", metavar="FILE", help="export report to Markdown file")

    pol = argparse.ArgumentParser(add_help=False)
    g = pol.add_argument_group("policy (file and/or flags; flags win)")
    g.add_argument("--policy", help="advisory policy JSON file")
    for p in PRODUCTS.values():
        g.add_argument(
            f"--{p.label.lower()}",
            metavar="VER,…",
            help=f"{p.label} fixed versions, one per release train",
        )
    g.add_argument("--release-types", help="allowed release types (default: stable)")
    g.add_argument("--prefer", choices=["min", "max"], help="min = lowest fix (default), max = newest in train")
    g.add_argument("--allow-train-change", action="store_true", help="allow jumping to a newer train when current has no fix")
    s = pol.add_argument_group("scope")
    s.add_argument("--org-ids", type=lambda x: set(x.split(",")))
    s.add_argument("--org-include", metavar="REGEX", help="include orgs matching regex")
    s.add_argument("--org-exclude", metavar="REGEX", help="exclude orgs matching regex")
    s.add_argument("--network-ids", type=lambda x: set(x.split(",")))
    s.add_argument("--tag-include", metavar="TAG,…", help="only networks matching these Meraki tags (glob, comma-separated)")
    s.add_argument("--tag-exclude", metavar="TAG,…", help="skip networks matching these Meraki tags (glob, comma-separated)")

    p_scan = sub.add_parser("scan", parents=[pol, run, exp], help="read-only vulnerability report")
    p_scan.add_argument("--all", action="store_true", help="include already-patched OK networks")

    p_plan = sub.add_parser("plan", parents=[pol, run, exp], help="scan + write plan file and approve orgs")
    p_plan.add_argument("-o", "--output", help="plan file (default patch-<time>.json)")
    p_plan.add_argument("--approve", metavar="SEL", help="all | none | 1,3-5 | /regex/ | org IDs (default: ask)")

    p_appr = sub.add_parser("approve", help="change approved orgs or networks in a plan")
    p_appr.add_argument("plan")
    p_appr.add_argument("--approve", metavar="SEL", help="all | none | 1,3-5 | /regex/ | org IDs")
    p_appr.add_argument("--include-networks", metavar="SEL", help="only approve matching networks in approved orgs (/regex/ or IDs)")
    p_appr.add_argument("--exclude-networks", metavar="SEL", help="unapprove matching networks in approved orgs (/regex/ or IDs)")

    p_apply = sub.add_parser("apply", parents=[run, exp], help="schedule upgrades for approved orgs/networks")
    p_apply.add_argument("plan")
    when = p_apply.add_mutually_exclusive_group(required=True)
    when.add_argument("--now", action="store_true", help="schedule now + --now-delay minutes")
    when.add_argument("--at", metavar="'YYYY-MM-DD HH:MM'", help="target date/time")
    p_apply.add_argument("--tz", default="network", help="'network' = each network's own zone (default), or IANA name")
    p_apply.add_argument("--now-delay", type=int, default=5)
    p_apply.add_argument("--batch-size", type=int, default=0, help="networks per wave (0 = all at once)")
    p_apply.add_argument("--batch-interval", type=int, default=15, help="minutes between waves")
    p_apply.add_argument(
        "--wave-strategy",
        choices=["sequential", "spread", "canary"],
        default="sequential",
        help="wave ordering: sequential (org by org), spread (round-robin across orgs), canary (1 per org first)",
    )
    p_apply.add_argument("--overwrite-existing", action="store_true", help="replace another pending upgrade")
    p_apply.add_argument("--max-networks", type=int, default=0, help="abort if ready network count exceeds this")
    p_apply.add_argument("--webhook", metavar="URL", help="Slack/Teams/JSON webhook URL for completion notice")
    p_apply.add_argument("--execute", action="store_true", help="really schedule (without this, runs dry-run)")
    p_apply.add_argument("--yes", action="store_true", help="skip interactive UPGRADE confirmation")

    p_cancel = sub.add_parser("cancel", parents=[run], help="cancel or postpone pending scheduled upgrades")
    p_cancel.add_argument("plan")
    postpone = p_cancel.add_mutually_exclusive_group()
    postpone.add_argument("--at", metavar="'YYYY-MM-DD HH:MM'", help="postpone pending upgrades to a new date/time")
    postpone.add_argument("--defer-days", type=int, help="postpone pending upgrades by N days from now")
    p_cancel.add_argument("--tz", default="network", help="time zone for --at (default: network)")
    p_cancel.add_argument("--all-scheduled", action="store_true", help="affect any pending upgrade, not only this plan's target")
    p_cancel.add_argument("--webhook", metavar="URL", help="Slack/Teams/JSON webhook URL")
    p_cancel.add_argument("--execute", action="store_true", help="really cancel/postpone (without this, runs dry-run)")
    p_cancel.add_argument("--yes", action="store_true", help="skip interactive confirmation")

    p_status = sub.add_parser("status", parents=[run, exp], help="follow progress of an applied plan")
    p_status.add_argument("plan")
    p_status.add_argument("--watch", type=int, default=0, metavar="SECS", help="auto-refresh every N seconds until DONE")
    p_status.add_argument("--webhook", metavar="URL", help="Slack/Teams/JSON webhook URL when complete or overdue")

    args = ap.parse_args()
    if args.cmd == "approve":
        return cmd_approve(args)

    key, _src = resolve_api_key(key_cmd=args.key_cmd, keychain=args.keychain)
    if not key:
        sys.exit(f"No API key found. Set {API_KEY_ENV}, --key-cmd, or --keychain.")
    api = Meraki(key, args.base_url, args.verbose, rate_limit=args.rate_limit)
    if args.cmd == "apply":
        return cmd_apply(api, args)
    if args.cmd == "cancel":
        return cmd_cancel(api, args)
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
