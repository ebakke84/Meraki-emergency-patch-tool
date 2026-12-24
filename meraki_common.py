"""
meraki_common.py - What every tool in the Meraki MSP Toolkit shares.

The Dashboard API client (retries, per-org rate limit, pagination, safe shard
redirects), API key lookup, organization filters, terminal tables and webhooks.
Not a command of its own. Python 3.9+ standard library only.
"""

from __future__ import annotations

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

DEFAULT_BASE_URL = "https://api.meraki.com/api/v1"
API_KEY_ENV = "MERAKI_DASHBOARD_API_KEY"
API_KEY_CMD_ENV = "MERAKI_API_KEY_CMD"
USER_AGENT = "MerakiMspToolkit/4.0 MSP"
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
print_lock = threading.Lock()  # held while printing, so parallel jobs do not mix lines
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
    with print_lock:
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
# Organizations and notifications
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
