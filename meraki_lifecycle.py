#!/usr/bin/env python3
"""
meraki_lifecycle.py - License, end-of-support and spare-inventory report across
a Cisco Meraki MSP account. Read-only: only ever sends GET requests.

Part of the Meraki MSP Toolkit; needs meraki_common.py in the same folder.
Python 3.9+ standard library only.

    ./meraki_lifecycle.py                                  # findings in the terminal
    ./meraki_lifecycle.py --html report.html               # self-contained report
    ./meraki_lifecycle.py --csv findings.csv --devices-csv devices.csv
    ./meraki_lifecycle.py --org-include '^Acme' --html acme.html    # one customer
    ./meraki_lifecycle.py --license-days 365 --eos-days 1095        # look further ahead

Covers all three licensing models: co-termination, per-device and subscription.

Levels
    CRITICAL  expired, non-compliant, or license ends within 30 days;
              hardware in use past end of support
    WARNING   license ends within 90 days; end of support within a year;
              per-device license burning down without being assigned
    PLAN      ends within the horizon (--license-days / --eos-days)
    INFO      good to know: end of sale, spare hardware, unassigned licenses
    OK        beyond the horizon (only shown with --all)

Exit codes: 0 nothing urgent, 1 error or incomplete data, 2 CRITICAL/WARNING found.
"""

from __future__ import annotations

import argparse
import csv
import html
import io
import os
import re
import sys
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import meraki_common as mc  # noqa: E402

LEVELS = ("CRITICAL", "WARNING", "PLAN", "INFO", "OK")
RANK = {lvl: i for i, lvl in enumerate(LEVELS)}
LICENSE_CRITICAL, LICENSE_WARNING = 30, 90
EOS_CRITICAL, EOS_WARNING = -1, 365          # end of support is only critical once passed
MODEL_NAME = {"co-term": "Co-termination", "per-device": "Per-device", "subscription": "Subscription"}

mc.STATE_COLOR.update({"CRITICAL": mc.red, "WARNING": mc.yellow, "PLAN": mc.cyan, "INFO": mc.dim})


# ═══════════════════════════════════════════════════════════════════════════
# Dates and levels
# ═══════════════════════════════════════════════════════════════════════════
_MONTHS = {m: i for i, m in enumerate(
    "jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}


def parse_day(text) -> date | None:
    """'2027-03-01T00:00:00Z' or the co-term style 'Mar 1, 2027 UTC'; None for 'N/A'."""
    s = str(text or "").strip()
    try:
        if m := re.match(r"(\d{4})-(\d\d)-(\d\d)", s):
            return date(int(m[1]), int(m[2]), int(m[3]))
        if m := re.match(r"([A-Za-z]{3})[a-z]*\.? (\d{1,2}), (\d{4})", s):
            return date(int(m[3]), _MONTHS[m[1].lower()], int(m[2]))
    except (ValueError, KeyError):
        pass
    return None


def today() -> date:
    return datetime.now(timezone.utc).date()


def days_until(d: date | None) -> int | None:
    return (d - today()).days if d else None


def level_for(days: int | None, critical: int, warning: int, horizon: int) -> str:
    if days is None:
        return "INFO"
    if days < 0:
        return "CRITICAL"
    if days > horizon:
        return "OK"
    return "CRITICAL" if days <= critical else "WARNING" if days <= warning else "PLAN"


def worst(*levels: str) -> str:
    return min(levels, key=RANK.__getitem__)


# ═══════════════════════════════════════════════════════════════════════════
# Data model
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class Finding:
    category: str                    # License | End of support | Spare
    level: str
    item: str
    quantity: int = 0
    day: date | None = None
    note: str = ""
    spare: int = 0                   # End of support: how many of quantity are not in use
    end_of_sale: date | None = None
    serials: list = field(default_factory=list)

    @property
    def days(self) -> int | None:
        return days_until(self.day)


@dataclass
class OrgReport:
    id: str
    name: str
    licensing: str = ""
    devices: list = field(default_factory=list)          # raw inventory + "_network"
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def of(self, category: str, include_ok: bool = False) -> list:
        return [f for f in self.findings
                if f.category == category and (include_ok or f.level != "OK")]

    def level(self) -> str:
        return worst("OK", *(f.level for f in self.findings))


def in_use(d: dict) -> bool:
    return bool(d.get("networkId"))


def listing(counts: dict) -> str:
    return ", ".join(f"{k} ×{n}" for k, n in sorted(counts.items(), key=lambda x: (-x[1], x[0])))


# ═══════════════════════════════════════════════════════════════════════════
# Licensing (one function per licensing model)
# ═══════════════════════════════════════════════════════════════════════════
def coterm_findings(ov: dict, used: int, horizon: int) -> list[Finding]:
    status = str(ov.get("status") or "").strip()
    end = parse_day(ov.get("expirationDate"))
    counts = {k: n for k, n in (ov.get("licensedDeviceCounts") or {}).items() if n}
    if not end and not counts and not used:
        return []                                         # empty organization
    level = level_for(days_until(end), LICENSE_CRITICAL, LICENSE_WARNING, horizon)
    if re.search(r"required|expired|invalid", status, re.I):
        level = "CRITICAL" if used else "INFO"
    elif status.upper() != "OK":
        level = worst(level, "WARNING")
    note = " · ".join(filter(None, [status if status.upper() != "OK" else "", listing(counts)]))
    return [Finding("License", level, "Whole organization (co-term)", sum(counts.values()), end, note)]


def license_end(lics: list[dict]) -> date | None:
    """When a device runs out of license, counting everything queued behind the active one."""
    ends, queued = [], 0
    for lic in lics:
        if lic.get("state") == "recentlyQueued":          # not yet part of totalDurationInDays
            queued += int(lic.get("durationInDays") or 0)
            continue
        end, start = parse_day(lic.get("expirationDate")), parse_day(lic.get("activationDate"))
        if start and lic.get("totalDurationInDays"):
            total = start + timedelta(days=int(lic["totalDurationInDays"]))
            end = max(end, total) if end else total
        if end:
            ends.append(end)
    if not ends:
        return None
    return max(ends) + timedelta(days=queued)


def per_device_findings(lics: list[dict], devices: list[dict], horizon: int) -> list[Finding]:
    out: list[Finding] = []
    by_serial: dict[str, list] = {}
    for lic in lics:
        if lic.get("deviceSerial"):
            by_serial.setdefault(lic["deviceSerial"], []).append(lic)

    groups: dict[date, list] = {}                         # end date -> [(label, serial)]
    missing = []
    for d in filter(in_use, devices):
        end = license_end(by_serial.get(d["serial"], []))
        if end:
            groups.setdefault(end, []).append((d.get("model", "?"), d["serial"]))
        else:
            missing.append(d)
    for lic in lics:                                      # Systems Manager seats: no serial
        end = parse_day(lic.get("expirationDate"))
        if not lic.get("deviceSerial") and lic.get("networkId") and end and \
                lic.get("state") in ("active", "expiring"):
            groups.setdefault(end, []).append((f"{lic.get('licenseType', 'SM')} seats", ""))
    for end, members in sorted(groups.items()):
        lvl = level_for(days_until(end), LICENSE_CRITICAL, LICENSE_WARNING, horizon)
        out.append(Finding("License", lvl, "Device licenses", len(members), end,
                           listing(Counter(m for m, _ in members)),
                           serials=[s for _, s in members if s]))
    if missing:
        out.append(Finding("License", "WARNING", "Devices without a license", len(missing), None,
                           listing(Counter(d.get("model", "?") for d in missing))
                           + (" · an MX warm spare needs none"
                              if any(str(d.get("model")).startswith("MX") for d in missing) else ""),
                           serials=[d["serial"] for d in missing]))
    for state, lvl, item in (("unusedActive", "WARNING", "Unassigned licenses already burning down"),
                             ("unused", "INFO", "Unassigned licenses")):
        hit = [x for x in lics if x.get("state") == state]
        if hit:
            ends = [e for e in (parse_day(x.get("expirationDate")) for x in hit) if e]
            out.append(Finding("License", lvl, item, len(hit),
                               min(ends) if ends and state == "unusedActive" else None,
                               listing(Counter(x.get("licenseType") or "?" for x in hit))))
    return out


def subscription_findings(subs: list[dict], used: int, horizon: int) -> list[Finding]:
    out = []
    live = [s for s in subs if s.get("status") in ("active", "out_of_compliance")]
    for s in subs:
        status, end = s.get("status") or "?", parse_day(s.get("endDate"))
        seats = (s.get("counts") or {}).get("seats") or {}
        n_orgs = (s.get("counts") or {}).get("organizations") or 0
        level = level_for(days_until(end), LICENSE_CRITICAL, LICENSE_WARNING, horizon)
        if status == "out_of_compliance":
            level = "CRITICAL"
        elif status in ("expired", "canceled"):
            if live or not used:                          # history, replaced by a live one
                continue
            level = "CRITICAL"
        elif status == "inactive":
            level = "INFO"
        note = [status.replace("_", " ") if status != "active" else "",
                f"starts {s['startDate'][:10]}" if status == "inactive" and s.get("startDate") else "",
                "renewal requested" if s.get("renewalRequested") else "",
                f"{seats.get('assigned', 0)} of {seats['limit']} seats used" if seats.get("limit") else "",
                f"shared by {n_orgs} organizations" if n_orgs > 1 else ""]
        out.append(Finding("License", level,
                           f"Subscription {s.get('name') or s.get('subscriptionId', '')}".strip(),
                           int(seats.get("limit") or 0), end, " · ".join(filter(None, note))))
    if not subs and used:
        out.append(Finding("License", "WARNING", "No subscription found", 0, None,
                           f"{used} device(s) in use"))
    return out


# ═══════════════════════════════════════════════════════════════════════════
# Hardware
# ═══════════════════════════════════════════════════════════════════════════
def hardware_findings(devices: list[dict], horizon: int) -> list[Finding]:
    out, models = [], {}
    for d in devices:
        models.setdefault(d.get("model") or "?", []).append(d)
    for model, devs in sorted(models.items()):
        eox = next((d["eox"] for d in devs if (d.get("eox") or {}).get("status")
                    or (d.get("eox") or {}).get("endOfSupportAt")), None)
        spare = [d for d in devs if not in_use(d)]
        if eox:
            end, status = parse_day(eox.get("endOfSupportAt")), eox.get("status")
            level = level_for(days_until(end), EOS_CRITICAL, EOS_WARNING, horizon)
            if not end:
                level = {"endOfSupport": "CRITICAL", "nearEndOfSupport": "WARNING"}.get(status, "INFO")
            sale = parse_day(eox.get("endOfSaleAt"))
            if level == "OK" and sale:
                level = "INFO"
            if len(spare) == len(devs) and level != "OK":
                level = "INFO"                            # nothing in production
            note = "past end of support" if level == "CRITICAL" else \
                "no longer sold" if sale and sale <= today() else \
                "still sold until end-of-sale date" if sale else ""
            out.append(Finding("End of support", level, model, len(devs), end, note, len(spare),
                               sale, [d["serial"] for d in devs]))
        if spare:
            claimed = sorted(filter(None, (parse_day(d.get("claimedAt")) for d in spare)))
            old = eox and (days_until(parse_day(eox.get("endOfSupportAt"))) or 0) < 0
            out.append(Finding("Spare", "INFO", model, len(spare), claimed[0] if claimed else None,
                               "past end of support - do not redeploy" if old else "",
                               serials=[d["serial"] for d in spare]))
    return out


# ═══════════════════════════════════════════════════════════════════════════
# Scan
# ═══════════════════════════════════════════════════════════════════════════
def scan_org(api: mc.Meraki, o: dict, license_days: int = 180, eos_days: int = 730) -> OrgReport:
    oid = o["id"]
    rep = OrgReport(oid, o["name"], (o.get("licensing") or {}).get("model") or "co-term")
    try:
        rep.devices = api.get_all(f"/organizations/{oid}/inventory/devices", {"perPage": 1000})
    except mc.ApiError as e:
        rep.errors.append(f"Inventory: {e}")
        return rep                                        # license levels depend on inventory
    names = {}
    if any(in_use(d) for d in rep.devices):
        try:
            names = {n["id"]: n["name"] for n in api.get_all(
                f"/organizations/{oid}/networks", {"perPage": 1000})}
        except mc.ApiError as e:
            rep.errors.append(f"Network names: {e}")
    for d in rep.devices:
        d["_network"] = names.get(d.get("networkId"), d.get("networkId") or "")
    used = sum(map(in_use, rep.devices))

    try:
        if rep.licensing == "per-device":
            lics = api.get_all(f"/organizations/{oid}/licenses", {"perPage": 1000})
            rep.findings += per_device_findings(lics, rep.devices, license_days)
        elif rep.licensing == "subscription":
            subs = api.get_all("/administered/licensing/subscription/subscriptions",
                               {"organizationIds[]": [oid], "perPage": 1000}, org_id=oid)
            rep.findings += subscription_findings(subs, used, license_days)
        else:
            rep.findings += coterm_findings(
                api.get(f"/organizations/{oid}/licenses/overview") or {}, used, license_days)
    except mc.ApiError as e:
        rep.errors.append(f"Licenses: {e}")
    rep.findings += hardware_findings(rep.devices, eos_days)
    rep.findings.sort(key=lambda f: (RANK[f.level], f.days if f.days is not None else 99999))
    return rep


def one_line(rep: OrgReport) -> str:
    c = Counter(f.level for f in rep.findings)
    parts = [f"{c[lvl]} {lvl.lower()}" for lvl in ("CRITICAL", "WARNING", "PLAN") if c[lvl]]
    return ", ".join((["ERROR " + "; ".join(rep.errors)] if rep.errors else []) + parts) or "clean"


def scan(api: mc.Meraki, args) -> list[OrgReport]:
    orgs = mc.select_orgs(api, args)
    mc.info(f"Reading licenses and inventory for {len(orgs)} organization(s), read-only")
    lock, done = threading.Lock(), [0]

    def job(o):
        try:
            rep = scan_org(api, o, args.license_days, args.eos_days)
        except mc.ApiError as e:
            rep = OrgReport(o["id"], o["name"], errors=[str(e)])
        with lock:
            done[0] += 1
            mc.info(f"  [{done[0]:>3}/{len(orgs)}] {rep.name}: {one_line(rep)}")
        return rep

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        return sorted(ex.map(job, orgs), key=lambda r: r.name.lower())


# ═══════════════════════════════════════════════════════════════════════════
# Report tables, shared by terminal, CSV, HTML and web UI
# ═══════════════════════════════════════════════════════════════════════════
def rows_of(reps: list[OrgReport], category: str, include_ok: bool = False) -> list[tuple]:
    rows = [(r, f) for r in reps for f in r.of(category, include_ok)]
    return sorted(rows, key=lambda x: (RANK[x[1].level],
                                       x[1].days if x[1].days is not None else 99999,
                                       x[0].name.lower()))


def fleet_eos(reps: list[OrgReport], include_ok: bool = False) -> list[dict]:
    """End of support summed per model across all customers."""
    out: dict[str, dict] = {}
    for r, f in rows_of(reps, "End of support", include_ok):
        m = out.setdefault(f.item, {"model": f.item, "level": f.level, "used": 0, "spare": 0,
                                    "orgs": 0, "sale": f.end_of_sale, "end": f.day, "days": f.days})
        m["level"] = worst(m["level"], f.level)
        m["used"] += f.quantity - f.spare
        m["spare"] += f.spare
        m["orgs"] += f.quantity > f.spare
    return sorted(out.values(), key=lambda m: (RANK[m["level"]],
                                               m["days"] if m["days"] is not None else 99999))


def summary(reps: list[OrgReport]) -> dict:
    urgent = ("CRITICAL", "WARNING")
    fleet = fleet_eos(reps)
    return {
        "orgs": len(reps),
        "license_urgent": sum(any(f.level in urgent for f in r.of("License")) for r in reps),
        "license_plan": sum(any(f.level == "PLAN" for f in r.of("License")) for r in reps),
        "eos_past": sum(m["used"] for m in fleet if m["level"] == "CRITICAL"),
        "eos_soon": sum(m["used"] for m in fleet if m["level"] in ("WARNING", "PLAN")),
        "spare": sum(f.quantity for r in reps for f in r.of("Spare")),
        "errors": sum(bool(r.errors) for r in reps),
        "eox_missing": bool(sum(len(r.devices) for r in reps))
        and not any(d.get("eox") for r in reps for d in r.devices),
    }


NO_EOX = ("The API returned no end-of-life data for any device, so an empty end-of-support section "
          "does not prove that all hardware is supported. Check one organization in Dashboard.")


def _d(v) -> str:
    return "" if v is None else str(v)


def _cell(v) -> str:
    """Keep names like '=HYPERLINK(…)' from running as formulas in Excel."""
    s = _d(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") and not re.fullmatch(r"-?\d+", s) else s


def _csv(headers: list[str], rows: list[list], sep: str) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=sep)
    w.writerow(headers)
    w.writerows([_cell(c) for c in r] for r in rows)
    return "\ufeff" + buf.getvalue()                      # BOM: Excel then reads UTF-8


def findings_csv(reps: list[OrgReport], include_ok: bool = False, sep: str = ";") -> str:
    rows = [[r.name, r.id, MODEL_NAME.get(r.licensing, r.licensing), f.category, f.level, f.item,
             f.quantity, f.spare, f.end_of_sale, None if f.category == "Spare" else f.day,
             None if f.category == "Spare" else f.days,
             f.day if f.category == "Spare" else None, f.note]
            for cat in ("License", "End of support", "Spare") for r, f in rows_of(reps, cat, include_ok)]
    rows += [[r.name, r.id, MODEL_NAME.get(r.licensing, r.licensing), "Error", "ERROR", "", "", "", "",
              "", "", "", e] for r in reps for e in r.errors]
    return _csv(["Organization", "Org ID", "Licensing", "Category", "Level", "Item", "Quantity",
                 "Of which spare", "End of sale", "Expires / end of support", "Days left",
                 "Oldest claimed", "Note"], rows, sep)


def devices_csv(reps: list[OrgReport], sep: str = ";") -> str:
    rows = []
    for r in reps:
        for d in sorted(r.devices, key=lambda d: (d.get("_network", ""), d.get("model") or "")):
            eox = d.get("eox") or {}
            end = parse_day(eox.get("endOfSupportAt"))
            rows.append([r.name, d.get("_network", ""), "yes" if in_use(d) else "no", d.get("name"),
                         d.get("model"), d.get("serial"), d.get("productType"), eox.get("status"),
                         parse_day(eox.get("endOfSaleAt")), end, days_until(end),
                         parse_day(d.get("licenseExpirationDate")), parse_day(d.get("claimedAt")),
                         d.get("orderNumber")])
    return _csv(["Organization", "Network", "In use", "Name", "Model", "Serial", "Product",
                 "End-of-life status", "End of sale", "End of support", "Days to end of support",
                 "License expires", "Claimed", "Order number"], rows, sep)


def print_report(reps: list[OrgReport], include_ok: bool = False) -> None:
    s = summary(reps)
    wide = {"NOTE": 60, "ORGANIZATION": 32}
    print(mc.bold("\nLicenses"))
    mc.table(["LEVEL", "ORGANIZATION", "EXPIRES", "DAYS", "QTY", "WHAT", "NOTE"],
             [[f.level, r.name, _d(f.day), _d(f.days), f.quantity or "", f.item, f.note]
              for r, f in rows_of(reps, "License", include_ok)], "LEVEL", wide)
    print(mc.bold("\nEnd of support, all customers"))
    mc.table(["LEVEL", "MODEL", "IN USE", "SPARE", "ORGS", "END OF SALE", "END OF SUPPORT", "DAYS"],
             [[m["level"], m["model"], m["used"], m["spare"] or "", m["orgs"], _d(m["sale"]),
               _d(m["end"]), _d(m["days"])] for m in fleet_eos(reps, include_ok)], "LEVEL")
    print(mc.bold("\nEnd of support, per customer"))
    mc.table(["LEVEL", "ORGANIZATION", "MODEL", "IN USE", "END OF SUPPORT", "DAYS"],
             [[f.level, r.name, f.item, f.quantity - f.spare, _d(f.day), _d(f.days)]
              for r, f in rows_of(reps, "End of support", include_ok) if f.quantity > f.spare],
             "LEVEL", wide)
    print(mc.bold("\nSpare hardware (claimed, not in a network)"))
    mc.table(["ORGANIZATION", "MODEL", "QTY", "OLDEST CLAIMED", "NOTE"],
             [[r.name, f.item, f.quantity, _d(f.day), f.note] for r, f in rows_of(reps, "Spare")],
             max_width=wide)
    if s["eox_missing"]:
        print(mc.yellow("\n  " + NO_EOX))
    for r in reps:
        for e in r.errors:
            print(mc.red(f"\n  INCOMPLETE {r.name}: {e}"))
    print(f"\n  {s['license_urgent']} org(s) with urgent licenses · {s['eos_past']} device(s) past end of "
          f"support · {s['eos_soon']} approaching · {s['spare']} spare")


# ═══════════════════════════════════════════════════════════════════════════
# HTML
# ═══════════════════════════════════════════════════════════════════════════
LEVEL_CSS = """
.CRITICAL { background: var(--bad-bg); color: var(--bad); }
.WARNING { background: var(--warn-bg); color: var(--warn); }
.PLAN { background: var(--info-bg); color: var(--info); }
.INFO { background: var(--line); color: var(--ink-2); }
.life h3 { font-size: 14px; margin: 26px 0 2px; }
.life h3 + p { margin: 0 0 8px; font-size: 12.5px; color: var(--mute); }
.life td { vertical-align: top; }
.life td.d { white-space: nowrap; font-variant-numeric: tabular-nums; }
.life details { font-size: 12px; color: var(--mute); }
.life summary { cursor: pointer; }
#viewLife > * { min-width: 0; }
"""

PAGE_CSS = """
:root { --bg:#f3f5f8; --surface:#fff; --surface-2:#f8fafc; --ink:#0f172a; --ink-2:#334155; --mute:#64748b;
  --line:#e2e8f0; --ok:#137333; --ok-bg:#e6f4ea; --warn:#9a5b00; --warn-bg:#fef3d6; --bad:#b42318;
  --bad-bg:#fde8e6; --info:#0b63ce; --info-bg:#e8f1fc; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink);
  font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif; }
main { max-width: 1180px; margin: 24px auto; padding: 26px 30px 34px; background: var(--surface);
  border: 1px solid var(--line); border-radius: 12px; }
h1 { font-size: 21px; margin: 0; letter-spacing: -.015em; }
.muted { color: var(--mute); } .mono { font-family: ui-monospace, Menlo, monospace; font-size: 12px; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin: 18px 0 4px; }
.kpi { background: var(--surface-2); border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px; }
.k-val { font-size: 20px; font-weight: 700; } .k-lbl { font-size: 12px; color: var(--mute); }
.kpi.bad .k-val { color: var(--bad); } .kpi.warn .k-val { color: var(--warn); }
.b { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 650; }
.OK { background: var(--ok-bg); color: var(--ok); } .ERROR { background: var(--bad-bg); color: var(--bad); }
.callout { padding: 11px 14px; border-radius: 9px; margin: 14px 0; background: var(--warn-bg); color: var(--warn); }
.tbl-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { text-align: left; font-size: 12px; color: var(--mute); padding: 8px; border-bottom: 1px solid var(--line); }
td { padding: 7px 8px; border-bottom: 1px solid var(--line); }
td.n, th.n { text-align: right; font-variant-numeric: tabular-nums; }
@media print { body { background: #fff; } main { border: 0; margin: 0; padding: 0; max-width: none; }
  tr { break-inside: avoid; } * { print-color-adjust: exact; -webkit-print-color-adjust: exact; } }
"""


def _tbl(headers: list[tuple], rows: list[list], empty: str) -> str:
    """headers: (title, cell class); cells are already-escaped HTML."""
    if not rows:
        return f'<p class="muted">{empty}</p>'
    head = "".join(f'<th class="{c}">{t}</th>' for t, c in headers)
    body = "".join("<tr>" + "".join(f'<td class="{headers[i][1]}">{c}</td>' for i, c in enumerate(r))
                   + "</tr>" for r in rows)
    return f'<div class="tbl-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def html_fragment(reps: list[OrgReport], include_ok: bool = False) -> str:
    e = lambda v: html.escape(_d(v))  # noqa: E731
    b = lambda lvl: f'<span class="b {lvl}">{lvl}</span>'  # noqa: E731
    s = summary(reps)

    def serials(f: Finding) -> str:
        if not f.serials:
            return ""
        return (f"<details><summary>{len(f.serials)} serial(s)</summary>"
                f'<span class="mono">{e(", ".join(f.serials))}</span></details>')

    kpi = "".join(
        f'<div class="kpi {cls if n else ""}"><div class="k-val">{n}</div><div class="k-lbl">{lbl}</div></div>'
        for n, lbl, cls in (
            (s["license_urgent"], "Orgs with urgent licenses", "bad"),
            (s["license_plan"], "Orgs with renewals to plan", ""),
            (s["eos_past"], "Devices past end of support", "bad"),
            (s["eos_soon"], "Approaching end of support", "warn"),
            (s["spare"], "Spare devices", ""),
            (s["errors"], "Orgs with incomplete data", "bad")))
    out = [f'<div class="kpis">{kpi}</div>']
    if s["errors"]:
        items = "".join(f"<li><b>{e(r.name)}</b>: {e(x)}</li>" for r in reps for x in r.errors)
        out.append(f'<div class="callout warn"><b>Incomplete data</b><ul style="margin:4px 0 0">{items}</ul></div>')
    if s["eox_missing"]:
        out.append(f'<div class="callout warn">{NO_EOX}</div>')

    out.append("<h3>Licenses</h3><p>Soonest first within each level.</p>")
    out.append(_tbl([("Level", ""), ("Organization", ""), ("Expires", "d"), ("Days left", "n"),
                     ("Qty", "n"), ("What", ""), ("Details", "")],
                    [[b(f.level), f"<b>{e(r.name)}</b>", e(f.day), e(f.days), f.quantity or "", e(f.item),
                      e(f.note) + serials(f)] for r, f in rows_of(reps, "License", include_ok)],
                    "No license expires within the chosen horizon."))
    out.append("<h3>End of support across all customers</h3><p>Summed per model, for budgets and stock.</p>")
    out.append(_tbl([("Level", ""), ("Model", ""), ("In use", "n"), ("Spare", "n"), ("Orgs", "n"),
                     ("End of sale", "d"), ("End of support", "d"), ("Days left", "n")],
                    [[b(m["level"]), f'<b>{e(m["model"])}</b>', m["used"], m["spare"] or "", m["orgs"],
                      e(m["sale"]), e(m["end"]), e(m["days"])] for m in fleet_eos(reps, include_ok)],
                    "No model with an end-of-life notice."))
    out.append("<h3>End of support per customer</h3><p>Hardware in use only.</p>")
    out.append(_tbl([("Level", ""), ("Organization", ""), ("Model", ""), ("In use", "n"),
                     ("End of support", "d"), ("Days left", "n"), ("Details", "")],
                    [[b(f.level), f"<b>{e(r.name)}</b>", e(f.item), f.quantity - f.spare, e(f.day),
                      e(f.days), e(f.note)] for r, f in rows_of(reps, "End of support", include_ok)
                     if f.quantity > f.spare], "None."))
    out.append("<h3>Spare hardware</h3><p>Claimed in the organization, but not added to any network.</p>")
    out.append(_tbl([("Organization", ""), ("Model", ""), ("Qty", "n"), ("Oldest claimed", "d"), ("Details", "")],
                    [[f"<b>{e(r.name)}</b>", e(f.item), f.quantity, e(f.day), e(f.note) + serials(f)]
                     for r, f in rows_of(reps, "Spare")], "No spare hardware."))
    return '<div class="life">' + "".join(out) + "</div>"


def html_page(reps: list[OrgReport], include_ok: bool = False) -> str:
    who = html.escape(reps[0].name) if len(reps) == 1 else f"{len(reps)} organizations"
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>Meraki licenses and lifecycle</title><style>{PAGE_CSS}{LEVEL_CSS}</style></head><body><main>"
            f'<h1>Meraki licenses and lifecycle</h1><div class="muted">{who} · {today()}</div>'
            f"{html_fragment(reps, include_ok)}</main></body></html>")


# ═══════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════
def _write(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    mc.info(f"  wrote {path}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_argument_group("report")
    g.add_argument("--license-days", type=int, default=180, help="license horizon in days (default 180)")
    g.add_argument("--eos-days", type=int, default=730, help="end-of-support horizon in days (default 730)")
    g.add_argument("--all", action="store_true", help="also list what is beyond the horizon (OK)")
    g.add_argument("--html", metavar="FILE", help="write a self-contained HTML report")
    g.add_argument("--csv", metavar="FILE", help="write all findings to CSV")
    g.add_argument("--devices-csv", metavar="FILE", help="write every device with its dates to CSV")
    g.add_argument("--csv-sep", default=";", help="CSV separator (default ';', which Norwegian Excel expects)")
    s = ap.add_argument_group("scope")
    s.add_argument("--org-ids", type=lambda x: set(x.split(",")))
    s.add_argument("--org-include", metavar="REGEX", help="include orgs matching regex")
    s.add_argument("--org-exclude", metavar="REGEX", help="exclude orgs matching regex")
    r = ap.add_argument_group("runtime")
    r.add_argument("--base-url", default=os.environ.get("MERAKI_BASE_URL", mc.DEFAULT_BASE_URL))
    r.add_argument("--workers", type=int, default=6, help="parallel orgs (default 6)")
    r.add_argument("--rate-limit", type=float, default=8.0, help="max API calls/sec per org (default 8, 0 disables)")
    r.add_argument("--keychain", metavar="SERVICE", help="read API key from macOS Keychain")
    r.add_argument("--key-cmd", metavar="CMD", help="command that prints the API key to stdout")
    r.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    key, _src = mc.resolve_api_key(key_cmd=args.key_cmd, keychain=args.keychain)
    if not key:
        sys.exit(f"No API key found. Set {mc.API_KEY_ENV}, --key-cmd, or --keychain.")
    api = mc.Meraki(key, args.base_url, args.verbose, rate_limit=args.rate_limit)
    try:
        reps = scan(api, args)
    except mc.ApiError as e:
        sys.exit(f"Could not list organizations: {e}")
    print_report(reps, args.all)
    print(mc.dim(f"  {api.calls} API calls"))
    if args.html:
        _write(args.html, html_page(reps, args.all))
    if args.csv:
        _write(args.csv, findings_csv(reps, args.all, args.csv_sep))
    if args.devices_csv:
        _write(args.devices_csv, devices_csv(reps, args.csv_sep))
    if any(r.errors for r in reps):
        return 1
    return 2 if any(r.level() in ("CRITICAL", "WARNING") for r in reps) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
