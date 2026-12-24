"""Mock of the Cisco Meraki Dashboard API v1 (MX/Z/MS/MR) for testing.

    python3 tests/mock_meraki.py 18601
    export MERAKI_BASE_URL=http://127.0.0.1:18601/api/v1
    export MERAKI_DASHBOARD_API_KEY=testkey_aaaaaaaaaaaaaaaaaaaa
"""
from __future__ import annotations

import copy
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

_id = [5000]


def V(short: str, rt: str = "stable") -> dict:
    _id[0] += 1
    return {"id": _id[0], "shortName": short, "firmware": "x", "releaseType": rt}


MX = {s: V("MX " + s) for s in ["18.211.6", "18.211.7", "18.107.13", "19.1.8"]}
MX["19.2.1b"] = V("MX 19.2.1", "beta")
MS = {s: V("MS " + s) for s in ["15.21.1", "17.1.4", "17.2.1"]}
MR = {s: V("MR " + s) for s in ["30.7.1", "31.1.6"]}
MR_RC = V("MR 31.1.6", "candidate")


def fw(cur: str, avail, nxt=None) -> dict:
    return {"cur": V(cur), "av": list(avail), "next": copy.deepcopy(nxt)}


ORGS = [
    {"id": "1", "name": "Acme Corp", "api": {"enabled": True}, "licensing": {"model": "co-term"}},
    {"id": "2", "name": "Beta Holdings (no API)", "api": {"enabled": False}},
    {"id": "3", "name": "Gamma Retail", "api": {"enabled": True}, "licensing": {"model": "per-device"}},
    {"id": "4", "name": "Delta Logistics", "api": {"enabled": True}, "licensing": {"model": "subscription"}},
    {"id": "5", "name": "Epsilon Health (clean)", "api": {"enabled": True}, "licensing": {"model": "co-term"}},
]

TEMPLATES = {
    "3": [{"id": "T_100", "name": "Retail-Branch-Template"}],
}

NETS = {
    "1": [
        {"id": "N1", "name": "Acme Oslo HQ", "timeZone": "Europe/Oslo", "tags": ["prod", "hq"]},
        {"id": "N2", "name": "Acme Bergen", "timeZone": "Europe/Oslo", "tags": ["canary", "branch"]},
        {"id": "N3", "name": "Acme New York", "timeZone": "America/New_York", "tags": ["branch"]},
        {"id": "N8", "name": "Acme Frozen Lab", "timeZone": "Europe/Oslo", "tags": ["no-auto-patch"]},
    ],
    "3": [
        {
            "id": "N4",
            "name": "Gamma HQ",
            "timeZone": "Europe/Oslo",
            "isBoundToConfigTemplate": True,
            "configTemplateId": "T_100",
            "tags": ["retail"],
        },
        {"id": "N5", "name": "Gamma Legacy", "timeZone": "Europe/Oslo", "tags": ["legacy"]},
    ],
    "4": [{"id": "N6", "name": "Delta Warehouse", "timeZone": "Europe/Stockholm", "tags": ["warehouse"]}],
    "5": [{"id": "N7", "name": "Epsilon Clinic", "timeZone": "Europe/Oslo", "tags": ["prod"]}],
}


def D(serial: str, model: str, nid: str, pt: str) -> dict:
    return {"serial": serial, "model": model, "networkId": nid, "productType": pt}


DEVICES = {
    "1": [
        D("A1", "MX67", "N1", "appliance"),
        D("A2", "MS120-8", "N1", "switch"),
        D("A3", "MS120-8", "N1", "switch"),
        D("A4", "MR36", "N1", "wireless"),
        D("A5", "Z4", "N2", "appliance"),
        D("A6", "MR46", "N2", "wireless"),
        D("A7", "MX68", "N3", "appliance"),
        D("A8", "MX67", "N8", "appliance"),
    ],
    "3": [
        D("G1", "MX95", "N4", "appliance"),
        D("G2", "MX64", "N5", "appliance"),
        D("G3", "MS225-24", "N5", "switch"),
    ],
    "4": [D("D1", "MR44", "N6", "wireless"), D("D2", "CW9166", "N6", "wireless")],
    "5": [D("E1", "MX75", "N7", "appliance")],
}

STAGED_NETS = {"N1"}


# --- Licenses and lifecycle (meraki_lifecycle.py); dates are relative to today -------------------
def day(n: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=n)).strftime("%Y-%m-%dT00:00:00Z")


def coterm(n: int) -> str:
    d = datetime.now(timezone.utc) + timedelta(days=n)
    return f"{d:%b} {d.day}, {d.year} UTC"


EOX = {  # model -> (status, end of sale, end of support), in days from today
    "MS120-8": ("endOfSale", -400, 600),
    "MX64": ("nearEndOfSupport", -900, 200),
    "MR33": ("endOfSupport", -2000, -120),
    "MS225-24": ("endOfSale", -100, 1700),
}
SPARES = {
    "1": [("S1", "MR33", -1500), ("S2", "MR33", -1400), ("S3", "MX67", -90)],
    "3": [("S4", "MR46", -30)],
}
OVERVIEW = {
    "1": {"status": "OK", "days": 45, "licensedDeviceCounts": {"MX67": 2, "MS120-8": 2, "wireless": 2}},
    "5": {"status": "OK", "days": 900, "licensedDeviceCounts": {"MX75": 1}},
}


def licenses() -> list:
    def lic(i, serial, state, start, dur, end, **kw):
        return {"id": str(i), "licenseType": "MX-ENT", "deviceSerial": serial, "networkId": kw.pop("net", None),
                "state": state, "activationDate": day(start) if start is not None else None,
                "durationInDays": dur, "totalDurationInDays": dur,
                "expirationDate": day(end) if end is not None else None, "headLicenseId": None, **kw}
    return [
        lic(1, "G1", "expiring", -345, 365, 20),
        lic(2, "G1", "recentlyQueued", None, 365, None, headLicenseId="1"),   # G1 is covered for 385 days
        lic(3, "G2", "expired", -375, 365, -10),                              # G3 has no license at all
        lic(4, None, "unusedActive", -30, 365, 335, licenseType="ENT"),
        lic(5, None, "unused", None, 365, None, licenseType="ENT"),
        lic(6, None, "unused", None, 365, None, licenseType="ENT"),
    ]


def subscriptions() -> list:
    def sub(i, name, status, start, end):
        return {"subscriptionId": i, "name": name, "status": status, "startDate": day(start), "endDate": day(end),
                "renewalRequested": False,
                "counts": {"seats": {"assigned": 2, "available": 3, "limit": 5}, "networks": 1, "organizations": 1}}
    return [sub("SUB1", "Delta wireless", "active", -265, 100), sub("SUB0", "Delta old", "expired", -900, -265)]


def inventory(org: str) -> list:
    rows = [{**d, "name": d["serial"], "claimedAt": day(-700)} for d in DEVICES.get(org, [])]
    rows += [{"serial": s, "model": m, "networkId": None, "productType": "", "name": "", "claimedAt": day(c)}
             for s, m, c in SPARES.get(org, [])]
    for r in rows:
        st, sale, sup = EOX.get(r["model"], (None, None, None))
        r.update({"mac": "00:00", "sku": r["model"] + "-HW", "orderNumber": "4C1", "licenseExpirationDate": None,
                  "eox": {"status": st, "endOfSaleAt": day(sale) if sale else None,
                          "endOfSupportAt": day(sup) if sup else None}})
    return rows


def _initial_fw() -> dict:
    return {
        "N1": {
            "appliance": fw("18.211.2", MX.values()),
            "switch": fw("17.1.2", MS.values()),
            "wireless": fw("31.1.3", MR.values()),
        },
        "N2": {
            "appliance": fw("18.211.2", MX.values()),
            "wireless": fw("30.7", MR.values()),
        },
        "N3": {"appliance": fw("18.107.10", MX.values())},
        "N4": {"appliance": fw("19.1.4", MX.values())},
        "N5": {
            "appliance": fw("17.10.8", [MX["18.107.13"]]),
            "switch": fw(
                "15.21",
                MS.values(),
                {"time": "2026-12-28T01:00:00Z", "toVersion": {"id": MS["15.21.1"]["id"]}},
            ),
        },
        "N6": {"wireless": fw("31.1.2", [MR_RC])},
        "N7": {"appliance": fw("19.1.8", MX.values())},
        "N8": {"appliance": fw("18.107.10", MX.values())},
    }


FW = _initial_fw()
STATE = {"hits": 0, "error_nets": set(), "error_lics": set(), "methods": set()}


def reset_state() -> None:
    FW.clear()
    FW.update(_initial_fw())
    STATE["hits"] = 0
    STATE["error_nets"].clear()
    STATE["error_lics"].clear()
    STATE["methods"].clear()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code: int, obj, headers=None):
        b = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def route(self, method: str):
        STATE["hits"] += 1
        STATE["methods"].add(method)
        u = urlparse(self.path)
        p = u.path.replace("/api/v1", "")
        q = parse_qs(u.query)

        if p == "/_reset":
            reset_state()
            return self.send(200, {"ok": True})
        if p == "/_drift":
            FW["N3"]["appliance"]["cur"] = MX["18.107.13"]
            return self.send(200, {"ok": True})
        if p == "/_cross_train_drift":
            # Moves N3 from 18.107.10 to vulnerable 18.211.2 (higher tuple, still vulnerable!)
            FW["N3"]["appliance"]["cur"] = V("MX 18.211.2")
            return self.send(200, {"ok": True})
        if p == "/_error_net":
            nid = q.get("id", ["N2"])[0]
            STATE["error_nets"].add(nid)
            return self.send(200, {"ok": True})

        if self.headers.get("Authorization") != "Bearer testkey_aaaaaaaaaaaaaaaaaaaa":
            return self.send(401, {"errors": ["Invalid API key"]})
        if STATE["hits"] == 6:
            return self.send(429, {"errors": ["Too many requests"]}, {"Retry-After": "0.1"})
        if p == "/organizations":
            return self.send(200, ORGS)
        if m := re.fullmatch(r"/organizations/(\w+)/inventory/devices", p):
            return self.send(200, inventory(m[1]))
        if m := re.fullmatch(r"/organizations/(\w+)/licenses/overview", p):
            ov = OVERVIEW.get(m[1])
            if m[1] in STATE["error_lics"] or not ov:
                return self.send(403, {"errors": ["Simulated access error"]})
            return self.send(200, {"status": ov["status"], "expirationDate": coterm(ov["days"]),
                                   "licensedDeviceCounts": ov["licensedDeviceCounts"]})
        if m := re.fullmatch(r"/organizations/(\w+)/licenses", p):
            if m[1] != "3":
                return self.send(400, {"errors": [f"Organization with ID {m[1]} does not support per-device licensing"]})
            return self.send(200, licenses())
        if p == "/administered/licensing/subscription/subscriptions":
            return self.send(200, subscriptions() if q.get("organizationIds[]") == ["4"] else [])
        if m := re.fullmatch(r"/organizations/(\w+)/configTemplates", p):
            return self.send(200, TEMPLATES.get(m[1], []))
        if m := re.fullmatch(r"/organizations/(\w+)/devices", p):
            types = q.get("productTypes[]", [])
            devs = [d for d in DEVICES.get(m[1], []) if not types or d["productType"] in types]
            start = int(q.get("startingAfter", ["0"])[0])
            page = devs[start : start + 3]
            hdr = {}
            if start + 3 < len(devs):
                nq = {k: v for k, v in q.items() if k != "startingAfter"}
                hdr["Link"] = (
                    f'<http://{self.headers["Host"]}/api/v1{p}?{urlencode(nq, doseq=True)}'
                    f'&startingAfter={start + 3}>; rel=next'
                )
            return self.send(200, page, hdr)
        if m := re.fullmatch(r"/organizations/(\w+)/devices/statuses", p):
            return self.send(
                200,
                [
                    {"serial": d["serial"], "status": "offline" if d["serial"] in ("A3", "D2") else "online"}
                    for d in DEVICES.get(m[1], [])
                ],
            )
        if m := re.fullmatch(r"/organizations/(\w+)/networks", p):
            return self.send(200, NETS.get(m[1], []))
        if m := re.fullmatch(r"/networks/(\w+)/firmwareUpgrades/staged/stages", p):
            nid = m[1]
            return self.send(200, [{"group": {"id": "SG1", "name": "Core Switches"}}] if nid in STAGED_NETS else [])
        if m := re.fullmatch(r"/networks/(\w+)/firmwareUpgrades", p):
            nid = m[1]
            if nid in STATE["error_nets"]:
                return self.send(403, {"errors": ["Simulated access error"]})
            if method == "PUT":
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if nid == "N4":
                    return self.send(400, {"errors": ["Firmware is managed by the configuration template"]})
                for prod, spec in body["products"].items():
                    nxt = spec.get("nextUpgrade") or {}
                    if not (nxt.get("toVersion") or {}).get("id"):
                        FW[nid][prod]["next"] = None
                    else:
                        FW[nid][prod]["next"] = nxt
                return self.send(200, {})
            return self.send(
                200,
                {
                    "timezone": "Europe/Oslo",
                    "products": {
                        k: {
                            "currentVersion": f["cur"],
                            "availableVersions": f["av"],
                            "nextUpgrade": f["next"] or {"time": "", "toVersion": {}},
                        }
                        for k, f in FW[nid].items()
                    },
                },
            )
        return self.send(404, {"errors": ["not found " + p]})

    def do_GET(self):
        self.route("GET")

    def do_PUT(self):
        self.route("PUT")


def start_mock(port: int = 0) -> tuple[ThreadingHTTPServer, int]:
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    return srv, srv.server_address[1]


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
