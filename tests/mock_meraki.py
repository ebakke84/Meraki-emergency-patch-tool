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
    {"id": "1", "name": "Acme Corp", "api": {"enabled": True}},
    {"id": "2", "name": "Beta Holdings (no API)", "api": {"enabled": False}},
    {"id": "3", "name": "Gamma Retail", "api": {"enabled": True}},
    {"id": "4", "name": "Delta Logistics", "api": {"enabled": True}},
    {"id": "5", "name": "Epsilon Health (clean)", "api": {"enabled": True}},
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
STATE = {"hits": 0, "error_nets": set()}


def reset_state() -> None:
    FW.clear()
    FW.update(_initial_fw())
    STATE["hits"] = 0
    STATE["error_nets"].clear()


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
