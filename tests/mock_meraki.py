"""Mock of the Meraki Dashboard API v1 (MX/MS/MR) for testing meraki_patch.py.

    python3 tests/mock_meraki.py 18601
    export MERAKI_BASE_URL=http://127.0.0.1:18601/api/v1
    export MERAKI_DASHBOARD_API_KEY=testkey_aaaaaaaaaaaaaaaaaaaa
"""
import json, re, sys, copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

_id = [5000]
def V(short, rt="stable"):
    _id[0] += 1
    return {"id": _id[0], "shortName": short, "firmware": "x", "releaseType": rt}

MX = {s: V("MX " + s) for s in ["18.211.6", "18.211.7", "18.107.13", "19.1.8"]}
MX["19.2.1b"] = V("MX 19.2.1", "beta")
MS = {s: V("MS " + s) for s in ["15.21.1", "17.1.4", "17.2.1"]}
MR = {s: V("MR " + s) for s in ["30.7.1", "31.1.6"]}
MR_RC = V("MR 31.1.6", "candidate")

def fw(cur, avail, nxt=None):
    return {"cur": V(cur), "av": list(avail), "next": nxt}

ORGS = [
    {"id": "1", "name": "Kunde Alfa", "api": {"enabled": True}},
    {"id": "2", "name": "Kunde Beta (no API)", "api": {"enabled": False}},
    {"id": "3", "name": "Kunde Gamma", "api": {"enabled": True}},
    {"id": "4", "name": "Kunde Delta", "api": {"enabled": True}},
    {"id": "5", "name": "Kunde Epsilon (clean)", "api": {"enabled": True}},
]
NETS = {
    "1": [{"id": "N1", "name": "Alfa Oslo", "timeZone": "Europe/Oslo"},
          {"id": "N2", "name": "Alfa Bergen", "timeZone": "Europe/Oslo"},
          {"id": "N3", "name": "Alfa NY", "timeZone": "America/New_York"}],
    "3": [{"id": "N4", "name": "Gamma HQ", "timeZone": "Europe/Oslo", "isBoundToConfigTemplate": True},
          {"id": "N5", "name": "Gamma Old", "timeZone": "Europe/Oslo"}],
    "4": [{"id": "N6", "name": "Delta Lager", "timeZone": "Europe/Stockholm"}],
    "5": [{"id": "N7", "name": "Epsilon", "timeZone": "Europe/Oslo"}],
}
def D(serial, model, nid, pt): return {"serial": serial, "model": model, "networkId": nid, "productType": pt}
DEVICES = {
    "1": [D("A1", "MX67", "N1", "appliance"), D("A2", "MS120-8", "N1", "switch"),
          D("A3", "MS120-8", "N1", "switch"), D("A4", "MR36", "N1", "wireless"),
          D("A5", "MX85", "N2", "appliance"), D("A6", "MR46", "N2", "wireless"),
          D("A7", "MX68", "N3", "appliance")],
    "3": [D("G1", "MX95", "N4", "appliance"), D("G2", "MX64", "N5", "appliance"),
          D("G3", "MS225-24", "N5", "switch")],
    "4": [D("D1", "MR44", "N6", "wireless"), D("D2", "CW9166", "N6", "wireless")],
    "5": [D("E1", "MX75", "N7", "appliance")],
}
FW = {
    "N1": {"appliance": fw("18.211.2", MX.values()), "switch": fw("17.1.2", MS.values()),
           "wireless": fw("31.1.3", MR.values())},
    "N2": {"appliance": fw("18.211.6", MX.values()), "wireless": fw("30.7", MR.values())},
    "N3": {"appliance": fw("18.107.10", MX.values())},
    "N4": {"appliance": fw("19.1.4", MX.values())},
    "N5": {"appliance": fw("17.10.8", [MX["18.107.13"]]), "switch": fw("15.21", MS.values(),
           {"time": "2026-11-20T01:00:00Z", "toVersion": {"id": MS["15.21.1"]["id"]}})},
    "N6": {"wireless": fw("31.1.2", [MR_RC])},
    "N7": {"appliance": fw("19.1.8", MX.values())},
}
STATE = {"hits": 0}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, obj, headers=None):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)

    def route(self, method):
        STATE["hits"] += 1
        u = urlparse(self.path); p = u.path.replace("/api/v1", ""); q = parse_qs(u.query)
        if self.headers.get("Authorization") != "Bearer testkey_aaaaaaaaaaaaaaaaaaaa":
            return self.send(401, {"errors": ["Invalid API key"]})
        if STATE["hits"] == 6:
            return self.send(429, {"errors": ["Too many requests"]}, {"Retry-After": "1"})
        if p == "/organizations":
            return self.send(200, ORGS)
        if m := re.fullmatch(r"/organizations/(\w+)/devices", p):
            types = q.get("productTypes[]", [])
            devs = [d for d in DEVICES.get(m[1], []) if not types or d["productType"] in types]
            start = int(q.get("startingAfter", ["0"])[0]); page = devs[start:start + 3]; hdr = {}
            if start + 3 < len(devs):
                nq = {k: v for k, v in q.items() if k != "startingAfter"}
                from urllib.parse import urlencode
                hdr["Link"] = f'<http://{self.headers["Host"]}/api/v1{p}?{urlencode(nq, doseq=True)}&startingAfter={start+3}>; rel=next'
            return self.send(200, page, hdr)
        if m := re.fullmatch(r"/organizations/(\w+)/devices/statuses", p):
            return self.send(200, [{"serial": d["serial"], "status": "offline" if d["serial"] in ("A3", "D2") else "online"}
                                   for d in DEVICES.get(m[1], [])])
        if m := re.fullmatch(r"/organizations/(\w+)/networks", p):
            return self.send(200, NETS.get(m[1], []))
        if m := re.fullmatch(r"/networks/(\w+)/firmwareUpgrades", p):
            nid = m[1]
            if method == "PUT":
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if nid == "N4":
                    return self.send(400, {"errors": ["Firmware is managed by the configuration template"]})
                for prod, spec in body["products"].items():
                    FW[nid][prod]["next"] = spec["nextUpgrade"]
                return self.send(200, {})
            return self.send(200, {"timezone": "Europe/Oslo", "products": {
                k: {"currentVersion": f["cur"], "availableVersions": f["av"],
                    "nextUpgrade": f["next"] or {"time": "", "toVersion": {}}}
                for k, f in FW[nid].items()}})
        if p == "/_drift":                       # test hook: N3 upgraded behind our back
            FW["N3"]["appliance"]["cur"] = MX["18.107.13"]; return self.send(200, {})
        return self.send(404, {"errors": ["not found " + p]})

    def do_GET(self): self.route("GET")
    def do_PUT(self): self.route("PUT")

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
