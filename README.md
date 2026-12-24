# Meraki MSP Toolkit

Tools for running many Cisco Meraki organizations from one place. Each tool works on the command line and in a shared
local web UI.

| Tool | What it does | Changes Dashboard? | Guide |
|---|---|---|---|
| **Firmware patching**<br>`meraki_patch.py` | Finds vulnerable firmware in every organization, lets you approve per customer and network, and schedules the upgrades | Only what you approve and confirm | [PATCHING.md](docs/PATCHING.md) |
| **Licenses & lifecycle**<br>`meraki_lifecycle.py` | Lists licenses about to expire, hardware near end of support, and spare devices | Never | [LIFECYCLE.md](docs/LIFECYCLE.md) |

**Python 3.9+ standard library only.** No pip packages.

![Licenses and lifecycle report](docs/images/lifecycle-report.png)

## Get started

```bash
git clone https://github.com/ebakke84/meraki-msp-toolkit.git
cd meraki-msp-toolkit
./meraki_web.py
```

Open the link printed in the terminal, click **Set API Key**, and pick a tool in the tabs at the top.
[WEB_UI.md](docs/WEB_UI.md) covers start options, running it on a server, and troubleshooting.

On the command line:

```bash
export MERAKI_DASHBOARD_API_KEY=...

./meraki_patch.py scan --policy advisory.example.json      # who runs vulnerable firmware?
./meraki_lifecycle.py --html lifecycle-report.html         # what expires, and when?
```

Both commands only read. Upgrades are scheduled with `meraki_patch.py apply … --execute`, see
[PATCHING.md](docs/PATCHING.md#command-line).

## API key

The key is never hard-coded, written to disk, or sent back to the browser. All tools accept it from:

| Source | How |
|---|---|
| Environment | `export MERAKI_DASHBOARD_API_KEY=...` |
| Password manager | `--key-cmd "op read op://MSP/Meraki/api-key"` or `MERAKI_API_KEY_CMD` |
| macOS Keychain | `--keychain meraki-api`, after `security add-generic-password -s meraki-api -a meraki -w` |
| Terminal prompt | `./meraki_web.py --ask-key` |
| Browser | **Set API Key** in the web UI, kept in server memory only |

The web server listens on `127.0.0.1` only, needs the one-time token from the terminal, and protects against DNS
rebinding and cross-site requests.

## Files

| File | |
|---|---|
| `meraki_patch.py` | Firmware patching |
| `meraki_lifecycle.py` | Licenses & lifecycle |
| `meraki_web.py` | Web UI for both |
| `meraki_common.py` | Shared: API client, key lookup, organization filters, terminal output |
| `meraki_patch_web.py` | Shortcut to `meraki_web.py`, so the old command still works |
| `advisory.example.json` | Example policy for the patch tool |
| `docs/` | One guide per tool, plus the web UI |
| `tests/` | Tests and a mock of the Meraki API |

The tools do not depend on each other. A new one imports `meraki_common.py` and gets its own guide in `docs/`.

**Keep customer data out of git.** Plans, audit logs and reports contain customer names and serials. `.gitignore`
excludes `plans/`, `patch-*.json`, `*-audit.jsonl`, `lifecycle-*` and `meraki-lifecycle-*`. Files you give other names
are not excluded.

## Testing

No Meraki account needed:

```bash
python3 -m unittest discover -s tests
```

To try the tools by hand against fictional customers:

```bash
python3 tests/mock_meraki.py 18601 &
export MERAKI_BASE_URL=http://127.0.0.1:18601/api/v1
export MERAKI_DASHBOARD_API_KEY=testkey_aaaaaaaaaaaaaaaaaaaa
./meraki_web.py
```
