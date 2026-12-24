# Meraki MSP Toolkit

Emergency firmware vulnerability scanning and controlled patching across all organizations in a Cisco Meraki MSP account.
Supports **MX/Z** (appliance), **MS** (switch), **Catalyst** (`switchCatalyst`), **MR/CW** (wireless), and **MG** (cellular gateway).

- **Read-only discovery**: finds organizations and networks running vulnerable firmware, including offline devices, network tags, config templates, and switch staged upgrades
- **Release-train safe**: matches each network to the fixed release in its own release train (or an explicit single target version)
- **Explicit approval**: approve per **organization** and fine-tune per **network** before anything is modified
- **Controlled scheduling & cancellation**: schedule immediately or in each network's local time zone, split into `sequential`, `spread`, or `canary` waves, and cancel or postpone pending upgrades
- **Live verification & audit trail**: re-checks live Dashboard state immediately before every `PUT`, verifies the change afterwards, writes a local JSONL audit log, and exports CSV/Markdown reports

**Python 3.9+ standard library only** — zero pip packages or external dependencies.

## Files

| File | Description |
|---|---|
| `meraki_patch.py` | CLI: `scan`, `plan`, `approve`, `apply`, `cancel`, `status` |
| `meraki_web.py` | Local web UI sharing the exact same plan format as the CLI |
| `meraki_common.py` | Shared by all tools: API client, API key lookup, organization filters |
| `meraki_patch_web.py` | Shortcut to `meraki_web.py`, so the old command still works |
| `advisory.example.json` | Example security advisory policy file |
| `tests/mock_meraki.py` | Local mock of Meraki Dashboard API v1 for safe testing |
| `tests/test_meraki_*.py` | Automated unit & end-to-end test suite (`unittest`) |

## API Key Handling

The API key is never hard-coded, never written to disk, and never sent back to the browser. Supply it via any of:

1. **Environment variable**: `export MERAKI_DASHBOARD_API_KEY=...`
2. **Command (`--key-cmd` or `MERAKI_API_KEY_CMD`)**: works on Linux, macOS, and Windows with 1Password (`--key-cmd "op read op://Vault/Meraki/api-key"`), Bitwarden, `pass`, etc.
3. **macOS Keychain (`--keychain`)**:
   ```bash
   security add-generic-password -s meraki-api -a meraki -w
   ```
4. **Interactive prompt (`--ask-key`)** or the **API Key** popover in the web UI (kept in server memory only).

## Web UI

**📖 Full step-by-step guide with screenshots: [docs/WEB_UI.md](docs/WEB_UI.md)**

The simplest way to start needs no key setup at all:

```bash
./meraki_web.py
# → Open: http://127.0.0.1:8765/?token=…
```

Open the link printed in the terminal, click **Set API Key**, paste your Meraki API key and click
**Verify**. The key stays in server memory only until you click **Forget key** or stop the server.

![Review and approve targets](docs/images/06-review-approve.png)

Optionally load the key at startup instead:

```bash
./meraki_web.py --keychain meraki-api                          # macOS Keychain
./meraki_web.py --key-cmd "op read op://MSP/Meraki/api-key"    # 1Password / Bitwarden / pass
```

1. **Advisory & Scan Scope** — select product families, enter Cisco advisory fixed releases (or single target), or click **Fetch Versions from Meraki** to populate the latest stable release per train. Optionally filter by organization regex or Meraki network tags. Click **Scan Organizations** (read-only).
2. **Review & Approve Targets** — search/filter organizations, review KPIs (offline devices, template-bound or blocked networks), approve organizations, and toggle individual networks. Export CSV or copy a Markdown report at any time.
3. **Schedule or Cancel Upgrades** — choose time, time zone (`Each network's own` or fixed IANA zone), rollout wave size/strategy (`sequential`, `spread`, `canary`), run **Preview (Dry-Run)**, then type `UPGRADE` to schedule. Switch to **Cancel / Postpone** to clear or defer pending upgrades.
4. **Monitor Progress & Audit Trail** — track live completion with optional auto-refresh (`30s` / `60s`), export status CSV, and inspect the local JSONL audit trail.

The web server binds to `127.0.0.1` only, protects against DNS rebinding and CSRF, and requires the one-time token printed in the terminal. Plan files are stored in `./plans/` (override with `--plans-dir`).

## CLI

```bash
export MERAKI_DASHBOARD_API_KEY=...

# 1. Read-only scan (with optional CSV/Markdown export and tag filters)
./meraki_patch.py scan --policy advisory.example.json \
  --tag-exclude no-auto-patch,24-7 --csv scan.csv --markdown report.md

# 2. Scan and create a plan file with interactive or automated org approval
./meraki_patch.py plan --policy advisory.example.json -o patch.json

# 3. Adjust org or network-level approvals later
./meraki_patch.py approve patch.json --approve '/Acme|Contoso/' --exclude-networks '/HQ|24x7/'

# 4. Dry-run first, then schedule in canary waves
./meraki_patch.py apply patch.json --at "2026-12-22 02:00" \
  --batch-size 10 --batch-interval 20 --wave-strategy canary
./meraki_patch.py apply patch.json --at "2026-12-22 02:00" \
  --batch-size 10 --batch-interval 20 --wave-strategy canary --execute

# 5. Cancel or postpone pending upgrades if needed
./meraki_patch.py cancel patch.json --defer-days 7                 # dry-run
./meraki_patch.py cancel patch.json --defer-days 7 --execute

# 6. Monitor progress until DONE (auto-refresh every 60s)
./meraki_patch.py status patch.json --watch 60
```

Quick policy without a JSON file:

```bash
./meraki_patch.py scan --mx 18.107.13,18.211.6,19.1.8 --ms 17.1.4 --mr 31.1.6
```

Useful flags:
- `apply`: `--now`, `--tz Europe/Oslo` (default: each network's own zone), `--batch-size N`, `--batch-interval M`, `--wave-strategy sequential|spread|canary`, `--overwrite-existing`, `--max-networks N`, `--webhook URL`
- `cancel`: `--at "YYYY-MM-DD HH:MM"`, `--defer-days N`, `--all-scheduled`, `--webhook URL`
- Global runtime: `--rate-limit 8` (max API calls/sec per org), `--workers 6`, `--keychain SERVICE`, `--key-cmd CMD`
- Exit codes: `0` ok, `1` error/failed, `2` scan found unpatched/blocked networks or status not yet `DONE`.

## Policy File

```json
{
  "advisory": "cisco-sa-meraki-EXAMPLE-2026",
  "release_types": ["stable"],
  "prefer": "min",
  "allow_train_change": false,
  "products": {
    "appliance": { "models": ["MX*", "Z*"],  "fixed": ["18.107.13", "18.211.6", "19.1.8"] },
    "switch":    { "models": ["MS*"],        "fixed": ["15.21.1", "17.1.4"] },
    "wireless":  { "models": ["MR*", "CW*"], "fixed": ["30.7.1", "31.1.6"] }
  }
}
```

- `fixed`: first patched release **per release train**. Any network below the fix on that train is marked `AFFECTED`.
- `target`: alternative single version; any network below it is upgraded directly to that exact version.
- `prefer`: `min` = lowest release `>= fix` (smallest change), `max` = newest release in the same train.
- `release_types`: allowed channels (`stable`, `candidate`, `beta`).
- `allow_train_change`: when `true`, allows upgrading from an older/EoL train to the lowest newer fixed train.

## Known Limitations

- **Config templates**: Template-bound networks cannot be upgraded at the network level in Meraki; they are detected automatically, resolved to their template name, and flagged as `TEMPLATE` so you can upgrade the template in Dashboard.
- **Staged switch upgrades**: Networks with staged switch upgrade groups are detected and annotated with a warning; verify staged schedules in Dashboard.
- **Cancelling via API**: Some Meraki backends ignore empty `nextUpgrade` cancellation payloads; the tool always performs a live post-check and reports clearly if you should use **Postpone** (`--defer-days` / `--at`) or cancel in Dashboard.
- **MR wireless**: All access points in a wireless network reboot within the same upgrade window.
- **macOS + python.org Python**: Run `Install Certificates.command` if you encounter `CERTIFICATE_VERIFY_FAILED`.

## Testing

Run the automated test suite (no real Meraki credentials needed):

```bash
python3 -m unittest discover -s tests -v
```

Or run the mock server manually to test the CLI or Web UI interactively:

```bash
python3 tests/mock_meraki.py 18601 &
export MERAKI_BASE_URL=http://127.0.0.1:18601/api/v1
export MERAKI_DASHBOARD_API_KEY=testkey_aaaaaaaaaaaaaaaaaaaa
./meraki_patch.py scan --policy advisory.example.json
./meraki_web.py
```

Plan files and audit logs contain customer data and are excluded via `.gitignore`.
