# Web UI guide

A step-by-step guide to patching a Meraki fleet with `meraki_patch_web.py`: from starting
the server to scheduling upgrades and following them until every network is `DONE`.

> Screenshots in this guide were taken against the bundled mock API (`tests/mock_meraki.py`),
> so the organization and network names are fictional.

**Contents**

1. [Quick start](#quick-start)
2. [Before you begin](#before-you-begin)
3. [Step 0: Start the server](#step-0-start-the-server)
4. [Step 1: Enter the API key](#step-1-enter-the-api-key)
5. [Step 2: Advisory and scan](#step-2-advisory-and-scan)
6. [Step 3: Review and approve](#step-3-review-and-approve)
7. [Step 4: Schedule (or cancel)](#step-4-schedule-or-cancel)
8. [Step 5: Monitor and audit](#step-5-monitor-and-audit)
9. [Saved plans and the CLI](#saved-plans-and-the-cli)
10. [Stopping the server](#stopping-the-server)
11. [Troubleshooting](#troubleshooting)

---

## Quick start

You do **not** need to configure the API key before starting. The quickest way:

```bash
cd meraki-emergency-patch-tool
./meraki_patch_web.py
```

1. Open the `http://127.0.0.1:8765/?token=…` link printed in the terminal.
2. Click **Set API Key** (top right), paste your Meraki API key and click **Verify**.
3. Fill in the advisory, click **Scan Organizations**, approve, preview, and schedule.

The key lives only in the server's memory. Stop the server (`Ctrl+C`) or click **Forget key**
and it is gone.

---

## Before you begin

**Requirements**

- Python 3.9 or newer (`python3 --version`). No pip packages.
- A browser on the same machine as the server.

**Get the code**

```bash
cd ~/Projects
git clone https://github.com/ebakke84/meraki-emergency-patch-tool.git
cd meraki-emergency-patch-tool
```

**A Meraki API key**

- Create the key in Dashboard under **Organization → Configure → API & Webhooks → API keys and access →
  Generate API Key**, or from **My Profile → API access**.
- The key inherits the permissions of the admin who created it and covers every organization that
  admin can access. For an MSP, create it with an account that is admin in all customer orgs.
- **Full** organization admin is needed to schedule upgrades. A **read-only** admin key is enough
  for scanning, version inventory, and status.
- SAML/SSO admins cannot create API keys; use a local Dashboard account.
- Dashboard shows the key only once. Store it in your password manager.

---

## Step 0: Start the server

```bash
./meraki_patch_web.py
```

![Terminal after starting the web server](images/00-terminal-start.png)

The server prints a one-time link with a random **token**. Cmd-click (macOS) or Ctrl-click it.
The token changes every time the server starts, so always use the latest link. Opening
`http://127.0.0.1:8765/` without the token gives *401 Unauthorized*.

You land on the start page. The guide at the top can be hidden with **Hide guide**.

![Start page](images/01-start-page.png)

### Useful start options

| Option | What it does |
|---|---|
| `--port 8800` | Use another port if 8765 is busy |
| `--plans-dir ~/meraki-plans` | Keep plan files in a fixed folder (default `./plans`) |
| `--keychain meraki-api` | Read the key from macOS Keychain at start (no typing in the browser) |
| `--key-cmd "op read op://MSP/Meraki/api-key"` | Read the key from 1Password, Bitwarden, `pass`, … |
| `--ask-key` | Type the key hidden in the terminal at start |
| `--rate-limit 8` | Max API calls per second per organization (default 8) |

All key options are optional. Without them you enter the key in the browser (next step).

---

## Step 1: Enter the API key

Click **Set API Key** in the top right corner, paste the key and click **Verify**.

![Entering the API key](images/02-api-key-enter.png)

The server tests the key against Dashboard. When it works, the dot turns green and you see how
many organizations the key can reach:

![API key connected](images/03-api-key-connected.png)

- The key is kept in the server's memory only: never written to disk, never in plan files or
  audit logs, and never sent back to the browser (only the last four characters are shown).
- **Forget key** removes it immediately. Stopping the server does the same.
- If **Verify** shows an error instead, see [Troubleshooting](#troubleshooting).

---

## Step 2: Advisory and scan

This step defines **what counts as vulnerable** and scans every organization. Scanning is
read-only: nothing is changed in Dashboard.

### 2a. Choose products and target versions

Each product card (MX, MS, CAT, MR, MG) has:

- **Checkbox**: include this product in the scan. Untick products the advisory does not cover.
- **Fixed per train / Single target**:
  - *Fixed per train* (normal): enter the **first fixed release for each release train**, exactly as
    listed in Cisco's advisory, e.g. `18.107.13, 18.211.6, 19.1.8`. A network on 18.211.2 is
    upgraded to the 18.2 fix, not moved to 19.x.
  - *Single target*: one version; everything below it is upgraded straight to that version.
- **Model globs**: which models to include, e.g. `MX67*,MX68*` if the advisory only affects those.

### 2b. Don't have the versions? Fetch them from Meraki

Click **Fetch Versions from Meraki**. The tool reads, for every network, what it runs now and what
Meraki offers, and shows a table per product and release train:

![Live fleet firmware inventory](images/04-fetch-versions.png)

| Column | Meaning |
|---|---|
| Train | Release train (e.g. MX 18.2 = 18.2xx releases) |
| Nets / Orgs | How many networks and organizations run this train |
| Currently running | Versions in use, with counts |
| Latest stable | Newest stable release Meraki offers on this train |
| Behind | Networks running something older than latest stable |
| Candidate / Beta | Newer releases on other channels, if any |

Click **Use latest stable for MX** (or **Apply latest stable to all products**) to fill in the
target versions:

![Target versions filled in](images/05-fixed-versions-filled.png)

> **Latest stable is not always "the fix".** If the advisory says the 18.2 fix is 18.211.6 and the
> latest stable is 18.211.7, everything below 18.211.7 will be upgraded. That is usually fine, but
> the advisory is the source of truth. A train with no newer stable (end-of-life) gets its own
> current version as target, which makes those networks count as OK. If the advisory says that
> train is vulnerable, delete its version from the field and enable **Allow train change**.

### 2c. Scope and options

| Field | Use |
|---|---|
| Advisory ID | Label stored in the plan, exports and audit log, e.g. `cisco-sa-meraki-mx-vpn-2026` |
| Org include / exclude (regex) | Limit the scan to some customers, e.g. `Acme\|Contoso`. Empty = all orgs |
| Network tags include / exclude | e.g. exclude `no-auto-patch,24-7` |
| Version pick | **Lowest fixed release (min)**: smallest change (recommended). **Newest in train (max)** |
| Channels | Normally only **stable**. Enable *candidate* only if Cisco published the fix as RC |
| Allow train change | Off: networks on a train without a fix are **blocked**. On: they move to the lowest newer fixed train |

**Load Policy JSON / Save Policy JSON** reads or writes the same policy file format the CLI uses
(see `advisory.example.json`), so an advisory can be prepared once and reused.

Click **Scan Organizations**. Progress is shown per organization, and the result is saved as a
plan file (`plans/patch-YYYYMMDD-HHMMSS.json`).

---

## Step 3: Review and approve

Nothing is upgraded unless it is **approved** here.

![Review and approve](images/06-review-approve.png)

- **KPI tiles**: organizations in the plan, approved organizations and networks, affected and
  offline devices, and blocked or template-bound networks.
- **Search and filters**: *Needs action*, *Approved*, *Blocked / Template*, *Has offline*, *Errors*.
- **Checkbox on an organization**: approve the whole organization.
- **Click an organization name** to expand it. Each network can be ticked on or off on its own,
  for example to leave a 24/7 site out. Tags and the site's time zone are shown under the name.
- **Export CSV / Copy Markdown**: report for the customer or the change request.

Approvals are saved to the plan file immediately.

### States

| State | Meaning |
|---|---|
| `AFFECTED` | Vulnerable, and a fixed release is available. Can be scheduled |
| `OK` | Already at or above the fix |
| `SCHEDULED` | A fixing upgrade is already scheduled in Dashboard |
| `NO_TARGET` | Vulnerable but no allowed fixed release is offered (EoL train, only candidate, unsupported model) |
| `TEMPLATE` | Bound to a config template. Upgrade the template in Dashboard |
| `UNKNOWN` / `ERROR` | Could not read the version or the API call failed |

Notes such as *staged upgrades configured* or *1 off(line)* are worth reading before you continue.
Offline devices upgrade when they come back online.

---

## Step 4: Schedule (or cancel)

### Schedule Upgrades

![Dry-run preview](images/07-schedule-preview.png)

| Field | Use |
|---|---|
| When | **At date & time** for a maintenance window, **Now (+5 min)** for emergencies |
| Date & time | Start of the window |
| Time zone | **Each network's own time zone** (default): 02:00 means 02:00 local time at every site. A fixed zone (e.g. Europe/Oslo) starts every site at the same instant |
| Networks per wave | Split into batches. `0` = all at once |
| Minutes between waves | Gap between batches |
| Wave strategy | **Sequential** (org by org), **Spread** (round-robin so one customer doesn't reboot all sites together), **Canary first** (one site per org in wave 1, preferring `canary`/`test` tags) |
| Webhook URL | Optional Slack, Teams or JSON webhook notified when scheduling completes |
| Overwrite existing scheduled upgrade | Off: networks with another upgrade already scheduled are skipped. On: replace it |

1. Click **Preview (Dry-Run)**. The tool re-checks the live state of every approved network and shows
   exactly what would be scheduled and when, in each site's local time. Nothing is changed.
2. Type `UPGRADE` in the box and click **Schedule Upgrades**.

![Upgrades scheduled](images/08-schedule-executed.png)

Right before each change the live state is checked again: networks that were upgraded in the
meantime, already scheduled, or whose target is no longer offered are skipped with a reason. After
each change the schedule is read back from Dashboard to verify it, and everything is written to
the audit log.

Running **Schedule Upgrades** again is safe: already scheduled networks are skipped.

### Cancel / Postpone

The **Cancel / Postpone** tab removes or moves upgrades that are scheduled but not yet run:

- **Cancel pending upgrades**: clears the schedule.
- **Postpone pending upgrades**: moves it by a number of days or to a new date and time.

It works the same way: preview first, then confirm. Some Meraki backends ignore cancellation via
the API. The tool checks afterwards and tells you if you should postpone instead or cancel in
Dashboard.

---

## Step 5: Monitor and audit

### Live Status

![Live status](images/09-status.png)

Click **Refresh Status**, or set **Auto-refresh** to 30 or 60 seconds during the maintenance window.

| State | Meaning |
|---|---|
| `SCHEDULED` | Waiting for its time |
| `DONE` | Running the target version |
| `OVERDUE` | Scheduled time has passed but not yet on target (often an offline device) |
| `PENDING` | Not scheduled (skipped or cancelled) |

**Export Status CSV** gives a report you can send to the customer.

### Audit Log

![Audit log](images/10-audit.png)

Every schedule, cancel and postpone operation, with timestamp, network and result. Stored next to
the plan as `plans/patch-…-audit.jsonl`.

---

## Saved plans and the CLI

- **Saved Plans** (top bar) lists earlier plans. Open one to continue where you left off, for
  example to check status the next morning.
- The web UI and `meraki_patch.py` use the same plan files. You can scan in the browser and run
  `./meraki_patch.py status plans/patch-….json --watch 60` in a terminal, or the other way round.
- Plan files and audit logs contain customer names, networks and serials. They are excluded from
  git via `.gitignore`. Keep them out of shared folders.

---

## Stopping the server

Press `Ctrl+C` in the terminal. The API key is dropped from memory. Plans and audit logs stay in
`plans/`. Upgrades already scheduled in Dashboard still run: stopping the server does not cancel
them.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `401` / "use the link with token" | Opened without token or with a link from an earlier run. Use the latest link from the terminal |
| **Verify** fails with `CERTIFICATE_VERIFY_FAILED` | python.org Python on macOS lacks root certificates. Run `open "/Applications/Python 3.x/Install Certificates.command"` (use your version, e.g. `Python 3.14`). Or: `python3 -m pip install --user certifi` and `export SSL_CERT_FILE="$(python3 -m certifi)"` |
| Same error, but certificates are installed | TLS inspection on your network (e.g. FortiGate deep inspection). Check with `openssl s_client -connect api.meraki.com:443 </dev/null 2>/dev/null \| grep -i issuer`. Exempt `api.meraki.com` from inspection, or point `SSL_CERT_FILE` at a bundle that includes the firewall CA |
| Key rejected (`401`/`403`) | Wrong key, revoked key, or the admin lacks access to the orgs |
| Some orgs missing from the scan | The key's admin is not admin in those orgs, or API access is disabled in the org (shown in the terminal as skipped) |
| Scheduling fails with `TEMPLATE` | Network is bound to a config template. Upgrade the template in Dashboard |
| `Address already in use` | Another instance is running. Stop it or use `--port 8800` |
| Need details | Errors are also printed in the terminal running the server |

### Running on a shared server

The server binds to `127.0.0.1` by default. To offer it to colleagues, run it behind a reverse
proxy (e.g. nginx) **with its own login**, and start it with
`--host 0.0.0.0 --public-host patch.example.com`. Supply the key with `--key-cmd` or an environment
file readable only by the service user, never on the command line.
