# Firmware patching

`meraki_patch.py` finds networks running vulnerable firmware in every organization, lets you approve who gets
patched, and schedules the upgrades in Dashboard. Use it when Cisco publishes a security advisory for Meraki.

The first part follows the **Firmware patching** tab in the web UI. The [command line](#command-line) does the same
and uses the same plan files. To start the web UI and connect an API key, see [WEB_UI.md](WEB_UI.md).

**Contents:**
[1. Advisory and scan](#step-1-advisory-and-scan) ·
[2. Review and approve](#step-2-review-and-approve) ·
[3. Schedule or cancel](#step-3-schedule-or-cancel) ·
[4. Monitor and audit](#step-4-monitor-and-audit) ·
[Saved plans](#saved-plans-and-the-cli) ·
[Command line](#command-line) ·
[Policy file](#policy-file) ·
[Limitations](#known-limitations)

> **What can change in Dashboard:** only step 3, only for approved networks, and only after you type `UPGRADE`,
> `CANCEL` or `POSTPONE` (or pass `--execute` on the command line). Everything else only reads.

The screenshots use the bundled mock API, so all customer names are fictional.

---

## Step 1: Advisory and scan

This step defines **what counts as vulnerable** and scans every organization. Scanning is
read-only: nothing is changed in Dashboard.

### 1a. Choose products and target versions

Each product card (MX, MS, CAT, MR, MG) has:

- **Checkbox**: include this product in the scan. Untick products the advisory does not cover.
- **Fixed per train / Single target**:
  - *Fixed per train* (normal): enter the **first fixed release for each release train**, exactly as
    listed in Cisco's advisory, e.g. `18.107.13, 18.211.6, 19.1.8`. A network on 18.211.2 is
    upgraded to the 18.2 fix, not moved to 19.x.
  - *Single target*: one version; everything below it is upgraded straight to that version.
- **Model globs**: which models to include, e.g. `MX67*,MX68*` if the advisory only affects those.

### 1b. Don't have the versions? Fetch them from Meraki

Click **Fetch Versions from Meraki**. The tool reads, for every network, what it runs now and what
Meraki offers, and shows a table per product and release train:

![Live fleet firmware inventory](images/patch-versions.png)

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

![Target versions filled in](images/patch-targets.png)

> **Latest stable is not always "the fix".** If the advisory says the 18.2 fix is 18.211.6 and the
> latest stable is 18.211.7, everything below 18.211.7 will be upgraded. That is usually fine, but
> the advisory is the source of truth. A train with no newer stable (end-of-life) gets its own
> current version as target, which makes those networks count as OK. If the advisory says that
> train is vulnerable, delete its version from the field and enable **Allow train change**.

### 1c. Scope and options

| Field | Use |
|---|---|
| Advisory ID | Label stored in the plan, exports and audit log, e.g. `cisco-sa-meraki-mx-vpn-2026` |
| Org include / exclude (regex) | Limit the scan to some customers, e.g. `Acme\|Contoso`. Empty = all orgs |
| Network tags include / exclude | e.g. exclude `no-auto-patch,24-7` |
| Version pick | **Lowest fixed release (min)**: smallest change (recommended). **Newest in train (max)** |
| Channels | Normally only **stable**. Enable *candidate* only if Cisco published the fix as RC |
| Allow train change | Off: networks on a train without a fix are **blocked**. On: they move to the lowest newer fixed train |

**Load Policy JSON / Save Policy JSON** reads or writes the same policy file format the CLI uses
(see [`advisory.example.json`](../advisory.example.json)), so an advisory can be prepared once and reused.

Click **Scan Organizations**. Progress is shown per organization, and the result is saved as a
plan file (`plans/patch-YYYYMMDD-HHMMSS.json`).

---

## Step 2: Review and approve

Nothing is upgraded unless it is **approved** here.

![Review and approve](images/patch-approve.png)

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

## Step 3: Schedule (or cancel)

### Schedule Upgrades

![Dry-run preview](images/patch-preview.png)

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

![Upgrades scheduled](images/patch-scheduled.png)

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

## Step 4: Monitor and audit

### Live Status

![Live status](images/patch-status.png)

Click **Refresh Status**, or set **Auto-refresh** to 30 or 60 seconds during the maintenance window.

| State | Meaning |
|---|---|
| `SCHEDULED` | Waiting for its time |
| `DONE` | Running the target version |
| `OVERDUE` | Scheduled time has passed but not yet on target (often an offline device) |
| `PENDING` | Not scheduled (skipped or cancelled) |

**Export Status CSV** gives a report you can send to the customer.

### Audit Log

![Audit log](images/patch-audit.png)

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

## Command line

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
./meraki_patch.py apply patch.json --at "2027-01-12 02:00" \
  --batch-size 10 --batch-interval 20 --wave-strategy canary
./meraki_patch.py apply patch.json --at "2027-01-12 02:00" \
  --batch-size 10 --batch-interval 20 --wave-strategy canary --execute

# 5. Cancel or postpone pending upgrades if needed
./meraki_patch.py cancel patch.json --defer-days 7                 # dry-run
./meraki_patch.py cancel patch.json --defer-days 7 --execute

# 6. Monitor progress until DONE (auto-refresh every 60s)
./meraki_patch.py status patch.json --watch 60
```

Without a policy file:

```bash
./meraki_patch.py scan --mx 18.107.13,18.211.6,19.1.8 --ms 17.1.4 --mr 31.1.6
```

| Command | Changes Dashboard? | Useful options |
|---|---|---|
| `scan` | No | `--all`, `--csv FILE`, `--markdown FILE`, `--tag-include`, `--tag-exclude` |
| `plan` | No, writes a plan file | `-o FILE`, `--approve all\|none\|1,3-5\|/regex/` |
| `approve` | No, updates the plan file | `--include-networks`, `--exclude-networks` |
| `apply` | Only with `--execute` | `--now`, `--at`, `--tz`, `--batch-size`, `--batch-interval`, `--wave-strategy sequential\|spread\|canary`, `--overwrite-existing`, `--max-networks`, `--webhook` |
| `cancel` | Only with `--execute` | `--at`, `--defer-days`, `--all-scheduled`, `--webhook` |
| `status` | No | `--watch SECS`, `--csv FILE`, `--webhook` |

`--org-include REGEX`, `--org-exclude REGEX` and `--org-ids` limit `scan` and `plan` to some customers.

Exit codes: `0` ok, `1` error or failed, `2` unpatched or blocked networks found, or status not yet `DONE`.

---

## Policy file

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

## Known limitations

- **Config templates**: Template-bound networks cannot be upgraded at the network level in Meraki; they are detected automatically, resolved to their template name, and flagged as `TEMPLATE` so you can upgrade the template in Dashboard.
- **Staged switch upgrades**: Networks with staged switch upgrade groups are detected and annotated with a warning; verify staged schedules in Dashboard.
- **Cancelling via API**: Some Meraki backends ignore empty `nextUpgrade` cancellation payloads; the tool always performs a live post-check and reports clearly if you should use **Postpone** (`--defer-days` / `--at`) or cancel in Dashboard.
- **MR wireless**: All access points in a wireless network reboot within the same upgrade window.
- **macOS + python.org Python**: Run `Install Certificates.command` if you encounter `CERTIFICATE_VERIFY_FAILED`.
