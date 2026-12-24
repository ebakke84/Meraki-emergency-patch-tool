# Licenses & lifecycle

`meraki_lifecycle.py` answers three questions across every organization:

1. Which licenses are about to expire, or already have?
2. Which hardware is near or past end of support?
3. Which devices are claimed but not in use?

It is **read-only**: it only sends `GET` requests and never changes anything in Dashboard.

**Contents:** [Web UI](#web-ui) · [Command line](#command-line) · [Levels](#levels) ·
[How licenses are read](#how-licenses-are-read) · [Exports](#exports) · [Good to know](#good-to-know)

The screenshots use the bundled mock API, so all customer names are fictional.

---

## Web UI

Start the server and connect a key as described in [WEB_UI.md](WEB_UI.md), then open the **Licenses & lifecycle** tab.

![Running the report](images/lifecycle-run.png)

| Field | Use |
|---|---|
| Include / exclude orgs (regex) | Limit the report, e.g. `^Acme` for one customer. Empty = all |
| License horizon | How far ahead to list expiring licenses. Default 180 days |
| End-of-support horizon | How far ahead to list hardware. Default 730 days, enough for next year's budget |
| Also list what is beyond the horizon | Show everything, including `OK` |

Click **Run report**. The result has four tables: licenses, end of support summed per model, end of support per
customer, and spare hardware. The filter box searches customer, model and serial number.

![The finished report](images/lifecycle-report.png)

The report is kept in the server's memory only (the last five). Export it if you want to keep it.

---

## Command line

```bash
export MERAKI_DASHBOARD_API_KEY=...

# Findings in the terminal
./meraki_lifecycle.py

# Report for one customer
./meraki_lifecycle.py --org-include '^Acme' --html lifecycle-acme.html

# Everything to Excel
./meraki_lifecycle.py --csv lifecycle-findings.csv --devices-csv lifecycle-devices.csv

# Look further ahead: licenses one year, hardware three years
./meraki_lifecycle.py --license-days 365 --eos-days 1095 --html lifecycle-budget.html
```

`--keychain`, `--key-cmd`, `--rate-limit` and `--workers` work as in the other tools. `--all` includes `OK`.

Exit codes make it usable from a scheduled job: `0` nothing urgent, `1` error or incomplete data, `2` at least one
`CRITICAL` or `WARNING`.

---

## Levels

| Level | Licenses | Hardware |
|---|---|---|
| `CRITICAL` | Expired, not compliant, or ends within 30 days | In use past end of support |
| `WARNING` | Ends within 90 days, missing, or running without being assigned to a device | End of support within a year |
| `PLAN` | Ends within the license horizon | End of support within the hardware horizon |
| `INFO` | Unassigned licenses that have not started, subscriptions not started | End of sale announced, or old hardware that is not in use |
| `OK` | Beyond the horizon | Beyond the horizon |

---

## How licenses are read

The licensing model is detected per organization.

| Model | What is reported |
|---|---|
| **Co-termination** | One end date for the whole organization, with the license counts from Dashboard. A status other than `OK`, such as *License Required*, raises the level |
| **Per-device** | Devices grouped by end date. Queued licenses are added, so a device that is already renewed is not reported. Also devices without a license, unassigned licenses, and unassigned licenses that are already running |
| **Subscription** | Each subscription with end date, status and seats used. An expired subscription is left out when the organization has an active one |

An MX warm spare needs no license of its own, so in a per-device organization it can show up under *Devices without a
license*. The report says so when an MX is on that list.

---

## Exports

| File | Content |
|---|---|
| HTML report (`--html`) | One self-contained file, ready to print or send |
| Findings CSV (`--csv`) | One row per finding, for sorting by date or customer |
| All devices CSV (`--devices-csv`) | One row per device: network, serial, order number, end of sale, end of support, license date |

- CSV files use `;` and UTF-8 with BOM, which Excel with Norwegian settings opens directly. On the command line,
  `--csv-sep ,` changes the separator.
- **Exports contain customer names, serials and order numbers.** Files named `lifecycle-*` or `meraki-lifecycle-*`
  are excluded by `.gitignore`; other names are not.
- Web exports leave out `OK` rows, also when they are shown on screen. Use `--all` on the command line to include them.

---

## Good to know

- **End-of-support dates are Meraki's own**, read from the inventory API. If the API returns none at all, the report
  says so instead of implying that everything is supported. Compare one customer with Dashboard before you rely on it.
- **Incomplete data is flagged.** If the key cannot read licenses in an organization, the report lists it as
  incomplete and still shows the hardware.
- **Organizations with API access disabled** are skipped and named in the terminal.
- **Prices and renewals are not included.** The report shows what is due, not what it costs.
