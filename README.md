# Meraki emergency patch tool

Hastepatching av firmware på tvers av alle organisasjoner i en Meraki MSP-konto.
Støtter MX (appliance), MS (switch), MR/CW (wireless), Catalyst-switcher og MG.

- Finner hvilke org og nettverk som kjører sårbar firmware
- Velger fiksen i samme release-tog for hvert nettverk
- Du godkjenner **per org** før noe blir rørt
- Planlegger oppgradering nå eller på et tidspunkt (i hvert nettverks egen tidssone), eventuelt i bølger
- Sjekker live-status på nytt rett før planlegging, og verifiserer etterpå

Kun Python 3.9+ standardbibliotek – ingen pip-pakker.

## Filer

| Fil | Hva |
|---|---|
| `meraki_patch.py` | CLI: `scan`, `plan`, `approve`, `apply`, `status` |
| `meraki_patch_web.py` | Lokalt web-grensesnitt for samme flyt (må ligge i samme mappe som CLI-et) |
| `advisory.example.json` | Eksempel på policy-fil |
| `tests/mock_meraki.py` | Mock av Dashboard API for testing uten ekte kontoer |

## API-nøkkel

Nøkkelen hardkodes aldri og skrives aldri til disk. Anbefalt på Mac er Keychain:

```bash
security add-generic-password -s meraki-api -a meraki -w   # lim inn nøkkelen
```

Alternativer: miljøvariabelen `MERAKI_DASHBOARD_API_KEY`, `--ask-key` (web), eller feltet øverst på web-siden.

## Web-grensesnitt

```bash
./meraki_patch_web.py --keychain meraki-api
# → Åpne: http://127.0.0.1:8765/?token=…
```

1. **Advisory og omfang** – huk av produktene advisoryen gjelder. Lim inn «fixed releases» per tog fra
   Ciscos advisory, eller trykk **Hent versjoner fra Meraki** → **Bruk nyeste stable per tog**.
   Trykk **Skann alle org** (endrer ingenting).
2. **Velg organisasjoner** – kryss av hvilke org som skal oppgraderes. Valget lagres i plan-filen.
3. **Planlegg** – velg tidspunkt/tidssone/bølger, **Forhåndsvis (dry-run)**, skriv `UPGRADE` og planlegg.
4. **Status** – følg med til alt er `DONE`.

Serveren lytter kun på `127.0.0.1` og krever engangs-token fra terminalen.
Plan-filer lagres i `./plans/` (endre med `--plans-dir`).

## CLI

```bash
export MERAKI_DASHBOARD_API_KEY=$(security find-generic-password -s meraki-api -w)

./meraki_patch.py scan  --policy advisory.json                       # oversikt, read-only
./meraki_patch.py plan  --policy advisory.json -o patch.json         # velg org interaktivt
./meraki_patch.py approve patch.json --approve '/kunde a|kunde b/'   # endre valg senere
./meraki_patch.py apply patch.json --at "2026-12-22 02:00"           # dry-run
./meraki_patch.py apply patch.json --at "2026-12-22 02:00" --execute
./meraki_patch.py status patch.json
```

Rask policy uten fil: `--mx 18.107.13,18.211.6,19.1.8 --ms 17.1.4 --mr 31.1.6`.

Nyttige valg for `apply`: `--now`, `--tz Europe/Oslo` (standard er hvert nettverks egen sone),
`--batch-size 20 --batch-interval 30`, `--overwrite-existing`, `--max-networks N`.

Exit-koder: `0` ok, `1` feil, `2` scan fant upatchede nettverk / status ikke ferdig.

CLI og web bruker samme plan-filer, så du kan bytte mellom dem underveis.

## Policy-fil

```json
{
  "advisory": "cisco-sa-meraki-...",
  "release_types": ["stable"],
  "prefer": "min",
  "allow_train_change": false,
  "products": {
    "appliance": { "models": ["MX*"],        "fixed": ["18.107.13", "18.211.6", "19.1.8"] },
    "switch":    { "models": ["MS*"],        "fixed": ["15.21.1", "17.1.4"] },
    "wireless":  { "models": ["MR*", "CW*"], "fixed": ["30.7.1", "31.1.6"] }
  }
}
```

- `fixed`: første fiksede release **per tog**. Alt under fiksen i samme tog blir markert.
- `target`: alternativt én versjon alt under skal opp til.
- `prefer`: `min` = selve fiksen, `max` = nyeste tilgjengelige i toget.
- `allow_train_change`: tillat hopp til et annet tog når nåværende tog ikke har fiks.

## Kjente begrensninger

- Nettverk bundet til config template kan avvise oppgradering på nettverksnivå – vises som FAILED.
- Switch-nettverk med staged upgrades er ikke verifisert mot ekte API.
- MR: alle AP-er i et nettverk restarter i samme vindu.
- macOS + python.org-Python: kjør `Install Certificates.command` hvis du får `CERTIFICATE_VERIFY_FAILED`.

## Testing

```bash
python3 tests/mock_meraki.py 18601 &
export MERAKI_BASE_URL=http://127.0.0.1:18601/api/v1
export MERAKI_DASHBOARD_API_KEY=testkey_aaaaaaaaaaaaaaaaaaaa
./meraki_patch.py scan --policy advisory.example.json
```

Plan-filer og audit-logger inneholder kundedata og er utelatt fra repoet via `.gitignore`.
