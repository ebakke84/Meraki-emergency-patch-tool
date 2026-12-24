# Web UI

`meraki_web.py` runs both tools in the browser, on your own machine. This page covers starting it, the API key,
running it on a server, and troubleshooting. What you do in each tab is described here:

- **Firmware patching**: [PATCHING.md](PATCHING.md)
- **Licenses & lifecycle**: [LIFECYCLE.md](LIFECYCLE.md)

---

## Before you begin

- Python 3.9 or newer (`python3 --version`). No pip packages.
- A browser on the same machine as the server.
- A Meraki API key.

```bash
cd ~/Projects
git clone https://github.com/ebakke84/meraki-msp-toolkit.git
cd meraki-msp-toolkit
```

Already cloned under the old name, `meraki-emergency-patch-tool`? GitHub redirects it, but point it at the new
address with `git remote set-url origin https://github.com/ebakke84/meraki-msp-toolkit.git`.

**About the API key**

- Create it in Dashboard under **Organization → Configure → API & Webhooks → API keys and access →
  Generate API Key**, or from **My Profile → API access**.
- It inherits the permissions of the admin who created it and covers every organization that admin can access.
  For an MSP, create it with an account that is admin in all customer orgs.
- Scheduling upgrades needs **full** organization admin. Scanning, version inventory, status and the lifecycle
  report only read.
- SAML/SSO admins cannot create API keys; use a local Dashboard account.
- Dashboard shows the key only once. Store it in your password manager.

---

## Start the server

```console
$ ./meraki_web.py

  Meraki MSP Toolkit  ·  key: enter in browser  ·  plans: plans
  Open:  http://127.0.0.1:8765/?token=…
```

Open the link. The **token** in it is random and changes at every start, so always use the latest link. Without it
you get *401 Unauthorized*.

![Start page](images/web-start.png)

Switch tool with the tabs at the top. To land directly on the lifecycle report next time, bookmark
`http://127.0.0.1:8765/#lifecycle` (you still have to open the token link once after each start).

| Option | What it does |
|---|---|
| `--port 8800` | Use another port if 8765 is busy |
| `--plans-dir ~/meraki-plans` | Keep patch plans in a fixed folder (default `./plans`) |
| `--keychain meraki-api` | Read the key from macOS Keychain |
| `--key-cmd "op read op://MSP/Meraki/api-key"` | Read the key from 1Password, Bitwarden, `pass`, … |
| `--ask-key` | Type the key, hidden, in the terminal |
| `--rate-limit 8` | Max API calls per second per organization (default 8) |
| `--workers 6` | How many organizations are read in parallel (default 6) |

The old command `./meraki_patch_web.py` still works and starts the same server.

---

## Connect the API key

Skip this if you gave the server a key at start. Otherwise click **Set API Key**, paste the key and click **Verify**.

![Entering the API key](images/web-key-enter.png)

The dot turns green, and you see how many organizations the key reaches:

![API key connected](images/web-key-connected.png)

The key stays in the server's memory. It is never written to disk, plan files or audit logs, and never sent back to
the browser, which only sees the last four characters. **Forget key** or stopping the server removes it.

---

## Stop the server

Press `Ctrl+C` in the terminal. The API key and any lifecycle report are dropped from memory. Patch plans and audit
logs stay in `plans/`. Upgrades already scheduled in Dashboard still run.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `401` / "use the link with token" | Opened without token or with a link from an earlier run. Use the latest link from the terminal |
| **Verify** fails with `CERTIFICATE_VERIFY_FAILED` | python.org Python on macOS lacks root certificates. Run `open "/Applications/Python 3.x/Install Certificates.command"` (use your version, e.g. `Python 3.14`). Or: `python3 -m pip install --user certifi` and `export SSL_CERT_FILE="$(python3 -m certifi)"` |
| Same error, but certificates are installed | TLS inspection on your network (e.g. FortiGate deep inspection). Check with `openssl s_client -connect api.meraki.com:443 </dev/null 2>/dev/null \| grep -i issuer`. Exempt `api.meraki.com` from inspection, or point `SSL_CERT_FILE` at a bundle that includes the firewall CA |
| Key rejected (`401`/`403`) | Wrong key, revoked key, or the admin lacks access to the orgs |
| Some orgs are missing | The key's admin is not admin in those orgs, or API access is disabled in the org (shown in the terminal as skipped) |
| `Address already in use` | Another instance is running. Stop it or use `--port 8800` |
| Need details | Errors are also printed in the terminal running the server |

### Running on a shared server

The server binds to `127.0.0.1` by default. To offer it to colleagues, run it behind a reverse
proxy (e.g. nginx) **with its own login**, and start it with
`--host 0.0.0.0 --public-host meraki.example.com`. Supply the key with `--key-cmd` or an environment
file readable only by the service user, never on the command line.
