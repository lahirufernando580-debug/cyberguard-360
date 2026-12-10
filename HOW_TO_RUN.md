# How to Run CyberGuard 360

CyberGuard 360 is **not a standalone app**. It is a custom **Odoo 19 module** (addon). You run it by installing it into an Odoo 19 server, not with `npm start` or `python main.py`.

**What it provides:** IT assets, Wazuh SOC alerts, an AI log analyst, vulnerability and risk registers, incident response, threat intelligence, and automated notifications.

---

## 1. Requirements

| Item | Details |
|---|---|
| Odoo | **Version 19** (the manifest is `19.0.1.0.0`; it will not work on older versions) |
| Python | The version required by your Odoo 19 install (3.10+) |
| PostgreSQL | 13+ |
| Odoo modules | `base`, `mail`, `web` (built in) |
| Python packages | `requests` (already included with Odoo) |
| Optional | `anthropic`, only if you want Claude as the AI engine |

---

## 2. Install Odoo 19 (skip if you already have it)

### Option A: From source (Linux/macOS)

```bash
# Dependencies (Ubuntu/Debian)
sudo apt update
sudo apt install -y git python3-pip python3-venv postgresql libpq-dev \
    libldap2-dev libsasl2-dev libxml2-dev libxslt1-dev build-essential

# Database user
sudo -u postgres createuser -s $USER

# Get Odoo 19
git clone https://github.com/odoo/odoo.git --depth 1 --branch 19.0 ~/odoo
cd ~/odoo
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Option B: Docker

```bash
docker network create odoo-net
docker run -d --name db --network odoo-net \
  -e POSTGRES_USER=odoo -e POSTGRES_PASSWORD=odoo -e POSTGRES_DB=postgres \
  postgres:16
```

The Odoo container is started in step 4 (Docker variant).

---

## 3. Add the module

> **Important: the folder name must be `cyberguard_360`.**
> The GitHub zip extracts to `cyberguard-360-main`. The module's asset paths in `__manifest__.py` use `cyberguard_360/...`, and Odoo module folder names need underscores, not hyphens. If you skip the rename, the module will not load or its styles and JS will be missing.

```bash
# Create a custom addons folder
mkdir -p ~/odoo-custom-addons

# Clone and rename in one step
git clone https://github.com/lahirufernando580-debug/cyberguard-360 ~/odoo-custom-addons/cyberguard_360
```

If you downloaded the zip instead:

```bash
unzip cyberguard-360-main.zip
mv cyberguard-360-main ~/odoo-custom-addons/cyberguard_360
```

The final layout must look like this:

```text
~/odoo-custom-addons/
└── cyberguard_360/
    ├── __init__.py
    ├── __manifest__.py
    ├── models/  views/  data/  security/  static/  report/
```

---

## 4. Start Odoo and install the module

### Source install

```bash
cd ~/odoo
source venv/bin/activate

./odoo-bin \
  --addons-path=addons,~/odoo-custom-addons \
  -d cyberguard \
  -i cyberguard_360 \
  --without-demo=all
```

- `-d cyberguard` creates and uses a database named `cyberguard`.
- `-i cyberguard_360` installs the module on startup.
- The first install also loads the module's own fictional sample data (via `data/demo_loader.xml`).

Then open **http://localhost:8069** and log in. On a fresh database, the default login is usually `admin` / `admin`. Change it right away.

### Docker install

```bash
docker run -d --name odoo --network odoo-net -p 8069:8069 \
  -v ~/odoo-custom-addons:/mnt/extra-addons \
  -e HOST=db -e USER=odoo -e PASSWORD=odoo \
  odoo:19.0 -- -d cyberguard -i cyberguard_360 --without-demo=all
```

Open **http://localhost:8069**.

### Installing from the UI instead

1. Start Odoo with `--addons-path` including your custom folder (no `-i` flag).
2. Go to **Settings → Activate Developer Mode**.
3. Go to **Apps → Update Apps List**.
4. Remove the "Apps" filter, search for **CyberGuard 360**, and click **Install**.

---

## 5. First-time setup

### 5.1 Open the app
After installation, **CyberGuard 360** appears in the main app menu.

### 5.2 Assign user roles
Go to **Settings → Users & Companies → Users**, open a user, and set a CyberGuard 360 role:

| Role | Can do |
|---|---|
| Employee | Report incidents, see their assigned assets |
| Analyst | Investigate alerts, incidents and vulnerabilities; run AI analyses |
| Manager | Own the risk register, approve response actions, read the audit trail |
| Administrator | Configure Wazuh, AI, automation rules, and user access |

The built-in `admin` user is already a CyberGuard Administrator.

### 5.3 Wazuh connection (demo or live)
Open the Wazuh configuration screen inside CyberGuard 360 (Admin/Settings area).

- **Demo Simulator** (default): generates realistic alerts without a Wazuh server. Use this to try everything out.
- **Live Wazuh Server**: fill in:
  - Indexer URL (default `https://localhost:9200`), user and password
  - Server API URL (default `https://localhost:55000`), user and password
  - Alert index pattern (default `wazuh-alerts-*`)
  - Verify TLS Certificate (leave on in production)

Then use the test-connection button. The status shows **Connected** or **Failed**.

### 5.4 AI engine (optional)
Go to **Settings → CyberGuard 360** settings section.

- **Built-in engine (offline)**: default, needs nothing extra.
- **Claude (Anthropic API)**: needs the `anthropic` package and an API key.

```bash
# Install into the same Python environment Odoo uses
source ~/odoo/venv/bin/activate
pip install anthropic
```

Then enter your Anthropic API key in settings and restart Odoo. If Claude is unavailable or misconfigured, the module falls back to the built-in engine automatically.

> The model name field defaults to `claude-opus-5-5`. Change it to any model your API key can use.

### 5.5 Threat intelligence lookups (optional)
In the same settings section, tick **Allow External Threat Intelligence Lookups** and add whichever keys you have:

- VirusTotal API key
- NVD API key
- abuse.ch ThreatFox Auth-Key (free at https://auth.abuse.ch/)

External lookups are off by default.

---

## 6. Scheduled jobs

The module installs these automatic jobs (visible under **Settings → Technical → Scheduled Actions**):

| Job | Frequency |
|---|---|
| Synchronise Wazuh alerts and agents | every 10 minutes |
| Daily AI security summary | daily |
| Escalate incidents past SLA | hourly |
| Remediation and risk review reminders | daily |

Make sure Odoo's cron workers are running. On a plain `./odoo-bin` start they run automatically.

---

## 7. Updating and reinstalling

After pulling new code:

```bash
./odoo-bin --addons-path=addons,~/odoo-custom-addons -d cyberguard -u cyberguard_360
```

To start over, drop the database and reinstall:

```bash
dropdb cyberguard
./odoo-bin --addons-path=addons,~/odoo-custom-addons -d cyberguard -i cyberguard_360 --without-demo=all
```

---

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| Module not in the Apps list | Check the folder is named `cyberguard_360`, your `--addons-path` includes its parent folder, then **Update Apps List** (developer mode). |
| Styles or JS missing / blank dashboard | Folder is probably still named `cyberguard-360-main`. Rename it, then run with `-u cyberguard_360`. Hard-refresh the browser. |
| `Invalid view` or XML errors on install | You are not running Odoo 19. This module targets 19 only. |
| "anthropic package is not installed" | `pip install anthropic` in Odoo's Python environment, then restart. |
| Wazuh shows **Failed** | Check URLs/ports, credentials, firewall, and the TLS certificate (self-signed certs need Verify TLS turned off for testing only). |
| No sample data | The loader only runs on first install. Reinstall on a fresh database. |
| Port 8069 in use | Add `--http-port=8070` (or any free port). |

---

## 9. Security notes

- Change the default `admin` password immediately.
- Keep **Verify TLS Certificate** enabled for real Wazuh servers.
- API keys are stored in Odoo's system parameters. Restrict who has the Administrator role.
- Do not expose the Odoo instance to the internet without HTTPS and a reverse proxy.
