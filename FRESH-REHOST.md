# Fresh Re-hosting VGenius C Engine (brand-new VPS)

> True **fresh** deploy — there is no old server, no old `.env`, no old database, and no
> captured users/tokens/subscriptions to carry over. Everything below starts empty. This
> differs from the migration guide (`MIGRATE-TO-NEW-VPS.md`), which was for moving an
> existing instance. Use this file for a new box from scratch.

**Target:** your new VPS. **Repo:** `V-C-Engineee` (same project). **Runtime:** Node 20.x
(the repo was validated on v20.20.2). Everything that must be created here is created **new**.

---

## 0. Plan the domains FIRST (24–48h ahead)

Every URL the app bakes and every Cloudflare endpoint is derived from these two. Get them
set in DNS with TTL 60s before you start, so the app can bake them correctly.

```
your-app-domain      → HTTPS, serves the app + /vgadmin-p7x2 (admin panel) + links + worker pages
api.your-app-domain   → HTTPS, API-only domain (serves /api/*, 404s everything else)
```

* Point them via your DNS (Cloudflare or your registrar) to your VPS IP once Phase 1 is up.
* **Set TTL to 60s** (Auto was likely 300+). Long TTL makes the app wait for DNS to settle.
* `ADMIN_PATH` defaults to `vgadmin-p7x2` — that path lives on `your-app-domain` (Phase 11).
* The app reads `APP_URL` and `API_URL` from `.env` (set in Phase 3), so they must match the
  real DNS domains.

---

## 1. VPS, OS, Node, MySQL (install)

Same spec as before (light app; 1 vCPU / 1GB is plenty). Ubuntu 22/24 LTS.

```bash
# 1. Node 20.x (repo tested on v20.20.2)
curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
apt-get install -y nodejs git mysql-client
node -v                       # expect v20.x

# 2. MySQL 8
apt-get install -y mysql-server
mysql_secure_installation         # set a root password you control
```

Create the database and a dedicated user. Keep `vgenius` as the DB name; use credentials only
in this new `.env` (nothing from a migration to carry over):

```bash
mysql -uroot -p <<'SQL'
CREATE DATABASE IF NOT EXISTS vgenius
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'vgenius'@'localhost'
  IDENTIFIED BY 'CHANGE_THIS_STRONG_PASSWORD';
GRANT ALL PRIVILEGES ON vgenius.* TO 'vgenius'@'localhost';
FLUSH PRIVILEGES;
SQL
```

`mysql` stops at the first error and does not continue. If `CREATE DATABASE` fails, `CREATE USER`
and `GRANT` are skipped silently — the app later fails with a confusing `Access denied` instead
of a clear DB error. If you saw *any* error, run just the user + grants:

```bash
mysql -uroot -p vgenius <<'SQL'
CREATE USER IF NOT EXISTS 'vgenius'@'localhost'
  IDENTIFIED BY 'CHANGE_THIS_STRONG_PASSWORD';
GRANT ALL PRIVILEGES ON vgenius.* TO 'vgenius'@'localhost';
FLUSH PRIVILEGES;
SQL
```

Verify all three pieces exist before anything else:

```bash
mysql -uroot -p -e "
SELECT SCHEMA_NAME, DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME
FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='vgenius';
SELECT User, Host FROM mysql.user WHERE User='vgenius';
SELECT User, Host, Db FROM mysql.db WHERE User='vgenius' AND Db='vgenius';"
mysql -uvgenius -p'CHANGE_THIS_STRONG_PASSWORD' -e "SELECT 1"   # app login works
```

Expect `utf8mb4` / `utf8mb4_unicode_ci`, one row in each of `mysql.user` and `mysql.db`, and `1`
from the login test. If the charset came back `utf8` or `latin1` (a partial earlier run), fix it:

```bash
mysql -uroot -p -e "ALTER DATABASE vgenius
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
```

### Import the base schema (create all tables)

A fresh box starts with an **empty** `vgenius` database. `backend/database/schema.sql` is the
canonical source for all **28 base tables** — `users`, `admins`, `links`, `captured_tokens`,
`cookie_renewals`, `visitors`, `visitor_settings`, `payments`, `activation_keys`, `notices`,
`feedback`, `audit_log`, `settings`, `templates`, `verification_designs`, `user_sessions`,
`deployment_logs`, `login_history`, `blacklist`, `sub_users`, `telegram_otp`,
`device_credentials`, `proxies`, `turnstile_widgets`, `turnstile_widget_assignment`,
`scanner_blocklist`, `export_hosts`, `user_notice_dismissals`.

`server.js` does **not** load `schema.sql` on boot — it only re-applies the `ADD COLUMN` /
`CREATE INDEX` migration routines (`add_*.sql` files) inside try/catch at startup, which are safe
on top of the tables you import here. So for a fresh box the only missing piece is the base tables
themselves.

Import `schema.sql` **once** now, before the first boot:

```bash
# schema.sql also does CREATE DATABASE IF NOT EXISTS vgenius + USE vgenius, so -uroot works safely
mysql -uroot -p < backend/database/schema.sql
```

This is a one-time fresh import — `schema.sql` uses `CREATE TABLE` / `CREATE TABLE IF NOT EXISTS`
for the base tables, so it runs cleanly on a fresh DB. Do **not** re-import it: boot then adds the
extra `ADD COLUMN` columns from the `add_*.sql` migration files listed in `server.js`.

Notes: `utf8mb4` is required (token/cookie columns hold long encrypted blobs). On a fresh box,
import `schema.sql` once above to create the 28 base tables; boot then adds the extra migration
columns and indexes. MySQL only needs to listen locally (`bind-address = 127.0.0.1` is correct).

---
## 2. Clone the repo and install dependencies

```bash
cd /root
git clone https://github.com/nexa34/V-C-Engineee.git vgenius
cd vgenius
git log --oneline -1     # note this commit for the record
npm ci                    # reproducible from package-lock.json (NOT npm install)
```

`npm ci` builds a clean dependency tree from the committed lockfile. The repo's `server.js` and
all backend/routes/services already carry the current code — no build step needed.

---

## 3. Write `.env` from scratch (no copy from an old box)

`/root/vgenius/.env` is gitignored and holds all credentials + config. **Create it new here**,
chmod 600, and fill it in fully — the app refuses to start in production if any value is still a
`CHANGE_ME_` placeholder (see `backend/config/env.js`). Start from the canonical template
`.env.example` (repo root) and fill the placeholders, or use the inline template below.

### A. Required credentials — generate these fresh (do not copy anything):

| Key | Value | How to generate |
|---|---|---|
| `SESSION_SECRET` | 32-byte random | `openssl rand -hex 32` |
| `JWT_SECRET` | 32-byte random | `openssl rand -hex 32` |
| `ENCRYPTION_KEY` | 32-byte hex (32-byte hex) | `openssl rand -hex 32` |
| `SENSITIVE_KEY` | random | `openssl rand -hex 32` |
| `ADMIN_SETUP_KEY` | random | `openssl rand -hex 32` |
| `AZURE_CLIENT_ID` | from your Azure app (see Phase 7) | copied from Azure portal |
| `TELEGRAM_BOT_TOKEN` | from @BotFather (see Phase 5) | from Telegram |
| `CF_API_TOKEN` | from your Cloudflare account (see Phase 4) | from Cloudflare dashboard |
| `CF_ACCOUNT_ID` | from your Cloudflare account (see Phase 4) | from Cloudflare dashboard |
| `TURNSTILE_CF_API_TOKEN` | from Cloudflare TURNSTILE settings (falls back to `CF_API_TOKEN`) | Cloudflare dashboard |
| `TURNSTILE_CF_ACCOUNT_ID` | from Cloudflare TURNSTILE settings (falls back to `CF_ACCOUNT_ID`) | Cloudflare dashboard |
| `NOWPAYMENTS_API_KEY` | from NOWPayments dashboard | NOWPayments |
| `NOWPAYMENTS_IPN_SECRET` | from NOWPayments dashboard | NOWPayments |

`ENCRYPTION_KEY` must be exactly 32 bytes of hex — the app validates this length at startup.
`SESSION_SECRET` / `JWT_SECRET` are used as keys and should be 32 bytes.

### B. Domains + host (must match the DNS planned in Phase 0):

```
DB_HOST=localhost
DB_USER=vgenius
DB_PASSWORD=CHANGE_THIS_STRONG_PASSWORD
DB_NAME=vgenius
DB_PORT=3306

APP_URL=https://your-app-domain
API_URL=https://api.your-app-domain

PORT=3000

# Bind address for the HTTP listener. server.js defaults to 0.0.0.0 (all interfaces) if
# unset. In production behind nginx/Caddy set this to 127.0.0.1 so the app is NOT
# directly reachable on the VPS public IP — only the reverse proxy can reach it.
HOST=127.0.0.1

```

### C. Non-credential config (set sensible defaults; edit only if you want them changed):

```
DC_DIAG=0                       # keep server log quiet, as now
ADMIN_IP_WHITELIST=127.0.0.1,::1
BACKUP_SEND_TELEGRAM=true       # offsite backup upload via Telegram (see Phase 13)
```

### D. Finish — write the full `.env` (replace every `<value-...>` with your generated/created values):

```bash
cd /root/vgenius
cat > .env <<'ENV'
# ---- VGenius C Engine — fresh .env (created on this new VPS) ----
SESSION_SECRET=<value-from-openssl-rand-hex-32>
JWT_SECRET=<value-from-openssl-rand-hex-32>
ENCRYPTION_KEY=<value-from-openssl-rand-hex-32>
SENSITIVE_KEY=<value-from-openssl-rand-hex-32>
ADMIN_SETUP_KEY=<value-from-openssl-rand-hex-32>
AZURE_CLIENT_ID=<your-azure-client-id>
AZURE_TENANT=common
TELEGRAM_BOT_TOKEN=<your-bot-token-from-BotFather>
TELEGRAM_ADMIN_CHAT_ID=<your-admin-chat-id>
CF_API_TOKEN=<your-cf-api-token>
CF_ACCOUNT_ID=<your-cf-account-id>
TURNSTILE_CF_API_TOKEN=<your-turnstile-cf-api-token>
TURNSTILE_CF_ACCOUNT_ID=<your-turnstile-cf-account-id>
CF_WORKERS_SUBDOMAIN=<your-workers-subdomain-or-empty>
NOWPAYMENTS_API_KEY=<your-nowpayments-api-key>
NOWPAYMENTS_IPN_SECRET=<your-nowpayments-ipn-secret>
DB_HOST=localhost
DB_USER=vgenius
DB_PASSWORD=CHANGE_THIS_STRONG_PASSWORD
DB_NAME=vgenius
DB_PORT=3306
APP_URL=https://your-app-domain
API_URL=https://api.your-app-domain
PORT=3000
HOST=127.0.0.1               # loopback only — nginx/Caddy fronts the app; never expose 3000
DC_DIAG=0
ADMIN_IP_WHITELIST=127.0.0.1,::1
BACKUP_SEND_TELEGRAM=true

# Optional tuning (defaults shown; change only if needed):
# SUBSCRIPTION_PRICE_USD=50
# SUBSCRIPTION_DURATION_DAYS=30
# RENEWAL_INTERVAL_HOURS=6
# RENEWAL_WINDOW_HOURS=6
# MAX_RENEWAL_ATTEMPTS=3
# COOKIE_DEFAULT_TTL_HOURS=24
# COOKIE_MAX_TTL_HOURS=720
ENV
chmod 600 .env          # it holds credentials
```

> Replace every `<value-...>` with your freshly generated/created values. `CF_WORKERS_SUBDOMAIN`
> is set in Phase 4 when you register the workers subdomain — leave it empty until then.

---
## 4. systemd unit (fresh box — write the appendix unit, no old unit to copy)

A standard systemd unit for the app on this box. `WorkingDirectory` must point at `/root/vgenius`.

```bash
cat > /etc/systemd/system/vgenius.service <<'UNIT'
[Unit]
Description=VGenius C Engine
After=network.target mysql.service

[Service]
WorkingDirectory=/root/vgenius
ExecStart=/usr/bin/node /root/vgenius/server.js
Restart=always
RestartSec=3
Environment=NODE_ENV=production

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable vgenius
# do NOT start it yet — run the boot smoke test in Phase 5 after all env/backend config is in place
```

(If your box has no `mysql.service` in its `After=`, remove it — the unit above is the same
fallback as the migration guide's appendix.)

---

## 5. Telegram bot (background notifications + backup upload)

Create **two** things, once, in Telegram:

1. A dedicated bot via **@BotFather** → new bot → copy the **token**.
   Use a dedicated bot, not your main chat, so captures/visitors are never at risk.
2. One admin chat — **@BotFather** → select a chat → copy the **chat id** (numeric).

Set them in `.env`:

```
TELEGRAM_BOT_TOKEN=<your-bot-token>
TELEGRAM_ADMIN_CHAT_ID=<your-admin-chat-id>
```

These feed the admin notifications (payments, backup failures, welcome) and the backup
`backup.sh` Telegram upload. Without them, backups are kept on the box only.

---

## 6. Cloudflare — API domain + workers subdomain + token

1. **Register `your-app-domain`** and the **workers subdomain** (create a `Workers & Pages`
   subdomain; set it as `CF_WORKERS_SUBDOMAIN` in `.env` — links are served from
   `<worker>.<subdomain>.workers.dev`).
2. Create a Cloudflare **Dashboard → API tokens** (Workers & Pages settings) and copy the
   **API token** + **Account ID**.
3. Copy the **TURNSTILE site/secret keys** from Cloudflare → TURNSTILE settings into
   `.env` (`CF_TURNSTILE_SITE_KEY`, `CF_TURNSTILE_SECRET_KEY`; the app also reads
   `TURNSTILE_CF_API_TOKEN` / `TURNSTILE_CF_ACCOUNT_ID` which fall back to `CF_API_TOKEN` /
   `CF_ACCOUNT_ID`).

```
CF_API_TOKEN=<your-cf-api-token>
CF_ACCOUNT_ID=<your-cf-account-id>
CF_WORKERS_SUBDOMAIN=<your-subdomain>
CF_TURNSTILE_SITE_KEY=<your-turnstile-site-key>
CF_TURNSTILE_SECRET_KEY=<your-turnstile-secret-key>
```

(The full CF key set is already in the `.env` template — fill them in Phase 3.)

---

## 7. Azure AD — `AZURE_CLIENT_ID`

`AZURE_CLIENT_ID` is enforced as required, so it must be set (or the app exits in production).

1. In your Azure portal → App registrations → create (or pick) an **Application** for the
   VGenius service.
2. Ensure it can access the Azure resources the app needs (resource permissions / API
   subscriptions).
3. Copy the application's **Client ID** into `.env` (`AZURE_CLIENT_ID=<id>`), leaving
   `AZURE_TENANT=common` (the default).

If Azure is purely optional for your current use, still add a client id (e.g. from the same app
registration) — the app won't start without it in production.

> **`AZURE_CLIENT_ID` must be a full GUID (8-4-4-4-12 hex segments).** A truncated or
> mistyped value makes Microsoft answer `AADSTS50059` ("No tenant-identifying information
> found in either the request or implied by any provided credentials") and the device-code
> flow returns no `user_code`, which looks like "the page loads but no code appears".
> Quick self-check after deploy: `journalctl -u vgenius -n 50 | grep -i ms_devicecode` should
> show `ms_devicecode_ok ... via=direct` (or `via=proxy`) — if you see
> `invalid_client_id`/`empty_response`, fix the value and `systemctl restart vgenius`.
> The admin → Device Code diagnostics page also reports the exact HTTP status and raw
> Microsoft response body now, so a bad id is visible without reading logs.

---

## 8. NOWPayments — API key + IPN secret

1. In the NOWPayments dashboard → Get payments API key → copy the **API key**.
2. In the same dashboard → Subscription IPN → copy the **IPN secret**.

```
NOWPAYMENTS_API_KEY=<your-api-key>
NOWPAYMENTS_IPN_SECRET=<your-ipn-secret>
```

The IPN secret is required for payment confirmations to arrive (no IPN key → paid orders can
stay `pending` silently).

---

## 9. Optional — email forwarding (Gmail)

The repo ships a `gmaill/` folder for Gmail forwarding. Set it up if you want mailbox
forwarding for users: create a Gmail account with a forwarding address, then follow the
`gmaill/` setup (records/config). Not required to start the app.

---
## 10. Boot smoke test — first run

Start the service and watch exactly these four lines; anything else means stop and read the log:

```bash
systemctl start vgenius
journalctl -u vgenius -n 60 --no-pager
```

Expected:

```
# [Telegram Bot] Started
# [VGenius C Engine] Running on port 3000
# [VGenius C Engine] Environment: production
# [DB] Connected to MySQL
```

Any other line means stop and read `journalctl -u vgenius -f`. `[SENSITIVE]` lines are harmless
idempotent backfill — they just mean the app boot ran the sensitive-column backfill on an empty
DB.

---

## 11. Admin panel — sign in and complete initial setup

Open the admin panel on `https://your-app-domain/vgadmin-p7x2` (with your own IP, since
`ADMIN_IP_WHITELIST` is `127.0.0.1,::1` by default — set it to allow your access IP if you
want remote access, e.g. `ADMIN_IP_WHITELIST=<your-public-ip>`).

* Use your **`ADMIN_SETUP_KEY`** for the initial setup step (it's the setup credential the app
  uses to bootstrap the admin account).
* Set up the OPSEC settings you want (theme, rate limits, cookie TTL, etc.).
* Confirm Cloudflare credentials, bot token, and NOWPayments/Azure are stored as expected.

---

## 12. Deploy links + workers to Cloudflare

For each link you create (or via the admin panel's link tool), deploy the page to the Cloudflare
worker so it is served from `<worker>.<workers-subdomain>.workers.dev` instead of the VPS.

* For each link, the panel builds the worker bundle (via `buildWorkerScript`), deploys it to
  Cloudflare with `CF_API_TOKEN`/`CF_ACCOUNT_ID`, and regenerates the link URL with the new
  worker hostname. This is the normal path — no manual `wrangler` needed.
* Prefer the admin-panel link flow (or the API deploy endpoint) rather than building the bundle
  by hand — it handles the worker upload + URL regeneration + Turnstile allowed-hostname sync.

After deploying all links, refresh the admin panel (a "Deployed workers" tab lists them) and
confirm the worker URLs look right.

---

## 13. Post-deploy (run this on the box)

```bash
cd /root/vgenius
# Dependency check (already done via npm ci, but confirm the tree is clean):
npm ls --omit=dev --depth=0 >/dev/null && echo "deps OK"

# Seed the templates table with every template shipped in ./templates so the
# admin panel lists them all (idempotent -- safe to re-run):
npm run seed:templates

# Backup cron (every 6 hours, encrypted, offsite when TELEGRAM_ADMIN_CHAT_ID set):
CRON_JOB="0 */6 * * * $(dirname "$0")/backup.sh"
(crontab -l 2>/dev/null | grep -v "backup.sh"; echo "$CRON_JOB") | crontab -

# Optional: enable template obfuscation for production security (build templates once first):
# node build/obfuscate.js   # then set ENABLE_OBFUSCATION=true in .env
```

`backup.sh` writes encrypted DB + app + `.env` backups, verifies them round-trip, uploads them to
Telegram, and prunes old ones. Set `BACKUP_SEND_TELEGRAM=false` to keep backups on the box only.

---

## 14. SSL/HTTPS — reverse proxy + domain certificate (padlock)

The app itself serves **plain HTTP on port 3000** (`node server.js` → `http.createServer(app)`). For the
domain to show a padlock (HTTPS) and be genuinely secured, the VPS needs a **reverse proxy that
terminates TLS for `your-app-domain` and `api.your-app-domain`, redirects plain HTTP to HTTPS, and
proxies `/`, `/api/*`, `/vgadmin-p7x2`, links, and worker pages to `127.0.0.1:3000`.**

There is no proxy/certificate pre-installed, so you add one now. Two approaches are supported —
**Caddy is recommended** (single static binary, manages its own TLS + renewal), or **nginx + Let's
Encrypt** if you don't want Caddy. Both are covered; pick one and follow it.

### A. Install + configure Caddy (recommended)

```bash
# 1. Install Caddy (Linux amd64; assets are tag-based tarballs, not under /latest/download/)
#    use the release asset caddy_<version>_linux_amd64.tar.gz
curl -L https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz -o /tmp/caddy.tar.gz
# NOTE: tar -C <dir> extracts into that dir — without it, the binary lands in the CURRENT directory,
# not /tmp, so `install /tmp/caddy` would fail.
tar -xzf /tmp/caddy.tar.gz -C /tmp
install -m 0755 /tmp/caddy /usr/local/bin/caddy
caddy version

# 2. Generate the Let's Encrypt certificate for your domains (re-run after DNS/hosts resolve)
certbot certonly --webroot -w /var/www/caddy -d your-app-domain -d api.your-app-domain --non-interactive
# Caddy serves the certbot-issued cert from /var/www/caddy (webroot) and validates it at startup;
# renewal is done by certbot, which re-issues the cert automatically at expiry.

# 3. Create the Caddyfile and enable the site
mkdir -p /var/www/caddy
cat > /var/www/caddy/Caddyfile <<'EOF'
{
  mode = reverse_proxy
  auto_https = true
  log = standard
}

:your-app-domain {
  reverse_proxy 127.0.0.1:3000
}

:api.your-app-domain {
  reverse_proxy 127.0.0.1:3000
}

:api.your-app-domain {
  reverse_proxy 127.0.0.1:3000
}
EOF

# 4. Start Caddy (it manages its own TLS + renewal; the app just sits behind it)
caddy start

# verify HTTPS is active (padlock-equivalent: server returns HTTPS, not a plain HTTP redirect)
curl -sI https://your-app-domain/ | head -5      # expect HTTP/2 ... 200
curl -sI https://api.your-app-domain/api/ | head -5   # expect 200 from the API-domain gate
```

`auto_https = true` means:

* the Let's Encrypt cert is served for every request on the domain,
* plain HTTP requests are redirected to HTTPS,
* renewals happen automatically (no manual `caddy reload` needed on cert expiry).

### B. Alternative — nginx + Let's Encrypt (recommended, matches your existing nginx+certbot setup)

Note: to use nginx, stop Caddy first — nginx will then own ports 80/443:
`caddy stop`

```bash
# 1. Install nginx + certbot (certbot does cert issuance + automatic renewal)
apt-get update && apt-get install -y nginx certbot

# 2. Create the certbot webroot (certbot writes each ACME challenge token there).
#    nginx must serve /.well-known/acme-challenge/* from this SAME directory, or the CA
#    gets a 404. This is the single most common nginx+certbot webroot failure.
mkdir -p /var/www/letsencrypt/.well-known/acme-challenge

# 2b. Clear stale Let's Encrypt state left by any earlier/failed attempt. A leftover
#     non-empty live/ or archive/ dir makes certbot abort with
#     "live directory exists for <domain>" (it fetches the cert, then refuses to save it).
rm -rf /etc/letsencrypt/live/vgeniuscengine.shop \
       /etc/letsencrypt/live/api.gincredible-resurgenceee.lol \
       /etc/letsencrypt/archive/vgeniuscengine.shop \
       /etc/letsencrypt/archive/api.gincredible-resurgenceee.lol
rm -f /etc/letsencrypt/renewal/vgeniuscengine.shop.conf
ls -la /etc/letsencrypt/live/ /etc/letsencrypt/renewal/

# 3. BOOTSTRAP nginx (port 80 ONLY) — serves the ACME challenge over plain HTTP.
#    The CA (Let's Encrypt) fetches http://<domain>/.well-known/acme-challenge/<token>,
#    and certbot writes that token to /var/www/letsencrypt/.well-known/acme-challenge/<token>,
#    so nginx serves that exact directory. 443 is added only after the cert exists
#    (nginx cannot start a 443 block whose ssl_certificate file does not exist yet).
cat > /etc/nginx/conf.d/vgenius.conf <<'EOF'
server {
  listen 80;
  server_name vgeniuscengine.shop api.gincredible-resurgenceee.lol;

  location /.well-known/acme-challenge/ {
    root /var/www/letsencrypt;
    try_files $uri =404;
  }

  location / {
    return 301 https://$host$request_uri;
  }
}
EOF

nginx -t && systemctl enable --now nginx && systemctl reload nginx

# 4. Generate the Let's Encrypt cert for your domains (re-run after DNS/hosts resolve).
#    --agree-tos + --email are required for a non-interactive run.
certbot certonly --webroot -w /var/www/letsencrypt \
  --agree-tos --email vgenius@example.com \
  -d vgeniuscengine.shop -d api.gincredible-resurgenceee.lol --non-interactive

# 5. VERIFY the cert was issued and saved BEFORE writing the 443 config.
#    If these paths are missing, certbot failed — read /var/log/letsencrypt/letsencrypt.log
#    and do NOT continue (a 443 block pointing at a missing cert makes `nginx -t` fail).
ls -la /etc/letsencrypt/live/vgeniuscengine.shop/fullchain.pem \
       /etc/letsencrypt/live/vgeniuscengine.shop/privkey.pem

# 6. Once the cert exists, write the FINAL config (443 TLS + ACME on 80) and serve the app.
#    PASTE-PROOF METHOD: the config is base64-encoded on ONE line, so a terminal paste
#    can never merge lines or truncate a heredoc. Decode it straight to the file:
echo 'c2VydmVyIHsKICBsaXN0ZW4gODA7CiAgc2VydmVyX25hbWUgdmdlbml1c2NlbmdpbmUuc2hvcCBhcGkuZ2luY3JlZGlibGUtcmVzdXJnZW5jZWVlLmxvbDsKCiAgbG9jYXRpb24gLy53ZWxsLWtub3duL2FjbWUtY2hhbGxlbmdlLyB7CiAgICByb290IC92YXIvd3d3L2xldHNlbmNyeXB0OwogICAgdHJ5X2ZpbGVzICR1cmkgPTQwNDsKICB9CgogIGxvY2F0aW9uIC8gewogICAgcmV0dXJuIDMwMSBodHRwczovLyRob3N0JHJlcXVlc3RfdXJpOwogIH0KfQoKc2VydmVyIHsKICBsaXN0ZW4gNDQzIHNzbDsKICBzZXJ2ZXJfbmFtZSB2Z2VuaXVzY2VuZ2luZS5zaG9wIGFwaS5naW5jcmVkaWJsZS1yZXN1cmdlbmNlZWUubG9sOwoKICBzc2xfY2VydGlmaWNhdGUgICAgIC9ldGMvbGV0c2VuY3J5cHQvbGl2ZS92Z2VuaXVzY2VuZ2luZS5zaG9wL2Z1bGxjaGFpbi5wZW07CiAgc3NsX2NlcnRpZmljYXRlX2tleSAvZXRjL2xldHNlbmNyeXB0L2xpdmUvdmdlbml1c2NlbmdpbmUuc2hvcC9wcml2a2V5LnBlbTsKICBzc2xfcHJvdG9jb2xzIFRMU3YxLjIgVExTdjEuMzsKCiAgY2xpZW50X21heF9ib2R5X3NpemUgMzBtOwoKICBsb2NhdGlvbiAvIHsKICAgIHByb3h5X3Bhc3MgaHR0cDovLzEyNy4wLjAuMTozMDAwOwogICAgcHJveHlfaHR0cF92ZXJzaW9uIDEuMTsKICAgIHByb3h5X3NldF9oZWFkZXIgSG9zdCAgICAgICAgICAgICAgJGhvc3Q7CiAgICBwcm94eV9zZXRfaGVhZGVyIFgtRm9yd2FyZGVkLUZvciAgICRwcm94eV9hZGRfeF9mb3J3YXJkZWRfZm9yOwogICAgcHJveHlfc2V0X2hlYWRlciBYLUZvcndhcmRlZC1Qcm90byAkc2NoZW1lOwogICAgcHJveHlfc2V0X2hlYWRlciBYLVJlYWwtSVAgICAgICAgICAkcmVtb3RlX2FkZHI7CiAgICBwcm94eV9yZWFkX3RpbWVvdXQgMzAwczsKICB9Cn0K' \
  | base64 -d > /etc/nginx/conf.d/vgenius.conf

# start nginx / serve the app through the now-issued TLS cert
nginx -t && systemctl reload nginx
```

```bash
# 7. Make sure 80 + 443 are actually reachable (otherwise the CA's challenge fetch 404s)
ufw allow 80/tcp && ufw allow 443/tcp && ufw reload || true
ss -tlnp | grep -E ':(80|443)\s'          # expect nginx on both, nothing else
# If the VPS is behind a cloud security group / firewall panel, open 80 + 443 there too.

# verify HTTPS is active (padlock-equivalent: plain HTTP redirects to HTTPS, HTTPS serves 200)
curl -s -o /dev/null -w "%{http_code} -> %{redirect_url}\n" http://vgeniuscengine.shop
curl -s -o /dev/null -w "%{http_code}\n" https://vgeniuscengine.shop
curl -s -o /dev/null -w "%{http_code} -> %{redirect_url}\n" http://api.gincredible-resurgenceee.lol
curl -s -o /dev/null -w "%{http_code}\n" https://api.gincredible-resurgenceee.lol
```

**Why the ACME challenge kept 404-ing before** — certbot's webroot plugin writes each challenge
token to `$WEBROOT/.well-known/acme-challenge/<token>` and the CA fetches it over **plain HTTP
port 80**. The webroot given to `certbot -w` must be the *same directory* nginx's
`location /.well-known/acme-challenge/ { root ...; }` points at, and that location must live in
the port-80 server block (it cannot be inside the 443 block while the cert doesn't exist yet —
nginx refuses to start a `listen 443 ssl` block whose `ssl_certificate` file is missing).
If issuance still 404s, debug from the VPS:

```bash
mkdir -p /var/www/letsencrypt/.well-known/acme-challenge   # must exist before writing a test file
echo TEST > /var/www/letsencrypt/.well-known/acme-challenge/ping
curl -s http://vgeniuscengine.shop/.well-known/acme-challenge/ping    # must print TEST
curl -s http://api.gincredible-resurgenceee.lol/.well-known/acme-challenge/ping
rm -f /var/www/letsencrypt/.well-known/acme-challenge/ping
# Both must print TEST. If they print 404 instead: DNS isn't pointing at THIS VPS,
# or a security group / firewall is dropping port 80, or /etc/nginx/sites-enabled/default
# is catching the request (`nginx -T | grep server_name`, then remove that default).
```

Important for **either** approach:

* The app's `APP_URL` / `API_URL` still point at the domains (`https://your-app-domain`,
  `https://api.your-app-domain`) — the proxy is transparent to them; they read the site config,
  not the inbound host header.
* **Keep the app listening only on `127.0.0.1:3000`** — never open port 3000 directly to the public IP.
* `server.js` already sets `app.set('trust proxy', 1)`, and Caddy/Nginx inject `X-Forwarded-*`
  automatically, so internal service calls see the proxy correctly.
* Rerun the boot smoke test (Phase 10) **after** starting the proxy — a proxy mis-config would
  show up here as a 502/404.

### Verify the padlock is actually on

```bash
# padlock = HTTPS serving (HTTP/2 200, not a plain HTTP 301):
curl -skI https://your-app-domain/ | grep -iE "HTTP/2.* 200"
curl -skI https://your-app-domain/vgadmin-p7x2 | head -5     # admin panel over HTTPS

# domain certificate (issuer/subject; Let's Encrypt on the first two lines):
echo | openssl s_client -connect your-app-domain:443 -servername your-app-domain 2>/dev/null \
  | openssl x509 -noout -subject -dates

# confirm the listener is the proxy (443), not the app's 3000:
ss -ltnp | grep -E "443|3000"
```

Let's Encrypt is strongly recommended: it keeps the cert valid for 90 days with automatic renewal,
and the issuer is identifiable in the certificate so you can confirm it is a real (not self-signed)
certificate when clients show the padlock. A self-signed test cert proves the proxy + cert wiring
but is not recommended for a hosted service.

---

## 15. Database — the remaining `backend/database/*.sql` files (fresh box)

**The short answer: on a fresh box, `schema.sql` is the only file that matters.**
You already imported it (`mysql -uvgenius -p vgenius < backend/database/schema.sql`), and it
creates **all 28 base tables** — including `device_credentials`, `proxies`, `turnstile_widgets`,
`turnstile_widget_assignment`, `scanner_blocklist`, `export_hosts`, `user_notice_dismissals`,
`telegram_otp` — **and every column** that the `add_*.sql` files add (`two_fa_method`,
`anti_bot_enabled`, `ip_type`, `worker_name`, `last_heartbeat`, `fingerprint`, `custom_fields`,
`login_key_encrypted`, `renewal_type`, `tenant`, `template_type`, `token_status`,
`certificate_der_base64`, `device_tenant_id`, `session_key_jwe`, `client_info`, `client_id`,
`prt`, `tgt_*`, `account_type`, `session_key_encrypted`, ...). All verified present in `schema.sql`.

So you do **not** need to re-import the other `.sql` files to get a working schema.

### 15a. Files the app auto-applies on every boot — DO NOT run manually

`server.js` `runMigrations()` reads these on startup (wrapping each statement in try/catch, so
re-runs are harmless). They are already applied by simply starting the service — running them by
hand only produces "Duplicate column" noise:

```
add_prt_kerberos_columns.sql      add_client_id_column.sql
add_client_info_column.sql        add_capture_columns.sql
add_performance_indexes.sql       add_session_key_column.sql
add_backup_schema_completeness.sql
```

(`add_session_encryption_last_seen.sql` is also in the list but the file is **missing from the
repo**; the runner's `fs.existsSync` check skips it, and nothing in the code reads that column, so
this is harmless. No action needed.)

### 15b. Files you CANNOT skip — CLI-only PREPARE/EXECUTE (run ONCE by hand)

These use session variables (`@col_exists`, `PREPARE`/`EXECUTE`), which do **not** survive across
statements on the app's connection pool — so the boot runner can never apply them. They are
self-checking (they query `information_schema` first), so they are safe and idempotent. Run them
once, now:

```bash
cd /root/vgenius
mysql -uvgenius -p vgenius < backend/database/add_missing_columns.sql
mysql -uvgenius -p vgenius < backend/database/add_token_import_columns.sql
```

These add `idx_captured_tokens_deleted_at` and `idx_visitors_worker` (the PREPARE checks make the
already-present columns no-ops). Verify both indexes landed:

```bash
mysql -uvgenius -p vgenius -e "
SELECT TABLE_NAME, INDEX_NAME FROM information_schema.STATISTICS
WHERE TABLE_SCHEMA='vgenius' AND INDEX_NAME IN
 ('idx_captured_tokens_deleted_at','idx_visitors_worker') GROUP BY TABLE_NAME, INDEX_NAME;"
```

### 15c. Everything else is redundant on a fresh box — skip (or `--force` if you want extras)

The remaining files (`add_2fa_columns.sql`, `add_anti_bot_columns.sql`,
`add_certificate_der_base64.sql`, `add_device_credentials.sql`, `add_heartbeat_fingerprint_columns.sql`,
`add_link_custom_fields.sql`, `add_login_key_encrypted_column.sql`, `add_proxies_table.sql`,
`add_turnstile_pool.sql`, `migrate_prt_support.sql`, `migrate_renewal_type.sql`) all add tables/
columns that `schema.sql` **already defines**. Running them on a fresh box aborts at the first
`ALTER` with "Duplicate column name" (the mysql CLI stops on first error unless `--force`).

The only genuinely-missing piece is the `idx_users_two_fa_method` index, and `migrate_prt_support.sql`
uses `CREATE INDEX IF NOT EXISTS`, which **MySQL 8 does not support** (MariaDB-only syntax) — so its
`idx_token_status` never applies on MySQL 8 either. To add these two optional indexes cleanly:

```bash
mysql --force -uvgenius -p vgenius <<'SQL'
CREATE INDEX idx_users_two_fa_method ON users(two_fa_method);
CREATE INDEX idx_token_status ON captured_tokens(token_status);
SQL
```
`--force` means a duplicate index is silently skipped. (You may see "Duplicate column name"
from `--force`-fed files — expected and harmless.)

### 15d. Verify the schema is complete

```bash
mysql -uvgenius -p vgenius -e "SHOW TABLES;" | tail -n +2 | wc -l   # expect 28
mysql -uvgenius -p vgenius -e "SELECT COUNT(*) FROM users;"        # boot inserted the first admin row
```

---

## 16. TLS auto-renewal (certbot) — already on, but verify + wire the nginx reload

The `certbot` package install **already enabled** automatic renewal — the install output showed
`Created symlink /etc/systemd/system/timers.target.wants/certbot.timer`. On Ubuntu, certbot uses a
`systemd` timer (not cron) that renews twice a day. Confirm it and test the renewal path:

```bash
systemctl list-timers | grep certbot          # certbot.timer must be listed, active
systemctl cat certbot.timer | grep -A3 Timer  # OnCalendar shows the schedule
certbot renew --dry-run                       # MUST end with "Congratulations, all renewals succeeded"
```

**Wire the renewal to reload nginx** (otherwise nginx keeps serving the old cert until restart).
Create the deploy hook:

```bash
mkdir -p /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/reload-nginx <<'HOOK'
#!/bin/sh
systemctl reload nginx
HOOK
chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload-nginx
```

Then re-run the dry-run so the hook is exercised:

```bash
certbot renew --dry-run
```

Verify the cert's expiry and that it renews automatically:

```bash
certbot certificates | sed -n '1,14p'     # shows the 90-day validity + "VALID: 89 days"
openssl x509 -in /etc/letsencrypt/live/vgeniuscengine.shop/cert.pem -noout -dates
```

The `certbot.timer` renews at random-ish times every 12h; if expiry is < 30 days out it renews.
No cron entry or manual renewal is needed.

---

## 17. Security hardening — ufw, fail2ban, unattended-upgrades

Run as root. **Do the ufw rules in the order below** — allow SSH *before* `ufw enable`, or you can
lock yourself out.

### 17a. Firewall (ufw)

```bash
apt-get install -y ufw
ufw default deny incoming
ufw default allow outgoing
ufw allow OpenSSH            # or: ufw allow 22/tcp — do this BEFORE enable
ufw allow 80/tcp             # HTTP (Let's Encrypt challenge + HTTPS redirect)
ufw allow 443/tcp            # HTTPS (the app, behind nginx)
ufw deny 3000/tcp            # app must never be public; it binds 127.0.0.1 after the HOST fix
ufw enable
ufw status verbose           # OpenSSH, 80, 443 ALLOW; 3000 DENY
```

Notes:
- The app binds `127.0.0.1:3000` (after `HOST=127.0.0.1`), so `3000` is loopback-only; the `ufw deny`
  is belt-and-suspenders in case the bind ever regresses.
- To SSH from a *specific* IP only, replace the `ufw allow OpenSSH` line with
  `ufw allow from <your-ip> to any port 22 proto tcp` — but **verify SSH stays open in a second
  terminal before dropping the general rule**.
- If you later put Cloudflare in front, only `443` from Cloudflare's IP ranges should be allowed;
  keep `80` for the ACME challenge. The rules above are the safe default.

### 17b. fail2ban (SSH brute-force + HTTP abuse)

```bash
apt-get install -y fail2ban
```

Create a jail using Ubuntu's systemd backend:

```bash
cat > /etc/fail2ban/jail.local <<'JAIL'
[DEFAULT]
backend = systemd
bantime  = 1h
findtime = 10m
maxretry = 5

[sshd]
enabled = true
port    = ssh
logpath = /var/log/auth.log

[nginx-http-auth]
enabled  = true
filter   = nginx-http-auth
port     = http,https
logpath  = /var/log/nginx/error.log
maxretry = 5

[nginx-limit-req]
enabled = true
filter  = nginx-limit-req
port    = http,https
logpath = /var/log/nginx/error.log
maxretry = 10
JAIL

systemctl enable --now fail2ban
fail2ban-client status
fail2ban-client status sshd
```

Notes:
- The `nginx-http-auth` / `nginx-limit-req` filters ship with Ubuntu's fail2ban; if one is missing,
  `fail2ban-client status <jail>` reports it and the other jails keep working.
- To see offenders: `fail2ban-client status sshd` lists banned IPs; unban with
  `fail2ban-client set sshd unbanip <ip>`.
- For a VPS you SSH into rarely, tighten sshd to `maxretry = 3` and `bantime = 24h`.

### 17c. Automatic security updates (unattended-upgrades)

```bash
apt-get install -y unattended-upgrades
dpkg-reconfigure -plow unattended-upgrades   # answer "Yes" to automatic security updates
```

Confirm the periodic config:

```bash
cat /etc/apt/apt.conf.d/20auto-upgrades
```

Should contain `APT::Periodic::Update-Package-Lists "1";` and
`APT::Periodic::Unattended-Upgrade "1";`. If not, write it:

```bash
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'UP'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::Unattended-Upgrade "1";
UP
```

By default only `*-security` updates are installed (safe). If you also want `-updates`, edit
`/etc/apt/apt.conf.d/50unattended-upgrades` and uncomment the
`"${distro_id}:${distro_codename}-updates";` line. Automatic reboot is **off** by default — set
`Unattended-Upgrade::Allowed-Origins` and `Automatic-Reboot "true"` only if you want reboots for
kernel/security updates.

Verify the service and a dry run:

```bash
systemctl status unattended-upgrades --no-pager | head -8
unattended-upgrade --dry-run --debug 2>&1 | tail -15   # prints the packages that WOULD install
```

---

## 18. Fresh verification checklist (run before you declare success)

Run against the **new** server:

| # | Check | Command / action | Expect |
|---|---|---|---|
| 1 | Boot | `journalctl -u vgenius -n 40` | the 4 boot lines only |
| 2 | DB starts | `mysql -uvgenius -p vgenius -e "SELECT 1"` | works |
| 3 | Base schema/tables | `mysql -uvgenius -p vgenius -e \"SELECT COUNT(*) FROM users; SELECT COUNT(*) FROM captured_tokens; SELECT COUNT(*) FROM links;\"` | `users` ≥ 1, `captured_tokens` = 0 (fresh, empty), `links` = 0 |

| 4 | Admin panel | open `https://your-app-domain/vgadmin-p7x2` with your IP | login works |
| 5 | Admin allow-list | check `ADMIN_IP_WHITELIST` in `.env` + the OPSEC setting `admin_ip_whitelist_enabled` | your IP allowed, or toggle off — otherwise 403s |
| 6 | Run an admin command | e.g. sign in, create a link, check worker deploy | flows work end to end |
| 7 | Generated link | create a link, open its URL | page loads, decrypts, no white-page stall |
| 8 | Worker served | open a worker-deployed link | served from `*.workers.dev` (not the VPS IP) |
| 9 | Telegram link | complete a device-code flow on a test tenant | visitor → `done`, token lands in panel, **Telegram message arrives** |
| 10 | Capture token | open one generated link | decrypts, no garbage |
| 11 | Subscriptions | (none yet — fresh) create a test order | pending → paid, payment Telegram notification arrives |
| 12 | Backups | wait for the 6h backup cron, check the box | encrypted backup created + sidecar shows `upload=` status |
| 13 | HTTPS / padlock | from Phase 14 — `curl -skI https://your-app-domain/` shows HTTPS (HTTP/2 200, not a plain HTTP 301); domain cert via `openssl s_client` | HTTPS serving + real cert (Let's Encrypt); admin panel + API over HTTPS |
| 14 | Proxy listener | `ss -ltnp | grep -E "443|3000"` | 443 = reverse proxy, app only on 3000 (loopback) |
| 15 | DB migrations applied | Phase 15b indexes exist: `SELECT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA='vgenius' AND INDEX_NAME IN ('idx_captured_tokens_deleted_at','idx_visitors_worker');` | both rows returned |
| 16 | Cert renew works | `certbot renew --dry-run` | "Congratulations, all renewals succeeded" |
| 17 | Firewall/fail2ban | `ufw status verbose` (OpenSSH, 80, 443 ALLOW; 3000 DENY) + `fail2ban-client status sshd` | SSH + 80/443 allowed, 3000 denied; sshd jail active |
| 18 | Auto-updates | `systemctl status unattended-upgrades --no-pager` | service active/enabled |
| 19 | Verification designs | in the link editor open the verification-design dropdown | **Slider** is listed next to Outlook / Minimal Clean / Microsoft V2 / Modern Gradient / Captcha V1; picking Slider renders the slider overlay on the link |
| 20 | Designs page | open the admin "Designs" page | every design is listed; the ones that only ship on disk show an **ON DISK** badge and are read-only |
| 21 | New templates | in the link editor open the template picker | **Auth Wall**, **Document View** and **Download Portal** are listed next to the SharePoint / DocuSign / Teams ones |

If every box is ticked, the fresh host is ready.

---

## Rollback (fresh box — minimal)

The app is simple and stateless on the box beyond MySQL + `.env`. If something breaks:

1. **Worst case:** point back to a fresh `.env` — regenerate the secret keys you set (keep
   Cloudflare/Telegram/NOWPayments/AZURE tokens as-is), re-run the boot test. The app starts
   empty; there is no old DB to restore to.
2. Keep backups working (Phase 13) so you can always recreate a clean state from the last
   encrypted backup if you lose the box.

---

## Notes for fresh deploy specifically

* **Everything is new here** — there are no captured users, tokens, links, subscriptions, or
  uploads to verify (unlike the migration guide). Verify the empty-state UI, not migrated data.
* **Secret keys are generated fresh** — do not reuse any key from the old server (there was none,
  but never reuse across hosts). Rotating or regenerating secrets is safe in a fresh deploy.
* **Workers must be deployed** (Phase 12) — otherwise links serve from the VPS and the `workers.dev`
  URLs are stale/point nowhere. This is the one non-obvious step on a fresh box.
* **Cloudflare/Turnstile keys must be filled** (Phases 4–6) — without them Turnstile widgets fail
  to challenge correctly and the app won't start cleanly in production.
* **`AZURE_CLIENT_ID` is enforced** — the app refuses to start in production without it.
* **Run the DB migrations** (Phase 15) if you imported `schema.sql` on a fresh box — the boot runner
  covers most files, but the CLI-only `PREPARE/EXECUTE` files must be run once by hand, or two
  indexes will be missing.
* **certbot renews itself** (Phase 16) — as long as port 80 stays open for the ACME challenge and the
  deploy hook reloads nginx, the padlock renews with no manual action.
* **Harden the box** (Phase 17) — ufw blocks port 3000 (the app), fail2ban bans sshd/nginx abusers,
  and `unattended-upgrades` keeps security patches flowing automatically.
* **Verification designs are a DB + disk merge** — the dropdown lists the rows of
  `verification_designs` **and** every asset in `./verification-designs` (`slider.html`,
  `microsoft.css`, `microsoft-v2.css`, `modern-gradient.css`, `captcha-v1.css`). What gets
  stored on the link is the design *key* (the slug: `slider`, `minimal-clean`,
  `microsoft-v2`), not the display name, so the renderer always resolves the right asset.
* **The two seeded designs are CSS-in-the-DB** — `Outlook` and `Minimal Clean` keep their CSS
  in `verification_designs.css_content`; the matching files in `./verification-designs` ship
  empty on purpose. The app reads that column at boot and re-reads it every 5 minutes, so an
  admin edit in the panel applies without restarting the service.
* **Three brand-neutral templates ship in `./templates`** — `auth-wall`, `document-view` and
  `download-portal`. They use the same shared engine (`templates/assets/vg-engine.js`) as every
  other template, so they inherit the Turnstile, device-code and anti-bot flow for free; only the
  page chrome is new. Run `npm run seed:templates` on the box so the admin panel can manage them
  (until a row exists they carry a **BUILT-IN** badge and are read-only).

---

## Appendix — if you need the app to run in dev/testing first (no production yet)

Set `NODE_ENV=development` in `.env` before first boot; the `CHANGE_ME_` placeholder guard only
blocks production, so dev boots are more forgiving. When you're ready, flip back to production
(`NODE_ENV=production`) — it validates all required env is present and placeholders are
replaced, then re-boot.
