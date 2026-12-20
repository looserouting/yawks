# YAWKS – Corporate PGP Key Management & WKD/WKS Server

YAWKS (Yet Another Web Key Service) is a professional OpenPGP key management system. It combines a standard-compliant **Web Key Directory (WKD)** and **Web Key Service (WKS)** with a **public browser information portal**, a **desktop key manager**, and terminal-only administration.

## 🌟 Features

### 🌐 Public Browser Portal
- Search published keys across all configured domains by e-mail address, fingerprint, key ID, or user ID/name.
- Key detail view with status, fingerprint, expiration, public key, WKD URL and info URL, plus copy/download actions and import instructions.
- FAQ, server fingerprint, configured domains, and desktop downloads including SHA-256 checksums on the info page.
- Light/dark theme switch, responsive, barrier-reduced markup, no external fonts or CDNs.
- CSP-compliant: no inline scripts, no inline event handlers, no `openpgp.min.js`, no browser-side key generation, and **no admin interface or admin key input**.
- Existing public API responses are preserved; new response fields are additive.

### 💻 Desktop App (Electron + OpenPGP.js)
- Runs on Linux, Windows, and macOS. All cryptographic operations and HTTP requests happen in the Electron main process; the renderer only uses a narrow, sandboxed preload bridge.
- Create new keys locally with a **mandatory passphrase**; generate a local revocation certificate encrypted to the server's submission public key and submit it together with the public key and an ownership proof.
- Import existing private keys (single local normalization via OpenPGP.js `reformatKey` if the expiration is missing, expired, or too long).
- Renew the expiration date of an existing key while keeping the same fingerprint and creation time.
- Revoke a key immediately with the local revocation certificate, or request e-mail recovery revocation.
- Private keys and passphrases never leave the desktop app. Local storage is encrypted with Electron `safeStorage` when available, otherwise with AES-256-GCM using a separate `0600` key file; exported backups are created explicitly by the user.
- Server TLS is mandatory for remote URLs (`https://`); the server fingerprint is displayed for verification.
- Security baseline: `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, blocked permissions, restricted navigation/external links, CSP in the renderer. No telemetry and no auto-updater.

### 🛡️ Key Policy & Revocation
- `max_key_validity_days` defaults to and is hard-capped at **365 days**. New submissions require an expiration date no more than 365 days in the future.
- Renewal requires the same fingerprint and creation time, the e-mail address present in a UserID, a non-revoked/non-tombstoned key, a later expiration date no more than 365 days from now, valid self-signatures, and a valid ownership proof. Expired but non-revoked keys may be renewed.
- **Self-revocation**: the desktop app sends the local revocation certificate to `/api/key/revoke`; the server verifies it belongs to the key, applies it, marks the key revoked, creates a permanent tombstone, and writes an audit event.
- **E-mail recovery revocation**: `POST /api/key/revoke/request` always returns the same neutral response for known and unknown addresses. Tokens are generated randomly, stored only as SHA-256 hashes, are single-use, expire after 24 hours (configurable via `validation_token_ttl_hours`), and are bound to e-mail + fingerprint. `GET /api/key/revoke/confirm/:token` only displays a confirmation page without revoking; `POST` to the same path performs the revocation.
- **Revocation tombstones**: every revoked fingerprint is stored permanently in `RevokedKeys`. Revoked keys remain available via WKD with their revocation signature but are excluded from search and cannot be renewed or re-published.
- Revocation certificates may already contain self-revocations (e.g. local self-revocation after renewal) and are validated before use. Renewal after self-revocation is rejected.
- **Server key rotation**: the submission key encrypts revocation certificates; the current and configured previous server keys decrypt them. The server key fingerprint is recorded with each key and can be backed up/rotated.

### 🛰️ WKD/WKS Standard Compliance
- Implements WKD **Advanced** and **Direct** discovery, including the RFC-compliant `openpgpkey.<domain>` Direct host.
- WKD responses support traffic-analysis padding (RFC 9580 Padding packets, Tag 21).
- Multiple domains per instance, each with its own WKD URL and info URL. E-mail links use the domain's configured `info_url`.
- CORS:
  - WKD endpoints: wildcard CORS for mail clients/browser plugins.
  - Public read-only GET APIs (`/api/config/info`, `/api/search`, `GET /api/key/:fingerprint`): CORS only for explicitly configured origins.
  - Submission, renewal, revocation, confirmation, and admin routes: no wildcard CORS.
- Admin API endpoint protected by a strong `admin_api_key` (SHA-256 digest + `timingSafeEqual`), dedicated rate limit, no wildcard CORS, TLS expectation, and audit logging.

## 🚀 Getting Started

### Prerequisites
- Node.js **22 or newer** and npm
- A TLS reverse proxy (e.g. nginx or Caddy) with a trusted certificate
- An outgoing mail setup (`sendmail` or SMTP) for activation and revocation links

### Server Installation
```bash
git clone https://github.com/looserouting/yawks.git
cd yawks
npm ci
```

### Server Configuration
Copy the example and edit it:
```bash
cp src/config.js.example src/config.js
chmod 600 src/config.js
```
`src/config.js` is ignored by Git and must never be committed. Generate a strong admin key with `openssl rand -hex 32`.

Startup validation rejects missing/weak admin keys, missing or invalid domains, missing submission key path, non-HTTPS public URLs, invalid downloads, invalid rate limits/CORS origins, and invalid proxy settings.

| Setting | Description |
| --- | --- |
| `domains` | Non-empty list of configured domains. Either plain names or `{ name, wkd_url?, info_url? }` objects. `wkd_url` defaults to `https://openpgpkey.<domain>`, `info_url` defaults to `https://keys.<domain>` (falling back to `public_url` legacy behavior). Only configured domains are accepted. |
| `max_key_validity_days` | Maximum validity in days, integer `1..365`; default/hard cap 365. |
| `admin_api_key` | Required secret, at least 32 random characters; placeholders and low-diversity values are rejected. |
| `submission_key_path` | Path to the server key that decrypts escrowed revocation certificates. |
| `submission_key_passphrase` | Optional passphrase for creating/unlocking the server key. |
| `submission_previous_keys` | Optional list of `{ path, passphrase }` entries for server key rotation. |
| `public_url` | Legacy fallback HTTPS base URL for info links when a domain has no `info_url`. Must use `https://`. |
| `validation_token_ttl_hours` | Lifetime of validation and revocation confirmation links in hours (default 24). |
| `desktop_downloads` | Optional array of `{ os, label, url, sha256 }` entries shown on the info page. `os` is `linux`, `windows`, or `macos`; `url` must be `https://`; `sha256` is a 64-character hex digest. |
| `cors_allowed_origins` | Exact `http(s)://host[:port]` origins allowed to call the public read-only JSON APIs. Empty by default. |
| `trust_proxy` | `false` or the trusted reverse-proxy hop count (`1` for a single nginx/Caddy proxy). Do not use `true`. |
| `rate_limit_window_minutes` | Window for all rate limits (default 15). |
| `rate_limit_submit_max` | Max `/api/key/submit` requests per IP per window. |
| `rate_limit_activation_max` | Max `/api/:token` activation requests per IP per window. |
| `rate_limit_search_max` | Max `/api/search` requests per IP per window. |
| `rate_limit_admin_max` | Max `/api/admin/revoke` requests per IP per window (before authentication). |
| `rate_limit_renew_max` | Max `/api/key/renew` requests per IP per window. |
| `rate_limit_revoke_max` | Max `/api/key/revoke` requests per IP per window. |
| `rate_limit_revoke_request_max` | Max `/api/key/revoke/request` requests per IP per window. |
| `rate_limit_confirm_max` | Max revocation confirmation requests per IP per window. |
| `smtp_mailaddress`, `mail`, `smtp_*` | Outgoing mail configuration for validation and revocation e-mails. |
| `directory`, `database_uri` | WKD data directory and SQLite database URI. |

### Running the Server
```bash
npm start
# or: node yaws.js
```
The server listens on `PORT` (default `3000`) over plain HTTP internally; terminate TLS at the reverse proxy. On first start it generates `submission.key` and `submission.key.pub` if configured files do not exist, and refuses invalid/unlockable keys.

## 🔌 API Overview

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/` | Public info portal |
| `GET` | `/api/config/info` | Domains, domain configs, desktop downloads, `max_key_validity_days`, `api_version`, `capabilities`, server fingerprint and submission public key (additive fields) |
| `GET` | `/api/search?q=` | Search published non-revoked keys; returns existing fields plus `userIds`, `expiresAt`, `expired`, `domain`, `wkdUrl`, `infoUrl` |
| `GET` | `/api/key/:fingerprint` | Published/revoked key details including status, public key, expiration, WKD URL and info URL |
| `POST` | `/api/key/submit` | Submit public key + ownership proof + encrypted revocation certificate (existing contract) |
| `GET` | `/api/:token` | Activate a submitted key via e-mail link |
| `POST` | `/api/key/renew` | Extend expiration: `{ email, fingerprint, publicKey, signature, challenge }` |
| `POST` | `/api/key/revoke` | Self-revoke with local certificate: `{ email, fingerprint, revocationCertificate }` |
| `POST` | `/api/key/revoke/request` | Request e-mail recovery revocation: `{ email }` (neutral response) |
| `GET`/`POST` | `/api/key/revoke/confirm/:token` | Show confirmation page / confirm e-mail revocation |
| `POST` | `/api/admin/revoke` | Admin revocation with `x-admin-key` header: `{ email }` |
| `GET` | `/.well-known/openpgpkey/...` | WKD Advanced and Direct endpoints |

## 🖥️ Admin CLI (Terminal Only)

Administrators work via the CLI or API; there is no browser admin UI.

```bash
# List keys/requests and audit metadata directly from SQLite
YAWKS_DB=./db.sqlite npm run admin -- list [--status pending|published|revoked] [--domain example.com]
YAWKS_DB=./db.sqlite npm run admin -- show <email|fingerprint>

# Revoke a key via the admin API (environment credentials only)
YAWKS_URL=https://keys.example.com \
YAWKS_ADMIN_KEY="$(cat admin.key)" \
npm run admin -- revoke user@example.com
```

- `YAWKS_DB` defaults to `./db.sqlite` for `list` and `show`.
- `YAWKS_URL` and `YAWKS_ADMIN_KEY` are required for `revoke`. The admin key is **never accepted as a command-line argument** (to keep it out of shell history/process lists).
- `list`/`show` never print private keys or encrypted revocation certificates.

## 🖥️ Desktop App

> **Repository note:** The desktop app is currently hosted temporarily in `desktop/` inside this monorepo, but it is structured as a standalone project (own `package.json`/lockfile, README, license, lint config, tests, CI workflow, and build configuration). It is intended to move to its own repository under the MIT license. The root scripts below are only convenience wrappers. See [`desktop/README.md`](desktop/README.md) for the standalone documentation.

### Development & Installation
```bash
npm run desktop:install   # npm ci in desktop/
npm run desktop:start     # starts the app using desktop/node_modules/.bin/electron
npm run desktop:test      # runs the standalone desktop test suite
npm run desktop:lint      # lint with the desktop's own ESLint config
```

### Local Builds (Unsigned)
```bash
npm run desktop:dist:linux   # Linux AppImage + .deb
npm run desktop:dist:win     # Windows NSIS installer
npm run desktop:dist:mac     # macOS .dmg
# or: npm run desktop:dist
```
`electron` and `electron-builder` are dev-dependencies of `desktop/package.json`. Build scripts run `electron-builder` with `--publish never` and `CSC_IDENTITY_AUTO_DISCOVERY=false`, producing unsigned artifacts in `desktop/dist/` plus `desktop/dist/SHA256SUMS.txt`. There are no GitHub Releases, no auto-update metadata, and no signing identities auto-discovered. Publish the download URLs and SHA-256 checksums in the server's `desktop_downloads` config so they appear on the info page.

### Storage & Backups
- Keys are stored in `keys.enc` under Electron's `userData` directory, encrypted via `safeStorage` when available or AES-256-GCM with a separate `store.key` file (`0600`) otherwise.
- `list()` summaries never include private keys or revocation certificates.
- "Backup exportieren" creates an explicit JSON backup (`0600`) containing the private key and revocation certificate; store it securely.

## 🔐 Production Deployment

### TLS and Reverse Proxy
Never expose the internal HTTP port publicly. Example nginx block:
```nginx
server {
    listen 443 ssl http2;
    server_name keys.example.com;

    ssl_certificate     /etc/letsencrypt/live/keys.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/keys.example.com/privkey.pem;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```
Set `trust_proxy: 1` behind one proxy hop (or the exact hop count). Helmet provides a self-only CSP with no inline scripts/event handlers, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, Cross-Origin-Resource-Policy, and HSTS (when TLS is terminated by the proxy).

### Backup and Server Key Rotation
The database stores revocation certificates encrypted to the server key. Losing `submission.key` means stored certificates can no longer be decrypted and those keys can no longer be revoked.

1. Back up `db.sqlite`, `submission.key`, and `submission.key.pub` together, encrypted and offline. Keep `submission.key` mode `0600`.
2. To rotate the server key:
   1. Stop the server and back up database + keys.
   2. Move the old key files aside (`mv submission.key submission.key.previous` and the `.pub` file).
   3. Configure `submission_previous_keys: [{ path: './submission.key.previous', passphrase: '<old>' }]` and optionally `submission_key_passphrase` for the new key.
   4. Start the server: it generates a new submission key; `/api/config/info` serves the new public key, and new submissions record the new fingerprint.
   5. Keep the previous key configured while any old key/request may need revocation; revocation selects the matching key by fingerprint.
   6. Archive and remove the previous key once no old key/request remains.
3. Rotate the admin key by replacing `admin_api_key` and restarting; the old key stops working immediately.

## 🧪 Tests and Lint
```bash
npm test             # server tests + standalone desktop tests
npm run test:server  # server integration tests
npm run test:desktop # desktop unit/static security tests (alias: desktop:test)
npm run lint         # root ESLint including desktop sources
npm run desktop:lint # ESLint with the desktop's standalone config
```
Server tests create temporary workspaces with an in-process fake SMTP server and SQLite database. Desktop tests are offline and live in `desktop/test/`; they run without the Electron runtime binary. GitHub Actions runs lint and `npm test` on Node 22 and 24 (`.github/workflows/ci.yml`); `desktop/.github/workflows/ci.yml` is prepared for the future standalone desktop repository.

## 📁 Project Structure
- `src/controller/`: WKD, WKS, search, public key details, renewal, revocation, email recovery, admin revocation.
- `src/service/`: mail, HTTPS server/routes/CORS/rate limits, domain/config validation, key/submission policy, OpenPGP validation helpers, audit log.
- `src/service/httpsServer/public/`: public info portal (`index.html`, `app.js`, `style.css`) without browser-side PGP or admin code.
- `src/model/`: Sequelize/SQLite models and additive migrations (`RevokedKeys`, `RevocationRequests`, `AuditEvents`).
- `desktop/`: standalone Electron desktop project (own package/lockfile, README, MIT license, lint config, CI workflow, tests and unsigned build script); temporarily hosted in this repository and intended to move to its own repository.
- `scripts/yawks-admin.js`: terminal admin CLI.
- `test/`: server integration/unit tests.

## ⚙️ Architecture Summary
1. **Desktop key creation/import**: The app creates a key with a mandatory passphrase or imports an existing key (normalizing its expiration once if needed) and stores it locally encrypted.
2. **Submission**: The app encrypts the revocation certificate to the server submission key, creates an ownership proof with the private key, and submits public key + proof + encrypted certificate to `/api/key/submit`.
3. **Activation**: The server validates policy/ownership, stores the key, e-mails an activation link (using the domain's `info_url`), and publishes the key to WKD on activation.
4. **Renewal**: The app re-signs the key with a later expiration (same fingerprint/creation time) and submits it with an ownership proof to `/api/key/renew`. The server enforces policy and updates the stored key/WKD.
5. **Self-revocation**: The app posts the local revocation certificate to `/api/key/revoke`; the server applies it and creates a tombstone.
6. **E-mail recovery revocation**: A neutral request triggers a single-use confirmation link; only `POST` confirmation revokes the key using the escrowed certificate.
7. **Admin revocation**: The administrator runs `npm run admin -- revoke <email>` with environment credentials; the server decrypts the escrowed certificate and revokes the key. Revoked keys remain served by WKD (with revocation signature) but are excluded from search.

## 📄 License
MIT
