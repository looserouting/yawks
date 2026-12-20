# YAWKS Desktop

Standalone Electron desktop application for local OpenPGP key management against a YAWKS server. It is designed to live in its own repository and communicates with the server exclusively through the documented YAWKS HTTP API.

## Features

- Create new OpenPGP keys locally with a **mandatory passphrase** (at least 8 characters) and a policy-compliant expiration date (at most 365 days).
- Import existing private keys; if the expiration date is missing, expired, or longer than the server's `max_key_validity_days`, it is normalized once with OpenPGP.js `reformatKey` while keeping fingerprint and creation time.
- Submit public key + ownership proof + revocation certificate encrypted to the server's submission public key.
- Renew the expiration date while keeping the same fingerprint and creation time.
- Self-revoke immediately using the local revocation certificate, or request e-mail recovery revocation (single-use confirmation link handled in the browser).
- Refresh key status/details from the server and export encrypted-key backups as JSON.
- Private keys and passphrases never leave the app; the local store is encrypted with Electron `safeStorage` when available, otherwise with AES-256-GCM using a separate `store.key` file (`0600`). `list()` summaries never expose private keys or revocation certificates.
- Remote server URLs must use `https://` (TLS mandatory); the server fingerprint is shown for verification.
- Electron security baseline: `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, no Node access in the renderer, restricted permissions/navigation/https-only external links, CSP in the renderer. No telemetry and no auto-updater.

## Requirements

- Node.js 22 or newer and npm
- A running YAWKS server with the key lifecycle API (`api_version` / `capabilities` in `/api/config/info`)

## Installation & Start

```bash
npm ci
npm start
```

Configure the server URL in the app (for example `https://keys.example.com`). The app fetches `/api/config/info`, displays the server fingerprint, and enforces the server's `max_key_validity_days`.

## Local Unsigned Builds

`electron` and `electron-builder` are development dependencies of this package.

```bash
npm run dist:linux   # Linux AppImage + .deb
npm run dist:win     # Windows NSIS installer
npm run dist:mac     # macOS .dmg
# or for the current host platform:
npm run dist
```

The build script runs electron-builder with `--publish never` and `CSC_IDENTITY_AUTO_DISCOVERY=false`:

- Artifacts are written to `dist/`.
- SHA-256 checksums are written to `dist/SHA256SUMS.txt`.
- Builds are unsigned; there are no GitHub Releases, no auto-update metadata, and no signing identities are auto-discovered.
- Publish the artifact URLs and SHA-256 values in the server's `desktop_downloads` configuration so they appear on the YAWKS info page.

## Tests & Lint

```bash
npm test
npm run lint
```

`npm test` runs the offline unit/integration tests for key management, encrypted local storage, HTTP client policy, renderer/main security configuration, and build configuration. Lint and tests do not require the Electron runtime binary (CI sets `ELECTRON_SKIP_BINARY_DOWNLOAD=1`).

## Server API Contract

The app uses these server endpoints:

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/config/info` | Domains, `max_key_validity_days`, `api_version`, `capabilities`, server fingerprint and submission public key |
| `GET` | `/api/key/:fingerprint` | Key details/status |
| `POST` | `/api/key/submit` | `{ email, publicKey, signature, challenge, encryptedRevocationCertificate }` |
| `POST` | `/api/key/renew` | `{ email, fingerprint, publicKey, signature, challenge }` |
| `POST` | `/api/key/revoke` | `{ email, fingerprint, revocationCertificate }` |
| `POST` | `/api/key/revoke/request` | `{ email }` (neutral response; triggers recovery mail) |

The activation and recovery confirmation links are handled by the server/browser, not by the desktop app.

## Project Structure

- `src/main.js`: Electron main process, IPC handlers, crypto/HTTP orchestration, local storage.
- `src/preload.cjs`: narrow `contextBridge` API for the renderer.
- `src/lib/keyManager.js`: OpenPGP key generation/import/renewal/proofs/certificate encryption.
- `src/lib/keyStore.js`: encrypted local key store (`safeStorage` or AES-256-GCM fallback).
- `src/lib/settingsStore.js`: server URL/info persistence.
- `src/lib/yawksClient.js`: HTTPS-enforcing server client.
- `src/renderer/`: local HTML/CSS/JS UI (no external assets).
- `scripts/build.mjs`: unsigned local build script and checksum generation.
- `test/`: desktop unit and static security tests.

## License

MIT – see [LICENSE](LICENSE).
