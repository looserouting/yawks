# YAWKS - Corporate PGP Key Management & WKD/WKS Server

YAWKS (Yet Another Web Key Service) is a professional, business-ready OpenPGP key management system. It combines a standard-compliant **Web Key Directory (WKD)** and **Web Key Service (WKS)** with corporate administrative controls for secure key management.

## 🌟 Key Features

### 🏢 Corporate PGP Management
- **Browser-side Key Generation**: User keys are generated locally in the browser. Private keys never leave the browser.
- **Encrypted Revocation Escrow**: When a key is generated, the browser also receives a standard OpenPGP revocation certificate. It encrypts that certificate with the server's public key and submits it together with the public key. The server stores only the encrypted certificate.
- **Cryptographic Revocation**: An administrator can revoke a published key by email. The server decrypts the stored revocation certificate with its configured private key, applies the revocation signature to the published key, stores the revoked public key, and still serves it through WKD so clients recognize the revocation.
- **No Designated Revoker in User Keys**: User public keys do not contain a `revocationKey` subpacket. Revocation relies on the standard self-revocation certificate that every browser-generated key pair includes.
- **Ownership Proof**: Every key submission is cryptographically signed by the user's private key, proving possession before registration.

### 💻 User Dashboard
- **Modern Interface**: A glassmorphism-inspired dark mode dashboard for employees.
- **Key Generator**: One-click PGP key generation in the browser. A revocation certificate is created automatically for every key.
- **Employee Search**: Searchable directory for colleagues' public keys, integrated with WKD.
- **No Key Upload**: Existing keys cannot be imported. All published keys are generated in the browser so that an encrypted revocation certificate always exists.

### 🛡️ Administrative Controls
- **Admin Dashboard**: A management interface protected by an admin API key.
- **Centralized Revocation**: Administrators revoke a user's key by entering the user's email address. The server performs the cryptographic revocation using the configured server key; no private key is entered in the browser.
- **Server Key Backup**: The server's private key decrypts the stored revocation certificates. Back it up securely: if it is lost, escrowed certificates can no longer be decrypted.

### 🛰️ WKD/WKS Standard Compliance
- **Full WKD Support**: Implements both "Advanced" and "Direct" discovery methods.
- **Revocation-Aware WKD**: Revoked keys are still served with their revocation signature so clients such as GnuPG and OpenPGP.js recognize them as revoked. The search API only returns published, non-revoked keys.
- **Traffic Analysis Protection**: Implements RFC 9580 Padding packets (Tag 21) to normalize response sizes.
- **CORS Support**: Ready for integration with browser plugins like Mailvelope.

## 🚀 Getting Started

### Prerequisites
- **Node.js** (v18+)
- **NPM**
- **SSL Certificate** (e.g., from Certbot)

### Installation
1. Clone the repository:
   ```bash
   git clone https://github.com/looserouting/yawks.git
   cd yawks
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Prepare the frontend:
   ```bash
   npm run prepare
   ```

### Configuration
1. Copy the example config:
   ```bash
   cp src/config.js.example src/config.js
   ```
2. Edit `src/config.js` to set your domains, submission key path, and admin API key.

### Running the Server
```bash
node yaws.js
```
On first start, if the configured submission key file does not exist, the server generates a new key pair (`submission.key` and `submission.key.pub`). It refuses to start if an existing file is not a valid, unlockable private key with an encryption key.

The submission key serves two purposes:
1. Its public key is provided to browsers so they can encrypt revocation certificates to the server.
2. Its private key decrypts the escrowed revocation certificates when an administrator revokes a key.

Keep `submission.key` and `submission.key.pub` backed up together with the database. If the private key is lost or replaced, previously stored revocation certificates can no longer be decrypted.

## 📁 Project Structure
- `src/controller/`: API logic for WKD, WKS, Search, and Revocation.
- `src/model/`: Database schemas (Sequelize/SQLite).
- `src/service/`: Core services including Mail (Outgoing), HTTPS, and Key Management.
- `src/service/httpsServer/public/`: The web dashboard.

## ⚙️ Architecture
YAWKS is optimized for a modern web workflow:
1. **Key Creation**: The user generates a key in the browser. The browser encrypts the generated revocation certificate to the server's public key (from `/api/config/info`).
2. **Submission**: The public key, ownership proof, and encrypted revocation certificate are sent to `/api/key/submit`. The server decrypts and verifies the certificate, requires it to belong to the submitted key, and stores only the encrypted form.
3. **Validation**: The server sends a validation email with an activation link.
4. **Activation**: The user clicks the link and the public key is published to WKD. The encrypted revocation certificate is carried over to the published key record.
5. **Revocation**: The administrator submits the user's email to `/api/admin/revoke`. The server decrypts the stored certificate, applies the revocation signature, stores the revoked public key, and marks it as revoked. WKD keeps serving the revoked key with its revocation signature; search excludes it.
6. **Replacement**: A user can generate and publish a new key for the same address. After activation it replaces the old entry. Republishing the same revoked fingerprint is rejected.

Key records created before revocation support have no encrypted certificate; attempting to revoke them returns HTTP 409.

This eliminates the need for complex incoming mail setups (IMAP/SMTP-Listening).

## 📄 License
This project is open-source and available under the MIT License.
