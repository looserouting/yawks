import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn, spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import * as openpgp from 'openpgp';
import { encodeZbase32 } from '../src/service/zbase32.js';

const require = createRequire(import.meta.url);
const { SMTPServer } = require('smtp-server');
const { simpleParser } = require('mailparser');
const sqlite3 = require('sqlite3');

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const TEST_ADMIN_KEY = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

export function assert(condition, message) {
    if (!condition) throw new Error('ASSERTION FAILED: ' + message);
    console.log('ok -', message);
}

export const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

export function getFreePort() {
    return new Promise((resolve, reject) => {
        const server = net.createServer();
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            const address = server.address();
            server.close(err => {
                if (err) reject(err);
                else resolve(address.port);
            });
        });
    });
}

async function startFakeSmtp(root) {
    const logFile = path.join(root, 'mail.log');
    fs.writeFileSync(logFile, '');

    const server = new SMTPServer({
        secure: false,
        authOptional: true,
        disabledCommands: ['STARTTLS'],
        onAuth(auth, session, callback) {
            callback(null, { user: auth.username || 'user' });
        },
        onData(stream, session, callback) {
            const chunks = [];
            stream.on('data', chunk => chunks.push(chunk));
            stream.on('end', () => {
                const raw = Buffer.concat(chunks).toString('utf8');
                const recipients = session.envelope.rcptTo.map(r => r.address).join(',');
                fs.appendFileSync(logFile, `=== MAIL TO ${recipients} ===\n${raw}\n`);
                callback();
            });
        }
    });

    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
    });

    return {
        port: server.server.address().port,
        logFile,
        close: () => new Promise(resolve => server.close(() => resolve()))
    };
}

export function writeConfig(root, config) {
    const content = `export default ${JSON.stringify(config, null, 4)};\n`;
    fs.writeFileSync(path.join(root, 'src', 'config.js'), content);
}

export async function createWorkspace(overrides = {}) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'yawks-test-'));
    fs.cpSync(path.join(REPO_ROOT, 'src'), path.join(root, 'src'), { recursive: true });
    fs.copyFileSync(path.join(REPO_ROOT, 'yaws.js'), path.join(root, 'yaws.js'));
    fs.symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(root, 'node_modules'), 'dir');

    const smtp = await startFakeSmtp(root);
    const config = {
        mail: 'smtp',
        smtp_mailaddress: 'key-submission@example.com',
        smtp_host: '127.0.0.1',
        smtp_port: smtp.port,
        smtp_tls: false,
        smtp_authuser: 'user',
        smtp_authpass: 'pass',
        submission_key_path: './submission.key',
        submission_key_passphrase: '',
        domains: ['example.com'],
        directory: './wkd_data',
        public_url: 'https://example.com',
        validation_token_ttl_hours: 24,
        admin_api_key: TEST_ADMIN_KEY,
        cors_allowed_origins: [],
        trust_proxy: false,
        rate_limit_window_minutes: 15,
        rate_limit_submit_max: 10000,
        rate_limit_activation_max: 10000,
        rate_limit_search_max: 10000,
        rate_limit_admin_max: 10000,
        rate_limit_renew_max: 10000,
        rate_limit_revoke_max: 10000,
        rate_limit_revoke_request_max: 10000,
        rate_limit_confirm_max: 10000,
        enable_padding: true,
        padding_block_size: 4096,
        database_uri: 'sqlite://db.sqlite',
        ...overrides
    };
    writeConfig(root, config);

    return {
        root,
        config,
        dbPath: path.join(root, 'db.sqlite'),
        mailLog: smtp.logFile,
        smtp,
        updateConfig(nextOverrides = {}) {
            Object.assign(config, nextOverrides);
            writeConfig(root, config);
        }
    };
}

export function spawnServer(workspace, port) {
    const base = `http://127.0.0.1:${port}`;
    const child = spawn(process.execPath, ['yaws.js'], {
        cwd: workspace.root,
        env: { ...process.env, PORT: String(port) },
        stdio: ['ignore', 'pipe', 'pipe']
    });

    let log = '';
    child.stdout.on('data', chunk => { log += chunk; });
    child.stderr.on('data', chunk => { log += chunk; });

    const getLog = () => log;

    async function waitForReady(timeoutMs = 10000) {
        const start = Date.now();
        while (Date.now() - start < timeoutMs) {
            if (child.exitCode !== null) {
                throw new Error(`Server exited early with code ${child.exitCode}. Log:\n${getLog()}`);
            }
            try {
                const response = await fetch(base + '/api/config/info');
                if (response.ok) return response.json();
            } catch {
                // server not listening yet
            }
            await sleep(100);
        }
        throw new Error('Server did not become ready. Log:\n' + getLog());
    }

    async function waitForExit(timeoutMs = 8000) {
        return new Promise((resolve, reject) => {
            if (child.exitCode !== null) return resolve(child.exitCode);
            const timer = setTimeout(() => reject(new Error('Server did not exit. Log:\n' + getLog())), timeoutMs);
            child.once('exit', code => {
                clearTimeout(timer);
                resolve(code);
            });
        });
    }

    async function stop() {
        if (child.exitCode !== null) return;
        child.kill('SIGTERM');
        try {
            await waitForExit(5000);
        } catch {
            child.kill('SIGKILL');
            await waitForExit(2000).catch(() => {});
        }
    }

    return { child, base, getLog, waitForReady, waitForExit, stop };
}

export async function cleanupWorkspace(workspace) {
    if (workspace?.smtp) await workspace.smtp.close();
    if (workspace?.root) fs.rmSync(workspace.root, { recursive: true, force: true });
}

function openDb(dbPath) {
    return new Promise((resolve, reject) => {
        const db = new sqlite3.Database(dbPath, err => {
            if (err) reject(err);
            else resolve(db);
        });
    });
}

function closeDb(db) {
    return new Promise((resolve, reject) => {
        db.close(err => err ? reject(err) : resolve());
    });
}

export async function dbAll(dbPath, sql, params = []) {
    const db = await openDb(dbPath);
    try {
        return await new Promise((resolve, reject) => {
            db.all(sql, params, (err, rows) => err ? reject(err) : resolve(rows));
        });
    } finally {
        await closeDb(db);
    }
}

export async function dbGet(dbPath, sql, params = []) {
    const rows = await dbAll(dbPath, sql, params);
    return rows[0];
}

export async function dbRun(dbPath, sql, params = []) {
    const db = await openDb(dbPath);
    try {
        return await new Promise((resolve, reject) => {
            db.run(sql, params, function onRun(err) {
                if (err) reject(err);
                else resolve({ changes: this.changes, lastID: this.lastID });
            });
        });
    } finally {
        await closeDb(db);
    }
}

export async function waitForMail(logFile, count) {
    for (let i = 0; i < 200; i++) {
        const raw = fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : '';
        const parts = raw.split(/^=== MAIL TO /m).filter(Boolean);
        if (parts.length >= count) return parts[count - 1];
        await sleep(100);
    }
    throw new Error(`Mail ${count} not received`);
}

export async function tokenFromMail(mailPart, baseUrl = 'https://example.com') {
    const body = mailPart.slice(mailPart.indexOf('\n') + 1);
    const parsed = await simpleParser(body);
    const escapedBase = baseUrl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const match = (parsed.text || '').match(new RegExp(`${escapedBase}/api/([a-f0-9]{32})`));
    if (!match) throw new Error('No activation token in mail: ' + parsed.text);
    return match[1];
}

export async function revocationTokenFromMail(mailPart, baseUrl = 'https://example.com') {
    const body = mailPart.slice(mailPart.indexOf('\n') + 1);
    const parsed = await simpleParser(body);
    const escapedBase = baseUrl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const match = (parsed.text || '').match(new RegExp(`${escapedBase}/api/key/revoke/confirm/([a-f0-9]{64})`));
    if (!match) throw new Error('No revocation token in mail: ' + parsed.text);
    return match[1];
}

export function wkdHashFor(email) {
    const localPart = email.slice(0, email.lastIndexOf('@')).toLowerCase();
    const digest = require('node:crypto').createHash('sha1').update(localPart).digest();
    return encodeZbase32(digest);
}

export async function generateUser(email, passphrase, name = 'Test User', options = {}) {
    const keyOptions = {
        type: 'ecc',
        curve: 'ed25519',
        userIDs: [{ name, email }],
        keyExpirationTime: 300 * 24 * 60 * 60,
        ...options
    };
    if (passphrase) keyOptions.passphrase = passphrase;
    return openpgp.generateKey(keyOptions);
}

export async function encryptToServer(certificate, serverPublicKeyArmored) {
    const serverKey = await openpgp.readKey({ armoredKey: serverPublicKeyArmored });
    return openpgp.encrypt({
        message: await openpgp.createMessage({ text: certificate }),
        encryptionKeys: serverKey
    });
}

/**
 * Re-formats an armored private key for tests (for example to extend its
 * expiration date while keeping fingerprint and creation time).
 */
export async function reformatTestKey(privateKeyArmored, passphrase = '', {
    keyExpirationTime,
    userIDs
} = {}) {
    let privateKey = await openpgp.readPrivateKey({ armoredKey: privateKeyArmored });
    if (!privateKey.isDecrypted()) {
        privateKey = await openpgp.decryptKey({ privateKey, passphrase: passphrase || '' });
    }
    const ids = userIDs || privateKey.users
        .filter(user => user?.userID)
        .map(user => {
            const packet = user.userID;
            const entry = {};
            if (packet.name) entry.name = packet.name;
            if (packet.email) entry.email = packet.email;
            if (packet.comment) entry.comment = packet.comment;
            return entry;
        });
    const options = {
        privateKey,
        userIDs: ids,
        passphrase: passphrase || '',
        date: privateKey.getCreationTime(),
        format: 'armored'
    };
    if (keyExpirationTime !== undefined) options.keyExpirationTime = keyExpirationTime;
    return openpgp.reformatKey(options);
}

export async function createProof(privateKeyArmored, passphrase, challenge) {
    let privateKey = await openpgp.readPrivateKey({ armoredKey: privateKeyArmored });
    if (!privateKey.isDecrypted()) {
        privateKey = await openpgp.decryptKey({ privateKey, passphrase: passphrase || '' });
    }
    return openpgp.sign({
        message: await openpgp.createMessage({ text: challenge }),
        signingKeys: privateKey,
        detached: true
    });
}

export async function submitPayload(base, {
    publicKey,
    email,
    privateKey,
    passphrase = '',
    encryptedRevocationCertificate,
    includeCert = true,
    signature,
    challenge
}) {
    const actualChallenge = challenge || `challenge-${Date.now()}-${Math.random()}`;
    const actualSignature = signature || await createProof(privateKey, passphrase, actualChallenge);
    const body = {
        publicKey,
        email,
        signature: actualSignature,
        challenge: actualChallenge
    };
    if (includeCert) body.encryptedRevocationCertificate = encryptedRevocationCertificate;

    return fetch(base + '/api/key/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
}

export async function getWkd(base, domain, hash) {
    return fetch(`${base}/.well-known/openpgpkey/${domain}/hu/${hash}`);
}

export async function fetchServedKey(base, domain, hash) {
    const response = await getWkd(base, domain, hash);
    if (response.status !== 200) throw new Error(`WKD failed: ${response.status}`);
    const bytes = Buffer.from(await response.arrayBuffer());
    return { bytes, key: await openpgp.readKey({ binaryKey: bytes }) };
}

export async function revokeAt(base, email, adminKey = TEST_ADMIN_KEY) {
    const headers = { 'Content-Type': 'application/json' };
    if (adminKey !== null) headers['x-admin-key'] = adminKey;
    return fetch(base + '/api/admin/revoke', {
        method: 'POST',
        headers,
        body: JSON.stringify({ email })
    });
}

export function hasGpg() {
    const result = spawnSync('gpg', ['--version'], { stdio: 'ignore' });
    return result.status === 0;
}

export { openpgp };
