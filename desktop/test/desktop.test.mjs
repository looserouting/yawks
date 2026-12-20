import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import * as openpgp from 'openpgp';
import {
    ABSOLUTE_MAX_VALIDITY_DAYS,
    createOwnershipProof,
    encryptRevocationCertificate,
    extractEmailFromUserId,
    generateUserKey,
    getKeyMetadata,
    importUserKey,
    keyHasEmail,
    normalizeMaxValidityDays,
    readPublicKey,
    renewUserKey,
    unlockPrivateKey
} from '../src/lib/keyManager.js';
import {
    KeyStore,
    createAesEncryption,
    createSafeStorageEncryption,
    toKeySummary
} from '../src/lib/keyStore.js';
import { SettingsStore } from '../src/lib/settingsStore.js';
import {
    getKeyDetails,
    getServerInfo,
    normalizeServerUrl,
    renewKey,
    requestEmailRevocation,
    revokeOwnKey,
    submitKey
} from '../src/lib/yawksClient.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const DAY_SECONDS = 24 * 60 * 60;
const DESKTOP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function test(name, fn) {
    return (async () => {
        try {
            await fn();
            console.log('ok -', name);
        } catch (err) {
            err.message = `${name}: ${err.message}`;
            throw err;
        }
    })();
}

function tempDir() {
    return fs.mkdtempSync(path.join(os.tmpdir(), 'yawks-desktop-test-'));
}

function cleanup(dir) {
    fs.rmSync(dir, { recursive: true, force: true });
}

async function expectReject(promise, pattern) {
    let error;
    try {
        await promise;
    } catch (err) {
        error = err;
    }
    assert(error, 'expected promise to reject');
    if (pattern) assert.match(error.message, pattern);
    return error;
}

function recordFor({ email = 'desk@example.com', fingerprint = 'A'.repeat(40), privateKey = 'PRIVATE', publicKey = 'PUBLIC' } = {}) {
    return {
        name: 'Desk User',
        email,
        fingerprint,
        keyId: fingerprint.slice(-16),
        userIds: [`Desk User <${email}>`],
        creationTime: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 30 * DAY_MS).toISOString(),
        publicKey,
        privateKey,
        revocationCertificate: 'REVOCATION-CERTIFICATE',
        status: 'local'
    };
}

async function main() {
    const dir = tempDir();

    try {
        await test('keyManager normalizes validity caps', async () => {
            assert.equal(normalizeMaxValidityDays(undefined), ABSOLUTE_MAX_VALIDITY_DAYS);
            assert.equal(normalizeMaxValidityDays('0'), ABSOLUTE_MAX_VALIDITY_DAYS);
            assert.equal(normalizeMaxValidityDays('90.9'), 90);
            assert.equal(normalizeMaxValidityDays(9999), 365);
            assert.equal(ABSOLUTE_MAX_VALIDITY_DAYS, 365);
        });

        await test('keyManager extracts email addresses from UserIDs', async () => {
            assert.equal(extractEmailFromUserId('Alice <Alice@Example.com>'), 'alice@example.com');
            assert.equal(extractEmailFromUserId('alice@example.com'), 'alice@example.com');
            assert.equal(extractEmailFromUserId('Alice (work) <alice@example.com>'), 'alice@example.com');
            assert.equal(extractEmailFromUserId(null), '');
        });

        await test('generateUserKey enforces passphrase, email and validity policy', async () => {
            await expectReject(generateUserKey({ name: 'A', email: 'a@example.com', passphrase: 'short' }), /mindestens 8/);
            await expectReject(generateUserKey({ name: '', email: 'a@example.com', passphrase: 'long-enough' }), /Name/);
            await expectReject(generateUserKey({ name: 'A', email: 'invalid', passphrase: 'long-enough' }), /E-Mail/);
            await expectReject(generateUserKey({ name: 'A', email: 'a@example.com', passphrase: 'long-enough', validityDays: 0, maxValidityDays: 30 }), /zwischen 1 und 30/);
            await expectReject(generateUserKey({ name: 'A', email: 'a@example.com', passphrase: 'long-enough', validityDays: 31, maxValidityDays: 30 }), /zwischen 1 und 30/);
            await expectReject(generateUserKey({ name: 'A', email: 'a@example.com', passphrase: 'long-enough', validityDays: 1.5, maxValidityDays: 30 }), /zwischen 1 und 30/);
        });

        await test('generateUserKey creates policy-compliant key and metadata', async () => {
            const before = Date.now();
            const generated = await generateUserKey({
                name: 'Generated User',
                email: 'generated@example.com',
                passphrase: 'generated-passphrase',
                maxValidityDays: 30
            });
            assert.match(generated.privateKey, /BEGIN PGP PRIVATE KEY BLOCK/);
            assert.match(generated.publicKey, /BEGIN PGP PUBLIC KEY BLOCK/);
            assert.match(generated.revocationCertificate, /BEGIN PGP PUBLIC KEY BLOCK/);
            assert.equal(generated.email, 'generated@example.com');
            assert.equal(generated.userIds[0], 'Generated User <generated@example.com>');
            assert.match(generated.fingerprint, /^[0-9A-F]{40}$/);
            assert.equal(generated.keyId, generated.fingerprint.slice(-16));
            assert.equal(new Date(generated.creationTime).toISOString(), generated.creationTime);
            assert.equal(generated.revoked, false);
            const expiresMs = new Date(generated.expiresAt).getTime();
            assert(expiresMs > before + 29 * DAY_MS, 'expiration uses the requested validity');
            assert(expiresMs <= Date.now() + 30 * DAY_MS + 2000, 'expiration is capped at max validity');

            const parsed = await readPublicKey(generated.publicKey);
            assert.equal(parsed.getFingerprint().toUpperCase(), generated.fingerprint);
            assert(await parsed.isPrivate() === false);
            const metadata = await getKeyMetadata(parsed);
            assert.equal(metadata.expired, false);
            assert(['ed25519', 'eddsaLegacy'].includes(metadata.algorithm));
        });

        await test('generateUserKey never exceeds the absolute 365-day cap', async () => {
            const generated = await generateUserKey({
                name: 'Capped User',
                email: 'capped@example.com',
                passphrase: 'capped-passphrase',
                validityDays: 365,
                maxValidityDays: 10000
            });
            const expiry = new Date(generated.expiresAt).getTime();
            assert(expiry <= Date.now() + 365 * DAY_MS + 2000, 'expiry capped at 365 days');
            assert(expiry > Date.now() + 364 * DAY_MS, 'requested validity applied up to the cap');
        });

        await test('unlockPrivateKey and readPublicKey validate key material', async () => {
            const generated = await generateUserKey({
                name: 'Unlock User',
                email: 'unlock@example.com',
                passphrase: 'unlock-passphrase',
                maxValidityDays: 10
            });
            await expectReject(unlockPrivateKey('not a key'), /ungültig/);
            await expectReject(unlockPrivateKey(generated.publicKey), /privater Schlüssel|private Schlüssel ist ungültig/);
            await expectReject(unlockPrivateKey(generated.privateKey, ''), /Passphrase/);
            await expectReject(unlockPrivateKey(generated.privateKey, 'wrong-passphrase'), /Passphrase konnte nicht/);
            const unlocked = await unlockPrivateKey(generated.privateKey, 'unlock-passphrase');
            assert.equal(unlocked.isDecrypted(), true);
            await expectReject(readPublicKey(generated.privateKey), /privater Schlüssel/);
            await expectReject(readPublicKey('nope'), /öffentliche Schlüssel ist ungültig/);
        });

        await test('keyHasEmail checks every UserID case-insensitively', async () => {
            const key = await readPublicKey((await openpgp.generateKey({
                type: 'ecc',
                curve: 'ed25519',
                userIDs: [{ name: 'One', email: 'one@example.com' }, { name: 'Two', email: 'two@example.com' }],
                format: 'armored'
            })).publicKey);
            assert.equal(keyHasEmail(key, 'TWO@example.com'), true);
            assert.equal(keyHasEmail(key, 'missing@example.com'), false);
            assert.equal(keyHasEmail(key, ''), false);
        });

        await test('importUserKey preserves valid keys and re-encrypts with new passphrase', async () => {
            const original = await openpgp.generateKey({
                type: 'ecc',
                curve: 'ed25519',
                userIDs: [{ name: 'Import User', email: 'import@example.com' }],
                passphrase: 'old-passphrase',
                keyExpirationTime: 20 * DAY_SECONDS,
                format: 'armored'
            });
            const before = await getKeyMetadata(await readPublicKey(original.publicKey));
            const imported = await importUserKey({
                armoredPrivateKey: original.privateKey,
                currentPassphrase: 'old-passphrase',
                newPassphrase: 'new-passphrase',
                maxValidityDays: 365
            });
            assert.equal(imported.normalized, false);
            assert.equal(imported.email, 'import@example.com');
            assert.equal(imported.fingerprint, before.fingerprint);
            assert.equal(imported.creationTime, before.creationTime);
            assert.equal(new Date(imported.expiresAt).getTime(), new Date(before.expiresAt).getTime());
            assert.match(imported.revocationCertificate, /BEGIN PGP PUBLIC KEY BLOCK/);

            await expectReject(unlockPrivateKey(imported.privateKey, 'old-passphrase'), /Passphrase konnte nicht/);
            const unlocked = await unlockPrivateKey(imported.privateKey, 'new-passphrase');
            assert.equal(unlocked.isDecrypted(), true);
        });

        await test('importUserKey rejects wrong passphrase and unknown email', async () => {
            const original = await openpgp.generateKey({
                type: 'ecc',
                curve: 'ed25519',
                userIDs: [{ name: 'Import User', email: 'import2@example.com' }],
                passphrase: 'old-passphrase',
                keyExpirationTime: 20 * DAY_SECONDS,
                format: 'armored'
            });
            await expectReject(importUserKey({
                armoredPrivateKey: original.privateKey,
                newPassphrase: 'new-passphrase'
            }), /Passphrase/);
            await expectReject(importUserKey({
                armoredPrivateKey: original.privateKey,
                currentPassphrase: 'old-passphrase',
                newPassphrase: 'new-passphrase',
                email: 'other@example.com'
            }), /keinem UserID/);
            await expectReject(importUserKey({
                armoredPrivateKey: original.privateKey,
                currentPassphrase: 'old-passphrase',
                newPassphrase: 'short'
            }), /mindestens 8/);
        });

        await test('importUserKey normalizes missing, expired and over-long expirations', async () => {
            const noExpiry = await openpgp.generateKey({
                type: 'ecc',
                curve: 'ed25519',
                userIDs: [{ name: 'No Expiry', email: 'noexpiry@example.com' }],
                passphrase: 'old-passphrase',
                keyExpirationTime: 0,
                format: 'armored'
            });
            const importedNoExpiry = await importUserKey({
                armoredPrivateKey: noExpiry.privateKey,
                currentPassphrase: 'old-passphrase',
                newPassphrase: 'new-passphrase',
                maxValidityDays: 60
            });
            assert.equal(importedNoExpiry.normalized, true);
            assert(importedNoExpiry.previousExpiresAt === null);
            const noExpiryMs = new Date(importedNoExpiry.expiresAt).getTime();
            assert(noExpiryMs > Date.now() + 59 * DAY_MS && noExpiryMs <= Date.now() + 60 * DAY_MS + 2000, 'missing expiry set to max validity');

            const expired = await openpgp.generateKey({
                type: 'ecc',
                curve: 'ed25519',
                userIDs: [{ name: 'Expired', email: 'expired@example.com' }],
                passphrase: 'old-passphrase',
                keyExpirationTime: 5 * DAY_SECONDS,
                date: new Date(Date.now() - 20 * DAY_MS),
                format: 'armored'
            });
            const importedExpired = await importUserKey({
                armoredPrivateKey: expired.privateKey,
                currentPassphrase: 'old-passphrase',
                newPassphrase: 'new-passphrase',
                maxValidityDays: 90
            });
            assert.equal(importedExpired.normalized, true);
            assert(new Date(importedExpired.expiresAt).getTime() > Date.now(), 'expired key is normalized into the future');

            const tooLong = await openpgp.generateKey({
                type: 'ecc',
                curve: 'ed25519',
                userIDs: [{ name: 'Too Long', email: 'toolong@example.com' }],
                passphrase: 'old-passphrase',
                keyExpirationTime: 300 * DAY_SECONDS,
                format: 'armored'
            });
            const importedTooLong = await importUserKey({
                armoredPrivateKey: tooLong.privateKey,
                currentPassphrase: 'old-passphrase',
                newPassphrase: 'new-passphrase',
                maxValidityDays: 90
            });
            assert.equal(importedTooLong.normalized, true);
            const tooLongMs = new Date(importedTooLong.expiresAt).getTime();
            assert(tooLongMs > Date.now() + 89 * DAY_MS && tooLongMs <= Date.now() + 90 * DAY_MS + 2000, 'over-long expiry shortened to max validity');
        });

        await test('renewUserKey extends expiration and keeps fingerprint/creation time', async () => {
            const generated = await generateUserKey({
                name: 'Renew User',
                email: 'renew@example.com',
                passphrase: 'renew-passphrase',
                validityDays: 20,
                maxValidityDays: 365
            });
            await expectReject(renewUserKey({
                armoredPrivateKey: generated.privateKey,
                passphrase: 'renew-passphrase',
                validityDays: 60,
                maxValidityDays: 30
            }), /zwischen 1 und 30/);
            await expectReject(renewUserKey({
                armoredPrivateKey: generated.privateKey,
                passphrase: 'wrong-passphrase',
                validityDays: 60
            }), /Passphrase/);

            const renewed = await renewUserKey({
                armoredPrivateKey: generated.privateKey,
                passphrase: 'renew-passphrase',
                validityDays: 60,
                maxValidityDays: 365
            });
            assert.equal(renewed.fingerprint, generated.fingerprint);
            assert.equal(renewed.creationTime, generated.creationTime);
            assert(new Date(renewed.expiresAt).getTime() > new Date(generated.expiresAt).getTime(), 'expiration moved later');
            assert(new Date(renewed.expiresAt).getTime() <= Date.now() + 60 * DAY_MS + 2000, 'new expiration uses requested days');
            assert.match(renewed.revocationCertificate, /BEGIN PGP PUBLIC KEY BLOCK/);
            assert.equal(await readPublicKey(renewed.publicKey).then(key => key.isRevoked()), false);

            const renewedAgain = await renewUserKey({
                armoredPrivateKey: renewed.privateKey,
                passphrase: 'renew-passphrase',
                validityDays: 61,
                maxValidityDays: 365
            });
            assert(new Date(renewedAgain.expiresAt).getTime() > new Date(renewed.expiresAt).getTime(), 'repeat renewal extends further');
        });

        await test('renewUserKey rejects keys without an expiration date', async () => {
            const noExpiry = await openpgp.generateKey({
                type: 'ecc',
                curve: 'ed25519',
                userIDs: [{ name: 'No Expiry', email: 'noexpiry-renew@example.com' }],
                passphrase: 'old-passphrase',
                keyExpirationTime: 0,
                format: 'armored'
            });
            await expectReject(renewUserKey({
                armoredPrivateKey: noExpiry.privateKey,
                passphrase: 'old-passphrase',
                validityDays: 30
            }), /kein bestehendes Ablaufdatum/);
        });

        await test('createOwnershipProof produces verifiable detached signatures', async () => {
            const generated = await generateUserKey({
                name: 'Proof User',
                email: 'proof@example.com',
                passphrase: 'proof-passphrase',
                maxValidityDays: 10
            });
            const challenge = `challenge-${crypto.randomUUID()}`;
            const proof = await createOwnershipProof({
                armoredPrivateKey: generated.privateKey,
                passphrase: 'proof-passphrase',
                challenge
            });
            const verification = await openpgp.verify({
                message: await openpgp.createMessage({ text: challenge }),
                signature: await openpgp.readSignature({ armoredSignature: proof }),
                verificationKeys: await readPublicKey(generated.publicKey)
            });
            assert.equal(await verification.signatures[0].verified, true);
            let wrongRejected = false;
            try {
                const wrong = await openpgp.verify({
                    message: await openpgp.createMessage({ text: 'different challenge' }),
                    signature: await openpgp.readSignature({ armoredSignature: proof }),
                    verificationKeys: await readPublicKey(generated.publicKey)
                });
                wrongRejected = (await wrong.signatures[0].verified) === true ? false : true;
            } catch {
                wrongRejected = true;
            }
            assert.equal(wrongRejected, true, 'proof does not verify for another challenge');
            await expectReject(createOwnershipProof({
                armoredPrivateKey: generated.privateKey,
                passphrase: 'proof-passphrase',
                challenge: ''
            }), /Challenge/);
        });

        await test('encryptRevocationCertificate encrypts to the server key', async () => {
            const user = await generateUserKey({
                name: 'Cert User',
                email: 'cert@example.com',
                passphrase: 'cert-passphrase',
                maxValidityDays: 10
            });
            const server = await openpgp.generateKey({
                type: 'ecc',
                curve: 'ed25519',
                userIDs: [{ name: 'YAWKS Server', email: 'server@example.com' }],
                format: 'armored'
            });
            const encrypted = await encryptRevocationCertificate(user.revocationCertificate, server.publicKey);
            assert.match(encrypted, /BEGIN PGP MESSAGE/);
            assert(!encrypted.includes('BEGIN PGP PUBLIC KEY BLOCK'), 'certificate plaintext is not embedded');
            const decrypted = await openpgp.decrypt({
                message: await openpgp.readMessage({ armoredMessage: encrypted }),
                decryptionKeys: await openpgp.readPrivateKey({ armoredKey: server.privateKey })
            });
            assert.equal(decrypted.data, user.revocationCertificate);

            await expectReject(encryptRevocationCertificate('', server.publicKey), /zertifikat/i);
            await expectReject(encryptRevocationCertificate(user.revocationCertificate, 'invalid'), /öffentliche Schlüssel/);
        });

        await test('KeyStore encrypts at rest and hides private material in summaries', async () => {
            const storeDir = path.join(dir, 'store');
            const encryption = createAesEncryption({ keyFilePath: path.join(storeDir, 'store.key') });
            const store = new KeyStore({ filePath: path.join(storeDir, 'keys.enc'), encryption });
            const added = store.add(recordFor());
            assert.equal(added.status, 'local');
            assert.equal(added.fingerprint, 'A'.repeat(40));
            assert.equal(fs.statSync(path.join(storeDir, 'keys.enc')).mode & 0o777, 0o600);
            assert.equal(fs.statSync(path.join(storeDir, 'store.key')).mode & 0o777, 0o600);
            assert.equal(fs.readFileSync(path.join(storeDir, 'store.key')).length, 32);

            const raw = fs.readFileSync(path.join(storeDir, 'keys.enc'), 'utf8');
            assert(!raw.includes('PRIVATE'), 'private key plaintext is absent');
            assert(!raw.includes('REVOCATION-CERTIFICATE'), 'revocation certificate plaintext is absent');
            assert(!raw.includes('desk@example.com'), 'record fields are encrypted');

            const summary = store.list()[0];
            assert.equal(summary.privateKey, undefined);
            assert.equal(summary.revocationCertificate, undefined);
            assert.equal(summary.publicKey, 'PUBLIC');
            assert.equal(summary.hasPrivateKey, true);
            assert.equal(summary.hasRevocationCertificate, true);
            assert.equal(summary.expired, false);

            const full = store.get(added.id);
            assert.equal(full.privateKey, 'PRIVATE');
            assert.equal(full.revocationCertificate, 'REVOCATION-CERTIFICATE');
            assert.equal(store.findByFingerprint('a'.repeat(40)).id, added.id);
            assert.equal(store.findByFingerprint('b'.repeat(40)), null);

            assert.throws(() => store.add(recordFor()), /bereits/);
            const updated = store.update(added.id, { status: 'published', expiresAt: new Date(Date.now() - 1000).toISOString() });
            assert.equal(updated.status, 'published');
            assert.equal(updated.createdAt, added.createdAt);
            assert.equal(updated.id, added.id);
            assert.equal(store.list()[0].expired, true);
            assert.throws(() => store.update('missing', {}), /nicht gefunden/);
            assert.throws(() => store.add({ email: 'x@example.com' }), /ohne/);
        });

        await test('KeyStore reopens with the same key and rejects tampering', async () => {
            const storeDir = path.join(dir, 'reopen');
            const keyFilePath = path.join(storeDir, 'store.key');
            const filePath = path.join(storeDir, 'keys.enc');
            const first = new KeyStore({ filePath, encryption: createAesEncryption({ keyFilePath }) });
            first.add(recordFor({ fingerprint: 'B'.repeat(40), email: 'reopen@example.com' }));
            const second = new KeyStore({ filePath, encryption: createAesEncryption({ keyFilePath }) });
            assert.equal(second.list().length, 1);
            assert.equal(second.get(second.list()[0].id).privateKey, 'PRIVATE');

            const encrypted = fs.readFileSync(filePath, 'utf8');
            const parts = encrypted.split(':');
            const ciphertext = Buffer.from(parts[3], 'base64');
            ciphertext[0] ^= 0xff;
            parts[3] = ciphertext.toString('base64');
            fs.writeFileSync(filePath, parts.join(':'));
            const tampered = new KeyStore({ filePath, encryption: createAesEncryption({ keyFilePath }) });
            assert.throws(() => tampered.load(), /authentifiziert|entschlüsselt/);
        });

        await test('safeStorage encryption provider works when available', async () => {
            const safeStorage = {
                isEncryptionAvailable: () => true,
                encryptString: value => Buffer.from(`safe:${value}`, 'utf8'),
                decryptString: buffer => buffer.toString('utf8').replace(/^safe:/, '')
            };
            const encryption = createSafeStorageEncryption(safeStorage);
            assert.equal(encryption.backend, 'safeStorage');
            const encrypted = encryption.encryptString('secret');
            assert.equal(encryption.decryptString(encrypted), 'secret');
            assert(!encrypted.includes('secret'), 'safeStorage output is not plaintext');

            const unavailable = createSafeStorageEncryption({ isEncryptionAvailable: () => false });
            assert.throws(() => unavailable.encryptString('x'), /nicht verfügbar/);
            assert.throws(() => unavailable.decryptString('x'), /nicht verfügbar/);
            assert.throws(() => createSafeStorageEncryption(null), /required/);
        });

        await test('toKeySummary derives expiry, key ID and status safely', async () => {
            const summary = toKeySummary({
                id: '1',
                email: 'summary@example.com',
                fingerprint: 'C'.repeat(40),
                publicKey: 'PUBLIC',
                privateKey: 'PRIVATE',
                expiresAt: new Date(Date.now() - 1000).toISOString(),
                status: 'published'
            });
            assert.equal(summary.expired, true);
            assert.equal(summary.keyId, 'C'.repeat(16));
            assert.equal(summary.status, 'published');
            assert.equal(summary.name, '');
            assert.equal(summary.userIds.length, 0);
            assert.equal(summary.revokedAt, null);
            assert.equal(summary.hasPrivateKey, true);
        });

        await test('SettingsStore persists server connection with restrictive permissions', async () => {
            const settingsPath = path.join(dir, 'settings', 'settings.json');
            const store = new SettingsStore(settingsPath);
            assert.equal(store.getServerUrl(), null);
            assert.equal(store.getServerInfo(), null);
            store.setServerUrl('https://keys.example.com');
            assert.equal(store.getServerUrl(), 'https://keys.example.com');
            assert.equal(store.getServerInfo(), null);
            store.setServerConnection('https://keys.example.com', { domains: ['example.com'], max_key_validity_days: 90 });
            assert.deepEqual(store.getServerInfo(), { domains: ['example.com'], max_key_validity_days: 90 });
            assert.equal(fs.statSync(settingsPath).mode & 0o777, 0o600);
            const reopened = new SettingsStore(settingsPath);
            assert.equal(reopened.getServerUrl(), 'https://keys.example.com');
            assert.deepEqual(reopened.getServerInfo(), { domains: ['example.com'], max_key_validity_days: 90 });

            const corruptPath = path.join(dir, 'settings', 'corrupt.json');
            fs.writeFileSync(corruptPath, '{not json');
            assert.equal(new SettingsStore(corruptPath).getServerUrl(), null);
        });

        await test('normalizeServerUrl enforces TLS and rejects credentials/query', async () => {
            assert.equal(normalizeServerUrl('https://keys.example.com/'), 'https://keys.example.com');
            assert.equal(normalizeServerUrl(' https://keys.example.com/base/ '), 'https://keys.example.com/base');
            assert.equal(normalizeServerUrl('http://localhost:3000', { allowInsecureLocalhost: true }), 'http://localhost:3000');
            assert.equal(normalizeServerUrl('http://127.0.0.1:3000/', { allowInsecureLocalhost: true }), 'http://127.0.0.1:3000');
            assert.equal(normalizeServerUrl('http://[::1]:3000', { allowInsecureLocalhost: true }), 'http://[::1]:3000');
            assert.throws(() => normalizeServerUrl(''), /erforderlich/);
            assert.throws(() => normalizeServerUrl('not a url'), /ungültig/);
            assert.throws(() => normalizeServerUrl('http://keys.example.com'), /https/);
            assert.throws(() => normalizeServerUrl('http://localhost:3000'), /https/);
            assert.throws(() => normalizeServerUrl('ftp://keys.example.com'), /https/);
            assert.throws(() => normalizeServerUrl('https://user:pass@keys.example.com'), /Zugangsdaten/);
            assert.throws(() => normalizeServerUrl('https://keys.example.com/?x=1'), /Query/);
            assert.throws(() => normalizeServerUrl('https://keys.example.com/#x'), /Query/);
        });

        await test('yawksClient talks JSON to the expected endpoints', async () => {
            const calls = [];
            const responses = [
                { server_public_key: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nkey\n-----END PGP PUBLIC KEY BLOCK-----', domains: ['example.com'] },
                { fingerprint: 'D'.repeat(40) },
                { message: 'submitted' },
                { message: 'renewed' },
                { message: 'revoked' },
                { message: 'neutral' }
            ];
            const fetchImpl = async (url, init) => {
                calls.push({ url, init });
                const payload = responses.shift();
                return {
                    ok: true,
                    status: 200,
                    text: async () => JSON.stringify(payload)
                };
            };

            const info = await getServerInfo('https://keys.example.com/', { fetchImpl });
            assert.deepEqual(info.domains, ['example.com']);
            assert.equal(calls[0].url, 'https://keys.example.com/api/config/info');
            assert.equal(calls[0].init.method, 'GET');
            assert.equal(calls[0].init.redirect, 'error');
            assert.equal(calls[0].init.headers.Accept, 'application/json');

            await getKeyDetails('https://keys.example.com', 'ab cd', { fetchImpl });
            assert.equal(calls[1].url, 'https://keys.example.com/api/key/ab%20cd');

            const payload = { publicKey: 'PUB', email: 'a@example.com', signature: 'SIG', challenge: 'CH', encryptedRevocationCertificate: 'CERT' };
            await submitKey('https://keys.example.com', payload, { fetchImpl });
            assert.equal(calls[2].url, 'https://keys.example.com/api/key/submit');
            assert.equal(calls[2].init.method, 'POST');
            assert.equal(calls[2].init.headers['Content-Type'], 'application/json');
            assert.deepEqual(JSON.parse(calls[2].init.body), payload);

            await renewKey('https://keys.example.com', { email: 'a@example.com' }, { fetchImpl });
            assert.equal(calls[3].url, 'https://keys.example.com/api/key/renew');
            await revokeOwnKey('https://keys.example.com', { email: 'a@example.com' }, { fetchImpl });
            assert.equal(calls[4].url, 'https://keys.example.com/api/key/revoke');
            await requestEmailRevocation('https://keys.example.com', 'a@example.com', { fetchImpl });
            assert.equal(calls[5].url, 'https://keys.example.com/api/key/revoke/request');
            assert.deepEqual(JSON.parse(calls[5].init.body), { email: 'a@example.com' });
        });

        await test('yawksClient rejects invalid config and surfaces HTTP errors', async () => {
            const invalid = async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ domains: [] }) });
            await expectReject(getServerInfo('https://keys.example.com', { fetchImpl: invalid }), /Submission-Public-Key/);

            const httpError = async () => ({
                ok: false,
                status: 409,
                text: async () => JSON.stringify({ error: 'Key already revoked' })
            });
            const error = await expectReject(getKeyDetails('https://keys.example.com', 'ABC', { fetchImpl: httpError }), /Serverfehler \(409\): Key already revoked/);
            assert.equal(error.status, 409);

            const textError = async () => ({ ok: false, status: 500, text: async () => 'Internal server error' });
            await expectReject(submitKey('https://keys.example.com', {}, { fetchImpl: textError }), /Serverfehler \(500\): Internal server error/);

            const networkError = async () => { throw new Error('connect ECONNREFUSED'); };
            await expectReject(requestEmailRevocation('https://keys.example.com', 'a@example.com', { fetchImpl: networkError }), /Server nicht erreichbar/);
        });

        await test('desktop build config targets all platforms without publishing', async () => {
            const pkg = JSON.parse(fs.readFileSync(path.join(DESKTOP_ROOT, 'package.json'), 'utf8'));
            assert.equal(pkg.main, 'src/main.js');
            assert.equal(pkg.type, 'module');
            assert(/^https:\/\//.test(pkg.homepage), 'homepage is set for deb metadata');
            assert.equal(pkg.build.publish, null);
            assert.deepEqual(pkg.build.linux.target, ['AppImage', 'deb']);
            assert.deepEqual(pkg.build.win.target, ['nsis']);
            assert.deepEqual(pkg.build.mac.target, ['dmg']);
            assert.equal(pkg.build.mac.identity, null);
            assert.equal(pkg.build.nsis.oneClick, false);
            assert.equal(pkg.build.directories.output, 'dist');
            assert.equal(pkg.dependencies.openpgp.startsWith('^6'), true);
            assert.equal(pkg.devDependencies.electron.startsWith('^38'), true);
            assert.equal(Boolean(pkg.devDependencies['electron-builder']), true);
            assert.equal(Boolean(pkg.devDependencies['electron-updater']), false);
            assert.equal(pkg.allowScripts['electron@38.8.6'], true, 'Electron postinstall is approved for npm install-scripts');
            assert.equal(pkg.allowScripts['electron-winstaller@5.4.0'], true, 'electron-winstaller install script is approved');
            assert.equal(pkg.scripts.test, 'node --test --test-concurrency=1 test/*.test.mjs');
            assert.equal(pkg.scripts.lint, 'eslint .');
            for (const dependency of ['@eslint/js', 'eslint', 'globals']) {
                assert.equal(Boolean(pkg.devDependencies[dependency]), true, `${dependency} is a desktop devDependency`);
            }
            assert.equal(pkg.scripts.dist, 'node scripts/build.mjs');
            for (const script of ['dist:linux', 'dist:win', 'dist:mac']) {
                assert.equal(pkg.scripts[script], `node scripts/build.mjs ${script.slice(5)}`);
            }
        });

        await test('desktop project is extraction-ready and self-contained', async () => {
            const pkg = JSON.parse(fs.readFileSync(path.join(DESKTOP_ROOT, 'package.json'), 'utf8'));
            assert.equal(pkg.license, 'MIT');
            for (const file of ['package-lock.json', 'README.md', 'LICENSE', '.gitignore', 'eslint.config.js', '.github/workflows/ci.yml']) {
                assert(fs.existsSync(path.join(DESKTOP_ROOT, file)), `${file} exists`);
            }
            assert(fs.readFileSync(path.join(DESKTOP_ROOT, 'LICENSE'), 'utf8').startsWith('MIT License'));
            const lock = JSON.parse(fs.readFileSync(path.join(DESKTOP_ROOT, 'package-lock.json'), 'utf8'));
            assert.equal(lock.packages[''].license, 'MIT');
            assert.equal(Boolean(lock.packages[''].dependencies.openpgp), true);
            assert.equal(Boolean(lock.packages[''].devDependencies.electron), true);
            assert.equal(Boolean(lock.packages[''].devDependencies['electron-builder']), true);
            const gitignore = fs.readFileSync(path.join(DESKTOP_ROOT, '.gitignore'), 'utf8');
            assert(gitignore.includes('node_modules/') && gitignore.includes('dist/'));
            const workflow = fs.readFileSync(path.join(DESKTOP_ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
            assert(workflow.includes('npm ci') && workflow.includes('npm run lint') && workflow.includes('npm test'));
            assert(workflow.includes('ELECTRON_SKIP_BINARY_DOWNLOAD'), 'CI skips Electron binary download for tests');

            const sourceFiles = [];
            const visit = directory => {
                for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
                    const fullPath = path.join(directory, entry.name);
                    if (entry.isDirectory()) visit(fullPath);
                    else if (/\.(?:js|cjs|mjs)$/.test(entry.name)) sourceFiles.push(fullPath);
                }
            };
            visit(path.join(DESKTOP_ROOT, 'src'));
            visit(path.join(DESKTOP_ROOT, 'scripts'));
            visit(path.join(DESKTOP_ROOT, 'test'));
            assert(sourceFiles.length > 0);
            for (const sourceFile of sourceFiles) {
                const source = fs.readFileSync(sourceFile, 'utf8');
                assert(!/(?:from\s+|import\s*\()\s*['"]\.\.\/\.\.\//.test(source), `${path.relative(DESKTOP_ROOT, sourceFile)} does not import from the parent repository`);
            }
        });

        await test('desktop build script is unsigned, local-only and emits checksums', async () => {
            const source = fs.readFileSync(path.join(DESKTOP_ROOT, 'scripts', 'build.mjs'), 'utf8');
            assert(source.includes("'--publish', 'never'"), 'publishing is disabled');
            assert(source.includes('CSC_IDENTITY_AUTO_DISCOVERY'), 'signing identity discovery is disabled');
            assert(source.includes('SHA256SUMS.txt'), 'checksums are written');
            assert(source.includes("'.AppImage'") && source.includes("'.deb'") && source.includes("'.exe'") && source.includes("'.dmg'"), 'all platform artifacts recognized');
            assert(!source.includes('GH_TOKEN') && !source.includes('autoUpdater'), 'no GitHub release or auto-update integration');
            assert(!source.includes('desktop/dist'), 'build script messages are portable');

            const result = spawnSync(process.execPath, [path.join(DESKTOP_ROOT, 'scripts', 'build.mjs'), 'bogus'], { encoding: 'utf8' });
            assert.equal(result.status, 1);
            assert.match(result.stderr, /Unbekanntes Ziel/);
        });

        await test('Electron main process enables the security baseline and IPC channels match preload', async () => {
            const mainSource = fs.readFileSync(path.join(DESKTOP_ROOT, 'src', 'main.js'), 'utf8');
            const preloadSource = fs.readFileSync(path.join(DESKTOP_ROOT, 'src', 'preload.cjs'), 'utf8');
            assert(mainSource.includes('contextIsolation: true'));
            assert(mainSource.includes('nodeIntegration: false'));
            assert(mainSource.includes('sandbox: true'));
            assert(mainSource.includes('webSecurity: true'));
            assert(mainSource.includes("setPermissionRequestHandler((_webContents, _permission, callback) => callback(false))"));
            assert(mainSource.includes("setWindowOpenHandler"));
            assert(mainSource.includes("will-navigate"));
            assert(mainSource.includes("requestSingleInstanceLock"));
            assert(mainSource.includes('safeStorage.isEncryptionAvailable()'));
            assert(mainSource.includes('createAesEncryption'));
            assert(mainSource.includes("startsWith('https://')"), 'external links limited to https');
            assert(!/autoUpdater|electron-updater|telemetry|analytics/i.test(mainSource), 'no auto-update or telemetry');

            assert(preloadSource.includes("contextBridge.exposeInMainWorld('yawksDesktop'"));
            assert(preloadSource.includes('ipcRenderer.invoke'));
            assert(!preloadSource.includes('require(\'fs\')') && !preloadSource.includes('require("fs")'), 'preload does not expose fs');

            const exposed = [...preloadSource.matchAll(/(\w+): invoke\('([^']+)'\)/g)].map(match => match[2]);
            const registered = [...mainSource.matchAll(/registerHandler\('([^']+)'/g)].map(match => match[1]);
            assert(exposed.length > 0);
            assert.deepEqual([...exposed].sort(), [...registered].sort(), 'every preload channel has a main handler');

            const browserWindow = mainSource.slice(mainSource.indexOf('new BrowserWindow'));
            const preloadLine = browserWindow.indexOf("preload: path.join(__dirname, 'preload.cjs')");
            const webPreferences = browserWindow.indexOf('webPreferences');
            assert(preloadLine > webPreferences, 'preload is configured inside webPreferences');
        });

        await test('desktop renderer uses local assets only and safe DOM APIs', async () => {
            const html = fs.readFileSync(path.join(DESKTOP_ROOT, 'src', 'renderer', 'index.html'), 'utf8');
            const renderer = fs.readFileSync(path.join(DESKTOP_ROOT, 'src', 'renderer', 'renderer.js'), 'utf8');
            assert(html.includes("default-src 'none'"));
            assert(html.includes("script-src 'self'"));
            assert(html.includes("style-src 'self'"));
            assert(html.includes('src="renderer.js"'));
            assert(html.includes('href="style.css"'));
            assert(!/<script[^>]+src="https?:/i.test(html), 'no remote scripts');
            assert(!/<link[^>]+href="https?:/i.test(html), 'no remote stylesheets or fonts');
            assert(!/\son[a-z]+\s*=/i.test(html), 'no inline event handlers');
            assert(!/<script(?![^>]*src=)/i.test(html), 'no inline scripts');

            assert(renderer.includes("'use strict'"));
            assert(renderer.includes('window.yawksDesktop'));
            assert(!renderer.includes('innerHTML'), 'renderer never injects HTML');
            assert(!/\beval\s*\(/.test(renderer), 'renderer does not eval');
            assert(!renderer.includes('require('), 'renderer has no Node access');
            assert(!renderer.includes('fetch('), 'renderer only talks to the main process');
        });

        console.log('DESKTOP TESTS PASSED');
    } finally {
        cleanup(dir);
    }
}

try {
    await main();
} catch (err) {
    console.error('TEST FAILURE:', err.stack || err.message);
    process.exitCode = 1;
}
