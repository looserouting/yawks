import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const STORE_FORMAT = 'yawks-desktop-store-v1';
const AES_PREFIX = 'v1';

function assertRecordShape(record) {
    if (!record || typeof record !== 'object') throw new Error('Ungültiger Schlüsseleintrag');
    for (const field of ['email', 'fingerprint', 'publicKey', 'privateKey']) {
        if (typeof record[field] !== 'string' || !record[field]) {
            throw new Error(`Schlüsseleintrag ohne ${field}`);
        }
    }
}

export function toKeySummary(record) {
    const now = Date.now();
    const expiresMs = record.expiresAt ? new Date(record.expiresAt).getTime() : null;
    return {
        id: record.id,
        name: record.name || '',
        email: record.email,
        fingerprint: record.fingerprint,
        keyId: record.keyId || record.fingerprint.slice(-16),
        userIds: Array.isArray(record.userIds) ? record.userIds : [],
        algorithm: record.algorithm || null,
        curve: record.curve || null,
        bits: record.bits || null,
        creationTime: record.creationTime || null,
        expiresAt: record.expiresAt || null,
        expired: expiresMs ? expiresMs <= now : false,
        status: record.status || 'local',
        revokedAt: record.revokedAt || null,
        publishedAt: record.publishedAt || null,
        serverUrl: record.serverUrl || null,
        lastError: record.lastError || null,
        lastCheckedAt: record.lastCheckedAt || null,
        createdAt: record.createdAt || null,
        updatedAt: record.updatedAt || null,
        publicKey: record.publicKey,
        hasPrivateKey: Boolean(record.privateKey),
        hasRevocationCertificate: Boolean(record.revocationCertificate)
    };
}

/**
 * File-backed key record store. The whole store content is encrypted with
 * the injected encryption provider; private keys and revocation certificates
 * never get written in plaintext. The store never returns private key
 * material through list()/summaries.
 */
export class KeyStore {
    constructor({ filePath, encryption }) {
        if (!filePath) throw new Error('filePath is required');
        if (!encryption || typeof encryption.encryptString !== 'function' || typeof encryption.decryptString !== 'function') {
            throw new Error('encryption provider is required');
        }
        this.filePath = filePath;
        this.encryption = encryption;
        this.records = [];
        this.loaded = false;
    }

    load() {
        if (this.loaded) return this;
        if (!fs.existsSync(this.filePath)) {
            this.records = [];
            this.loaded = true;
            return this;
        }

        let decrypted;
        try {
            const encrypted = fs.readFileSync(this.filePath, 'utf8');
            decrypted = this.encryption.decryptString(encrypted);
        } catch (err) {
            throw new Error(`Lokaler Schlüsselspeicher konnte nicht entschlüsselt werden: ${err.message}`);
        }

        let payload;
        try {
            payload = JSON.parse(decrypted);
        } catch {
            throw new Error('Lokaler Schlüsselspeicher ist beschädigt');
        }
        if (!payload || payload.format !== STORE_FORMAT || !Array.isArray(payload.records)) {
            throw new Error('Lokaler Schlüsselspeicher hat ein unbekanntes Format');
        }
        this.records = payload.records;
        this.loaded = true;
        return this;
    }

    save() {
        const payload = JSON.stringify({
            format: STORE_FORMAT,
            version: 1,
            records: this.records
        });
        const encrypted = this.encryption.encryptString(payload);
        const directory = path.dirname(this.filePath);
        fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
        const tempPath = `${this.filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
        fs.writeFileSync(tempPath, encrypted, { encoding: 'utf8', mode: 0o600 });
        fs.renameSync(tempPath, this.filePath);
        try {
            fs.chmodSync(this.filePath, 0o600);
        } catch {
            // chmod may be unsupported on some filesystems
        }
    }

    list() {
        this.load();
        return this.records.map(toKeySummary);
    }

    get(id) {
        this.load();
        return this.records.find(record => record.id === id) || null;
    }

    findByFingerprint(fingerprint) {
        this.load();
        const normalized = String(fingerprint || '').toUpperCase();
        return this.records.find(record => String(record.fingerprint).toUpperCase() === normalized) || null;
    }

    add(record) {
        this.load();
        assertRecordShape(record);
        const fingerprint = record.fingerprint.toUpperCase();
        if (this.findByFingerprint(fingerprint)) {
            throw new Error('Dieser Schlüssel ist bereits in der Desktop-App gespeichert');
        }
        const now = new Date().toISOString();
        const entry = {
            id: crypto.randomUUID(),
            createdAt: now,
            updatedAt: now,
            status: 'local',
            ...record,
            fingerprint,
            keyId: record.keyId ? String(record.keyId).toUpperCase() : fingerprint.slice(-16)
        };
        this.records.push(entry);
        this.save();
        return entry;
    }

    update(id, patch) {
        this.load();
        const index = this.records.findIndex(record => record.id === id);
        if (index === -1) throw new Error('Schlüssel nicht gefunden');
        const current = this.records[index];
        const next = {
            ...current,
            ...patch,
            id: current.id,
            fingerprint: String(patch.fingerprint || current.fingerprint).toUpperCase(),
            createdAt: current.createdAt,
            updatedAt: new Date().toISOString()
        };
        this.records[index] = next;
        this.save();
        return next;
    }
}

/**
 * Uses Electron's safeStorage (OS keychain backed when available).
 */
export function createSafeStorageEncryption(safeStorage) {
    if (!safeStorage) throw new Error('safeStorage is required');
    return {
        backend: 'safeStorage',
        encryptString(plaintext) {
            if (!safeStorage.isEncryptionAvailable()) {
                throw new Error('Betriebssystem-Verschlüsselung ist nicht verfügbar');
            }
            return safeStorage.encryptString(String(plaintext)).toString('base64');
        },
        decryptString(encoded) {
            if (!safeStorage.isEncryptionAvailable()) {
                throw new Error('Betriebssystem-Verschlüsselung ist nicht verfügbar');
            }
            const buffer = Buffer.from(String(encoded), 'base64');
            return safeStorage.decryptString(buffer);
        }
    };
}

function ensureLocalKeyFile(keyFilePath) {
    if (fs.existsSync(keyFilePath)) {
        const key = fs.readFileSync(keyFilePath);
        if (key.length !== 32) throw new Error('Lokaler Speicherschlüssel ist ungültig');
        return key;
    }
    fs.mkdirSync(path.dirname(keyFilePath), { recursive: true, mode: 0o700 });
    const key = crypto.randomBytes(32);
    try {
        fs.writeFileSync(keyFilePath, key, { mode: 0o600, flag: 'wx' });
    } catch (err) {
        if (err.code === 'EEXIST') return fs.readFileSync(keyFilePath);
        throw err;
    }
    return key;
}

/**
 * Fallback encryption provider when OS safeStorage is unavailable:
 * AES-256-GCM with a random 32-byte key stored in a separate 0600 file.
 */
export function createAesEncryption({ keyFilePath }) {
    if (!keyFilePath) throw new Error('keyFilePath is required');
    const getKey = () => ensureLocalKeyFile(keyFilePath);

    return {
        backend: 'aes-256-gcm-local-key',
        encryptString(plaintext) {
            const key = getKey();
            const iv = crypto.randomBytes(12);
            const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
            const ciphertext = Buffer.concat([
                cipher.update(String(plaintext), 'utf8'),
                cipher.final()
            ]);
            const tag = cipher.getAuthTag();
            return `${AES_PREFIX}:${iv.toString('base64')}:${tag.toString('base64')}:${ciphertext.toString('base64')}`;
        },
        decryptString(encoded) {
            const parts = String(encoded).trim().split(':');
            if (parts.length !== 4 || parts[0] !== AES_PREFIX) {
                throw new Error('Verschlüsselter Speicher hat ein unbekanntes Format');
            }
            const key = getKey();
            const iv = Buffer.from(parts[1], 'base64');
            const tag = Buffer.from(parts[2], 'base64');
            const ciphertext = Buffer.from(parts[3], 'base64');
            try {
                const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
                decipher.setAuthTag(tag);
                return Buffer.concat([
                    decipher.update(ciphertext),
                    decipher.final()
                ]).toString('utf8');
            } catch {
                throw new Error('Verschlüsselung konnte nicht authentifiziert werden');
            }
        }
    };
}
