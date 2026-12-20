import { app, BrowserWindow, clipboard, dialog, ipcMain, safeStorage, session, shell } from 'electron';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
    KeyStore,
    createAesEncryption,
    createSafeStorageEncryption,
    toKeySummary
} from './lib/keyStore.js';
import * as keyManager from './lib/keyManager.js';
import * as client from './lib/yawksClient.js';
import { SettingsStore } from './lib/settingsStore.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

let mainWindow = null;
let keyStore = null;
let settingsStore = null;
let encryptionBackend = null;

function initializeStorage() {
    const userData = app.getPath('userData');
    fs.mkdirSync(userData, { recursive: true, mode: 0o700 });

    let encryption;
    if (safeStorage.isEncryptionAvailable()) {
        encryption = createSafeStorageEncryption(safeStorage);
        encryptionBackend = 'OS safeStorage';
    } else {
        encryption = createAesEncryption({ keyFilePath: path.join(userData, 'store.key') });
        encryptionBackend = 'Lokale AES-256-GCM-Verschlüsselung';
    }

    keyStore = new KeyStore({
        filePath: path.join(userData, 'keys.enc'),
        encryption
    });
    keyStore.load();

    settingsStore = new SettingsStore(path.join(userData, 'settings.json'));
}

function requireServerUrl() {
    const serverUrl = settingsStore.getServerUrl();
    if (!serverUrl) throw new Error('Bitte zuerst eine Server-URL konfigurieren');
    return client.normalizeServerUrl(serverUrl);
}

function publicServerInfo(info) {
    return {
        domains: Array.isArray(info.domains) ? info.domains : [],
        domain_configs: info.domain_configs || {},
        max_key_validity_days: keyManager.normalizeMaxValidityDays(info.max_key_validity_days),
        server_fingerprint: info.server_fingerprint || null,
        api_version: info.api_version || null,
        capabilities: info.capabilities || {}
    };
}

function requireRecord(id) {
    if (typeof id !== 'string' || !id) throw new Error('Schlüssel-ID fehlt');
    const record = keyStore.get(id);
    if (!record) throw new Error('Schlüssel nicht gefunden');
    return record;
}

async function loadServerInfo(serverUrl) {
    const info = await client.getServerInfo(serverUrl);
    return info;
}

function newChallenge(email) {
    return `YAWKS key submission for ${email} at ${new Date().toISOString()} (${crypto.randomBytes(16).toString('hex')})`;
}

async function submitRecord(record, passphrase, serverUrl, info) {
    if (typeof passphrase !== 'string' || !passphrase) {
        throw new Error('Passphrase ist erforderlich');
    }
    if (record.status === 'published') {
        throw new Error('Der Schlüssel ist bereits veröffentlicht');
    }
    if (record.status === 'revoked') {
        throw new Error('Widerrufene Schlüssel können nicht erneut eingereicht werden');
    }

    const encryptedRevocationCertificate = await keyManager.encryptRevocationCertificate(
        record.revocationCertificate,
        info.server_public_key
    );
    const challenge = newChallenge(record.email);
    const signature = await keyManager.createOwnershipProof({
        armoredPrivateKey: record.privateKey,
        passphrase,
        challenge
    });

    await client.submitKey(serverUrl, {
        publicKey: record.publicKey,
        email: record.email,
        signature,
        challenge,
        encryptedRevocationCertificate
    });

    return keyStore.update(record.id, {
        status: 'pending',
        serverUrl,
        lastError: null,
        lastSubmittedAt: new Date().toISOString(),
        lastCheckedAt: new Date().toISOString()
    });
}

async function createAndSubmitKey({ name, email, passphrase, validityDays }) {
    const serverUrl = requireServerUrl();
    const info = await loadServerInfo(serverUrl);
    const maxDays = keyManager.normalizeMaxValidityDays(info.max_key_validity_days);

    const generated = await keyManager.generateUserKey({
        name,
        email,
        passphrase,
        validityDays: validityDays ?? maxDays,
        maxValidityDays: maxDays
    });

    let record = keyStore.add({
        name: generated.name,
        email: generated.email,
        fingerprint: generated.fingerprint,
        keyId: generated.keyId,
        userIds: generated.userIds,
        algorithm: generated.algorithm,
        curve: generated.curve,
        bits: generated.bits,
        creationTime: generated.creationTime,
        expiresAt: generated.expiresAt,
        publicKey: generated.publicKey,
        privateKey: generated.privateKey,
        revocationCertificate: generated.revocationCertificate,
        status: 'local',
        serverUrl
    });

    try {
        record = await submitRecord(record, passphrase, serverUrl, info);
        return {
            key: toKeySummary(record),
            submitted: true,
            message: 'Schlüssel erstellt und eingereicht. Bitte bestätigen Sie den Link in der E-Mail.'
        };
    } catch (err) {
        record = keyStore.update(record.id, { status: 'local', lastError: err.message });
        return {
            key: toKeySummary(record),
            submitted: false,
            error: `Schlüssel lokal gespeichert, Einreichung fehlgeschlagen: ${err.message}`
        };
    }
}

async function importAndSubmitKey({ armoredPrivateKey, currentPassphrase, newPassphrase, email }) {
    const serverUrl = requireServerUrl();
    const info = await loadServerInfo(serverUrl);
    const maxDays = keyManager.normalizeMaxValidityDays(info.max_key_validity_days);

    // Import reformats the key exactly once: an existing valid expiration is
    // preserved, while a missing, expired or too long expiration is normalized
    // to the server policy. The key is re-encrypted with the new passphrase.
    const imported = await keyManager.importUserKey({
        armoredPrivateKey,
        currentPassphrase,
        newPassphrase,
        email,
        maxValidityDays: maxDays
    });

    let record = keyStore.add({
        name: imported.userIds[0] || imported.email,
        email: imported.email,
        fingerprint: imported.fingerprint,
        keyId: imported.keyId,
        userIds: imported.userIds,
        algorithm: imported.algorithm,
        curve: imported.curve,
        bits: imported.bits,
        creationTime: imported.creationTime,
        expiresAt: imported.expiresAt,
        publicKey: imported.publicKey,
        privateKey: imported.privateKey,
        revocationCertificate: imported.revocationCertificate,
        status: 'local',
        serverUrl
    });

    try {
        record = await submitRecord(record, newPassphrase, serverUrl, info);
        return {
            key: toKeySummary(record),
            submitted: true,
            normalized: imported.normalized,
            message: imported.normalized
                ? 'Schlüssel importiert, Ablaufdatum normalisiert und eingereicht. Bitte E-Mail bestätigen.'
                : 'Schlüssel importiert und eingereicht. Bitte bestätigen Sie den Link in der E-Mail.'
        };
    } catch (err) {
        record = keyStore.update(record.id, { status: 'local', lastError: err.message });
        return {
            key: toKeySummary(record),
            submitted: false,
            normalized: imported.normalized,
            error: `Schlüssel lokal gespeichert, Einreichung fehlgeschlagen: ${err.message}`
        };
    }
}

async function submitExistingKey({ id, passphrase }) {
    const record = requireRecord(id);
    if (record.status === 'published') throw new Error('Der Schlüssel ist bereits veröffentlicht');
    if (record.status === 'revoked') throw new Error('Widerrufene Schlüssel können nicht erneut eingereicht werden');
    const serverUrl = requireServerUrl();
    const info = await loadServerInfo(serverUrl);
    try {
        const updated = await submitRecord(record, passphrase, serverUrl, info);
        return {
            key: toKeySummary(updated),
            submitted: true,
            message: 'Schlüssel erneut eingereicht. Bitte bestätigen Sie den Link in der E-Mail.'
        };
    } catch (err) {
        keyStore.update(record.id, { lastError: err.message });
        throw err;
    }
}

async function renewStoredKey({ id, passphrase, validityDays }) {
    const record = requireRecord(id);
    if (record.status === 'revoked') throw new Error('Widerrufene Schlüssel können nicht verlängert werden');
    const serverUrl = requireServerUrl();
    const info = await loadServerInfo(serverUrl);
    const maxDays = keyManager.normalizeMaxValidityDays(info.max_key_validity_days);

    const renewed = await keyManager.renewUserKey({
        armoredPrivateKey: record.privateKey,
        passphrase,
        validityDays: validityDays ?? maxDays,
        maxValidityDays: maxDays
    });

    const challenge = newChallenge(record.email);
    const signature = await keyManager.createOwnershipProof({
        armoredPrivateKey: renewed.privateKey,
        passphrase,
        challenge
    });

    const response = await client.renewKey(serverUrl, {
        email: record.email,
        fingerprint: record.fingerprint,
        publicKey: renewed.publicKey,
        signature,
        challenge
    });

    const updated = keyStore.update(record.id, {
        publicKey: renewed.publicKey,
        privateKey: renewed.privateKey,
        revocationCertificate: renewed.revocationCertificate,
        expiresAt: response?.expiresAt || renewed.expiresAt,
        userIds: renewed.userIds,
        algorithm: renewed.algorithm,
        curve: renewed.curve,
        bits: renewed.bits,
        status: 'published',
        serverUrl,
        lastError: null,
        lastCheckedAt: new Date().toISOString()
    });

    return {
        key: toKeySummary(updated),
        expiresAt: updated.expiresAt,
        message: 'Ablaufdatum erfolgreich verlängert.'
    };
}

async function revokeStoredKey({ id }) {
    const record = requireRecord(id);
    if (record.status === 'revoked') throw new Error('Der Schlüssel ist bereits widerrufen');
    if (!record.revocationCertificate) throw new Error('Kein lokales Widerrufszertifikat vorhanden');
    const serverUrl = requireServerUrl();

    const result = await client.revokeOwnKey(serverUrl, {
        email: record.email,
        fingerprint: record.fingerprint,
        revocationCertificate: record.revocationCertificate
    });

    const updated = keyStore.update(record.id, {
        status: 'revoked',
        revokedAt: result?.revokedAt || new Date().toISOString(),
        lastError: null,
        lastCheckedAt: new Date().toISOString()
    });
    return {
        key: toKeySummary(updated),
        message: result?.message || 'Schlüssel erfolgreich widerrufen.'
    };
}

async function requestEmailRevocation({ email }) {
    if (typeof email !== 'string' || !email.trim()) throw new Error('E-Mail-Adresse ist erforderlich');
    const serverUrl = requireServerUrl();
    const result = await client.requestEmailRevocation(serverUrl, email.trim());
    return {
        message: result?.message || 'Wenn ein veröffentlichter Schlüssel existiert, wurde eine Widerrufs-E-Mail gesendet.'
    };
}

async function refreshStoredKey({ id }) {
    const record = requireRecord(id);
    const serverUrl = requireServerUrl();
    try {
        const detail = await client.getKeyDetails(serverUrl, record.fingerprint);
        const revoked = Boolean(detail.revoked || detail.status === 'revoked');
        const updated = keyStore.update(record.id, {
            status: revoked ? 'revoked' : 'published',
            expiresAt: detail.expiresAt || record.expiresAt,
            userIds: Array.isArray(detail.userIds) ? detail.userIds : record.userIds,
            revokedAt: detail.revokedAt || record.revokedAt || null,
            publishedAt: detail.publishedAt || record.publishedAt || null,
            lastError: null,
            lastCheckedAt: new Date().toISOString()
        });
        return { key: toKeySummary(updated), found: true, message: `Status aktualisiert: ${revoked ? 'widerrufen' : 'veröffentlicht'}.` };
    } catch (err) {
        if (err.status === 404) {
            return {
                key: toKeySummary(record),
                found: false,
                message: 'Auf dem Server ist für diesen Fingerprint noch kein veröffentlichter Schlüssel vorhanden.'
            };
        }
        throw err;
    }
}

async function exportStoredKey({ id }) {
    const record = requireRecord(id);
    const safeEmail = String(record.email).replace(/[^a-zA-Z0-9._@-]/g, '_');
    const result = await dialog.showSaveDialog(mainWindow, {
        title: 'YAWKS-Schlüsselbackup speichern',
        defaultPath: path.join(app.getPath('documents'), `yawks-backup-${safeEmail}.json`),
        filters: [{ name: 'YAWKS Backup (JSON)', extensions: ['json'] }]
    });
    if (result.canceled || !result.filePath) return { saved: false };

    const backup = {
        format: 'yawks-key-backup-v1',
        exportedAt: new Date().toISOString(),
        warning: 'Enthält verschlüsselten privaten Schlüssel und Widerrufszertifikat. Sicher aufbewahren.',
        key: {
            id: record.id,
            name: record.name,
            email: record.email,
            fingerprint: record.fingerprint,
            keyId: record.keyId,
            userIds: record.userIds,
            algorithm: record.algorithm,
            curve: record.curve,
            bits: record.bits,
            creationTime: record.creationTime,
            expiresAt: record.expiresAt,
            status: record.status,
            serverUrl: record.serverUrl,
            publicKey: record.publicKey,
            privateKey: record.privateKey,
            revocationCertificate: record.revocationCertificate
        }
    };
    fs.writeFileSync(result.filePath, JSON.stringify(backup, null, 2), { encoding: 'utf8', mode: 0o600 });
    try {
        fs.chmodSync(result.filePath, 0o600);
    } catch {
        // ignore unsupported chmod
    }
    return { saved: true, filePath: result.filePath };
}

function assertTrustedSender(event) {
    const url = event?.senderFrame?.url || '';
    if (url && !url.startsWith('file://')) {
        throw new Error('Unzulässige Anfragequelle');
    }
}

function registerHandler(channel, handler) {
    ipcMain.handle(channel, async (event, payload) => {
        try {
            assertTrustedSender(event);
            const data = await handler(payload && typeof payload === 'object' ? payload : {});
            return { ok: true, data };
        } catch (err) {
            return { ok: false, error: err?.message || 'Unbekannter Fehler' };
        }
    });
}

function registerIpc() {
    registerHandler('app:get-state', async () => ({
        serverUrl: settingsStore.getServerUrl(),
        serverInfo: settingsStore.getServerInfo(),
        keys: keyStore.list(),
        platform: process.platform,
        encryptionBackend
    }));

    registerHandler('clipboard:write', async ({ text }) => {
        if (typeof text !== 'string' || !text.trim()) throw new Error('Kein Text zum Kopieren');
        clipboard.writeText(text);
        return { copied: true };
    });

    registerHandler('server:test', async ({ url }) => {
        const serverUrl = client.normalizeServerUrl(url);
        const info = await client.getServerInfo(serverUrl);
        return { serverUrl, info: publicServerInfo(info) };
    });

    registerHandler('server:save', async ({ url }) => {
        const serverUrl = client.normalizeServerUrl(url);
        const info = await client.getServerInfo(serverUrl);
        const safeInfo = publicServerInfo(info);
        settingsStore.setServerConnection(serverUrl, safeInfo);
        return { serverUrl, info: safeInfo };
    });

    registerHandler('key:generate', createAndSubmitKey);
    registerHandler('key:import', importAndSubmitKey);
    registerHandler('key:submit', submitExistingKey);
    registerHandler('key:renew', renewStoredKey);
    registerHandler('key:revoke', revokeStoredKey);
    registerHandler('key:revoke-request', requestEmailRevocation);
    registerHandler('key:refresh', refreshStoredKey);
    registerHandler('key:export', exportStoredKey);
}

function createWindow() {
    mainWindow = new BrowserWindow({
        width: 1120,
        height: 820,
        minWidth: 820,
        minHeight: 620,
        title: 'YAWKS Desktop',
        autoHideMenuBar: true,
        webPreferences: {
            preload: path.join(__dirname, 'preload.cjs'),
            contextIsolation: true,
            nodeIntegration: false,
            sandbox: true,
            webSecurity: true,
            allowRunningInsecureContent: false,
            spellcheck: false
        }
    });

    mainWindow.webContents.setWindowOpenHandler(({ url }) => {
        if (typeof url === 'string' && url.startsWith('https://')) {
            shell.openExternal(url).catch(() => {});
        }
        return { action: 'deny' };
    });

    mainWindow.webContents.on('will-navigate', (event, url) => {
        if (!url.startsWith('file://')) event.preventDefault();
    });

    mainWindow.webContents.on('will-attach-webview', (event) => {
        event.preventDefault();
    });

    mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));

    mainWindow.on('closed', () => {
        mainWindow = null;
    });
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
    app.quit();
} else {
    app.on('second-instance', () => {
        if (mainWindow) {
            if (mainWindow.isMinimized()) mainWindow.restore();
            mainWindow.focus();
        }
    });

    app.whenReady().then(() => {
        try {
            initializeStorage();
            registerIpc();
            session.defaultSession.setPermissionRequestHandler((_webContents, _permission, callback) => callback(false));
            createWindow();
        } catch (err) {
            dialog.showErrorBox('YAWKS Desktop', `Die App konnte nicht gestartet werden: ${err.message}`);
            app.quit();
            return;
        }

        app.on('activate', () => {
            if (BrowserWindow.getAllWindows().length === 0) createWindow();
        });
    });

    app.on('window-all-closed', () => {
        if (process.platform !== 'darwin') app.quit();
    });
}
