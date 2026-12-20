import * as openpgp from 'openpgp';
import fs from 'fs';
import path from 'path';
import process from 'process';
import config from '../config.js';
import { logger } from './logger.js';

/** @type {import('openpgp').PrivateKey | null} */
let submissionKey = null;

/** @type {Array<import('openpgp').PrivateKey>} */
let decryptionKeys = [];

/**
 * Reads, unlocks and validates a private submission key from disk.
 * @param {string} absolutePath
 * @param {string} passphrase
 * @returns {Promise<import('openpgp').PrivateKey>}
 */
async function readSubmissionKey(absolutePath, passphrase) {
    if (!fs.existsSync(absolutePath)) {
        throw new Error(`Submission key file not found at ${absolutePath}`);
    }

    const armoredKey = fs.readFileSync(absolutePath, 'utf-8');

    let privateKey;
    try {
        privateKey = await openpgp.readPrivateKey({ armoredKey });
    } catch (err) {
        throw new Error(`Submission key at ${absolutePath} is not a valid private key: ${err.message}`);
    }

    if (!privateKey.isDecrypted()) {
        try {
            privateKey = await openpgp.decryptKey({ privateKey, passphrase: passphrase || '' });
        } catch (err) {
            throw new Error(`Could not unlock submission key at ${absolutePath}: ${err.message}`);
        }
    }

    try {
        await privateKey.getEncryptionKey();
    } catch (err) {
        throw new Error(`Submission key at ${absolutePath} has no usable encryption key: ${err.message}`);
    }

    return privateKey;
}

/**
 * Loads configured previous server keys. They are only used to decrypt
 * revocation certificates created before a server key rotation.
 * @param {import('openpgp').PrivateKey} currentKey
 * @returns {Promise<Array<import('openpgp').PrivateKey>>}
 */
async function loadPreviousSubmissionKeys(currentKey) {
    const keys = [currentKey];
    const seenFingerprints = new Set([currentKey.getFingerprint().toUpperCase()]);
    const configured = Array.isArray(config.submission_previous_keys) ? config.submission_previous_keys : [];

    for (const entry of configured) {
        if (!entry || typeof entry.path !== 'string' || !entry.path.trim()) continue;
        const absolutePath = path.resolve(process.cwd(), entry.path);
        const previousKey = await readSubmissionKey(absolutePath, entry.passphrase || '');
        const fingerprint = previousKey.getFingerprint().toUpperCase();

        if (seenFingerprints.has(fingerprint)) continue;
        seenFingerprints.add(fingerprint);
        keys.push(previousKey);
        logger.info(`Previous submission key loaded: ${fingerprint}`);
    }

    return keys;
}

/**
 * Ensures that the submission key exists.
 * If not, it generates a new one.
 */
export async function ensureSubmissionKey() {
    const keyPath = config.submission_key_path || './submission.key';
    const absolutePath = path.resolve(process.cwd(), keyPath);

    if (fs.existsSync(absolutePath)) {
        logger.info(`Submission key found at ${absolutePath}`);
    } else {
        logger.info(`Submission key not found. Generating new key for ${config.smtp_mailaddress}...`);

        try {
            const { privateKey, publicKey } = await openpgp.generateKey({
                type: 'ecc',
                curve: 'ed25519',
                userIDs: [{ name: 'YAWKS Submission Key', email: config.smtp_mailaddress }],
                passphrase: config.submission_key_passphrase || ''
            });

            fs.writeFileSync(absolutePath, privateKey, { mode: 0o600 });
            logger.info(`New submission private key saved to ${absolutePath}`);

            const pubPath = absolutePath + '.pub';
            fs.writeFileSync(pubPath, publicKey, { mode: 0o644 });
            logger.info(`New submission public key saved to ${pubPath}`);
        } catch (err) {
            logger.error(`Failed to generate submission key: ${err.message}`);
            throw err;
        }
    }

    try {
        const currentKey = await readSubmissionKey(absolutePath, config.submission_key_passphrase || '');
        const allKeys = await loadPreviousSubmissionKeys(currentKey);
        submissionKey = currentKey;
        decryptionKeys = allKeys;
        logger.info(`Submission key loaded: ${submissionKey.getFingerprint().toUpperCase()}`);
    } catch (err) {
        submissionKey = null;
        decryptionKeys = [];
        throw err;
    }
}

/**
 * Returns the fingerprint of the current submission key.
 * @returns {string | null}
 */
export function getSubmissionKeyFingerprint() {
    if (!submissionKey) return null;
    return submissionKey.getFingerprint().toUpperCase();
}

/**
 * Returns the armored public part of the current submission key.
 * Browsers use it to encrypt revocation certificates before submission.
 * @returns {string | null}
 */
export function getSubmissionPublicKey() {
    if (!submissionKey) return null;
    return submissionKey.toPublic().armor();
}

/**
 * Finds the loaded server key matching the recipient key ID of a message.
 * @param {import('openpgp').Message} message
 * @returns {import('openpgp').PrivateKey | null}
 */
function findDecryptionKey(message) {
    const recipientKeyIds = message.getEncryptionKeyIDs().map(keyId => keyId.toHex().toLowerCase());

    for (const candidate of decryptionKeys) {
        const candidateKeyIds = candidate.getKeys().map(key => key.getKeyID().toHex().toLowerCase());
        if (candidateKeyIds.some(keyId => recipientKeyIds.includes(keyId))) {
            return candidate;
        }
    }

    return null;
}

/**
 * Decrypts an escrowed revocation certificate and reports which loaded
 * server key it was encrypted for.
 * @param {string} encryptedCertificate - armored PGP message
 * @returns {Promise<{ certificate: string, submissionKeyFingerprint: string }>}
 */
export async function decryptRevocationCertificateDetailed(encryptedCertificate) {
    if (!submissionKey || decryptionKeys.length === 0) {
        throw new Error('Submission key not loaded. Call ensureSubmissionKey() first.');
    }
    if (typeof encryptedCertificate !== 'string' || !encryptedCertificate.trim()) {
        throw new Error('Encrypted revocation certificate is empty');
    }

    const message = await openpgp.readMessage({ armoredMessage: encryptedCertificate });
    const matchingKey = findDecryptionKey(message);

    if (!matchingKey) {
        throw new Error('Encrypted revocation certificate is not addressed to the current or a configured previous server key');
    }

    const { data } = await openpgp.decrypt({
        message,
        decryptionKeys: matchingKey
    });

    if (typeof data !== 'string' || !data.trim()) {
        throw new Error('Revocation certificate is not a text document');
    }

    return {
        certificate: data,
        submissionKeyFingerprint: matchingKey.getFingerprint().toUpperCase()
    };
}

/**
 * Decrypts an escrowed revocation certificate with the submission key.
 * @param {string} encryptedCertificate - armored PGP message
 * @returns {Promise<string>} armored revocation certificate
 */
export async function decryptRevocationCertificate(encryptedCertificate) {
    const { certificate } = await decryptRevocationCertificateDetailed(encryptedCertificate);
    return certificate;
}

/**
 * Applies a revocation certificate to a public key and verifies the result.
 * Throws if the certificate does not belong to the key or is invalid.
 * @param {import('openpgp').Key} key
 * @param {string} revocationCertificate
 * @returns {Promise<import('openpgp').Key>} revoked key
 */
export async function applyRevocationCertificate(key, revocationCertificate) {
    const { publicKey } = await openpgp.revokeKey({
        key,
        revocationCertificate
    });

    const revokedKey = await openpgp.readKey({ armoredKey: publicKey });

    if (revokedKey.getFingerprint().toLowerCase() !== key.getFingerprint().toLowerCase()) {
        throw new Error('Revocation certificate does not match the key fingerprint');
    }

    if (!(await revokedKey.isRevoked())) {
        throw new Error('Revocation certificate did not revoke the key');
    }

    return revokedKey;
}
