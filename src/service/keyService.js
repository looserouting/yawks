import * as openpgp from 'openpgp';
import fs from 'fs';
import path from 'path';
import process from 'process';
import config from '../config.js';
import { logger } from './logger.js';

/** @type {import('openpgp').PrivateKey | null} */
let submissionKey = null;

/**
 * Ensures that the submission key exists.
 * If not, it generates a new one.
 */
export async function ensureSubmissionKey() {
    const keyPath = config.submission_key_path || './submission.key';
    const absolutePath = path.resolve(process.cwd(), keyPath);

    if (fs.existsSync(absolutePath)) {
        logger.info(`Submission key found at ${absolutePath}`);
        await loadSubmissionKey(absolutePath);
        return;
    }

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
        fs.writeFileSync(pubPath, publicKey);
        logger.info(`New submission public key saved to ${pubPath}`);

        await loadSubmissionKey(absolutePath);
    } catch (err) {
        logger.error(`Failed to generate submission key: ${err.message}`);
        throw err;
    }
}

/**
 * Loads the submission key from disk.
 * The key must be a private key that can be unlocked and used for decryption,
 * because it also decrypts the escrowed revocation certificates.
 */
async function loadSubmissionKey(absolutePath) {
    const armoredKey = fs.readFileSync(absolutePath, 'utf-8');
    const passphrase = config.submission_key_passphrase || '';

    let privateKey;
    try {
        privateKey = await openpgp.readPrivateKey({ armoredKey });
    } catch (err) {
        throw new Error(`Submission key at ${absolutePath} is not a valid private key: ${err.message}`);
    }

    if (!privateKey.isDecrypted()) {
        try {
            privateKey = await openpgp.decryptKey({ privateKey, passphrase });
        } catch (err) {
            throw new Error(`Could not unlock submission key at ${absolutePath}: ${err.message}`);
        }
    }

    try {
        await privateKey.getEncryptionKey();
    } catch (err) {
        throw new Error(`Submission key at ${absolutePath} has no usable encryption key: ${err.message}`);
    }

    submissionKey = privateKey;
    logger.info(`Submission key loaded: ${submissionKey.getFingerprint().toUpperCase()}`);
}

/**
 * Returns the fingerprint of the submission key.
 * @returns {string | null}
 */
export function getSubmissionKeyFingerprint() {
    if (!submissionKey) return null;
    return submissionKey.getFingerprint().toUpperCase();
}

/**
 * Returns the armored public part of the submission key.
 * Browsers use it to encrypt revocation certificates before submission.
 * @returns {string | null}
 */
export function getSubmissionPublicKey() {
    if (!submissionKey) return null;
    return submissionKey.toPublic().armor();
}

/**
 * Decrypts an escrowed revocation certificate with the submission key.
 * @param {string} encryptedCertificate - armored PGP message
 * @returns {Promise<string>} armored revocation certificate
 */
export async function decryptRevocationCertificate(encryptedCertificate) {
    if (!submissionKey) {
        throw new Error('Submission key not loaded. Call ensureSubmissionKey() first.');
    }
    if (typeof encryptedCertificate !== 'string' || !encryptedCertificate.trim()) {
        throw new Error('Encrypted revocation certificate is empty');
    }

    const message = await openpgp.readMessage({ armoredMessage: encryptedCertificate });
    const { data } = await openpgp.decrypt({
        message,
        decryptionKeys: submissionKey
    });

    if (typeof data !== 'string' || !data.trim()) {
        throw new Error('Revocation certificate is not a text document');
    }

    return data;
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
