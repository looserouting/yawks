import crypto from 'crypto';
import * as openpgp from 'openpgp';
import { encodeZbase32 } from './zbase32.js';
import { logger } from './logger.js';

export function normalizeEmail(rawEmail) {
    if (typeof rawEmail !== 'string') return null;

    const email = rawEmail.trim();
    if (!email || email.length > 254) return null;

    const atIndex = email.lastIndexOf('@');
    if (atIndex <= 0 || atIndex !== email.indexOf('@') || atIndex === email.length - 1) return null;

    const localPart = email.slice(0, atIndex);
    const domain = email.slice(atIndex + 1).toLowerCase();

    if (localPart.length > 64 || domain.length > 253) return null;
    if (/[\s<>"]/.test(localPart) || /[\s<>"]/.test(domain)) return null;

    return `${localPart}@${domain}`;
}

export function normalizeFingerprint(fingerprint) {
    return typeof fingerprint === 'string' ? fingerprint.trim().toLowerCase() : '';
}

export function extractEmailFromUserId(userId) {
    if (typeof userId !== 'string') return null;
    const match = userId.match(/<([^<>]+)>\s*$/);
    return (match ? match[1] : userId).trim().toLowerCase();
}

export function computeWkdHash(email) {
    const atIndex = email.lastIndexOf('@');
    const localPart = email.slice(0, atIndex).toLowerCase();
    const hash = crypto.createHash('sha1').update(localPart).digest();
    return encodeZbase32(hash);
}

export async function verifyOwnershipProof(key, signature, challenge) {
    try {
        const message = await openpgp.createMessage({ text: challenge });
        const parsedSignature = await openpgp.readSignature({ armoredSignature: signature });
        const verification = await openpgp.verify({
            message,
            signature: parsedSignature,
            verificationKeys: key
        });

        if (!verification.signatures || verification.signatures.length === 0) {
            return false;
        }

        try {
            return await verification.signatures[0].verified === true;
        } catch (err) {
            logger.warn(`Ownership proof verification failed: ${err.message}`);
            return false;
        }
    } catch (err) {
        logger.warn(`Ownership proof verification failed: ${err.message}`);
        return false;
    }
}

export async function keyHasEmail(key, email) {
    return key.getUserIDs().some(userId => extractEmailFromUserId(userId) === email.toLowerCase());
}

export async function getKeyExpirationDate(key) {
    const expiration = await key.getExpirationTime();
    return expiration instanceof Date ? expiration : null;
}
