import { getDomainConfig, getMaxKeyValidityDays, getWkdUrl } from './domainService.js';
import { getKeyExpirationDate } from './pgpValidation.js';

const CLOCK_SKEW_TOLERANCE_MS = 0;

function maxValidityMs() {
    return getMaxKeyValidityDays() * 24 * 60 * 60 * 1000;
}

async function extractSubkeys(key) {
    const subkeys = [];
    for (const subkey of key.getSubkeys()) {
        let expiration = null;
        try {
            const value = await subkey.getExpirationTime();
            expiration = value instanceof Date ? value.toISOString() : null;
        } catch {
            expiration = null;
        }

        let revoked = false;
        try {
            if (typeof subkey.isRevoked === 'function') {
                revoked = await subkey.isRevoked();
            }
        } catch {
            revoked = false;
        }

        let algorithmInfo = {};
        try {
            algorithmInfo = subkey.getAlgorithmInfo() || {};
        } catch {
            algorithmInfo = {};
        }

        subkeys.push({
            keyId: subkey.getKeyID().toHex().toUpperCase(),
            fingerprint: subkey.getFingerprint().toUpperCase(),
            creationTime: subkey.getCreationTime().toISOString(),
            expiresAt: expiration,
            algorithm: algorithmInfo.algorithm || null,
            curve: algorithmInfo.curve || null,
            bits: algorithmInfo.bits || null,
            revoked
        });
    }
    return subkeys;
}

/**
 * Extracts public metadata from a parsed OpenPGP public key.
 * Never returns private key material or escrow data.
 */
export async function extractKeyMetadata(key) {
    const expiration = await getKeyExpirationDate(key);
    const algorithmInfo = key.getAlgorithmInfo() || {};
    const userIDs = key.getUserIDs();
    const revoked = await key.isRevoked();
    const now = Date.now();

    return {
        fingerprint: key.getFingerprint().toUpperCase(),
        keyId: key.getKeyID().toHex().toUpperCase(),
        userIds: userIDs,
        algorithm: algorithmInfo.algorithm || null,
        curve: algorithmInfo.curve || null,
        bits: algorithmInfo.bits || null,
        creationTime: key.getCreationTime().toISOString(),
        expiresAt: expiration ? expiration.toISOString() : null,
        expired: expiration ? expiration.getTime() <= now : false,
        revoked,
        subkeys: await extractSubkeys(key),
        publicKey: key.armor()
    };
}

/**
 * Policy check for newly submitted keys: a finite expiration date is
 * mandatory and must not exceed the configured maximum (default 1 year).
 */
export async function validateSubmissionPolicy(key, now = Date.now()) {
    const maxDays = getMaxKeyValidityDays();
    const expiration = await getKeyExpirationDate(key);

    if (!expiration) {
        return { ok: false, message: `Key must have an expiration date of at most ${maxDays} days` };
    }
    if (expiration.getTime() <= now) {
        return { ok: false, message: 'Key is already expired' };
    }
    if (expiration.getTime() > now + maxValidityMs() + CLOCK_SKEW_TOLERANCE_MS) {
        return { ok: false, message: `Key expiration must not exceed ${maxDays} days` };
    }

    try {
        await key.verifyPrimaryKey();
    } catch (err) {
        return { ok: false, message: `Invalid key: ${err.message}` };
    }

    return { ok: true };
}

/**
 * Policy check for renewal: the submitted key must keep the same key
 * material and extend the existing expiration date, without exceeding
 * the configured maximum validity from now.
 */
export async function validateRenewalPolicy(key, oldExpiration, now = Date.now()) {
    const maxDays = getMaxKeyValidityDays();
    const expiration = await getKeyExpirationDate(key);

    if (!expiration) {
        return { ok: false, message: `Key must have an expiration date of at most ${maxDays} days` };
    }
    if (!oldExpiration) {
        return { ok: false, message: 'Key has no existing expiration date and cannot be renewed' };
    }
    if (expiration.getTime() <= oldExpiration.getTime()) {
        return { ok: false, message: 'New expiration date must be later than the current one' };
    }
    if (expiration.getTime() > now + maxValidityMs() + CLOCK_SKEW_TOLERANCE_MS) {
        return { ok: false, message: `Key expiration must not exceed ${maxDays} days` };
    }
    if (expiration.getTime() <= now) {
        return { ok: false, message: 'New expiration date must be in the future' };
    }

    try {
        await key.verifyPrimaryKey();
    } catch (err) {
        return { ok: false, message: `Invalid key: ${err.message}` };
    }

    if (await key.isRevoked()) {
        return { ok: false, message: 'Revoked keys cannot be renewed' };
    }

    return { ok: true };
}

export function buildPublicKeyResponse(keyEntry, metadata) {
    const domainConfig = getDomainConfig(keyEntry.domain);
    return {
        email: keyEntry.email,
        domain: keyEntry.domain,
        fingerprint: metadata.fingerprint,
        keyId: metadata.keyId,
        userIds: metadata.userIds,
        algorithm: metadata.algorithm,
        curve: metadata.curve,
        bits: metadata.bits,
        creationTime: metadata.creationTime,
        expiresAt: metadata.expiresAt,
        expired: metadata.expired,
        status: keyEntry.status,
        revoked: metadata.revoked || keyEntry.status === 'revoked',
        revokedAt: keyEntry.revoked_at ? new Date(keyEntry.revoked_at).toISOString() : null,
        publishedAt: keyEntry.activation_date ? new Date(keyEntry.activation_date).toISOString() : null,
        subkeys: metadata.subkeys,
        publicKey: metadata.publicKey,
        wkdUrl: getWkdUrl(keyEntry.domain, keyEntry.wkdHash),
        infoUrl: domainConfig ? domainConfig.info_url : null
    };
}
