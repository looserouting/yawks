import { Keys, RevokedKeys, sequelize } from '../model/index.js';
import * as openpgp from 'openpgp';
import { logger } from '../service/logger.js';
import {
    applyRevocationCertificate,
    decryptRevocationCertificateDetailed
} from '../service/keyService.js';
import { logAuditEvent } from '../service/auditService.js';

function normalizeAdminEmail(rawEmail) {
    if (typeof rawEmail !== 'string') return null;

    const email = rawEmail.trim();
    const atIndex = email.lastIndexOf('@');
    if (atIndex <= 0 || atIndex === email.length - 1) return null;

    return `${email.slice(0, atIndex)}@${email.slice(atIndex + 1).toLowerCase()}`;
}

function normalizeFingerprint(fingerprint) {
    return typeof fingerprint === 'string' ? fingerprint.trim().toLowerCase() : '';
}

async function tombstoneRevokedKey(keyEntry, revokedAt, transaction) {
    await RevokedKeys.findOrCreate({
        where: { fingerprint: normalizeFingerprint(keyEntry.fingerprint) },
        defaults: {
            email: keyEntry.email,
            domain: keyEntry.domain,
            revoked_at: revokedAt
        },
        transaction
    });
}

/**
 * Revokes a published key using the revocation certificate that was
 * encrypted to the server key when the user created the key.
 */
async function revokeKey(req, res) {
    const email = normalizeAdminEmail(req.body?.email);

    if (!email) {
        return res.status(400).send("A valid email address is required");
    }

    try {
        const keyEntry = await Keys.findOne({
            where: { email, status: 'published' },
            order: [['activation_date', 'DESC']]
        });

        if (!keyEntry) {
            const alreadyRevoked = await Keys.findOne({ where: { email, status: 'revoked' } });
            if (alreadyRevoked) {
                return res.status(409).send("Key for this email is already revoked");
            }
            return res.status(404).send("Published key for this email not found");
        }

        if (!keyEntry.encrypted_revocation_certificate) {
            return res.status(409).send("No stored revocation certificate for this key. It cannot be revoked cryptographically.");
        }

        let certificate;
        let submissionKeyFingerprint;
        try {
            const decrypted = await decryptRevocationCertificateDetailed(keyEntry.encrypted_revocation_certificate);
            certificate = decrypted.certificate;
            submissionKeyFingerprint = decrypted.submissionKeyFingerprint;
        } catch (err) {
            logger.error(`Could not decrypt revocation certificate for ${email}: ${err.message}`);
            return res.status(500).send("Stored revocation certificate could not be decrypted with the configured server keys");
        }

        if (
            keyEntry.submission_key_fingerprint &&
            normalizeFingerprint(keyEntry.submission_key_fingerprint) !== normalizeFingerprint(submissionKeyFingerprint)
        ) {
            logger.error(`Revocation certificate key fingerprint mismatch for ${email}`);
            return res.status(500).send("Stored revocation certificate does not match its recorded server key");
        }

        let key;
        try {
            key = await openpgp.readKey({ armoredKey: keyEntry.publickey });
        } catch (err) {
            logger.error(`Stored public key for ${email} is invalid: ${err.message}`);
            return res.status(500).send("Stored public key is invalid");
        }

        const revokedAt = new Date();
        let storedFingerprint = keyEntry.fingerprint;

        if (await key.isRevoked()) {
            await sequelize.transaction(async (transaction) => {
                const current = await Keys.findByPk(keyEntry.id, { transaction });
                if (!current || current.status === 'revoked') {
                    const err = new Error('Key is already revoked');
                    err.code = 'ALREADY_REVOKED';
                    throw err;
                }
                await current.update({ status: 'revoked', revoked_at: revokedAt }, { transaction });
                await tombstoneRevokedKey(current, revokedAt, transaction);
            });
            return res.status(409).send("Key for this email is already revoked");
        }

        let revokedKey;
        try {
            revokedKey = await applyRevocationCertificate(key, certificate);
        } catch (err) {
            logger.error(`Stored revocation certificate is invalid for ${email}: ${err.message}`);
            return res.status(500).send("Stored revocation certificate is invalid for this key");
        }

        try {
            await sequelize.transaction(async (transaction) => {
                const current = await Keys.findByPk(keyEntry.id, { transaction });
                if (!current || current.status !== 'published') {
                    const err = new Error('Key is no longer published');
                    err.code = 'ALREADY_REVOKED';
                    throw err;
                }

                await current.update({
                    publickey: revokedKey.armor(),
                    status: 'revoked',
                    revoked_at: revokedAt
                }, { transaction });
                await tombstoneRevokedKey(current, revokedAt, transaction);
                storedFingerprint = current.fingerprint;
            });
        } catch (err) {
            if (err.code === 'ALREADY_REVOKED') {
                return res.status(409).send("Key for this email is already revoked");
            }
            throw err;
        }

        logger.info(`Key for ${email} (${storedFingerprint}) has been REVOKED by admin.`);
        await logAuditEvent({
            action: 'key_revoked_admin',
            email,
            fingerprint: storedFingerprint,
            domain: email.slice(email.lastIndexOf('@') + 1),
            actor: 'admin',
            ip: req.ip
        });
        return res.status(200).json({
            message: "Key successfully revoked",
            email,
            fingerprint: storedFingerprint
        });

    } catch (err) {
        logger.error(`Revocation error: ${err.message}`);
        return res.status(500).send("Error performing revocation");
    }
}

export default {
    revokeKey
};
