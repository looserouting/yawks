import { Keys } from '../model/index.js';
import * as openpgp from 'openpgp';
import { logger } from '../service/logger.js';
import { applyRevocationCertificate, decryptRevocationCertificate } from '../service/keyService.js';

function normalizeAdminEmail(rawEmail) {
    if (typeof rawEmail !== 'string') return null;

    const email = rawEmail.trim();
    const atIndex = email.lastIndexOf('@');
    if (atIndex <= 0 || atIndex === email.length - 1) return null;

    return `${email.slice(0, atIndex)}@${email.slice(atIndex + 1).toLowerCase()}`;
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
        try {
            certificate = await decryptRevocationCertificate(keyEntry.encrypted_revocation_certificate);
        } catch (err) {
            logger.error(`Could not decrypt revocation certificate for ${email}: ${err.message}`);
            return res.status(500).send("Stored revocation certificate could not be decrypted with the current server key");
        }

        let key;
        try {
            key = await openpgp.readKey({ armoredKey: keyEntry.publickey });
        } catch (err) {
            logger.error(`Stored public key for ${email} is invalid: ${err.message}`);
            return res.status(500).send("Stored public key is invalid");
        }

        if (await key.isRevoked()) {
            await keyEntry.update({ status: 'revoked', revoked_at: new Date() });
            return res.status(409).send("Key for this email is already revoked");
        }

        let revokedKey;
        try {
            revokedKey = await applyRevocationCertificate(key, certificate);
        } catch (err) {
            logger.error(`Stored revocation certificate is invalid for ${email}: ${err.message}`);
            return res.status(500).send("Stored revocation certificate is invalid for this key");
        }

        await keyEntry.update({
            publickey: revokedKey.armor(),
            status: 'revoked',
            revoked_at: new Date()
        });

        logger.info(`Key for ${email} (${keyEntry.fingerprint}) has been REVOKED by admin.`);
        return res.status(200).json({
            message: "Key successfully revoked",
            email,
            fingerprint: keyEntry.fingerprint
        });

    } catch (err) {
        logger.error(`Revocation error: ${err.message}`);
        return res.status(500).send("Error performing revocation");
    }
}

export default {
    revokeKey
};
