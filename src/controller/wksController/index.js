import { Keys, Request, RevokedKeys, sequelize } from '../../model/index.js';
import * as openpgp from 'openpgp';
import crypto from 'crypto';
import config from '../../config.js';
import { isAllowedDomain } from '../../service/domainService.js';
import { logger } from '../../service/logger.js';
import { sendValidationEmail } from '../../service/mailService.js';
import { applyRevocationCertificate, decryptRevocationCertificateDetailed } from '../../service/keyService.js';
import {
    computeWkdHash,
    getKeyExpirationDate,
    keyHasEmail,
    normalizeEmail,
    normalizeFingerprint,
    verifyOwnershipProof
} from '../../service/pgpValidation.js';
import { validateSubmissionPolicy } from '../../service/keyMetadata.js';
import { logAuditEvent } from '../../service/auditService.js';

const TOKEN_PATTERN = /^[a-f0-9]{32}$/;
const DEFAULT_TOKEN_TTL_HOURS = 24;

function createRevokedKeyError(message = "This key has been revoked and cannot be republished") {
    const err = new Error(message);
    err.code = 'REVOKED_KEY';
    return err;
}

// Function to handle key validation
async function publishKey(req, res) {
    const { token } = req.params;

    if (!TOKEN_PATTERN.test(token || '')) {
        return res.status(400).send("Invalid activation token");
    }

    logger.info("Validation completion initiated.");

    try {
        // Step 1: Find token in Requests table
        const request = await Request.findOne({ where: { token } });
        if (!request) {
            return res.status(404).send("Token not found in Requests");
        }

        // Step 2: Check if request is still pending
        if (request.status !== 'pending') {
            return res.status(400).send("Request is not pending and cannot be activated");
        }

        if (new Date(request.expires_at).getTime() <= Date.now()) {
            await request.update({ status: 'expired', processed_at: new Date() });
            return res.status(410).send("Validation link has expired. Please submit your key again.");
        }

        // Step 3: Parse and verify the pending key before publishing
        let key;
        try {
            key = await openpgp.readKey({ armoredKey: request.publickey });
        } catch (err) {
            logger.error(`Stored key for request ${request.id} is invalid: ${err.message}`);
            return res.status(500).send("Stored key is invalid and cannot be published");
        }

        if (key.isPrivate()) {
            logger.error(`Refusing to publish private key material for request ${request.id}`);
            return res.status(500).send("Stored key is invalid and cannot be published");
        }

        if (key.getFingerprint().toLowerCase() !== request.fingerprint.toLowerCase()) {
            logger.error(`Fingerprint mismatch for request ${request.id}`);
            return res.status(500).send("Stored key fingerprint mismatch");
        }

        if (!request.encrypted_revocation_certificate) {
            logger.error(`Request ${request.id} has no encrypted revocation certificate`);
            return res.status(409).send("This submission has no revocation certificate. Please submit your key again.");
        }

        const keyExpiresAt = await getKeyExpirationDate(key);
        const userIds = key.getUserIDs().join('\n');

        // Step 4: Publish the key and mark the request approved atomically
        await sequelize.transaction(async (transaction) => {
            const currentRequest = await Request.findByPk(request.id, { transaction });
            if (!currentRequest || currentRequest.status !== 'pending') {
                const err = new Error("Request is not pending and cannot be activated");
                err.code = 'REQUEST_NOT_PENDING';
                throw err;
            }

            const existing = await Keys.findOne({
                where: { domain: request.domain, wkdHash: request.wkdHash },
                transaction
            });

            const activationDate = new Date();

            // Ensure a legacy revoked row is tombstoned before it can be replaced,
            // then permanently block the submitted fingerprint if it was ever revoked.
            if (existing && existing.status === 'revoked') {
                await RevokedKeys.findOrCreate({
                    where: { fingerprint: normalizeFingerprint(existing.fingerprint) },
                    defaults: {
                        email: existing.email,
                        domain: existing.domain,
                        revoked_at: existing.revoked_at || activationDate
                    },
                    transaction
                });
            }

            const revokedTombstone = await RevokedKeys.findOne({
                where: { fingerprint: normalizeFingerprint(request.fingerprint) },
                transaction
            });
            if (revokedTombstone) {
                throw createRevokedKeyError();
            }

            if (existing) {
                if (existing.status === 'revoked' && normalizeFingerprint(existing.fingerprint) === normalizeFingerprint(request.fingerprint)) {
                    throw createRevokedKeyError();
                }

                await existing.update({
                    email: request.email,
                    publickey: request.publickey,
                    encrypted_revocation_certificate: request.encrypted_revocation_certificate,
                    submission_key_fingerprint: request.submission_key_fingerprint,
                    status: 'published',
                    fingerprint: request.fingerprint,
                    user_ids: userIds,
                    keycreationtime: request.keycreationtime,
                    key_expires_at: keyExpiresAt,
                    activation_date: activationDate,
                    revoked_at: null
                }, { transaction });
            } else {
                await Keys.create({
                    email: request.email,
                    wkdHash: request.wkdHash,
                    domain: request.domain,
                    publickey: request.publickey,
                    encrypted_revocation_certificate: request.encrypted_revocation_certificate,
                    submission_key_fingerprint: request.submission_key_fingerprint,
                    status: 'published',
                    fingerprint: request.fingerprint,
                    user_ids: userIds,
                    keycreationtime: request.keycreationtime,
                    key_expires_at: keyExpiresAt,
                    activation_date: activationDate
                }, { transaction });
            }

            await currentRequest.update({ status: 'approved', processed_at: activationDate }, { transaction });
        });

        logger.info(`Key activated and published for ${request.email} (${request.fingerprint})`);
        await logAuditEvent({
            action: 'key_activated',
            email: request.email,
            fingerprint: request.fingerprint,
            domain: request.domain,
            actor: 'user',
            ip: req.ip
        });
        return res.status(200).send("Key has been activated and published to the WKD");

    } catch (err) {
        if (err.code === 'REQUEST_NOT_PENDING') {
            return res.status(400).send("Request is not pending and cannot be activated");
        }
        if (err.code === 'REVOKED_KEY') {
            return res.status(409).send("This key has been revoked and cannot be republished");
        }

        logger.error(`Error processing request: ${err.message}`);
        return res.status(500).send("Error processing request");
    }
}

// Function to handle key submission via API
async function submitKey(req, res) {
    const { publicKey, email: rawEmail, signature, challenge, encryptedRevocationCertificate } = req.body || {};

    if (typeof publicKey !== 'string' || typeof rawEmail !== 'string' || !publicKey.trim() || !rawEmail.trim()) {
        return res.status(400).send("Public key and email are required");
    }

    if (typeof signature !== 'string' || typeof challenge !== 'string' || !signature.trim() || !challenge.trim()) {
        return res.status(400).send("Signature and challenge are required for verification");
    }

    if (typeof encryptedRevocationCertificate !== 'string' || !encryptedRevocationCertificate.trim()) {
        return res.status(400).send("Encrypted revocation certificate is required");
    }

    if (encryptedRevocationCertificate.length > 64 * 1024) {
        return res.status(400).send("Encrypted revocation certificate is too large");
    }

    if (challenge.length > 2048) {
        return res.status(400).send("Challenge is too long");
    }

    const email = normalizeEmail(rawEmail);
    if (!email) {
        return res.status(400).send("Invalid email address");
    }

    // Verify Domain is allowed
    const atIndex = email.lastIndexOf('@');
    const domain = email.slice(atIndex + 1);

    if (!isAllowedDomain(domain)) {
        logger.warn(`Unauthorized domain submission attempt: ${domain}`);
        return res.status(403).json({ error: "Domain not authorized for this keyserver" });
    }

    try {
        // 1. Parse keys - never accept private key material
        let key;
        try {
            const parsedKey = await openpgp.readKey({ armoredKey: publicKey });
            if (parsedKey.isPrivate()) {
                logger.warn(`Rejected private key submission from ${email}`);
                return res.status(400).send("Private keys must not be submitted");
            }
            key = parsedKey;
        } catch {
            return res.status(400).send("Invalid public key");
        }

        if (await key.isRevoked()) {
            logger.warn(`Rejected revoked key submission from ${email}`);
            return res.status(400).send("Revoked keys cannot be submitted");
        }

        const fingerprint = key.getFingerprint();
        const revokedTombstone = await RevokedKeys.findOne({
            where: { fingerprint: normalizeFingerprint(fingerprint) }
        });
        if (revokedTombstone) {
            logger.warn(`Rejected previously revoked key fingerprint submission from ${email}`);
            return res.status(400).send("Revoked keys cannot be submitted");
        }

        // 2. Enforce expiration policy (finite expiration, at most 1 year)
        const policy = await validateSubmissionPolicy(key);
        if (!policy.ok) {
            logger.warn(`Rejected key submission from ${email}: ${policy.message}`);
            return res.status(400).send(policy.message);
        }

        // 3. Verify Signature Proof
        const proofValid = await verifyOwnershipProof(key, signature, challenge);
        if (!proofValid) {
            logger.warn(`Invalid ownership proof for ${email}`);
            return res.status(401).send("Invalid signature: Ownership proof failed");
        }

        logger.info(`Ownership proof verified for ${email}`);

        // Verify email matches one of the UserIDs
        if (!(await keyHasEmail(key, email))) {
            return res.status(400).send("Email does not match any UserID in the key");
        }

        // Decrypt and validate the escrowed revocation certificate. It must
        // belong to this exact key and actually revoke it.
        let revocationCertificate;
        let submissionKeyFingerprint;
        try {
            const decrypted = await decryptRevocationCertificateDetailed(encryptedRevocationCertificate);
            revocationCertificate = decrypted.certificate;
            submissionKeyFingerprint = decrypted.submissionKeyFingerprint;
        } catch (err) {
            logger.warn(`Could not decrypt revocation certificate for ${email}: ${err.message}`);
            return res.status(400).send("Invalid encrypted revocation certificate");
        }

        try {
            await applyRevocationCertificate(key, revocationCertificate);
        } catch {
            logger.warn(`Revocation certificate does not match key for ${email}`);
            return res.status(400).send("Revocation certificate does not match the submitted key");
        }

        const wkdHash = computeWkdHash(email);
        const token = crypto.randomBytes(16).toString('hex');
        const configuredTtl = Number(config.validation_token_ttl_hours);
        const ttlHours = Number.isFinite(configuredTtl) && configuredTtl > 0 ? configuredTtl : DEFAULT_TOKEN_TTL_HOURS;
        const expiresAt = new Date(Date.now() + ttlHours * 60 * 60 * 1000);

        // 4. Store pending submission without touching any currently published key
        const request = await Request.create({
            token,
            email,
            domain,
            wkdHash,
            publickey: publicKey.trim(),
            encrypted_revocation_certificate: encryptedRevocationCertificate.trim(),
            submission_key_fingerprint: submissionKeyFingerprint,
            fingerprint,
            keycreationtime: key.getCreationTime(),
            status: 'pending',
            expires_at: expiresAt
        });

        logger.info(`Key submission received for ${email}.`);
        await logAuditEvent({
            action: 'key_submitted',
            email,
            fingerprint: fingerprint.toLowerCase(),
            domain,
            actor: 'user',
            ip: req.ip
        });

        // 5. Send Validation Email; roll back pending request if sending fails
        try {
            await sendValidationEmail(email, token, domain);
        } catch (mailErr) {
            await request.destroy().catch(() => {});
            logger.error(`Failed to send validation email to ${email}: ${mailErr.message}`);
            return res.status(502).send("Could not send validation email. Please try again later.");
        }

        // 6. Success response
        return res.status(200).json({
            message: "Key submitted successfully. Please check your email for verification."
        });

    } catch (err) {
        logger.error(`Error submitting key: ${err.message}`);
        return res.status(500).send("Error processing key submission");
    }
}

export default {
    publishKey,
    submitKey
};
