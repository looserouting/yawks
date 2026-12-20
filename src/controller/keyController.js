import crypto from 'crypto';
import * as openpgp from 'openpgp';
import { Op, where, fn, col } from 'sequelize';
import { Keys, RevokedKeys, RevocationRequests, sequelize } from '../model/index.js';
import config from '../config.js';
import { isAllowedDomain } from '../service/domainService.js';
import { logger } from '../service/logger.js';
import { sendRevocationEmail } from '../service/mailService.js';
import { applyRevocationCertificate, decryptRevocationCertificateDetailed } from '../service/keyService.js';
import {
    keyHasEmail,
    normalizeEmail,
    normalizeFingerprint,
    verifyOwnershipProof
} from '../service/pgpValidation.js';
import {
    buildPublicKeyResponse,
    extractKeyMetadata,
    validateRenewalPolicy
} from '../service/keyMetadata.js';
import { logAuditEvent } from '../service/auditService.js';

const FINGERPRINT_PATTERN = /^[0-9a-fA-F]{40,64}$/;
const TOKEN_PATTERN = /^[a-f0-9]{64}$/;
const DEFAULT_REVOCATION_TTL_HOURS = 24;

function fingerprintWhere(fingerprint, extra = {}) {
    return {
        ...extra,
        [Op.and]: [where(fn('LOWER', col('fingerprint')), normalizeFingerprint(fingerprint))]
    };
}

async function findKeyByFingerprint(fingerprint, extra = {}, transaction = undefined) {
    return Keys.findOne({
        where: fingerprintWhere(fingerprint, extra),
        ...(transaction ? { transaction } : {})
    });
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

function hashToken(token) {
    return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

function escapeHtml(value) {
    return String(value ?? '')
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#39;');
}

function renderPage({ title, heading, message, body = '', status = 200, res }) {
    const html = `<!DOCTYPE html>
<html lang="de">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${escapeHtml(title)} | YAWKS</title>
    <link rel="stylesheet" href="/style.css">
</head>
<body class="confirm-page">
    <main class="confirm-card">
        <div class="brand-mark">YAWKS</div>
        <h1>${escapeHtml(heading)}</h1>
        <p>${escapeHtml(message)}</p>
        ${body}
        <p class="confirm-footer"><a href="/">Zurück zur Startseite</a></p>
    </main>
</body>
</html>`;
    res.status(status).type('html').send(html);
}

async function getKeyDetails(req, res) {
    const { fingerprint } = req.params;
    if (typeof fingerprint !== 'string' || !FINGERPRINT_PATTERN.test(fingerprint)) {
        return res.status(400).json({ error: 'Invalid fingerprint' });
    }

    try {
        const keyEntry = await findKeyByFingerprint(fingerprint, {
            status: { [Op.in]: ['published', 'revoked'] }
        });
        if (!keyEntry) {
            return res.status(404).json({ error: 'Key not found' });
        }

        let key;
        try {
            key = await openpgp.readKey({ armoredKey: keyEntry.publickey });
        } catch (err) {
            logger.error(`Stored public key for ${keyEntry.email} is invalid: ${err.message}`);
            return res.status(500).json({ error: 'Stored public key is invalid' });
        }

        const metadata = await extractKeyMetadata(key);
        return res.status(200).json(buildPublicKeyResponse(keyEntry, metadata));
    } catch (err) {
        logger.error(`Key detail error: ${err.message}`);
        return res.status(500).json({ error: 'Error loading key details' });
    }
}

async function renewKey(req, res) {
    const { email: rawEmail, fingerprint, publicKey, signature, challenge } = req.body || {};

    if (
        typeof rawEmail !== 'string' || typeof fingerprint !== 'string' ||
        typeof publicKey !== 'string' || typeof signature !== 'string' ||
        typeof challenge !== 'string' || !publicKey.trim() || !signature.trim() || !challenge.trim()
    ) {
        return res.status(400).send('Email, fingerprint, public key, signature and challenge are required');
    }
    if (challenge.length > 2048) {
        return res.status(400).send('Challenge is too long');
    }

    const email = normalizeEmail(rawEmail);
    if (!email) return res.status(400).send('Invalid email address');
    const domain = email.slice(email.lastIndexOf('@') + 1);
    if (!isAllowedDomain(domain)) {
        return res.status(403).send('Domain not authorized for this keyserver');
    }
    if (!FINGERPRINT_PATTERN.test(fingerprint)) {
        return res.status(400).send('Invalid fingerprint');
    }

    const normalizedFingerprint = normalizeFingerprint(fingerprint);

    try {
        let key;
        try {
            key = await openpgp.readKey({ armoredKey: publicKey });
            if (key.isPrivate()) return res.status(400).send('Private keys must not be submitted');
        } catch {
            return res.status(400).send('Invalid public key');
        }

        if (normalizeFingerprint(key.getFingerprint()) !== normalizedFingerprint) {
            return res.status(400).send('Fingerprint does not match the submitted public key');
        }

        const tombstone = await RevokedKeys.findOne({ where: { fingerprint: normalizedFingerprint } });
        if (tombstone) {
            return res.status(409).send('This key has been revoked and cannot be renewed');
        }

        const stored = await findKeyByFingerprint(normalizedFingerprint, { email });
        if (!stored) {
            return res.status(404).send('Published key not found');
        }
        if (stored.status === 'revoked') {
            return res.status(409).send('Revoked keys cannot be renewed');
        }
        if (stored.status !== 'published') {
            return res.status(404).send('Published key not found');
        }

        if (!(await keyHasEmail(key, email))) {
            return res.status(400).send('Email does not match any UserID in the key');
        }

        const storedCreation = new Date(stored.keycreationtime).getTime();
        const submittedCreation = key.getCreationTime().getTime();
        if (Math.floor(storedCreation / 1000) !== Math.floor(submittedCreation / 1000)) {
            return res.status(400).send('Renewal must keep the existing key creation time');
        }

        const oldExpiration = stored.key_expires_at ? new Date(stored.key_expires_at) : null;
        const policy = await validateRenewalPolicy(key, oldExpiration);
        if (!policy.ok) {
            return res.status(400).send(policy.message);
        }

        if (!(await verifyOwnershipProof(key, signature, challenge))) {
            return res.status(401).send('Invalid signature: Ownership proof failed');
        }

        const newExpiration = await key.getExpirationTime();
        const userIds = key.getUserIDs().join('\n');
        const publicKeyTrimmed = publicKey.trim();

        await sequelize.transaction(async (transaction) => {
            const current = await Keys.findByPk(stored.id, { transaction });
            if (!current || current.status !== 'published') {
                const err = new Error('Key is no longer published');
                err.code = 'NOT_PUBLISHED';
                throw err;
            }
            await current.update({
                publickey: publicKeyTrimmed,
                user_ids: userIds,
                key_expires_at: newExpiration
            }, { transaction });
        });

        await logAuditEvent({
            action: 'key_renewed',
            email,
            fingerprint: normalizedFingerprint,
            domain,
            actor: 'user',
            ip: req.ip,
            details: `expires_at=${newExpiration.toISOString()}`
        });

        return res.status(200).json({
            message: 'Key expiration extended',
            email,
            fingerprint: normalizedFingerprint.toUpperCase(),
            expiresAt: newExpiration.toISOString(),
            userIds: key.getUserIDs()
        });
    } catch (err) {
        if (err.code === 'NOT_PUBLISHED') {
            return res.status(409).send('Key is no longer published');
        }
        logger.error(`Key renewal error: ${err.message}`);
        return res.status(500).send('Error renewing key');
    }
}

async function revokeOwnKey(req, res) {
    const { email: rawEmail, fingerprint, revocationCertificate } = req.body || {};

    if (
        typeof rawEmail !== 'string' || typeof fingerprint !== 'string' ||
        typeof revocationCertificate !== 'string' || !revocationCertificate.trim()
    ) {
        return res.status(400).send('Email, fingerprint and revocation certificate are required');
    }
    if (revocationCertificate.length > 64 * 1024) {
        return res.status(400).send('Revocation certificate is too large');
    }

    const email = normalizeEmail(rawEmail);
    if (!email) return res.status(400).send('Invalid email address');
    if (!FINGERPRINT_PATTERN.test(fingerprint)) {
        return res.status(400).send('Invalid fingerprint');
    }
    const domain = email.slice(email.lastIndexOf('@') + 1);
    if (!isAllowedDomain(domain)) {
        return res.status(403).send('Domain not authorized for this keyserver');
    }

    const normalizedFingerprint = normalizeFingerprint(fingerprint);

    try {
        const keyEntry = await findKeyByFingerprint(normalizedFingerprint, { email });
        if (!keyEntry) return res.status(404).send('Published key not found');
        if (keyEntry.status === 'revoked') return res.status(409).send('Key is already revoked');
        if (keyEntry.status !== 'published') return res.status(404).send('Published key not found');

        let key;
        try {
            key = await openpgp.readKey({ armoredKey: keyEntry.publickey });
        } catch (err) {
            logger.error(`Stored public key for ${email} is invalid: ${err.message}`);
            return res.status(500).send('Stored public key is invalid');
        }

        let revokedKey;
        try {
            revokedKey = await applyRevocationCertificate(key, revocationCertificate);
        } catch {
            return res.status(400).send('Revocation certificate does not match this key');
        }

        const revokedAt = new Date();
        await sequelize.transaction(async (transaction) => {
            const current = await Keys.findByPk(keyEntry.id, { transaction });
            if (!current || current.status !== 'published') {
                const err = new Error('Key is no longer published');
                err.code = 'NOT_PUBLISHED';
                throw err;
            }
            await current.update({
                publickey: revokedKey.armor(),
                status: 'revoked',
                revoked_at: revokedAt
            }, { transaction });
            await tombstoneRevokedKey(current, revokedAt, transaction);
        });

        await logAuditEvent({
            action: 'key_revoked_self',
            email,
            fingerprint: normalizedFingerprint,
            domain,
            actor: 'user',
            ip: req.ip
        });

        logger.info(`Key for ${email} (${normalizedFingerprint}) has been self-revoked.`);
        return res.status(200).json({
            message: 'Key successfully revoked',
            email,
            fingerprint: normalizedFingerprint.toUpperCase(),
            revokedAt: revokedAt.toISOString()
        });
    } catch (err) {
        if (err.code === 'NOT_PUBLISHED') {
            return res.status(409).send('Key is no longer published');
        }
        logger.error(`Self-revocation error: ${err.message}`);
        return res.status(500).send('Error performing revocation');
    }
}

function genericRevocationRequestMessage() {
    return 'If a published key exists for this address, a revocation confirmation email has been sent.';
}

async function requestEmailRevocation(req, res) {
    const email = normalizeEmail(req.body?.email);
    if (!email) return res.status(400).send('A valid email address is required');

    try {
        const keyEntry = await Keys.findOne({
            where: { email, status: 'published' },
            order: [['activation_date', 'DESC']]
        });

        if (!keyEntry || !keyEntry.encrypted_revocation_certificate) {
            return res.status(202).json({ message: genericRevocationRequestMessage() });
        }

        const token = crypto.randomBytes(32).toString('hex');
        const tokenHash = hashToken(token);
        const configuredTtl = Number(config.validation_token_ttl_hours);
        const ttlHours = Number.isFinite(configuredTtl) && configuredTtl > 0 ? configuredTtl : DEFAULT_REVOCATION_TTL_HOURS;
        const expiresAt = new Date(Date.now() + ttlHours * 60 * 60 * 1000);
        const now = new Date();

        let request;
        await sequelize.transaction(async (transaction) => {
            await RevocationRequests.update(
                { status: 'expired', processed_at: now },
                { where: { email, status: 'pending' }, transaction }
            );
            request = await RevocationRequests.create({
                token_hash: tokenHash,
                email,
                domain: keyEntry.domain,
                fingerprint: normalizeFingerprint(keyEntry.fingerprint),
                status: 'pending',
                expires_at: expiresAt
            }, { transaction });
        });

        await logAuditEvent({
            action: 'revocation_requested',
            email,
            fingerprint: keyEntry.fingerprint,
            domain: keyEntry.domain,
            actor: 'user',
            ip: req.ip
        });

        try {
            await sendRevocationEmail(email, token, keyEntry.domain, keyEntry.fingerprint);
        } catch (mailErr) {
            await request.update({ status: 'expired', processed_at: new Date() }).catch(() => {});
            logger.error(`Failed to send revocation confirmation email to ${email}: ${mailErr.message}`);
        }

        return res.status(202).json({ message: genericRevocationRequestMessage() });
    } catch (err) {
        logger.error(`Revocation request error: ${err.message}`);
        return res.status(202).json({ message: genericRevocationRequestMessage() });
    }
}

async function findPendingRequestByToken(token) {
    if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) return null;
    return RevocationRequests.findOne({ where: { token_hash: hashToken(token) } });
}

async function getRevocationConfirm(req, res) {
    const { token } = req.params;
    if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) {
        return renderPage({
            title: 'Ungültiger Link',
            heading: 'Ungültiger Link',
            message: 'Dieser Widerrufslink ist ungültig.',
            status: 400,
            res
        });
    }

    try {
        const request = await findPendingRequestByToken(token);
        if (!request) {
            return renderPage({
                title: 'Link nicht gefunden',
                heading: 'Link nicht gefunden',
                message: 'Dieser Widerrufslink existiert nicht.',
                status: 404,
                res
            });
        }
        if (request.status === 'used') {
            return renderPage({
                title: 'Bereits verwendet',
                heading: 'Link bereits verwendet',
                message: 'Dieser Widerrufslink wurde bereits verwendet.',
                status: 200,
                res
            });
        }
        if (request.status === 'expired' || new Date(request.expires_at).getTime() <= Date.now()) {
            if (request.status === 'pending') {
                await request.update({ status: 'expired', processed_at: new Date() });
            }
            return renderPage({
                title: 'Link abgelaufen',
                heading: 'Link abgelaufen',
                message: 'Dieser Widerrufslink ist abgelaufen. Bitte fordern Sie einen neuen Link an.',
                status: 410,
                res
            });
        }

        const body = `
        <dl class="confirm-details">
            <div><dt>E-Mail</dt><dd>${escapeHtml(request.email)}</dd></div>
            <div><dt>Fingerprint</dt><dd><code>${escapeHtml(request.fingerprint.toUpperCase())}</code></dd></div>
        </dl>
        <form method="post" action="/api/key/revoke/confirm/${escapeHtml(token)}" class="confirm-actions">
            <button type="submit" class="btn btn-danger">Key endgültig widerrufen</button>
            <a href="/" class="btn btn-secondary">Abbrechen</a>
        </form>`;

        return renderPage({
            title: 'Key-Widerruf bestätigen',
            heading: 'Key-Widerruf bestätigen',
            message: 'Wenn Sie diesen Key endgültig widerrufen möchten, bestätigen Sie bitte. Der Widerruf kann nicht rückgängig gemacht werden.',
            body,
            status: 200,
            res
        });
    } catch (err) {
        logger.error(`Revocation confirmation page error: ${err.message}`);
        return renderPage({
            title: 'Fehler',
            heading: 'Fehler',
            message: 'Der Widerruf konnte nicht vorbereitet werden.',
            status: 500,
            res
        });
    }
}

async function confirmEmailRevocation(req, res) {
    const { token } = req.params;
    if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) {
        return renderPage({
            title: 'Ungültiger Link',
            heading: 'Ungültiger Link',
            message: 'Dieser Widerrufslink ist ungültig.',
            status: 400,
            res
        });
    }

    try {
        const request = await findPendingRequestByToken(token);
        if (!request) {
            return renderPage({
                title: 'Link nicht gefunden',
                heading: 'Link nicht gefunden',
                message: 'Dieser Widerrufslink existiert nicht.',
                status: 404,
                res
            });
        }
        if (request.status === 'used') {
            return renderPage({
                title: 'Bereits verwendet',
                heading: 'Link bereits verwendet',
                message: 'Dieser Widerrufslink wurde bereits verwendet.',
                status: 200,
                res
            });
        }
        if (request.status === 'expired' || new Date(request.expires_at).getTime() <= Date.now()) {
            if (request.status === 'pending') {
                await request.update({ status: 'expired', processed_at: new Date() });
            }
            return renderPage({
                title: 'Link abgelaufen',
                heading: 'Link abgelaufen',
                message: 'Dieser Widerrufslink ist abgelaufen. Bitte fordern Sie einen neuen Link an.',
                status: 410,
                res
            });
        }

        const keyEntry = await findKeyByFingerprint(request.fingerprint, { email: request.email });
        if (!keyEntry || keyEntry.status === 'revoked') {
            await request.update({ status: 'used', processed_at: new Date() });
            return renderPage({
                title: 'Key bereits widerrufen',
                heading: 'Key bereits widerrufen',
                message: 'Dieser Key ist bereits widerrufen.',
                status: 200,
                res
            });
        }
        if (keyEntry.status !== 'published') {
            await request.update({ status: 'used', processed_at: new Date() });
            return renderPage({
                title: 'Key nicht mehr veröffentlicht',
                heading: 'Key nicht mehr veröffentlicht',
                message: 'Für diesen Link ist kein veröffentlichter Key mehr vorhanden.',
                status: 404,
                res
            });
        }
        if (!keyEntry.encrypted_revocation_certificate) {
            return renderPage({
                title: 'Kein Widerrufszertifikat',
                heading: 'Widerruf nicht möglich',
                message: 'Für diesen Key ist kein verschlüsseltes Widerrufszertifikat hinterlegt. Bitte wenden Sie sich an die Administration.',
                status: 409,
                res
            });
        }

        let certificate;
        let submissionKeyFingerprint;
        try {
            const decrypted = await decryptRevocationCertificateDetailed(keyEntry.encrypted_revocation_certificate);
            certificate = decrypted.certificate;
            submissionKeyFingerprint = decrypted.submissionKeyFingerprint;
        } catch (err) {
            logger.error(`Could not decrypt revocation certificate for ${request.email}: ${err.message}`);
            return renderPage({
                title: 'Fehler',
                heading: 'Widerruf nicht möglich',
                message: 'Das hinterlegte Widerrufszertifikat konnte nicht entschlüsselt werden.',
                status: 500,
                res
            });
        }

        if (
            keyEntry.submission_key_fingerprint &&
            normalizeFingerprint(keyEntry.submission_key_fingerprint) !== normalizeFingerprint(submissionKeyFingerprint)
        ) {
            logger.error(`Revocation certificate key fingerprint mismatch for ${request.email}`);
            return renderPage({
                title: 'Fehler',
                heading: 'Widerruf nicht möglich',
                message: 'Das hinterlegte Widerrufszertifikat passt nicht zum aufgezeichneten Server-Schlüssel.',
                status: 500,
                res
            });
        }

        let key;
        try {
            key = await openpgp.readKey({ armoredKey: keyEntry.publickey });
        } catch (err) {
            logger.error(`Stored public key for ${request.email} is invalid: ${err.message}`);
            return renderPage({
                title: 'Fehler',
                heading: 'Widerruf nicht möglich',
                message: 'Der gespeicherte Public Key ist ungültig.',
                status: 500,
                res
            });
        }

        let revokedKey;
        try {
            revokedKey = await applyRevocationCertificate(key, certificate);
        } catch (err) {
            logger.error(`Stored revocation certificate is invalid for ${request.email}: ${err.message}`);
            return renderPage({
                title: 'Fehler',
                heading: 'Widerruf nicht möglich',
                message: 'Das hinterlegte Widerrufszertifikat ist für diesen Key ungültig.',
                status: 500,
                res
            });
        }

        const revokedAt = new Date();
        await sequelize.transaction(async (transaction) => {
            const currentRequest = await RevocationRequests.findByPk(request.id, { transaction });
            if (!currentRequest || currentRequest.status !== 'pending') {
                const err = new Error('Revocation request is no longer pending');
                err.code = 'REQUEST_NOT_PENDING';
                throw err;
            }
            const currentKey = await Keys.findByPk(keyEntry.id, { transaction });
            if (!currentKey || currentKey.status !== 'published') {
                const err = new Error('Key is no longer published');
                err.code = 'NOT_PUBLISHED';
                throw err;
            }
            await currentKey.update({
                publickey: revokedKey.armor(),
                status: 'revoked',
                revoked_at: revokedAt
            }, { transaction });
            await tombstoneRevokedKey(currentKey, revokedAt, transaction);
            await currentRequest.update({ status: 'used', processed_at: revokedAt }, { transaction });
        });

        await logAuditEvent({
            action: 'key_revoked_email',
            email: request.email,
            fingerprint: request.fingerprint,
            domain: request.domain,
            actor: 'user',
            ip: req.ip
        });

        logger.info(`Key for ${request.email} (${request.fingerprint}) revoked via email confirmation.`);
        return renderPage({
            title: 'Key widerrufen',
            heading: 'Key widerrufen',
            message: `Der Key für ${request.email} wurde erfolgreich widerrufen.`,
            status: 200,
            res
        });
    } catch (err) {
        if (err.code === 'REQUEST_NOT_PENDING' || err.code === 'NOT_PUBLISHED') {
            return renderPage({
                title: 'Bereits verarbeitet',
                heading: 'Bereits verarbeitet',
                message: 'Diese Widerrufsanfrage wurde bereits verarbeitet.',
                status: 200,
                res
            });
        }
        logger.error(`Email revocation error: ${err.message}`);
        return renderPage({
            title: 'Fehler',
            heading: 'Fehler',
            message: 'Der Widerruf konnte nicht durchgeführt werden.',
            status: 500,
            res
        });
    }
}

export default {
    getKeyDetails,
    renewKey,
    revokeOwnKey,
    requestEmailRevocation,
    getRevocationConfirm,
    confirmEmailRevocation
};
