import { Router } from 'express';
import express from 'express';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { rateLimit } from 'express-rate-limit';
import wkdController from '../../controller/wkdController/index.js';
import wksController from '../../controller/wksController/index.js';
import configController from '../../controller/configController.js';
import searchController from '../../controller/searchController.js';
import revocationController from '../../controller/revocationController.js';
import keyController from '../../controller/keyController.js';
import { logger } from '../../service/logger.js';
import { getDomainNames, resolveDomainFromHostname } from '../../service/domainService.js';
import config from '../../config.js';

const router = Router();
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const jsonBody = express.json({ limit: '256kb' });

function positiveNumber(value, fallback) {
    const number = Number(value);
    return Number.isFinite(number) && number > 0 ? number : fallback;
}

const rateWindowMs = positiveNumber(config.rate_limit_window_minutes, 15) * 60 * 1000;

function createRateLimiter(max, message) {
    return rateLimit({
        windowMs: rateWindowMs,
        limit: max,
        standardHeaders: 'draft-8',
        legacyHeaders: false,
        statusCode: 429,
        message
    });
}

const submitRateLimit = createRateLimiter(
    positiveNumber(config.rate_limit_submit_max, 10),
    'Too many key submissions from this address. Please try again later.'
);
const activationRateLimit = createRateLimiter(
    positiveNumber(config.rate_limit_activation_max, 30),
    'Too many activation attempts from this address. Please try again later.'
);
const searchRateLimit = createRateLimiter(
    positiveNumber(config.rate_limit_search_max, 120),
    'Too many search requests from this address. Please try again later.'
);
const adminRateLimit = createRateLimiter(
    positiveNumber(config.rate_limit_admin_max, 10),
    'Too many admin requests from this address. Please try again later.'
);
const renewRateLimit = createRateLimiter(
    positiveNumber(config.rate_limit_renew_max, 20),
    'Too many key renewal requests from this address. Please try again later.'
);
const revokeRateLimit = createRateLimiter(
    positiveNumber(config.rate_limit_revoke_max, 10),
    'Too many key revocation requests from this address. Please try again later.'
);
const revokeRequestRateLimit = createRateLimiter(
    positiveNumber(config.rate_limit_revoke_request_max, 5),
    'Too many revocation requests from this address. Please try again later.'
);
const confirmRateLimit = createRateLimiter(
    positiveNumber(config.rate_limit_confirm_max, 30),
    'Too many confirmation requests from this address. Please try again later.'
);

const expectedAdminKeyDigest = typeof config.admin_api_key === 'string'
    ? crypto.createHash('sha256').update(config.admin_api_key, 'utf8').digest()
    : null;

// Constant-time admin API key check. Keys are hashed so timingSafeEqual always
// compares fixed-size buffers, independent of the supplied header length.
const adminAuth = (req, res, next) => {
    const apiKey = req.headers['x-admin-key'];
    if (!expectedAdminKeyDigest || typeof apiKey !== 'string' || apiKey.length === 0) {
        return res.status(401).send("Unauthorized: Admin access required");
    }

    const providedDigest = crypto.createHash('sha256').update(apiKey, 'utf8').digest();
    if (!crypto.timingSafeEqual(providedDigest, expectedAdminKeyDigest)) {
        return res.status(401).send("Unauthorized: Admin access required");
    }

    return next();
};

// WKD is meant to be fetched cross-origin by mail clients and browser plugins.
const wkdCors = (req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    return next();
};

const allowedCorsOrigins = new Set(
    (Array.isArray(config.cors_allowed_origins) ? config.cors_allowed_origins : []).map(origin => String(origin))
);

// Public JSON APIs only expose CORS headers to explicitly configured origins.
// Same-origin dashboard requests do not need CORS. Admin and submit routes get
// no wildcard CORS headers at all.
const publicCors = (req, res, next) => {
    const origin = req.headers.origin;
    if (typeof origin === 'string' && allowedCorsOrigins.has(origin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
        if (req.method === 'OPTIONS') return res.sendStatus(204);
    }
    return next();
};

router.use('/api', (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
});

// Public JSON CORS middleware must run for preflight OPTIONS as well.
router.use('/api/config/info', publicCors);
router.use('/api/search', publicCors);
// Only the public key-details lookup gets configured CORS. State-changing key
// endpoints and /api/key/submit stay same-origin (native desktop clients do not
// need CORS).
router.use('/api/key', (req, res, next) => {
    const isDetailPath = /^\/[0-9a-fA-F]{40,64}\/?$/.test(req.path);
    if (isDetailPath && (req.method === 'GET' || req.method === 'OPTIONS')) {
        return publicCors(req, res, next);
    }
    return next();
});

// WKD routes and their CORS policy
router.use('/.well-known/openpgpkey', wkdCors);

// WKD metadata (must be registered before the generic /hu/:hash route)
router.get('/.well-known/openpgpkey/:domain/submission-address', wkdController.getSubmissionAddress);
router.get('/.well-known/openpgpkey/:domain/hu/policy', wkdController.getPolicy);

// Direct Discovery Fallback (no domain in path)
router.get('/.well-known/openpgpkey/hu/:hash', (req, res, next) => {
    const hostname = String(req.hostname || '').toLowerCase();
    let domain = resolveDomainFromHostname(hostname);

    if (!domain) {
        const allowedDomains = getDomainNames();
        if (allowedDomains.length === 1) domain = allowedDomains[0];
    }

    if (!domain) {
        return res.status(404).send('Key not found');
    }

    req.params.domain = domain;
    return wkdController.getPublicKey(req, res, next);
});

// WKD key lookup
router.get('/.well-known/openpgpkey/:domain/hu/:hash', wkdController.getPublicKey);

// Public Config
router.get('/api/config/info', configController.getPublicConfig);

// Search (must be registered before /api/:token)
router.get('/api/search', searchRateLimit, searchController.searchKeys);

// Key information, renewal and user self-revocation
router.get('/api/key/:fingerprint', keyController.getKeyDetails);
router.post('/api/key/renew', renewRateLimit, jsonBody, keyController.renewKey);
router.post('/api/key/revoke', revokeRateLimit, jsonBody, keyController.revokeOwnKey);
router.post('/api/key/revoke/request', revokeRequestRateLimit, jsonBody, keyController.requestEmailRevocation);
router.get('/api/key/revoke/confirm/:token', confirmRateLimit, keyController.getRevocationConfirm);
router.post('/api/key/revoke/confirm/:token', confirmRateLimit, keyController.confirmEmailRevocation);

// WKS
// User clicks on confirmation link
router.get('/api/:token', activationRateLimit, wksController.publishKey);

// Key Submission
router.post('/api/key/submit', submitRateLimit, jsonBody, wksController.submitKey);

// Admin Revocation (terminal/API only; no browser admin UI)
router.post('/api/admin/revoke', adminRateLimit, adminAuth, jsonBody, revocationController.revokeKey);

// Serve static files
router.use(express.static(path.join(__dirname, 'public')));

// Default Page - serve index.html for root
router.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// 404 for other routes
router.use((req, res) => {
    res.status(404).send("PAGE NOT FOUND");
});

// Request parsing and unexpected error handler (no stack traces to clients)
router.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    if (err?.type === 'entity.too.large') {
        return res.status(413).send("Request body too large");
    }
    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
        return res.status(400).send("Invalid JSON body");
    }
    logger.error(`Unhandled request error: ${err?.message || err}`);
    return res.status(500).send("Internal server error");
});

export default router;
