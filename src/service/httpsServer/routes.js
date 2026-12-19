import { Router } from 'express';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import wkdController from '../../controller/wkdController/index.js';
import wksController from '../../controller/wksController/index.js';
import configController from '../../controller/configController.js';
import searchController from '../../controller/searchController.js';
import revocationController from '../../controller/revocationController.js';
import config from '../../config.js';

const router = Router();
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const jsonBody = express.json({ limit: '256kb' });

// Admin Auth Middleware
const adminAuth = (req, res, next) => {
    const apiKey = req.headers['x-admin-key'];
    if (apiKey === config.admin_api_key) {
        next();
    } else {
        res.status(401).send("Unauthorized: Admin access required");
    }
};

// CORS Middleware for WKD/WKS
router.use((req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    next();
});

// WKD metadata (must be registered before the generic /hu/:hash route)
router.get('/.well-known/openpgpkey/:domain/submission-address', wkdController.getSubmissionAddress);
router.get('/.well-known/openpgpkey/:domain/hu/policy', wkdController.getPolicy);

// Direct Discovery Fallback (no domain in path)
router.get('/.well-known/openpgpkey/hu/:hash', (req, res, next) => {
    const allowedDomains = (config.domains || []).map(domain => String(domain).toLowerCase());
    const hostname = String(req.hostname || '').toLowerCase();
    let domain = null;

    if (allowedDomains.includes(hostname)) {
        domain = hostname;
    } else if (hostname.startsWith('openpgpkey.')) {
        const candidate = hostname.slice('openpgpkey.'.length);
        if (allowedDomains.includes(candidate)) domain = candidate;
    } else if (allowedDomains.length === 1) {
        domain = allowedDomains[0];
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
router.get('/api/search', searchController.searchKeys);

// WKS
// User clicks on confirmation link
router.get('/api/:token', wksController.publishKey);

// Key Submission
router.post('/api/key/submit', jsonBody, wksController.submitKey);

// Admin Revocation
router.post('/api/admin/revoke', jsonBody, adminAuth, revocationController.revokeKey);

// Keyserver
// to be continued...

// Serve static files
router.use(express.static(path.join(__dirname, 'public')));

// Default Page - serve index.html for root
router.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// 404 for other routes
router.get("*", (req, res) => {
    res.status(404).send("PAGE NOT FOUND");
});

export default router;
