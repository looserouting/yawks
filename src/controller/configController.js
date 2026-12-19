import config from '../config.js';
import { getSubmissionKeyFingerprint, getSubmissionPublicKey } from '../service/keyService.js';

function getPublicConfig(req, res) {
    res.json({
        domains: config.domains,
        server_fingerprint: getSubmissionKeyFingerprint(),
        server_public_key: getSubmissionPublicKey()
    });
}

export default {
    getPublicConfig
};
