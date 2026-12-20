import { getSubmissionKeyFingerprint, getSubmissionPublicKey } from '../service/keyService.js';
import {
    getDesktopDownloads,
    getDomainConfigMap,
    getDomainNames,
    getMaxKeyValidityDays
} from '../service/domainService.js';

function getPublicConfig(req, res) {
    res.json({
        domains: getDomainNames(),
        domain_configs: getDomainConfigMap(),
        desktop_downloads: getDesktopDownloads(),
        max_key_validity_days: getMaxKeyValidityDays(),
        api_version: 2,
        capabilities: {
            renewal: true,
            selfRevocation: true,
            emailRevocation: true
        },
        server_fingerprint: getSubmissionKeyFingerprint(),
        server_public_key: getSubmissionPublicKey()
    });
}

export default {
    getPublicConfig
};
