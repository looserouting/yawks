const DOMAIN_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const EMAIL_PATTERN = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;
const WEAK_ADMIN_KEYS = new Set([
    'change-this-secret',
    'admin-secret-123',
    'changeme',
    'change-me',
    'password',
    'secret',
    'test-admin-key'
]);

function fail(message) {
    throw new Error(`Invalid configuration: ${message}`);
}

function validatePositiveNumber(value, name, { integer = false, max = Number.MAX_SAFE_INTEGER } = {}) {
    if (value === undefined) return;
    const number = Number(value);
    if (!Number.isFinite(number) || number <= 0 || number > max || (integer && !Number.isInteger(number))) {
        fail(`${name} must be a positive ${integer ? 'integer' : 'number'}${max === Number.MAX_SAFE_INTEGER ? '' : ` <= ${max}`}`);
    }
}

function validateNonEmptyString(value, name) {
    if (typeof value !== 'string' || !value.trim()) {
        fail(`${name} must be a non-empty string`);
    }
    return value.trim();
}

function validateOptionalString(value, name) {
    if (value !== undefined && typeof value !== 'string') {
        fail(`${name} must be a string`);
    }
}

function validatePreviousKeys(previousKeys) {
    if (previousKeys === undefined) return;
    if (!Array.isArray(previousKeys)) {
        fail('submission_previous_keys must be an array');
    }

    for (const [index, entry] of previousKeys.entries()) {
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
            fail(`submission_previous_keys[${index}] must be an object`);
        }
        validateNonEmptyString(entry.path, `submission_previous_keys[${index}].path`);
        validateOptionalString(entry.passphrase, `submission_previous_keys[${index}].passphrase`);
    }
}

function validateHttpsOrigin(value, name) {
    if (typeof value !== 'string' || !value.trim()) {
        fail(`${name} must be an https URL`);
    }
    let url;
    try {
        url = new URL(value);
    } catch {
        fail(`${name} must be a valid https URL`);
    }
    if (url.protocol !== 'https:' || !url.hostname) {
        fail(`${name} must use https://`);
    }
    if (url.username || url.password) {
        fail(`${name} must not contain credentials`);
    }
    if (url.pathname !== '/' || url.search || url.hash) {
        fail(`${name} must be an exact https origin without path, query or fragment`);
    }
}

function validateDownloadEntry(entry, index) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        fail(`desktop_downloads[${index}] must be an object`);
    }
    if (!['linux', 'windows', 'macos'].includes(entry.os)) {
        fail(`desktop_downloads[${index}].os must be linux, windows or macos`);
    }
    if (typeof entry.label !== 'string' || !entry.label.trim() || entry.label.length > 100) {
        fail(`desktop_downloads[${index}].label must be a non-empty string`);
    }
    if (typeof entry.url !== 'string' || !entry.url.trim()) {
        fail(`desktop_downloads[${index}].url must be a valid https URL`);
    }
    let url;
    try {
        url = new URL(entry.url);
    } catch {
        fail(`desktop_downloads[${index}].url must be a valid https URL`);
    }
    if (url.protocol !== 'https:' || !url.hostname) {
        fail(`desktop_downloads[${index}].url must use https://`);
    }
    if (url.username || url.password) {
        fail(`desktop_downloads[${index}].url must not contain credentials`);
    }
    if (entry.sha256 !== undefined && (typeof entry.sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(entry.sha256))) {
        fail(`desktop_downloads[${index}].sha256 must be a 64-character hex digest`);
    }
}

function validateCorsOrigins(origins) {
    if (origins === undefined) return;
    if (!Array.isArray(origins)) {
        fail('cors_allowed_origins must be an array of origins');
    }

    for (const origin of origins) {
        if (typeof origin !== 'string' || !origin.trim()) {
            fail('cors_allowed_origins entries must be non-empty strings');
        }
        let url;
        try {
            url = new URL(origin);
        } catch {
            fail(`cors_allowed_origins entry is not a valid URL: ${origin}`);
        }
        if (!['http:', 'https:'].includes(url.protocol) || url.origin !== origin) {
            fail(`cors_allowed_origins entry must be an exact http(s) origin: ${origin}`);
        }
    }
}

/**
 * Validates the application configuration before the server starts.
 * Throws an Error with a user-facing message on invalid or insecure settings.
 * @param {Record<string, any>} config
 */
export function validateConfig(config) {
    if (!config || typeof config !== 'object' || Array.isArray(config)) {
        fail('config must export an object');
    }

    if (config.mail !== undefined && !['sendmail', 'smtp'].includes(config.mail)) {
        fail("mail must be 'sendmail' or 'smtp'");
    }

    if (typeof config.smtp_mailaddress !== 'string' || !EMAIL_PATTERN.test(config.smtp_mailaddress.trim())) {
        fail('smtp_mailaddress must be a valid email address');
    }

    if (config.mail === 'smtp') {
        validateNonEmptyString(config.smtp_host, 'smtp_host');
        const port = Number(config.smtp_port);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
            fail('smtp_port must be an integer between 1 and 65535');
        }
        if (config.smtp_tls !== undefined && typeof config.smtp_tls !== 'boolean') {
            fail('smtp_tls must be a boolean');
        }
    }
    validateOptionalString(config.smtp_authuser, 'smtp_authuser');
    validateOptionalString(config.smtp_authpass, 'smtp_authpass');

    if (!Array.isArray(config.domains) || config.domains.length === 0) {
        fail('domains must be a non-empty array');
    }
    const normalizedDomains = new Set();
    for (const [index, entry] of config.domains.entries()) {
        let name;
        if (typeof entry === 'string') {
            name = entry.trim();
        } else if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
            name = typeof entry.name === 'string' ? entry.name.trim() : '';
            if (entry.wkd_url !== undefined) {
                validateHttpsOrigin(entry.wkd_url, `domains[${index}].wkd_url`);
            }
            if (entry.info_url !== undefined) {
                validateHttpsOrigin(entry.info_url, `domains[${index}].info_url`);
            }
        } else {
            fail(`domains contains an invalid domain: ${String(entry)}`);
        }

        if (!DOMAIN_PATTERN.test(name)) {
            fail(`domains contains an invalid domain: ${String(name || entry)}`);
        }
        const normalized = name.toLowerCase();
        if (normalizedDomains.has(normalized)) {
            fail(`domains contains a duplicate domain: ${normalized}`);
        }
        normalizedDomains.add(normalized);
    }

    if (config.desktop_downloads !== undefined) {
        if (!Array.isArray(config.desktop_downloads)) {
            fail('desktop_downloads must be an array');
        }
        config.desktop_downloads.forEach(validateDownloadEntry);
    }

    validatePositiveNumber(config.max_key_validity_days, 'max_key_validity_days', { integer: true, max: 365 });

    validateNonEmptyString(config.submission_key_path, 'submission_key_path');
    validateOptionalString(config.submission_key_passphrase, 'submission_key_passphrase');
    validatePreviousKeys(config.submission_previous_keys);

    if (typeof config.admin_api_key !== 'string' || config.admin_api_key.length === 0) {
        fail('admin_api_key must be set to a long random secret');
    }
    const adminKey = config.admin_api_key;
    if (adminKey !== adminKey.trim() || adminKey.length < 32) {
        fail('admin_api_key must be at least 32 characters long without surrounding whitespace');
    }
    if (
        WEAK_ADMIN_KEYS.has(adminKey.toLowerCase()) ||
        /^(change-this|replace-with|your-|example-)/i.test(adminKey) ||
        new Set(adminKey).size < 8
    ) {
        fail('admin_api_key is weak or a placeholder; generate one with e.g. openssl rand -hex 32');
    }

    if (config.public_url !== undefined) {
        if (typeof config.public_url !== 'string' || !config.public_url.trim()) {
            fail('public_url must be an https URL');
        }
        let url;
        try {
            url = new URL(config.public_url);
        } catch {
            fail('public_url must be a valid https URL');
        }
        if (url.protocol !== 'https:' || !url.hostname) {
            fail('public_url must use https://');
        }
        if (url.username || url.password) {
            fail('public_url must not contain credentials');
        }
    }

    if (config.directory !== undefined) {
        validateNonEmptyString(config.directory, 'directory');
    }
    if (config.database_uri !== undefined) {
        validateNonEmptyString(config.database_uri, 'database_uri');
    }

    validatePositiveNumber(config.validation_token_ttl_hours, 'validation_token_ttl_hours');

    if (config.enable_padding !== undefined && typeof config.enable_padding !== 'boolean') {
        fail('enable_padding must be a boolean');
    }
    if (config.padding_block_size !== undefined) {
        const blockSize = Number(config.padding_block_size);
        if (!Number.isInteger(blockSize) || blockSize < 64) {
            fail('padding_block_size must be an integer >= 64');
        }
    }

    validateCorsOrigins(config.cors_allowed_origins);

    if (config.trust_proxy !== undefined && config.trust_proxy !== false) {
        if (!Number.isInteger(config.trust_proxy) || config.trust_proxy < 1 || config.trust_proxy > 10) {
            fail('trust_proxy must be false or an integer hop count between 1 and 10');
        }
    }

    validatePositiveNumber(config.rate_limit_window_minutes, 'rate_limit_window_minutes', { max: 24 * 60 });
    validatePositiveNumber(config.rate_limit_submit_max, 'rate_limit_submit_max', { integer: true, max: 100000 });
    validatePositiveNumber(config.rate_limit_activation_max, 'rate_limit_activation_max', { integer: true, max: 100000 });
    validatePositiveNumber(config.rate_limit_search_max, 'rate_limit_search_max', { integer: true, max: 100000 });
    validatePositiveNumber(config.rate_limit_admin_max, 'rate_limit_admin_max', { integer: true, max: 100000 });
    validatePositiveNumber(config.rate_limit_renew_max, 'rate_limit_renew_max', { integer: true, max: 100000 });
    validatePositiveNumber(config.rate_limit_revoke_max, 'rate_limit_revoke_max', { integer: true, max: 100000 });
    validatePositiveNumber(config.rate_limit_revoke_request_max, 'rate_limit_revoke_request_max', { integer: true, max: 100000 });
    validatePositiveNumber(config.rate_limit_confirm_max, 'rate_limit_confirm_max', { integer: true, max: 100000 });
}

export default validateConfig;
