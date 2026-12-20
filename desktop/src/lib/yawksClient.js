const REQUEST_TIMEOUT_MS = 20000;

export function normalizeServerUrl(raw, options = {}) {
    const value = String(raw ?? '').trim();
    if (!value) throw new Error('Server-URL ist erforderlich');

    let url;
    try {
        url = new URL(value);
    } catch {
        throw new Error('Server-URL ist ungültig');
    }
    if (url.username || url.password) {
        throw new Error('Server-URL darf keine Zugangsdaten enthalten');
    }
    if (url.search || url.hash) {
        throw new Error('Server-URL darf keine Query oder Fragment enthalten');
    }

    const allowInsecureLocalhost = options.allowInsecureLocalhost
        ?? (typeof process !== 'undefined' && process.env?.YAWKS_ALLOW_INSECURE_LOCALHOST === '1');
    const hostname = url.hostname.toLowerCase();
    const isLocalhost = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1' || hostname === '[::1]';

    if (url.protocol !== 'https:') {
        if (!(allowInsecureLocalhost && url.protocol === 'http:' && isLocalhost)) {
            throw new Error('Server-URL muss https:// verwenden (TLS ist verpflichtend)');
        }
    }

    const basePath = url.pathname.replace(/\/+$/, '');
    return `${url.origin}${basePath === '/' ? '' : basePath}`;
}

async function requestJson(serverUrl, method, path, body, fetchImpl) {
    const baseUrl = normalizeServerUrl(serverUrl);
    const fetcher = fetchImpl || globalThis.fetch;
    if (typeof fetcher !== 'function') throw new Error('HTTP-Client ist nicht verfügbar');

    const headers = { Accept: 'application/json' };
    const init = {
        method,
        headers,
        redirect: 'error'
    };
    if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
    }
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
        init.signal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
    }

    let response;
    try {
        response = await fetcher(`${baseUrl}${path}`, init);
    } catch (err) {
        throw new Error(`Server nicht erreichbar: ${err.message}`);
    }

    let text = '';
    try {
        text = await response.text();
    } catch {
        text = '';
    }
    let data = null;
    if (text) {
        try {
            data = JSON.parse(text);
        } catch {
            data = text;
        }
    }

    if (!response.ok) {
        const message = typeof data === 'string'
            ? data
            : (data && (data.error || data.message)) || text || `HTTP ${response.status}`;
        const error = new Error(`Serverfehler (${response.status}): ${String(message).trim()}`);
        error.status = response.status;
        throw error;
    }
    return data;
}

export async function getServerInfo(serverUrl, options = {}) {
    const info = await requestJson(serverUrl, 'GET', '/api/config/info', undefined, options.fetchImpl);
    if (!info || typeof info !== 'object' || typeof info.server_public_key !== 'string' || !info.server_public_key.includes('BEGIN PGP PUBLIC KEY BLOCK')) {
        throw new Error('Server liefert keinen gültigen Submission-Public-Key');
    }
    return info;
}

export async function getKeyDetails(serverUrl, fingerprint, options = {}) {
    return requestJson(serverUrl, 'GET', `/api/key/${encodeURIComponent(fingerprint)}`, undefined, options.fetchImpl);
}

export async function submitKey(serverUrl, payload, options = {}) {
    return requestJson(serverUrl, 'POST', '/api/key/submit', payload, options.fetchImpl);
}

export async function renewKey(serverUrl, payload, options = {}) {
    return requestJson(serverUrl, 'POST', '/api/key/renew', payload, options.fetchImpl);
}

export async function revokeOwnKey(serverUrl, payload, options = {}) {
    return requestJson(serverUrl, 'POST', '/api/key/revoke', payload, options.fetchImpl);
}

export async function requestEmailRevocation(serverUrl, email, options = {}) {
    return requestJson(serverUrl, 'POST', '/api/key/revoke/request', { email }, options.fetchImpl);
}
