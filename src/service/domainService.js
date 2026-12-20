import config from '../config.js';

function normalizeOrigin(value) {
    return String(value).replace(/\/+$/, '');
}

function normalizeDomainEntry(entry) {
    const name = (typeof entry === 'string' ? entry : entry?.name || '').trim().toLowerCase();
    const explicitWkd = typeof entry === 'object' && entry ? entry.wkd_url : undefined;
    const explicitInfo = typeof entry === 'object' && entry ? entry.info_url : undefined;

    const wkd_url = normalizeOrigin(explicitWkd || `https://openpgpkey.${name}`);
    const info_url = normalizeOrigin(
        explicitInfo ||
        config.public_url ||
        `https://keys.${name}`
    );

    return { name, wkd_url, info_url };
}

let cachedDomainConfigs = null;

export function getDomainConfigs() {
    if (!cachedDomainConfigs) {
        const raw = Array.isArray(config.domains) ? config.domains : [];
        cachedDomainConfigs = raw.map(normalizeDomainEntry);
    }
    return cachedDomainConfigs;
}

export function getDomainNames() {
    return getDomainConfigs().map(entry => entry.name);
}

export function getDomainConfig(name) {
    if (typeof name !== 'string') return null;
    const normalized = name.trim().toLowerCase();
    return getDomainConfigs().find(entry => entry.name === normalized) || null;
}

export function isAllowedDomain(name) {
    return getDomainConfig(name) !== null;
}

export function getInfoUrl(domain) {
    const entry = getDomainConfig(domain);
    return entry ? entry.info_url : normalizeOrigin(config.public_url || '');
}

export function getWkdUrl(domain, hash) {
    const entry = getDomainConfig(domain);
    if (!entry || typeof hash !== 'string') return null;
    return `${entry.wkd_url}/.well-known/openpgpkey/${entry.name}/hu/${encodeURIComponent(hash)}`;
}

export function getDirectWkdUrl(domain, hash) {
    const entry = getDomainConfig(domain);
    if (!entry || typeof hash !== 'string') return null;
    return `https://${entry.name}/.well-known/openpgpkey/hu/${encodeURIComponent(hash)}`;
}

export function getMaxKeyValidityDays() {
    const days = Number(config.max_key_validity_days);
    return Number.isFinite(days) && days > 0 && days <= 365 ? Math.floor(days) : 365;
}

export function getDesktopDownloads() {
    if (!Array.isArray(config.desktop_downloads)) return [];
    return config.desktop_downloads.map(entry => ({
        os: entry.os,
        label: entry.label,
        url: entry.url,
        ...(entry.sha256 ? { sha256: entry.sha256.toLowerCase() } : {})
    }));
}

export function getDomainConfigMap() {
    const result = {};
    for (const entry of getDomainConfigs()) {
        result[entry.name] = {
            wkd_url: entry.wkd_url,
            info_url: entry.info_url
        };
    }
    return result;
}

function hostnameOf(url) {
    try {
        return new URL(url).hostname.toLowerCase();
    } catch {
        return null;
    }
}

/**
 * Resolves an incoming Host header to one of the configured domains.
 * Matches the email domain itself (Direct WKD), the configured WKD host,
 * or the configured info host.
 */
export function resolveDomainFromHostname(hostname) {
    if (typeof hostname !== 'string' || !hostname.trim()) return null;
    const host = hostname.trim().toLowerCase().replace(/\.$/, '');

    for (const entry of getDomainConfigs()) {
        if (host === entry.name) return entry.name;
        if (host === `openpgpkey.${entry.name}`) return entry.name;
        if (host === `openpgp.${entry.name}`) return entry.name;
        if (host === hostnameOf(entry.wkd_url)) return entry.name;
        if (host === hostnameOf(entry.info_url)) return entry.name;
    }

    return null;
}

export function getDomainForInfoHostname(hostname) {
    if (typeof hostname !== 'string' || !hostname.trim()) return null;
    const host = hostname.trim().toLowerCase().replace(/\.$/, '');
    for (const entry of getDomainConfigs()) {
        if (host === hostnameOf(entry.info_url)) return entry.name;
    }
    return null;
}

export function resetDomainConfigCache() {
    cachedDomainConfigs = null;
}
