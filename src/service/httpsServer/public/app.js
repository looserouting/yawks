(function () {
    'use strict';

    const state = {
        config: null,
        hasSearched: false,
        theme: 'light'
    };

    const $ = (id) => document.getElementById(id);

    function el(tag, options = {}, children = []) {
        const node = document.createElement(tag);
        if (options.className) node.className = options.className;
        if (options.text !== undefined) node.textContent = String(options.text);
        if (options.attrs) {
            for (const [name, value] of Object.entries(options.attrs)) {
                if (value !== undefined && value !== null && value !== false) {
                    node.setAttribute(name, value === true ? '' : String(value));
                }
            }
        }
        if (options.on) {
            for (const [event, handler] of Object.entries(options.on)) {
                node.addEventListener(event, handler);
            }
        }
        const list = Array.isArray(children) ? children : [children];
        for (const child of list) {
            if (child === null || child === undefined) continue;
            node.appendChild(typeof child === 'string' || typeof child === 'number'
                ? document.createTextNode(String(child))
                : child);
        }
        return node;
    }

    function clear(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
    }

    function setStatus(id, message, kind = '') {
        const node = $(id);
        if (!node) return;
        node.textContent = message || '';
        node.className = `form-status${kind ? ` ${kind}` : ''}`;
    }

    function safeHttpUrl(value) {
        if (typeof value !== 'string' || !value.trim()) return null;
        try {
            const url = new URL(value);
            if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
            return url.toString();
        } catch {
            return null;
        }
    }

    function formatDate(value, withTime = false) {
        if (!value) return '–';
        const date = new Date(value);
        if (Number.isNaN(date.getTime())) return '–';
        try {
            return new Intl.DateTimeFormat('de-DE', withTime
                ? { dateStyle: 'medium', timeStyle: 'short' }
                : { dateStyle: 'medium' }).format(date);
        } catch {
            return date.toISOString();
        }
    }

    function groupFingerprint(fingerprint) {
        return String(fingerprint || '').toUpperCase().replace(/(.{4})(?=.)/g, '$1 ');
    }

    function parseUserId(userId) {
        const display = String(userId || '').trim();
        const match = display.match(/^(.*?)\s*<([^<>]+)>\s*$/);
        if (match) {
            return { name: match[1].trim() || match[2].trim(), email: match[2].trim() };
        }
        return { name: display || 'Unbekannt', email: '' };
    }

    function primaryName(key) {
        const ids = Array.isArray(key.userIds) ? key.userIds : [];
        if (ids.length > 0) return parseUserId(ids[0]).name;
        return key.email || 'Unbekannter Schlüssel';
    }

    async function fetchJson(url) {
        const response = await fetch(url, { headers: { Accept: 'application/json' } });
        if (!response.ok) {
            let detail = '';
            try {
                detail = (await response.text()).trim();
            } catch {
                detail = '';
            }
            const error = new Error(detail || `HTTP ${response.status}`);
            error.status = response.status;
            throw error;
        }
        return response.json();
    }

    async function copyText(text, statusId) {
        try {
            if (navigator.clipboard && window.isSecureContext) {
                await navigator.clipboard.writeText(text);
            } else {
                const area = document.createElement('textarea');
                area.value = text;
                area.setAttribute('readonly', '');
                area.className = 'sr-only';
                document.body.appendChild(area);
                area.select();
                const ok = document.execCommand('copy');
                document.body.removeChild(area);
                if (!ok) throw new Error('Kopieren nicht verfügbar');
            }
            setStatus(statusId, 'In die Zwischenablage kopiert.', 'success');
        } catch (err) {
            setStatus(statusId, `Kopieren fehlgeschlagen: ${err.message}`, 'error');
        }
    }

    function statusBadge(key) {
        if (key.revoked || key.status === 'revoked') {
            return el('span', { className: 'badge badge-danger', text: 'Widerrufen' });
        }
        if (key.expired || key.status === 'expired') {
            return el('span', { className: 'badge badge-warning', text: 'Abgelaufen' });
        }
        return el('span', { className: 'badge badge-success', text: 'Aktiv' });
    }

    function renderSearchResults(query, results) {
        const container = $('searchResults');
        const section = $('resultsSection');
        clear(container);
        section.hidden = false;

        if (!Array.isArray(results) || results.length === 0) {
            setStatus('searchStatus', `Keine veröffentlichten Schlüssel für „${query}“ gefunden.`, 'warning');
            container.appendChild(el('p', {
                className: 'empty-state',
                text: 'Prüfen Sie die Schreibweise oder suchen Sie nach E-Mail-Adresse, Name, Fingerprint oder Key-ID.'
            }));
            return;
        }

        setStatus('searchStatus', `${results.length} ${results.length === 1 ? 'Schlüssel' : 'Schlüssel'} gefunden.`, 'success');

        for (const key of results) {
            const name = primaryName(key);
            const fingerprint = String(key.fingerprint || '');
            const detailHash = `#/key/${encodeURIComponent(fingerprint)}`;
            const card = el('article', { className: 'card key-card' }, [
                el('div', { className: 'key-card-head' }, [
                    el('div', {}, [
                        el('h3', { text: name }),
                        el('p', { className: 'key-email', text: key.email || '' })
                    ]),
                    statusBadge(key)
                ]),
                el('div', { className: 'key-meta' }, [
                    el('div', {}, [
                        el('span', { className: 'meta-label', text: 'Domain' }),
                        el('span', { className: 'meta-value', text: key.domain || '–' })
                    ]),
                    el('div', {}, [
                        el('span', { className: 'meta-label', text: 'Ablauf' }),
                        el('span', {
                            className: 'meta-value',
                            text: key.expiresAt ? formatDate(key.expiresAt) : 'Kein Ablaufdatum'
                        })
                    ]),
                    el('div', { className: 'full' }, [
                        el('span', { className: 'meta-label', text: 'Fingerprint' }),
                        el('code', { className: 'meta-value fingerprint', text: groupFingerprint(fingerprint) })
                    ])
                ]),
                el('div', { className: 'key-card-actions' }, [
                    el('a', {
                        className: 'btn btn-primary',
                        attrs: { href: detailHash },
                        text: 'Details & Import'
                    }),
                    el('a', {
                        className: 'btn btn-ghost',
                        attrs: {
                            href: safeHttpUrl(key.wkdUrl) || '#',
                            target: '_blank',
                            rel: 'noopener noreferrer'
                        },
                        text: 'WKD-URL'
                    })
                ])
            ]);
            container.appendChild(card);
        }
    }

    async function runSearch(query) {
        const trimmed = String(query || '').trim();
        if (trimmed.length < 3) {
            setStatus('searchStatus', 'Bitte geben Sie mindestens 3 Zeichen ein.', 'warning');
            return;
        }

        const button = $('searchButton');
        button.disabled = true;
        setStatus('searchStatus', 'Suche läuft …');
        try {
            const results = await fetchJson(`/api/search?q=${encodeURIComponent(trimmed)}`);
            state.hasSearched = true;
            renderSearchResults(trimmed, results);
        } catch (err) {
            setStatus('searchStatus', `Suche fehlgeschlagen: ${err.message}`, 'error');
        } finally {
            button.disabled = false;
        }
    }

    function downloadPublicKey(key) {
        const blob = new Blob([key.publicKey], { type: 'application/pgp-keys' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        const safeEmail = String(key.email || 'yawks-key').replace(/[^a-zA-Z0-9._@-]/g, '_');
        link.href = url;
        link.download = `${safeEmail}.asc`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
    }

    function metadataRow(label, value) {
        return el('div', { className: 'detail-item' }, [
            el('dt', { text: label }),
            el('dd', {}, value)
        ]);
    }

    function renderDetail(key) {
        const container = $('detailContent');
        clear(container);

        const name = primaryName(key);
        const fingerprint = String(key.fingerprint || '');
        const userIds = Array.isArray(key.userIds) ? key.userIds : [];
        const algorithmParts = [key.algorithm, key.curve, key.bits ? `${key.bits} Bit` : null].filter(Boolean);
        const wkdUrl = safeHttpUrl(key.wkdUrl);
        const infoUrl = safeHttpUrl(key.infoUrl);

        const headerCard = el('article', { className: 'card detail-card' }, [
            el('div', { className: 'key-card-head' }, [
                el('div', {}, [
                    el('p', { className: 'eyebrow', text: 'Öffentlicher Schlüssel' }),
                    el('h2', { text: name }),
                    el('p', { className: 'key-email', text: key.email || '' })
                ]),
                statusBadge(key)
            ]),
            el('dl', { className: 'detail-grid' }, [
                metadataRow('Fingerprint', el('code', { className: 'fingerprint', text: groupFingerprint(fingerprint) })),
                metadataRow('Key-ID', el('code', { text: String(key.keyId || '').toUpperCase() })),
                metadataRow('Domain', key.domain || '–'),
                metadataRow('Algorithmus', algorithmParts.length ? algorithmParts.join(' · ') : '–'),
                metadataRow('Erstellt', formatDate(key.creationTime)),
                metadataRow('Läuft ab', key.expiresAt
                    ? `${formatDate(key.expiresAt)}${key.expired ? ' (abgelaufen)' : ''}`
                    : 'Kein Ablaufdatum'),
                metadataRow('Veröffentlicht', key.publishedAt ? formatDate(key.publishedAt, true) : '–'),
                ...(key.revokedAt ? [metadataRow('Widerrufen am', formatDate(key.revokedAt, true))] : []),
                metadataRow('User-IDs', userIds.length
                    ? el('ul', { className: 'plain-list' }, userIds.map(uid => el('li', { text: uid })))
                    : '–')
            ]),
            ...(key.revoked || key.status === 'revoked'
                ? [el('p', {
                    className: 'notice notice-danger',
                    text: 'Dieser Schlüssel wurde widerrufen. Er bleibt für Mailprogramme über WKD abrufbar, damit der Widerruf erkannt wird, und erscheint nicht mehr in der Suche.'
                })]
                : [])
        ]);

        const keyCard = el('article', { className: 'card detail-card' }, [
            el('h3', { text: 'Öffentlichen Schlüssel importieren' }),
            el('p', { className: 'muted', text: 'Kopieren oder laden Sie den öffentlichen Schlüssel und importieren Sie ihn in Ihrem OpenPGP-fähigen Mailprogramm oder GnuPG.' }),
            el('pre', { className: 'armored-key', attrs: { tabindex: '0', 'aria-label': 'Armorierter öffentlicher Schlüssel' } }, [
                el('code', { text: key.publicKey || '' })
            ]),
            el('div', { className: 'button-row' }, [
                el('button', {
                    type: 'button',
                    className: 'btn btn-primary',
                    id: 'copyPublicKeyBtn',
                    text: 'Public Key kopieren',
                    on: { click: () => copyText(key.publicKey || '', 'detailStatus') }
                }),
                el('button', {
                    type: 'button',
                    className: 'btn btn-ghost',
                    text: 'Als .asc herunterladen',
                    on: { click: () => downloadPublicKey(key) }
                })
            ]),
            wkdUrl
                ? el('div', { className: 'wkd-box' }, [
                    el('h4', { text: 'WKD-URL' }),
                    el('p', {}, [
                        el('a', {
                            className: 'break-all',
                            attrs: { href: wkdUrl, target: '_blank', rel: 'noopener noreferrer' },
                            text: wkdUrl
                        })
                    ]),
                    infoUrl
                        ? el('p', { className: 'muted' }, [
                            'Info-Seite der Domain: ',
                            el('a', { attrs: { href: infoUrl, target: '_blank', rel: 'noopener noreferrer' }, text: infoUrl })
                        ])
                        : null
                ])
                : null,
            el('div', { className: 'wkd-box' }, [
                el('h4', { text: 'Import-Anleitung (GnuPG)' }),
                el('pre', { className: 'command-block' }, [
                    el('code', { text: `# Heruntergeladene Datei importieren\ngpg --import ${String(key.email || 'schluessel').replace(/[^a-zA-Z0-9._@-]/g, '_')}.asc\n\n# Alternativ per WKD suchen und abrufen\ngpg --locate-keys ${key.email || 'name@example.com'}` })
                ]),
                el('p', { className: 'muted', text: 'In Thunderbird mit aktivierter OpenPGP-Unterstützung lässt sich der Schlüssel über WKD automatisch beim Verfassen oder Prüfen von Nachrichten abrufen.' })
            ])
        ]);

        container.appendChild(headerCard);

        if (Array.isArray(key.subkeys) && key.subkeys.length > 0) {
            const subkeyRows = key.subkeys.map(subkey => el('tr', {}, [
                el('td', {}, el('code', { text: String(subkey.keyId || '').toUpperCase() })),
                el('td', { text: [subkey.algorithm, subkey.curve, subkey.bits ? `${subkey.bits} Bit` : null].filter(Boolean).join(' · ') || '–' }),
                el('td', { text: subkey.expiresAt ? formatDate(subkey.expiresAt) : '–' }),
                el('td', { text: subkey.revoked ? 'Widerrufen' : 'Aktiv' })
            ]));
            const subkeyCard = el('article', { className: 'card detail-card' }, [
                el('h3', { text: 'Subkeys' }),
                el('div', { className: 'table-wrap' }, [
                    el('table', {}, [
                        el('thead', {}, el('tr', {}, [
                            el('th', { attrs: { scope: 'col' }, text: 'Key-ID' }),
                            el('th', { attrs: { scope: 'col' }, text: 'Algorithmus' }),
                            el('th', { attrs: { scope: 'col' }, text: 'Ablauf' }),
                            el('th', { attrs: { scope: 'col' }, text: 'Status' })
                        ])),
                        el('tbody', {}, subkeyRows)
                    ])
                ])
            ]);
            container.appendChild(subkeyCard);
        }

        container.appendChild(keyCard);
    }

    async function showDetail(fingerprint) {
        $('detailSection').hidden = false;
        $('resultsSection').hidden = true;
        clear($('detailContent'));
        setStatus('detailStatus', 'Schlüsseldetails werden geladen …');
        try {
            const key = await fetchJson(`/api/key/${encodeURIComponent(fingerprint)}`);
            setStatus('detailStatus', '');
            renderDetail(key);
            $('detailSection').scrollIntoView({ behavior: 'smooth', block: 'start' });
        } catch (err) {
            setStatus('detailStatus', err.status === 404
                ? 'Dieser Schlüssel wurde nicht gefunden.'
                : `Details konnten nicht geladen werden: ${err.message}`, 'error');
        }
    }

    function handleRoute() {
        const hash = window.location.hash || '';
        const match = hash.match(/^#\/key\/([^/]+)$/);
        if (match) {
            let fingerprint = match[1];
            try {
                fingerprint = decodeURIComponent(match[1]);
            } catch {
                // keep raw value
            }
            showDetail(fingerprint);
            return;
        }
        $('detailSection').hidden = true;
        $('detailContent').replaceChildren();
        if (state.hasSearched) {
            $('resultsSection').hidden = false;
        }
    }

    function renderDomains(config) {
        const container = $('domainsList');
        clear(container);
        const configs = config.domain_configs && typeof config.domain_configs === 'object'
            ? config.domain_configs
            : {};
        const names = Array.isArray(config.domains) && config.domains.length
            ? config.domains
            : Object.keys(configs);

        if (!names.length) {
            container.appendChild(el('p', { className: 'muted', text: 'Keine Domains konfiguriert.' }));
            return;
        }

        for (const name of names) {
            const entry = configs[name] || {};
            const wkd = safeHttpUrl(entry.wkd_url);
            const info = safeHttpUrl(entry.info_url);
            container.appendChild(el('div', { className: 'domain-row' }, [
                el('div', { className: 'domain-name' }, [
                    el('strong', { text: name }),
                    el('span', { className: 'muted', text: 'E-Mail-Domain' })
                ]),
                el('div', { className: 'domain-links' }, [
                    el('span', { className: 'meta-label', text: 'WKD' }),
                    wkd
                        ? el('a', { attrs: { href: wkd, target: '_blank', rel: 'noopener noreferrer' }, text: wkd })
                        : el('span', { className: 'muted', text: '–' }),
                    el('span', { className: 'meta-label', text: 'Info' }),
                    info
                        ? el('a', { attrs: { href: info, target: '_blank', rel: 'noopener noreferrer' }, text: info })
                        : el('span', { className: 'muted', text: '–' })
                ])
            ]));
        }
    }

    function renderDownloads(config) {
        const container = $('downloadList');
        clear(container);
        const downloads = Array.isArray(config.desktop_downloads) ? config.desktop_downloads : [];
        if (!downloads.length) {
            container.appendChild(el('p', {
                className: 'muted',
                text: 'Derzeit sind keine Desktop-Downloads konfiguriert. Wenden Sie sich an den Serverbetrieb.'
            }));
            return;
        }

        const osLabels = { linux: 'Linux', windows: 'Windows', macos: 'macOS' };
        for (const download of downloads) {
            const url = safeHttpUrl(download.url);
            const card = el('div', { className: 'download-card' }, [
                el('div', { className: 'download-head' }, [
                    el('span', { className: 'badge badge-neutral', text: osLabels[download.os] || download.os }),
                    el('strong', { text: download.label || 'YAWKS Desktop' })
                ]),
                el('p', {
                    className: 'muted',
                    text: 'Nicht signierter Build – bitte Prüfsumme vergleichen.'
                }),
                download.sha256
                    ? el('div', { className: 'sha-row' }, [
                        el('code', { className: 'sha-value break-all', text: download.sha256 }),
                        el('button', {
                            type: 'button',
                            className: 'btn btn-small btn-ghost',
                            text: 'SHA-256 kopieren',
                            on: { click: () => copyText(download.sha256, 'infoStatus') }
                        })
                    ])
                    : null,
                url
                    ? el('a', {
                        className: 'btn btn-primary',
                        attrs: { href: url, target: '_blank', rel: 'noopener noreferrer' },
                        text: 'Herunterladen'
                    })
                    : el('span', { className: 'muted', text: 'Ungültige Download-URL' })
            ]);
            container.appendChild(card);
        }
    }

    function renderConfig(config) {
        state.config = config;
        const fingerprint = config.server_fingerprint || '';
        const maxDays = Number.isInteger(config.max_key_validity_days) ? config.max_key_validity_days : 365;

        $('serverFingerprint').textContent = fingerprint ? groupFingerprint(fingerprint) : 'Nicht verfügbar';
        $('copyServerFingerprint').hidden = !fingerprint;
        $('maxValidity').textContent = String(maxDays);
        $('faqMaxValidity').textContent = String(maxDays);
        renderDomains(config);
        renderDownloads(config);
    }

    async function loadConfig() {
        setStatus('infoStatus', 'Server-Konfiguration wird geladen …');
        try {
            const config = await fetchJson('/api/config/info');
            renderConfig(config);
            setStatus('infoStatus', '');
        } catch (err) {
            $('serverFingerprint').textContent = 'Nicht verfügbar';
            setStatus('infoStatus', `Konfiguration konnte nicht geladen werden: ${err.message}`, 'error');
            renderDownloads({ desktop_downloads: [] });
        }
    }

    function applyTheme(theme, persist = true) {
        state.theme = theme === 'dark' ? 'dark' : 'light';
        document.documentElement.dataset.theme = state.theme;
        const button = $('themeToggle');
        const isDark = state.theme === 'dark';
        button.setAttribute('aria-pressed', String(isDark));
        button.setAttribute('aria-label', isDark ? 'Zu hellem Farbschema wechseln' : 'Zu dunklem Farbschema wechseln');
        $('themeLabel').textContent = isDark ? 'Hell' : 'Dunkel';
        if (persist) {
            try {
                localStorage.setItem('yawks-theme', state.theme);
            } catch {
                // storage can be disabled; theme still applies for this page view
            }
        }
    }

    function initTheme() {
        let stored = null;
        try {
            stored = localStorage.getItem('yawks-theme');
        } catch {
            stored = null;
        }
        const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
        applyTheme(stored === 'dark' || stored === 'light' ? stored : (prefersDark ? 'dark' : 'light'), false);
    }

    function init() {
        initTheme();
        $('themeToggle').addEventListener('click', () => {
            applyTheme(state.theme === 'dark' ? 'light' : 'dark');
        });

        $('searchForm').addEventListener('submit', (event) => {
            event.preventDefault();
            runSearch($('searchInput').value);
        });

        $('clearSearchBtn').addEventListener('click', () => {
            $('searchInput').value = '';
            state.hasSearched = false;
            $('resultsSection').hidden = true;
            clear($('searchResults'));
            setStatus('searchStatus', '');
            $('searchInput').focus();
        });

        $('backToSearchBtn').addEventListener('click', () => {
            if (window.location.hash) {
                window.location.hash = '';
            } else {
                handleRoute();
            }
            window.scrollTo({ top: $('searchSection').offsetTop - 24, behavior: 'smooth' });
            $('searchInput').focus();
        });

        $('copyServerFingerprint').addEventListener('click', () => {
            const fingerprint = state.config?.server_fingerprint || '';
            if (fingerprint) copyText(fingerprint, 'infoStatus');
        });

        window.addEventListener('hashchange', handleRoute);
        loadConfig();
        handleRoute();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
