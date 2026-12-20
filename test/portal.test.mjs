import http from 'node:http';
import {
    assert,
    cleanupWorkspace,
    createWorkspace,
    encryptToServer,
    fetchServedKey,
    generateUser,
    getFreePort,
    openpgp,
    spawnServer,
    submitPayload,
    tokenFromMail,
    waitForMail,
    wkdHashFor
} from './helpers.mjs';

function rawGetWithHost(port, requestPath, host) {
    return new Promise((resolve, reject) => {
        const req = http.request({
            host: '127.0.0.1',
            port,
            path: requestPath,
            method: 'GET',
            headers: { Host: host }
        }, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('end', () => resolve({
                status: res.statusCode,
                headers: res.headers,
                body: Buffer.concat(chunks)
            }));
        });
        req.on('error', reject);
        req.end();
    });
}

async function main() {
    const workspace = await createWorkspace({
        public_url: undefined,
        domains: [
            { name: 'example.com' },
            {
                name: 'second.example',
                wkd_url: 'https://wkd.second.example',
                info_url: 'https://portal.second.example'
            }
        ],
        cors_allowed_origins: ['https://allowed.example'],
        desktop_downloads: [
            {
                os: 'linux',
                label: 'Linux AppImage',
                url: 'https://downloads.example.com/yawks/YAWKS.AppImage',
                sha256: 'A'.repeat(64)
            },
            {
                os: 'windows',
                label: 'Windows Installer',
                url: 'https://downloads.example.com/yawks/YAWKS-setup.exe',
                sha256: 'b'.repeat(64)
            },
            {
                os: 'macos',
                label: 'macOS DMG',
                url: 'https://downloads.example.com/yawks/YAWKS.dmg'
            }
        ]
    });
    const port = await getFreePort();
    const server = spawnServer(workspace, port);

    try {
        const base = server.base;
        const config = await server.waitForReady();

        // --- Additive public config / multi-domain defaults ---
        assert(Array.isArray(config.domains) && config.domains.join(',') === 'example.com,second.example', 'config lists configured domain names');
        assert(config.domain_configs['example.com'].wkd_url === 'https://openpgpkey.example.com', 'wkd_url defaults to https://openpgpkey.<domain>');
        assert(config.domain_configs['example.com'].info_url === 'https://keys.example.com', 'info_url defaults to https://keys.<domain> without public_url');
        assert(config.domain_configs['second.example'].wkd_url === 'https://wkd.second.example', 'explicit wkd_url is used');
        assert(config.domain_configs['second.example'].info_url === 'https://portal.second.example', 'explicit info_url is used');
        assert(config.max_key_validity_days === 365, 'config reports default max key validity of 365 days');
        assert(config.api_version === 2, 'config reports API version');
        assert(config.capabilities?.renewal === true && config.capabilities?.selfRevocation === true && config.capabilities?.emailRevocation === true, 'config advertises renewal and revocation capabilities');
        assert(Array.isArray(config.desktop_downloads) && config.desktop_downloads.length === 3, 'config exposes desktop downloads');
        assert(config.desktop_downloads[0].sha256 === 'a'.repeat(64), 'desktop download SHA-256 normalized to lowercase');
        assert(!config.desktop_downloads[2].sha256, 'download without SHA-256 remains valid');
        assert(!JSON.stringify(config).includes('PRIVATE KEY'), 'public config never exposes private keys');
        const serverPub = await openpgp.readKey({ armoredKey: config.server_public_key });
        assert(serverPub.getFingerprint().toUpperCase() === config.server_fingerprint, 'config server fingerprint matches public key');
        assert(!serverPub.isPrivate() && (await serverPub.getEncryptionKey()), 'server public key is public and encryption-capable');

        // --- Static public portal markup ---
        let r = await fetch(base + '/');
        assert(r.status === 200, 'public portal index is served');
        const html = await r.text();
        assert(html.includes('id="searchForm"') && html.includes('id="searchInput"'), 'portal contains key search form');
        assert(html.includes('id="faq"') && html.includes('Häufige Fragen'), 'portal contains FAQ section');
        assert(html.includes('id="info"') && html.includes('Server-Info'), 'portal contains server info and downloads section');
        assert(html.includes('id="themeToggle"') && html.includes('id="themeLabel"'), 'portal contains light/dark theme toggle');
        assert(html.includes('id="serverFingerprint"') && html.includes('id="downloadList"'), 'portal shows server fingerprint and downloads');
        assert(html.includes('src="/app.js"') && html.includes('href="/style.css"'), 'portal loads local script and stylesheet');
        assert(!html.includes('openpgp.min.js'), 'portal does not load browser key generation bundle');
        assert(!/\badmin\b/i.test(html) && !html.includes('?admin=true'), 'portal contains no admin UI or admin mode switch');
        assert(!/fonts\.googleapis|fonts\.gstatic|cdn\.|unpkg|jsdelivr/i.test(html), 'portal uses no external fonts or CDNs');
        assert(!/\son[a-z]+\s*=/i.test(html), 'portal HTML has no inline event handlers');
        assert(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), 'portal has no inline scripts');
        assert(html.includes('class="skip-link"') && html.includes('aria-live="polite"'), 'portal provides skip link and live regions');

        r = await fetch(base + '/app.js');
        assert(r.status === 200, 'portal script is served');
        const appJs = await r.text();
        for (const expected of ['/api/config/info', '/api/search', '/api/key/', 'localStorage', 'matchMedia']) {
            assert(appJs.includes(expected), `portal script uses ${expected}`);
        }
        assert(!/admin/i.test(appJs), 'portal script has no admin references');
        assert(!/openpgp(\.min)?\.js|\bopenpgp\.(readKey|generateKey|decryptKey|encrypt)/i.test(appJs), 'portal script does not use the browser OpenPGP library');
        assert(!/\son[a-z]+\s*=/i.test(appJs), 'portal script does not generate inline event handler attributes');
        assert(!/innerHTML|outerHTML|document\.write|insertAdjacentHTML/i.test(appJs), 'portal script avoids HTML injection sinks');

        r = await fetch(base + '/style.css');
        assert(r.status === 200, 'portal stylesheet is served');
        const css = await r.text();
        assert(css.includes('data-theme="dark"'), 'stylesheet contains dark theme variables');
        assert(css.includes('.confirm-card') && css.includes('.confirm-page'), 'stylesheet styles revocation confirmation page');
        assert(css.includes('prefers-reduced-motion'), 'stylesheet respects reduced motion');

        r = await fetch(base + '/openpgp.min.js');
        assert(r.status === 404, 'old browser OpenPGP bundle is not served');

        // --- Publish keys for both domains; domain-specific validation links ---
        let mailCount = 0;
        async function activateMail(mailBase) {
            mailCount += 1;
            const mail = await waitForMail(workspace.mailLog, mailCount);
            const token = await tokenFromMail(mail, mailBase);
            const activation = await fetch(base + '/api/' + token);
            assert(activation.status === 200, `activation succeeds via ${mailBase} link`);
        }

        const alice = await generateUser('alice@example.com', 'alice-pass', 'Alice Beispiel');
        const aliceCert = await encryptToServer(alice.revocationCertificate, config.server_public_key);
        r = await submitPayload(base, {
            publicKey: alice.publicKey,
            email: 'alice@example.com',
            privateKey: alice.privateKey,
            passphrase: 'alice-pass',
            encryptedRevocationCertificate: aliceCert
        });
        assert(r.status === 200, 'first-domain submission accepted');
        await activateMail('https://keys.example.com');

        const bob = await generateUser('bob@second.example', 'bob-pass', 'Bob Zweit');
        const bobCert = await encryptToServer(bob.revocationCertificate, config.server_public_key);
        r = await submitPayload(base, {
            publicKey: bob.publicKey,
            email: 'bob@second.example',
            privateKey: bob.privateKey,
            passphrase: 'bob-pass',
            encryptedRevocationCertificate: bobCert
        });
        assert(r.status === 200, 'second-domain submission accepted');
        await activateMail('https://portal.second.example');

        const aliceFp = (await openpgp.readKey({ armoredKey: alice.publicKey })).getFingerprint().toUpperCase();
        const bobFp = (await openpgp.readKey({ armoredKey: bob.publicKey })).getFingerprint().toUpperCase();
        const aliceHash = wkdHashFor('alice@example.com');
        const bobHash = wkdHashFor('bob@second.example');

        // --- Search across domains by email, name, user ID and fingerprint ---
        r = await fetch(base + '/api/search?q=alice');
        let rows = await r.json();
        assert(rows.length === 1 && rows[0].email === 'alice@example.com', 'search finds key by email');
        const aliceRow = rows[0];
        assert(aliceRow.fingerprint === aliceFp, 'search returns fingerprint');
        assert(aliceRow.keyId === aliceFp.slice(-16), 'search returns derived keyId');
        assert(Array.isArray(aliceRow.userIds) && aliceRow.userIds[0].includes('Alice Beispiel'), 'search additively returns userIds');
        assert(typeof aliceRow.expiresAt === 'string' && aliceRow.expired === false, 'search additively returns expiration metadata');
        assert(aliceRow.domain === 'example.com' && aliceRow.status === 'published', 'search returns domain and status');
        assert(aliceRow.wkdUrl === `https://openpgpkey.example.com/.well-known/openpgpkey/example.com/hu/${aliceHash}`, 'search returns domain-specific WKD URL');
        assert(aliceRow.infoUrl === 'https://keys.example.com', 'search returns domain-specific info URL');

        r = await fetch(base + '/api/search?q=' + encodeURIComponent('Zweit'));
        rows = await r.json();
        assert(rows.length === 1 && rows[0].email === 'bob@second.example', 'search finds key by user ID name across domains');
        assert(rows[0].domain === 'second.example' && rows[0].infoUrl === 'https://portal.second.example', 'second domain search result has its own info URL');
        assert(rows[0].wkdUrl === `https://wkd.second.example/.well-known/openpgpkey/second.example/hu/${bobHash}`, 'second domain search result uses configured WKD URL');

        r = await fetch(base + '/api/search?q=' + bobFp.slice(10, 30));
        rows = await r.json();
        assert(rows.length === 1 && rows[0].email === 'bob@second.example', 'search finds key by fingerprint fragment');
        r = await fetch(base + '/api/search?q=' + encodeURIComponent('Beispiel'));
        rows = await r.json();
        assert(rows.length === 1 && rows[0].email === 'alice@example.com', 'search finds key by name');
        r = await fetch(base + '/api/search?q=ab');
        assert(r.status === 400, 'search query below 3 characters rejected');
        r = await fetch(base + '/api/search?q=' + 'x'.repeat(255));
        assert(r.status === 400, 'search query above 254 characters rejected');

        // --- Public key details endpoint (additive fields) ---
        r = await fetch(base + '/api/key/' + aliceFp);
        assert(r.status === 200, 'key details lookup succeeds');
        const detail = await r.json();
        assert(detail.email === 'alice@example.com' && detail.fingerprint === aliceFp, 'details contain email and fingerprint');
        assert(detail.keyId === aliceFp.slice(-16) && Array.isArray(detail.userIds), 'details contain keyId and userIds');
        assert(detail.algorithm && detail.creationTime && detail.expiresAt, 'details contain algorithm and timestamps');
        assert(detail.expired === false && detail.revoked === false && detail.status === 'published', 'details contain status flags');
        assert(Array.isArray(detail.subkeys) && detail.subkeys.length >= 1, 'details include subkeys');
        assert(typeof detail.publicKey === 'string' && detail.publicKey.includes('BEGIN PGP PUBLIC KEY BLOCK'), 'details include armored public key');
        assert(!detail.publicKey.includes('PRIVATE KEY') && !('privateKey' in detail) && !('encrypted_revocation_certificate' in detail), 'details never expose private or escrow material');
        assert(detail.wkdUrl === `https://openpgpkey.example.com/.well-known/openpgpkey/example.com/hu/${aliceHash}`, 'details include WKD URL');
        assert(detail.infoUrl === 'https://keys.example.com', 'details include info URL');
        assert(typeof detail.publishedAt === 'string', 'details include publication time');
        const parsedDetail = await openpgp.readKey({ armoredKey: detail.publicKey });
        assert(!parsedDetail.isPrivate() && parsedDetail.getFingerprint().toUpperCase() === aliceFp, 'details public key is parseable and matches fingerprint');
        r = await fetch(base + '/api/key/' + 'A'.repeat(40));
        assert(r.status === 404, 'unknown fingerprint returns 404');
        r = await fetch(base + '/api/key/not-a-fingerprint');
        assert(r.status === 400, 'invalid fingerprint returns 400');

        // --- Public CORS only on public GET endpoints ---
        r = await fetch(base + '/api/key/' + aliceFp, { headers: { Origin: 'https://allowed.example' } });
        assert(r.status === 200, 'detail lookup with allowed origin succeeds');
        assert(r.headers.get('access-control-allow-origin') === 'https://allowed.example', 'detail lookup grants configured CORS origin');
        assert((r.headers.get('vary') || '').includes('Origin'), 'detail CORS response varies on Origin');
        r = await fetch(base + '/api/key/' + aliceFp, { headers: { Origin: 'https://evil.example' } });
        assert(r.status === 200 && r.headers.get('access-control-allow-origin') === null, 'detail lookup sends no CORS header for unconfigured origin');
        r = await fetch(base + '/api/key/' + aliceFp, {
            method: 'OPTIONS',
            headers: { Origin: 'https://allowed.example', 'Access-Control-Request-Method': 'GET' }
        });
        assert(r.status === 204 && r.headers.get('access-control-allow-origin') === 'https://allowed.example', 'detail preflight from configured origin is granted');
        r = await fetch(base + '/api/key/' + aliceFp, {
            method: 'OPTIONS',
            headers: { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'GET' }
        });
        assert(r.status === 404 && r.headers.get('access-control-allow-origin') === null, 'detail preflight from unconfigured origin is not granted');
        r = await fetch(base + '/api/key/renew', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: 'https://allowed.example' },
            body: '{}'
        });
        assert(r.status === 400 && r.headers.get('access-control-allow-origin') === null, 'renew endpoint has no CORS header');
        r = await fetch(base + '/api/key/revoke/request', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: 'https://allowed.example' },
            body: JSON.stringify({ email: 'nobody@example.com' })
        });
        assert(r.status >= 200 && r.status < 300 && r.headers.get('access-control-allow-origin') === null, 'email revocation request has no CORS header');

        // --- WKD Advanced and Direct discovery ---
        const servedAlice = await fetchServedKey(base, 'example.com', aliceHash);
        assert(servedAlice.key.getFingerprint().toUpperCase() === aliceFp && !(await servedAlice.key.isRevoked()), 'advanced WKD serves first-domain key');
        const servedBob = await fetchServedKey(base, 'second.example', bobHash);
        assert(servedBob.key.getFingerprint().toUpperCase() === bobFp && !(await servedBob.key.isRevoked()), 'advanced WKD serves second-domain key');

        let direct = await rawGetWithHost(port, `/.well-known/openpgpkey/hu/${bobHash}`, 'openpgpkey.second.example');
        assert(direct.status === 200, 'direct WKD resolves RFC host openpgpkey.<domain>');
        assert(direct.headers['access-control-allow-origin'] === '*', 'direct WKD keeps wildcard CORS');
        const directKey = await openpgp.readKey({ binaryKey: new Uint8Array(direct.body) });
        assert(directKey.getFingerprint().toUpperCase() === bobFp, 'direct WKD serves matching key');
        direct = await rawGetWithHost(port, `/.well-known/openpgpkey/hu/${aliceHash}`, 'openpgpkey.example.com');
        assert(direct.status === 200, 'direct WKD resolves first configured domain too');
        direct = await rawGetWithHost(port, `/.well-known/openpgpkey/hu/${bobHash}`, 'unknown.example');
        assert(direct.status === 404, 'direct WKD does not resolve unconfigured host with multiple domains');
        r = await fetch(base + '/.well-known/openpgpkey/unknown.example/hu/' + 'a'.repeat(32));
        assert(r.status === 400, 'advanced WKD rejects unconfigured domain');

        console.log('PUBLIC PORTAL & MULTI-DOMAIN TESTS PASSED');
    } finally {
        await server.stop();
        await cleanupWorkspace(workspace);
    }
}

try {
    await main();
} catch (err) {
    console.error('TEST FAILURE:', err.stack || err.message);
    process.exitCode = 1;
}
