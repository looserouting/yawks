import crypto from 'node:crypto';
import fs from 'node:fs';
import {
    assert,
    cleanupWorkspace,
    createWorkspace,
    dbGet,
    dbRun,
    encryptToServer,
    fetchServedKey,
    generateUser,
    getFreePort,
    openpgp,
    revocationTokenFromMail,
    sleep,
    spawnServer,
    submitPayload,
    tokenFromMail,
    waitForMail,
    wkdHashFor
} from './helpers.mjs';


async function main() {
    const workspace = await createWorkspace({
        domains: [{ name: 'example.com', info_url: 'https://info.example.com' }],
        public_url: undefined,
        validation_token_ttl_hours: 24
    });
    const port = await getFreePort();
    const server = spawnServer(workspace, port);

    try {
        const base = server.base;
        const config = await server.waitForReady();
        const infoBase = 'https://info.example.com';

        let mailCount = 0;
        async function nextMail() {
            mailCount += 1;
            return waitForMail(workspace.mailLog, mailCount);
        }

        async function publishUser(user, email, passphrase) {
            const cert = await encryptToServer(user.revocationCertificate, config.server_public_key);
            const submit = await submitPayload(base, {
                publicKey: user.publicKey,
                email,
                privateKey: user.privateKey,
                passphrase,
                encryptedRevocationCertificate: cert
            });
            assert(submit.status === 200, `submission for ${email} accepted`);
            const mail = await nextMail();
            const token = await tokenFromMail(mail, infoBase);
            const activation = await fetch(base + '/api/' + token);
            assert(activation.status === 200, `activation for ${email} succeeds`);
        }

        function mailCountNow() {
            const raw = fs.existsSync(workspace.mailLog) ? fs.readFileSync(workspace.mailLog, 'utf8') : '';
            return raw.split(/^=== MAIL TO /m).filter(Boolean).length;
        }

        function requestRevocation(email) {
            return fetch(base + '/api/key/revoke/request', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email })
            });
        }

        function getConfirm(token, method = 'GET') {
            return fetch(base + '/api/key/revoke/confirm/' + token, { method });
        }

        // --- Publish victim key ---
        const victimEmail = 'victim@example.com';
        const victimPass = 'victim-passphrase';
        const victim = await generateUser(victimEmail, victimPass, 'Victim User');
        const victimPub = await openpgp.readKey({ armoredKey: victim.publicKey });
        const victimFp = victimPub.getFingerprint().toUpperCase();
        const victimHash = wkdHashFor(victimEmail);
        await publishUser(victim, victimEmail, victimPass);

        // --- Neutral responses for unknown/invalid addresses ---
        let r = await requestRevocation('unknown@example.com');
        assert(r.status === 202, 'unknown address gets neutral 202 response');
        const neutralBody = await r.text();
        assert(neutralBody.includes('If a published key exists'), 'unknown address response is generic');
        const mailsBefore = mailCountNow();
        await sleep(120);
        assert(mailCountNow() === mailsBefore, 'unknown address sends no email');

        r = await requestRevocation('not-an-email');
        assert(r.status === 400, 'invalid email is rejected');
        r = await fetch(base + '/api/key/revoke/request', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({})
        });
        assert(r.status === 400, 'missing email is rejected');
        r = await fetch(base + '/api/key/revoke/request', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: ['victim@example.com'] })
        });
        assert(r.status === 400, 'non-string email is rejected');

        // --- Request revocation for published key ---
        r = await requestRevocation(victimEmail);
        assert(r.status === 202, 'published key revocation request returns 202');
        const existingNeutralBody = await r.text();
        assert(existingNeutralBody === neutralBody, 'response body is identical for existing and unknown keys');

        const revMail = await nextMail();
        assert(revMail.startsWith('victim@example.com ==='), 'revocation email addressed to the key owner');
        const token = await revocationTokenFromMail(revMail, infoBase);
        assert(/^[a-f0-9]{64}$/.test(token), 'revocation token is 64 hex chars');
        assert(revMail.includes('info.example.com'), 'mail uses domain info_url host for confirmation link');
        assert(revMail.toLowerCase().includes(victimFp.toLowerCase()), 'mail names the key fingerprint');

        const requestRow = await dbGet(workspace.dbPath, 'select * from RevocationRequests order by id desc limit 1');
        const expectedHash = crypto.createHash('sha256').update(token, 'utf8').digest('hex');
        assert(requestRow.token_hash === expectedHash, 'only SHA-256 hash of token is stored');
        assert(requestRow.token_hash !== token, 'plaintext token is not stored in DB');
        assert(!fs.readFileSync(workspace.dbPath).includes(Buffer.from(token, 'utf8')), 'plaintext token absent from raw database file');
        assert(requestRow.email === victimEmail && requestRow.domain === 'example.com', 'request bound to email and domain');
        assert(requestRow.fingerprint === victimFp.toLowerCase(), 'request bound to fingerprint');
        assert(requestRow.status === 'pending' && requestRow.processed_at === null, 'request starts pending');
        const ttlMs = new Date(requestRow.expires_at).getTime() - Date.now();
        assert(ttlMs > 23.5 * 60 * 60 * 1000 && ttlMs <= 24 * 60 * 60 * 1000 + 5000, 'revocation token has ~24h TTL');

        // --- GET only shows a confirmation page and never revokes ---
        r = await getConfirm(token);
        assert(r.status === 200 && (r.headers.get('content-type') || '').includes('text/html'), 'GET confirmation page returns HTML');
        const confirmHtml = await r.text();
        assert(confirmHtml.includes(`<form method="post" action="/api/key/revoke/confirm/${token}"`), 'confirmation page posts back to token endpoint');
        assert(confirmHtml.includes(victimEmail) && confirmHtml.includes(victimFp), 'confirmation page shows email and fingerprint');
        assert(confirmHtml.includes('nicht rückgängig') && confirmHtml.includes('Key-Widerruf bestätigen'), 'confirmation page warns and asks for confirmation');
        assert(!/<script/i.test(confirmHtml), 'confirmation page has no scripts');

        let keyRow = await dbGet(workspace.dbPath, 'select * from Keys where lower(fingerprint) = lower(?)', [victimFp]);
        assert(keyRow.status === 'published' && keyRow.revoked_at === null, 'GET does not revoke the key');
        let stillPending = await dbGet(workspace.dbPath, 'select status from RevocationRequests where token_hash = ?', [expectedHash]);
        assert(stillPending.status === 'pending', 'GET does not consume the token');
        let served = await fetchServedKey(base, 'example.com', victimHash);
        assert(!(await served.key.isRevoked()), 'WKD key remains unrevoked after GET');
        r = await fetch(base + '/api/search?q=' + encodeURIComponent(victimEmail));
        assert((await r.json()).length === 1, 'search still shows key after GET');

        // Invalid/unknown confirmation tokens.
        r = await getConfirm('abc');
        assert(r.status === 400, 'GET malformed token returns 400');
        r = await getConfirm('a'.repeat(64));
        assert(r.status === 404, 'GET unknown token returns 404');
        r = await getConfirm('a'.repeat(64), 'POST');
        assert(r.status === 404, 'POST unknown token returns 404');
        r = await getConfirm('abc', 'POST');
        assert(r.status === 400, 'POST malformed token returns 400');

        // --- POST consumes the token and revokes the key ---
        r = await getConfirm(token, 'POST');
        assert(r.status === 200 && (await r.text()).includes('erfolgreich widerrufen'), 'POST confirmation revokes key');

        keyRow = await dbGet(workspace.dbPath, 'select * from Keys where lower(fingerprint) = lower(?)', [victimFp]);
        assert(keyRow.status === 'revoked' && keyRow.revoked_at !== null, 'email-confirmed revocation updates key row');
        const tombstone = await dbGet(workspace.dbPath, 'select * from RevokedKeys where fingerprint = ?', [victimFp.toLowerCase()]);
        assert(tombstone && tombstone.email === victimEmail, 'email-confirmed revocation creates tombstone');
        const usedRequest = await dbGet(workspace.dbPath, 'select * from RevocationRequests where token_hash = ?', [expectedHash]);
        assert(usedRequest.status === 'used' && usedRequest.processed_at !== null, 'token marked used after confirmation');
        assert(!fs.readFileSync(workspace.dbPath).includes(Buffer.from(token, 'utf8')), 'plaintext token still absent after use');

        served = await fetchServedKey(base, 'example.com', victimHash);
        assert(served.bytes.length === 4096, 'email-revoked key still padded via WKD');
        assert(await served.key.isRevoked(), 'email-revoked WKD key carries revocation signature');
        r = await fetch(base + '/api/search?q=' + encodeURIComponent(victimEmail));
        assert((await r.json()).length === 0, 'email-revoked key excluded from search');
        r = await fetch(base + '/api/key/' + victimFp);
        const revokedDetail = await r.json();
        assert(revokedDetail.status === 'revoked' && revokedDetail.revoked === true, 'details report revoked status');
        const audit = await dbGet(workspace.dbPath, "select * from AuditEvents where action = 'key_revoked_email' and lower(fingerprint) = lower(?) order by id desc limit 1", [victimFp]);
        assert(audit && audit.email === victimEmail, 'email revocation writes audit event');

        // Replayed GET/POST do not change state.
        r = await getConfirm(token);
        assert(r.status === 200 && (await r.text()).includes('bereits verwendet'), 'reused GET token shows already-used page');
        r = await getConfirm(token, 'POST');
        assert(r.status === 200 && (await r.text()).includes('bereits verwendet'), 'reused POST token does not revoke again');

        // Request for already-revoked address stays neutral and sends no email.
        const mailsBeforeRevokedRequest = mailCountNow();
        r = await requestRevocation(victimEmail);
        assert(r.status === 202 && (await r.text()) === neutralBody, 'revoked address gets neutral response');
        await sleep(120);
        assert(mailCountNow() === mailsBeforeRevokedRequest, 'revoked address sends no revocation mail');

        // --- Second key: superseded token and TTL expiry ---
        const expEmail = 'expiring@example.com';
        const expPass = 'expiring-passphrase';
        const expUser = await generateUser(expEmail, expPass, 'Expiring User');
        const expPub = await openpgp.readKey({ armoredKey: expUser.publicKey });
        const expFp = expPub.getFingerprint().toUpperCase();
        const expHash = wkdHashFor(expEmail);
        await publishUser(expUser, expEmail, expPass);

        r = await requestRevocation(expEmail);
        assert(r.status === 202, 'first revocation request accepted');
        const token1 = await revocationTokenFromMail(await nextMail(), infoBase);
        const token1Hash = crypto.createHash('sha256').update(token1, 'utf8').digest('hex');

        r = await requestRevocation(expEmail);
        assert(r.status === 202, 'second revocation request accepted');
        const token2 = await revocationTokenFromMail(await nextMail(), infoBase);
        assert(token1 !== token2, 'new request issues a new token');
        const secondRow = await dbGet(workspace.dbPath, 'select * from RevocationRequests order by id desc limit 1');
        const token2Hash = crypto.createHash('sha256').update(token2, 'utf8').digest('hex');
        const oldRowAfterNewRequest = await dbGet(workspace.dbPath, 'select * from RevocationRequests where token_hash = ?', [token1Hash]);
        assert(oldRowAfterNewRequest.status === 'expired' && oldRowAfterNewRequest.processed_at !== null, 'new request invalidates previous pending token');
        assert(secondRow.status === 'pending' && secondRow.token_hash === token2Hash, 'newest request remains pending');

        r = await getConfirm(token1);
        assert(r.status === 410 && (await r.text()).includes('abgelaufen'), 'superseded token GET returns expired page');
        r = await getConfirm(token1, 'POST');
        assert(r.status === 410, 'superseded token POST is rejected');
        keyRow = await dbGet(workspace.dbPath, 'select status from Keys where lower(fingerprint) = lower(?)', [expFp]);
        assert(keyRow.status === 'published', 'superseded token does not revoke key');

        // Force the newest request to expire without waiting 24 hours.
        await dbRun(
            workspace.dbPath,
            'update RevocationRequests set expires_at = ? where token_hash = ?',
            [new Date(Date.now() - 1000).toISOString().replace('Z', '+00:00'), token2Hash]
        );
        r = await getConfirm(token2);
        const expGetBody = await r.text();
        assert(r.status === 410 && expGetBody.includes('abgelaufen'), `expired token GET returns 410 (got ${r.status}: ${expGetBody.slice(0, 300)})`);
        const expiredRow = await dbGet(workspace.dbPath, 'select * from RevocationRequests where token_hash = ?', [token2Hash]);
        assert(expiredRow.status === 'expired' && expiredRow.processed_at !== null, 'expired token marked expired on use');
        r = await getConfirm(token2, 'POST');
        assert(r.status === 410, 'expired token POST is rejected');
        keyRow = await dbGet(workspace.dbPath, 'select status from Keys where lower(fingerprint) = lower(?)', [expFp]);
        assert(keyRow.status === 'published', 'expired token does not revoke key');
        served = await fetchServedKey(base, 'example.com', expHash);
        assert(!(await served.key.isRevoked()), 'key remains unrevoked after token expiry');

        // A published key without escrowed certificate never gets a revocation mail.
        await dbRun(
            workspace.dbPath,
            'update Keys set encrypted_revocation_certificate = null where lower(fingerprint) = lower(?)',
            [expFp]
        );
        const mailsBeforeLegacy = mailCountNow();
        r = await requestRevocation(expEmail);
        assert(r.status === 202 && (await r.text()) === neutralBody, 'key without escrow certificate gets neutral response');
        await sleep(120);
        assert(mailCountNow() === mailsBeforeLegacy, 'key without escrow certificate sends no email');

        console.log('EMAIL REVOCATION TESTS PASSED');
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
