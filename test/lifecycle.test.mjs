import {
    assert,
    cleanupWorkspace,
    createProof,
    createWorkspace,
    dbGet,
    dbRun,
    encryptToServer,
    fetchServedKey,
    generateUser,
    getFreePort,
    openpgp,
    reformatTestKey,
    sleep,
    spawnServer,
    submitPayload,
    tokenFromMail,
    waitForMail,
    wkdHashFor
} from './helpers.mjs';

const DAY_MS = 24 * 60 * 60 * 1000;
const DAY_SECONDS = 24 * 60 * 60;

async function main() {
    const workspace = await createWorkspace({
        domains: [{ name: 'example.com', info_url: 'https://info.example.com' }],
        public_url: undefined
    });
    const port = await getFreePort();
    const server = spawnServer(workspace, port);

    try {
        const base = server.base;
        const config = await server.waitForReady();
        const infoBase = 'https://info.example.com';

        let mailCount = 0;
        async function nextActivationToken() {
            mailCount += 1;
            const mail = await waitForMail(workspace.mailLog, mailCount);
            return tokenFromMail(mail, infoBase);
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
            assert(submit.status === 200, `submission for ${email} accepted (got ${submit.status}: ${await submit.text()})`);
            const token = await nextActivationToken();
            const activation = await fetch(base + '/api/' + token);
            assert(activation.status === 200, `activation for ${email} succeeds`);
        }

        function renewRequest({ email, fingerprint, publicKey, signature, challenge }) {
            return fetch(base + '/api/key/renew', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email, fingerprint, publicKey, signature, challenge })
            });
        }

        function selfRevokeRequest(payload) {
            return fetch(base + '/api/key/revoke', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
        }

        // --- New-submission validity policy ---
        const noExpiry = await generateUser('noexpiry@example.com', 'pass-word', 'No Expiry', { keyExpirationTime: 0 });
        let r = await submitPayload(base, {
            publicKey: noExpiry.publicKey,
            email: 'noexpiry@example.com',
            privateKey: noExpiry.privateKey,
            passphrase: 'pass-word',
            encryptedRevocationCertificate: await encryptToServer(noExpiry.revocationCertificate, config.server_public_key)
        });
        assert(r.status === 400 && (await r.text()).includes('expiration date'), 'key without expiration is rejected');

        const tooLong = await generateUser('toolong@example.com', 'pass-word', 'Too Long', { keyExpirationTime: 366 * DAY_SECONDS });
        r = await submitPayload(base, {
            publicKey: tooLong.publicKey,
            email: 'toolong@example.com',
            privateKey: tooLong.privateKey,
            passphrase: 'pass-word',
            encryptedRevocationCertificate: await encryptToServer(tooLong.revocationCertificate, config.server_public_key)
        });
        assert(r.status === 400 && (await r.text()).includes('must not exceed 365 days'), 'key with >365 day expiration is rejected');

        const expired = await generateUser('expired@example.com', 'pass-word', 'Expired User', {
            date: new Date(Date.now() - 20 * DAY_MS),
            keyExpirationTime: 10 * DAY_SECONDS
        });
        r = await submitPayload(base, {
            publicKey: expired.publicKey,
            email: 'expired@example.com',
            privateKey: expired.privateKey,
            passphrase: 'pass-word',
            encryptedRevocationCertificate: await encryptToServer(expired.revocationCertificate, config.server_public_key),
            signature: 'invalid-proof-not-reached',
            challenge: 'challenge'
        });
        assert(r.status === 400 && (await r.text()).includes('already expired'), 'already expired new submission is rejected');

        // --- Publish Alice (key created now, expires in 30 days) ---
        const aliceEmail = 'alice@example.com';
        const alicePass = 'alice-passphrase';
        const alice = await generateUser(aliceEmail, alicePass, 'Alice Lifecycle', { keyExpirationTime: 30 * DAY_SECONDS });
        const alicePub = await openpgp.readKey({ armoredKey: alice.publicKey });
        const aliceFp = alicePub.getFingerprint().toUpperCase();
        const aliceCreationMs = alicePub.getCreationTime().getTime();
        const aliceOldExpiryMs = (await alicePub.getExpirationTime()).getTime();
        await publishUser(alice, aliceEmail, alicePass);

        // Prepare a reformed Alice key with a chosen target expiration (from now).
        async function aliceRenewed(targetMs, passphrase = alicePass, privateKeyArmored = alice.privateKey) {
            const keyExpirationTime = Math.floor((targetMs - aliceCreationMs) / 1000);
            return reformatTestKey(privateKeyArmored, passphrase, { keyExpirationTime });
        }

        async function signedRenewPayload(renewed, overrides = {}) {
            const challenge = `renew-challenge-${Date.now()}-${Math.random()}`;
            return {
                email: aliceEmail,
                fingerprint: aliceFp,
                publicKey: renewed.publicKey,
                signature: await createProof(renewed.privateKey, alicePass, challenge),
                challenge,
                ...overrides
            };
        }

        // --- Renewal policy rejections ---
        let renewed = await aliceRenewed(Date.now() + 200 * DAY_MS);
        let payload = await signedRenewPayload(renewed, { signature: await createProof(tooLong.privateKey, 'pass-word', 'wrong-signer') });
        r = await renewRequest(payload);
        assert(r.status === 401, 'renewal with invalid ownership proof is rejected (401)');

        renewed = await aliceRenewed(Date.now() + 10 * DAY_MS);
        payload = await signedRenewPayload(renewed);
        r = await renewRequest(payload);
        assert(r.status === 400 && (await r.text()).includes('later than the current one'), 'renewal with earlier/equal expiration is rejected');

        renewed = await aliceRenewed(Date.now() + 366 * DAY_MS);
        payload = await signedRenewPayload(renewed);
        r = await renewRequest(payload);
        assert(r.status === 400 && (await r.text()).includes('must not exceed 365 days'), 'renewal beyond 365 days from now is rejected');

        const noExpiryRenew = await reformatTestKey(alice.privateKey, alicePass, { keyExpirationTime: 0 });
        payload = await signedRenewPayload(noExpiryRenew);
        r = await renewRequest(payload);
        assert(r.status === 400 && (await r.text()).includes('expiration date'), 'renewal without expiration date is rejected');

        renewed = await aliceRenewed(Date.now() + 200 * DAY_MS);
        payload = await signedRenewPayload(renewed, { fingerprint: tooLong.publicKey ? (await openpgp.readKey({ armoredKey: tooLong.publicKey })).getFingerprint().toUpperCase() : '' });
        r = await renewRequest(payload);
        assert(r.status === 400 && (await r.text()).includes('Fingerprint does not match'), 'renewal fingerprint mismatch is rejected');

        // Simulate a stored key with a different creation time than the submitted key.
        const targetMs = Date.now() + 200 * DAY_MS;
        renewed = await aliceRenewed(targetMs);
        payload = await signedRenewPayload(renewed);
        const originalCreation = await dbGet(
            workspace.dbPath,
            'select keycreationtime from Keys where lower(fingerprint) = lower(?)',
            [aliceFp]
        );
        await dbRun(
            workspace.dbPath,
            'update Keys set keycreationtime = ? where lower(fingerprint) = lower(?)',
            [new Date(aliceCreationMs + 60 * 1000).toISOString().replace('Z', '+00:00'), aliceFp]
        );
        r = await renewRequest(payload);
        const changedCreationBody = await r.text();
        await dbRun(
            workspace.dbPath,
            'update Keys set keycreationtime = ? where lower(fingerprint) = lower(?)',
            [originalCreation.keycreationtime, aliceFp]
        );
        assert(r.status === 400 && changedCreationBody.includes('creation time'), `renewal with changed creation time is rejected (got ${r.status}: ${changedCreationBody})`);

        // Same primary key, but the submitted key no longer contains Alice's UID.
        const alicePriv = await openpgp.decryptKey({
            privateKey: await openpgp.readPrivateKey({ armoredKey: alice.privateKey }),
            passphrase: alicePass
        });
        const changedUid = await openpgp.reformatKey({
            privateKey: alicePriv,
            userIDs: [{ name: 'Someone Else', email: 'someone@example.com' }],
            passphrase: alicePass,
            keyExpirationTime: Math.floor((targetMs - aliceCreationMs) / 1000),
            date: new Date(aliceCreationMs),
            format: 'armored'
        });
        payload = await signedRenewPayload(changedUid, {
            publicKey: changedUid.publicKey,
            signature: await createProof(changedUid.privateKey, alicePass, 'changed-uid-challenge'),
            challenge: 'changed-uid-challenge'
        });
        r = await renewRequest(payload);
        assert(r.status === 400 && (await r.text()).includes('Email does not match'), 'renewal requires the email in a submitted UserID');

        payload = await signedRenewPayload(renewed, { email: 'other@example.com' });
        r = await renewRequest(payload);
        assert(r.status === 404, 'renewal for a different address than the published key is rejected');

        // --- Successful renewal ---
        // (renewed/publicKey from the creation-time rejection above is reused)
        const renewedPub = await openpgp.readKey({ armoredKey: renewed.publicKey });
        assert(renewedPub.getFingerprint().toUpperCase() === aliceFp, 'renewed key keeps fingerprint');
        assert(renewedPub.getCreationTime().getTime() === aliceCreationMs, 'renewed key keeps creation time');
        const expectedExpiry = (await renewedPub.getExpirationTime()).getTime();
        assert(expectedExpiry > aliceOldExpiryMs, 'renewed key expiration is later than before');

        payload = await signedRenewPayload(renewed);
        r = await renewRequest(payload);
        assert(r.status === 200, `valid renewal succeeds (got ${r.status}: ${await r.clone().text()})`);
        const renewBody = await r.json();
        assert(renewBody.email === aliceEmail && renewBody.fingerprint === aliceFp, 'renewal response identifies key');
        assert(new Date(renewBody.expiresAt).getTime() === expectedExpiry, 'renewal response returns new expiration');
        assert(Array.isArray(renewBody.userIds) && renewBody.userIds.some(id => id.includes(aliceEmail)), 'renewal response returns UserIDs');

        const aliceRow = await dbGet(workspace.dbPath, 'select * from Keys where lower(fingerprint) = lower(?)', [aliceFp]);
        assert(aliceRow.status === 'published' && aliceRow.fingerprint.toLowerCase() === aliceFp.toLowerCase(), 'renewed key stays published with same fingerprint');
        assert(new Date(aliceRow.key_expires_at).getTime() === expectedExpiry, 'renewal updates stored expiration');
        assert(new Date(aliceRow.keycreationtime).getTime() === aliceCreationMs, 'renewal keeps stored creation time');
        assert(aliceRow.publickey.includes(renewed.publicKey.trim().split('\n')[0]), 'renewal replaces stored public key with new self-signature');
        assert(aliceRow.user_ids.includes(aliceEmail), 'renewal updates stored UserIDs');

        const hash = wkdHashFor(aliceEmail);
        const served = await fetchServedKey(base, 'example.com', hash);
        assert(served.bytes.length === 4096, 'WKD padding preserved after renewal');
        assert(served.key.getFingerprint().toUpperCase() === aliceFp, 'WKD serves renewed key with same fingerprint');
        assert((await served.key.getExpirationTime()).getTime() === expectedExpiry, 'WKD key exposes renewed expiration');
        assert(!(await served.key.isRevoked()), 'renewed key is not revoked');

        r = await fetch(base + '/api/search?q=alice@example.com');
        const searchRows = await r.json();
        assert(searchRows.length === 1 && new Date(searchRows[0].expiresAt).getTime() === expectedExpiry && searchRows[0].expired === false, 'search reflects renewed expiration');

        r = await fetch(base + '/api/key/' + aliceFp);
        const detail = await r.json();
        assert(new Date(detail.expiresAt).getTime() === expectedExpiry && detail.revoked === false, 'details reflect renewed expiration');

        const renewAudit = await dbGet(workspace.dbPath, "select * from AuditEvents where action = 'key_renewed' and lower(fingerprint) = lower(?) order by id desc limit 1", [aliceFp]);
        assert(renewAudit && renewAudit.email === aliceEmail, 'renewal writes audit event');

        // --- Expired but non-revoked keys may be renewed ---
        const shortEmail = 'short@example.com';
        const shortPass = 'short-passphrase';
        const shortKey = await generateUser(shortEmail, shortPass, 'Short Lived', { keyExpirationTime: 2 });
        const shortPub = await openpgp.readKey({ armoredKey: shortKey.publicKey });
        const shortFp = shortPub.getFingerprint().toUpperCase();
        const shortCreationMs = shortPub.getCreationTime().getTime();
        const shortExpiryMs = (await shortPub.getExpirationTime()).getTime();
        await publishUser(shortKey, shortEmail, shortPass);

        const waitMs = shortExpiryMs - Date.now() + 150;
        if (waitMs > 0) await sleep(waitMs);

        r = await fetch(base + '/api/search?q=' + encodeURIComponent(shortEmail));
        let shortSearch = await r.json();
        assert(shortSearch.length === 1 && shortSearch[0].expired === true, 'expired key remains searchable and marked expired');
        r = await fetch(base + '/api/key/' + shortFp);
        const shortDetail = await r.json();
        assert(shortDetail.expired === true && shortDetail.revoked === false, 'expired key details show expired but not revoked');

        // A renewal target still in the past is rejected.
        const pastTargetMs = Date.now() - 500;
        const pastRenew = await reformatTestKey(shortKey.privateKey, shortPass, {
            keyExpirationTime: Math.floor((pastTargetMs - shortCreationMs) / 1000)
        });
        const pastChallenge = 'past-renew-challenge';
        r = await renewRequest({
            email: shortEmail,
            fingerprint: shortFp,
            publicKey: pastRenew.publicKey,
            signature: 'policy-rejection-happens-before-proof',
            challenge: pastChallenge
        });
        assert(r.status === 400, 'renewal target in the past is rejected (got status ' + r.status + ')');

        const futureTargetMs = Date.now() + 10 * DAY_MS;
        const futureRenew = await reformatTestKey(shortKey.privateKey, shortPass, {
            keyExpirationTime: Math.floor((futureTargetMs - shortCreationMs) / 1000)
        });
        const futureChallenge = 'future-renew-challenge';
        r = await renewRequest({
            email: shortEmail,
            fingerprint: shortFp,
            publicKey: futureRenew.publicKey,
            signature: await createProof(futureRenew.privateKey, shortPass, futureChallenge),
            challenge: futureChallenge
        });
        assert(r.status === 200, `expired but non-revoked key can be renewed (got ${r.status}: ${await r.clone().text()})`);
        const futureExpiry = await (await openpgp.readKey({ armoredKey: futureRenew.publicKey })).getExpirationTime();
        r = await fetch(base + '/api/key/' + shortFp);
        const renewedShortDetail = await r.json();
        assert(renewedShortDetail.expired === false && new Date(renewedShortDetail.expiresAt).getTime() === futureExpiry.getTime(), 'renewed formerly expired key is active again');

        // --- Self-revocation with local certificate ---
        r = await selfRevokeRequest({ email: aliceEmail, fingerprint: aliceFp });
        assert(r.status === 400, 'self-revocation requires a revocation certificate');

        r = await selfRevokeRequest({
            email: aliceEmail,
            fingerprint: aliceFp,
            revocationCertificate: tooLong.revocationCertificate
        });
        assert(r.status === 400, 'revocation certificate for another key is rejected');

        r = await selfRevokeRequest({
            email: 'nobody@example.com',
            fingerprint: aliceFp,
            revocationCertificate: alice.revocationCertificate
        });
        assert(r.status === 404, 'self-revocation for unknown key is rejected');

        // The original certificate remains valid after the expiration was renewed.
        const beforeRevokeRow = await dbGet(workspace.dbPath, 'select status from Keys where lower(fingerprint) = lower(?)', [aliceFp]);
        assert(beforeRevokeRow.status === 'published', 'Alice key still published before self-revocation');
        r = await selfRevokeRequest({
            email: aliceEmail,
            fingerprint: aliceFp,
            revocationCertificate: alice.revocationCertificate
        });
        assert(r.status === 200, `self-revocation with local certificate succeeds (got ${r.status}: ${await r.clone().text()})`);
        const selfRevokeBody = await r.json();
        assert(selfRevokeBody.fingerprint === aliceFp && selfRevokeBody.email === aliceEmail && typeof selfRevokeBody.revokedAt === 'string', 'self-revocation response identifies revoked key');

        const revokedRow = await dbGet(workspace.dbPath, 'select * from Keys where lower(fingerprint) = lower(?)', [aliceFp]);
        assert(revokedRow.status === 'revoked' && revokedRow.revoked_at !== null, 'self-revocation marks key revoked');
        const tombstone = await dbGet(workspace.dbPath, 'select * from RevokedKeys where fingerprint = ?', [aliceFp.toLowerCase()]);
        assert(tombstone && tombstone.email === aliceEmail, 'self-revocation creates permanent tombstone');

        const servedRevoked = await fetchServedKey(base, 'example.com', hash);
        assert(servedRevoked.bytes.length === 4096, 'revoked key remains padded in WKD');
        assert(servedRevoked.key.getFingerprint().toUpperCase() === aliceFp, 'revoked key still served by WKD');
        assert(await servedRevoked.key.isRevoked(), 'self-revoked WKD key carries revocation signature');

        r = await fetch(base + '/api/search?q=' + encodeURIComponent('alice@example.com'));
        assert((await r.json()).length === 0, 'search excludes self-revoked key');

        r = await fetch(base + '/api/key/' + aliceFp);
        const revokedDetail = await r.json();
        assert(r.status === 200 && revokedDetail.status === 'revoked' && revokedDetail.revoked === true && revokedDetail.revokedAt, 'details expose revoked status and timestamp');
        const parsedRevokedDetail = await openpgp.readKey({ armoredKey: revokedDetail.publicKey });
        assert(await parsedRevokedDetail.isRevoked(), 'details public key carries revocation signature');

        r = await selfRevokeRequest({
            email: aliceEmail,
            fingerprint: aliceFp,
            revocationCertificate: alice.revocationCertificate
        });
        assert(r.status === 409, 'repeated self-revocation returns conflict');

        renewed = await aliceRenewed(Date.now() + 250 * DAY_MS);
        payload = await signedRenewPayload(renewed);
        r = await renewRequest(payload);
        assert(r.status === 409 && (await r.text()).toLowerCase().includes('revoked'), 'revoked key cannot be renewed');

        const selfAudit = await dbGet(workspace.dbPath, "select * from AuditEvents where action = 'key_revoked_self' and lower(fingerprint) = lower(?) order by id desc limit 1", [aliceFp]);
        assert(selfAudit && selfAudit.email === aliceEmail, 'self-revocation writes audit event');

        console.log('KEY LIFECYCLE TESTS PASSED');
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
