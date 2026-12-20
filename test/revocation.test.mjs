import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
    assert,
    cleanupWorkspace,
    createProof,
    createWorkspace,
    dbAll,
    dbGet,
    dbRun,
    encryptToServer,
    fetchServedKey,
    generateUser,
    getFreePort,
    getWkd,
    hasGpg,
    openpgp,
    revokeAt,
    spawnServer,
    submitPayload,
    TEST_ADMIN_KEY,
    tokenFromMail,
    waitForMail,
    wkdHashFor
} from './helpers.mjs';

let workspace;
let server;

try {
    workspace = await createWorkspace();
    const port = await getFreePort();
    server = spawnServer(workspace, port);
    const base = server.base;
    const config = await server.waitForReady();

    let mailCount = 0;
    async function nextToken() {
        mailCount += 1;
        const mail = await waitForMail(workspace.mailLog, mailCount);
        return tokenFromMail(mail);
    }

    // --- A. Startup / config ---
    assert(fs.existsSync(path.join(workspace.root, 'submission.key')), 'missing server key auto-generated');
    assert(fs.existsSync(path.join(workspace.root, 'submission.key.pub')), 'server public key file created');
    assert(fs.readFileSync(path.join(workspace.root, 'submission.key'), 'utf8').includes('BEGIN PGP PRIVATE KEY BLOCK'), 'server key file is a private key');
    assert(Array.isArray(config.domains) && config.domains[0] === 'example.com', 'config info returns domains');
    assert(typeof config.server_public_key === 'string' && config.server_public_key.includes('BEGIN PGP PUBLIC KEY BLOCK'), 'config info returns armored server public key');
    assert(!JSON.stringify(config).includes('PRIVATE KEY'), 'config info never exposes private key');
    assert(!('corporate_revocation_fingerprint' in config) && !('enforce_revoker' in config), 'legacy revoker config fields removed');

    const serverPub = await openpgp.readKey({ armoredKey: config.server_public_key });
    assert(serverPub.getFingerprint().toUpperCase() === config.server_fingerprint, 'server fingerprint matches server public key');
    assert(serverPub.isPrivate() === false, 'server_public_key is public only');

    const keyColumns = (await dbAll(workspace.dbPath, "select name from pragma_table_info('Keys')")).map(row => row.name);
    assert(keyColumns.includes('encrypted_revocation_certificate') && keyColumns.includes('revoked_at'), 'Keys table has revocation columns');
    assert(keyColumns.includes('submission_key_fingerprint'), 'Keys table records revocation escrow server key');
    const requestColumns = (await dbAll(workspace.dbPath, "select name from pragma_table_info('Requests')")).map(row => row.name);
    assert(requestColumns.includes('encrypted_revocation_certificate') && requestColumns.includes('submission_key_fingerprint'), 'Requests table has revocation and server key columns');
    const revokedTable = await dbGet(workspace.dbPath, "select name from sqlite_master where type='table' and name='RevokedKeys'");
    assert(revokedTable?.name === 'RevokedKeys', 'RevokedKeys tombstone table exists');

    // --- B. Generate test keys ---
    const user1 = await generateUser('tester@example.com', 'secret-pass');
    const cert1 = await encryptToServer(user1.revocationCertificate, config.server_public_key);
    const hash1 = wkdHashFor('tester@example.com');
    const user1Fp = (await openpgp.readKey({ armoredKey: user1.publicKey })).getFingerprint();
    const user1FpLower = user1Fp.toLowerCase();

    // --- C. Reject invalid submissions ---
    let r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        includeCert: false
    });
    assert(r.status === 400 && (await r.text()).includes('revocation certificate'), 'submission without encrypted revocation certificate rejected');

    r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: 'not-a-pgp-message'
    });
    assert(r.status === 400, 'garbage encrypted revocation certificate rejected');

    const other = await generateUser('other@example.com');
    const otherCert = await encryptToServer(other.revocationCertificate, config.server_public_key);
    r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: otherCert
    });
    assert(r.status === 400 && (await r.text()).includes('does not match'), 'revocation certificate for a different key rejected');

    const encryptedForWrongKey = await openpgp.encrypt({
        message: await openpgp.createMessage({ text: user1.revocationCertificate }),
        encryptionKeys: await openpgp.readKey({ armoredKey: other.publicKey })
    });
    r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: encryptedForWrongKey
    });
    assert(r.status === 400, 'certificate encrypted to wrong recipient key rejected');

    const plainCertEncrypted = await openpgp.encrypt({
        message: await openpgp.createMessage({ text: 'just some text, not a certificate' }),
        encryptionKeys: serverPub
    });
    r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: plainCertEncrypted
    });
    assert(r.status === 400, 'encrypted non-certificate text rejected');

    r = await submitPayload(base, {
        publicKey: user1.privateKey,
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: cert1
    });
    assert(r.status === 400, 'private key as publicKey rejected');

    r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: cert1,
        signature: await createProof(user1.privateKey, 'secret-pass', 'different')
    });
    assert(r.status === 401, 'invalid ownership proof rejected');

    r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'tester@otherdomain.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: cert1
    });
    assert(r.status === 403, 'unauthorized domain rejected');

    r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'other@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: cert1
    });
    assert(r.status === 400, 'email not present in UID rejected');

    // --- D. Valid submission ---
    r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: cert1
    });
    assert(r.status === 200, 'valid submission accepted');
    const token1 = await nextToken();

    let requestRow = await dbGet(workspace.dbPath, 'select * from Requests order by id desc limit 1');
    assert(requestRow.status === 'pending', 'request stored as pending');
    assert(requestRow.encrypted_revocation_certificate.length > 100, 'encrypted revocation certificate stored in Request');
    assert(requestRow.encrypted_revocation_certificate.startsWith('-----BEGIN PGP MESSAGE-----'), 'Request stores encrypted revocation certificate');
    assert(requestRow.submission_key_fingerprint === config.server_fingerprint, 'Request records escrow server key fingerprint');
    assert((await dbGet(workspace.dbPath, "select count(*) as count from Requests where encrypted_revocation_certificate like '%This is a revocation certificate%'")).count === 0, 'plaintext revocation certificate not stored in Request');
    assert((await dbGet(workspace.dbPath, "select count(*) as count from Requests where encrypted_revocation_certificate like '%BEGIN PGP PUBLIC KEY BLOCK%'")).count === 0, 'revocation certificate plaintext armor not stored');

    r = await getWkd(base, 'example.com', hash1);
    assert(r.status === 404, 'pending key not served by WKD');
    r = await fetch(base + '/api/search?q=tester');
    assert((await r.json()).length === 0, 'pending key not in search');

    // --- E. Activation and usability before revocation ---
    r = await fetch(base + '/api/' + token1);
    assert(r.status === 200, 'activation works');
    let keyRow = await dbGet(workspace.dbPath, 'select * from Keys where wkdHash = ?', [hash1]);
    assert(keyRow.status === 'published', 'key published');
    assert(keyRow.encrypted_revocation_certificate && keyRow.encrypted_revocation_certificate.startsWith('-----BEGIN PGP MESSAGE-----'), 'encrypted certificate carried over to published key');
    assert(keyRow.submission_key_fingerprint === config.server_fingerprint, 'published key records escrow server key fingerprint');
    assert(keyRow.revoked_at === null, 'revoked_at initially null');
    assert((await dbGet(workspace.dbPath, "select count(*) as count from Keys where encrypted_revocation_certificate like '%This is a revocation certificate%'")).count === 0, 'plaintext certificate not stored in Keys');

    let served = await fetchServedKey(base, 'example.com', hash1);
    assert(served.bytes.length === 4096, 'WKD response padded to 4096 bytes');
    assert(served.key.getFingerprint().toLowerCase() === user1FpLower, 'served key matches submitted key');
    assert(served.key.directSignatures.every(sig => !sig.revocationKeyClass), 'user key has no designated revoker');
    assert(!(await served.key.isRevoked()), 'published key is not revoked');

    r = await fetch(base + '/api/search?q=tester');
    const searchRows = await r.json();
    assert(searchRows.length === 1 && searchRows[0].wkdHash === hash1, 'published key is searchable');

    r = await fetch(base + '/api/' + token1);
    assert(r.status === 400, 'activation token cannot be reused');

    let user1Priv = await openpgp.readPrivateKey({ armoredKey: user1.privateKey });
    user1Priv = await openpgp.decryptKey({ privateKey: user1Priv, passphrase: 'secret-pass' });
    const encryptedMessage = await openpgp.encrypt({
        message: await openpgp.createMessage({ text: 'hello revoked world' }),
        encryptionKeys: served.key,
        signingKeys: user1Priv
    });
    const decrypted = await openpgp.decrypt({
        message: await openpgp.readMessage({ armoredMessage: encryptedMessage }),
        decryptionKeys: user1Priv,
        verificationKeys: served.key
    });
    assert(decrypted.data === 'hello revoked world' && await decrypted.signatures[0].verified === true, 'served key works for encryption/signing/verification via OpenPGP.js');

    // --- F. Admin revocation auth and errors ---
    r = await revokeAt(base, 'tester@example.com', null);
    assert(r.status === 401, 'revocation without admin key rejected with 401');
    r = await revokeAt(base, 'tester@example.com', 'wrong-key');
    assert(r.status === 401, 'revocation with wrong admin key rejected with 401');
    r = await fetch(base + '/api/admin/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-admin-key': TEST_ADMIN_KEY },
        body: JSON.stringify({})
    });
    assert(r.status === 400, 'revocation without email rejected with 400');
    r = await revokeAt(base, 'nobody@example.com');
    assert(r.status === 404, 'revocation of unknown email returns 404');

    // --- G. Successful revocation ---
    r = await revokeAt(base, 'tester@example.com');
    assert(r.status === 200, 'admin revocation succeeds');
    const revokeBody = await r.json();
    assert(revokeBody.fingerprint === user1Fp, 'revocation response includes fingerprint');

    keyRow = await dbGet(workspace.dbPath, 'select * from Keys where wkdHash = ?', [hash1]);
    assert(keyRow.status === 'revoked', 'key status set to revoked');
    assert(keyRow.revoked_at !== null, 'revoked_at set');
    assert(keyRow.publickey.includes('BEGIN PGP PUBLIC KEY BLOCK'), 'revoked public key stored');
    assert((await dbGet(workspace.dbPath, "select count(*) as count from Keys where encrypted_revocation_certificate like '%This is a revocation certificate%'")).count === 0, 'plaintext certificate still not stored after revocation');

    const tombstone1 = await dbGet(workspace.dbPath, 'select * from RevokedKeys where fingerprint = ?', [user1FpLower]);
    assert(tombstone1 && tombstone1.email === 'tester@example.com', 'revocation creates permanent fingerprint tombstone');

    r = await getWkd(base, 'example.com', hash1);
    assert(r.status === 200, 'revoked key still served by WKD');
    const revokedBytes = Buffer.from(await r.arrayBuffer());
    assert(revokedBytes.length === 4096, 'revoked WKD response still padded');
    const servedRevoked = await openpgp.readKey({ binaryKey: revokedBytes });
    assert(await servedRevoked.isRevoked() === true, 'served revoked key recognized as revoked by OpenPGP.js');

    r = await fetch(base + '/api/search?q=tester');
    const searchAfterRevoke = await r.json();
    assert(Array.isArray(searchAfterRevoke) && searchAfterRevoke.length === 0, 'revoked key excluded from search');

    if (hasGpg()) {
        const gpgHome = path.join(workspace.root, 'gnupg-revoked');
        fs.mkdirSync(gpgHome, { mode: 0o700 });
        const gpgFile = path.join(workspace.root, 'wkd-revoked.gpg');
        fs.writeFileSync(gpgFile, revokedBytes);
        const gpgEnv = { ...process.env, GNUPGHOME: gpgHome };
        execFileSync('gpg', ['--batch', '--import', gpgFile], { env: gpgEnv, stdio: 'pipe' });
        const gpgColons = execFileSync('gpg', ['--with-colons', '--list-keys', 'tester@example.com'], { env: gpgEnv, encoding: 'utf8' });
        const pubLine = gpgColons.split('\n').find(line => line.startsWith('pub:'));
        assert(pubLine && pubLine.split(':')[1] === 'r', 'GnuPG lists WKD-served key as revoked');
    } else {
        console.log('skip - gpg not installed; OpenPGP.js revocation check already passed');
    }

    // --- H. Idempotency ---
    r = await revokeAt(base, 'tester@example.com');
    assert(r.status === 409, 'double revocation returns 409');

    // --- I. Permanent tombstone blocks original unrevoked key even after replacement ---
    const requestCountBefore = (await dbGet(workspace.dbPath, 'select count(*) as count from Requests')).count;
    r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: cert1
    });
    assert(r.status === 400 && (await r.text()).includes('Revoked keys'), 'original unrevoked public key rejected immediately after revocation');
    assert((await dbGet(workspace.dbPath, 'select count(*) as count from Requests')).count === requestCountBefore, 'rejected revoked resubmission creates no pending request');

    r = await submitPayload(base, {
        publicKey: servedRevoked.armor(),
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: cert1
    });
    assert(r.status === 400 && (await r.text()).includes('Revoked keys'), 'already-revoked public key rejected at submission');

    // Activation-time tombstone defense for a request created before the tombstone existed
    const pendingUser = await generateUser('pending@example.com');
    const pendingCert = await encryptToServer(pendingUser.revocationCertificate, config.server_public_key);
    r = await submitPayload(base, {
        publicKey: pendingUser.publicKey,
        email: 'pending@example.com',
        privateKey: pendingUser.privateKey,
        encryptedRevocationCertificate: pendingCert
    });
    assert(r.status === 200, 'pending race simulation submission accepted');
    const tokenPending = await nextToken();
    const pendingFp = (await openpgp.readKey({ armoredKey: pendingUser.publicKey })).getFingerprint().toLowerCase();
    const now = new Date().toISOString();
    await dbRun(workspace.dbPath, 'insert into RevokedKeys (fingerprint, email, domain, revoked_at, createdAt, updatedAt) values (?, ?, ?, ?, ?, ?)', [
        pendingFp, 'pending@example.com', 'example.com', now, now, now
    ]);
    r = await fetch(base + '/api/' + tokenPending);
    assert(r.status === 409 && (await r.text()).includes('revoked'), 'activation re-checks tombstone and rejects revoked fingerprint with 409');
    assert((await dbGet(workspace.dbPath, 'select count(*) as count from Keys where email = ?', ['pending@example.com'])).count === 0, 'blocked pending key not published');

    // --- J. Replacement key for same address ---
    const user2 = await generateUser('tester@example.com', 'new-pass');
    const cert2 = await encryptToServer(user2.revocationCertificate, config.server_public_key);
    r = await submitPayload(base, {
        publicKey: user2.publicKey,
        email: 'tester@example.com',
        privateKey: user2.privateKey,
        passphrase: 'new-pass',
        encryptedRevocationCertificate: cert2
    });
    assert(r.status === 200, 'replacement submission accepted');
    const token2 = await nextToken();
    r = await fetch(base + '/api/' + token2);
    assert(r.status === 200, 'replacement activation succeeds');

    const user2Fp = (await openpgp.readKey({ armoredKey: user2.publicKey })).getFingerprint();
    const user2FpLower = user2Fp.toLowerCase();
    keyRow = await dbGet(workspace.dbPath, 'select * from Keys where wkdHash = ?', [hash1]);
    assert(keyRow.fingerprint === user2Fp, 'replacement key stored');
    assert(keyRow.status === 'published', 'replacement key published');
    assert(keyRow.revoked_at === null, 'revoked_at reset for replacement key');
    assert(keyRow.submission_key_fingerprint === config.server_fingerprint, 'replacement key records escrow server key fingerprint');
    served = await fetchServedKey(base, 'example.com', hash1);
    assert(served.key.getFingerprint() === user2Fp && !(await served.key.isRevoked()), 'WKD serves unrevoked replacement key');
    r = await fetch(base + '/api/search?q=tester');
    assert((await r.json()).length === 1, 'replacement key searchable');

    // The original revoked fingerprint must stay blocked after its row was overwritten
    const requestCountAfterReplace = (await dbGet(workspace.dbPath, 'select count(*) as count from Requests')).count;
    r = await submitPayload(base, {
        publicKey: user1.publicKey,
        email: 'tester@example.com',
        privateKey: user1.privateKey,
        passphrase: 'secret-pass',
        encryptedRevocationCertificate: cert1
    });
    assert(r.status === 400 && (await r.text()).includes('Revoked keys'), 'previously revoked fingerprint remains blocked after replacement');
    assert((await dbGet(workspace.dbPath, 'select count(*) as count from Requests')).count === requestCountAfterReplace, 'blocked old fingerprint creates no pending request');

    r = await revokeAt(base, 'tester@example.com');
    assert(r.status === 200, 'replacement key can also be revoked');
    served = await fetchServedKey(base, 'example.com', hash1);
    assert(await served.key.isRevoked(), 'replacement revoked key recognized by OpenPGP.js');
    const tombstones = await dbAll(workspace.dbPath, 'select fingerprint from RevokedKeys where fingerprint in (?, ?) order by fingerprint', [user1FpLower, user2FpLower]);
    assert(tombstones.length === 2, 'both revoked fingerprints retained in tombstone table');

    // --- K. Legacy key without stored certificate ---
    const legacy = await generateUser('legacy@example.com');
    const legacyCert = await encryptToServer(legacy.revocationCertificate, config.server_public_key);
    r = await submitPayload(base, {
        publicKey: legacy.publicKey,
        email: 'legacy@example.com',
        privateKey: legacy.privateKey,
        encryptedRevocationCertificate: legacyCert
    });
    assert(r.status === 200, 'legacy simulation submission accepted');
    const tokenLegacy = await nextToken();
    r = await fetch(base + '/api/' + tokenLegacy);
    assert(r.status === 200, 'legacy simulation activated');
    await dbRun(workspace.dbPath, 'update Keys set encrypted_revocation_certificate = NULL where email = ?', ['legacy@example.com']);
    r = await revokeAt(base, 'legacy@example.com');
    assert(r.status === 409 && (await r.text()).includes('No stored revocation certificate'), 'key without stored certificate returns 409');

    // --- L. Pending legacy request without certificate cannot be activated ---
    const legacy2 = await generateUser('legacy2@example.com');
    const legacy2Cert = await encryptToServer(legacy2.revocationCertificate, config.server_public_key);
    r = await submitPayload(base, {
        publicKey: legacy2.publicKey,
        email: 'legacy2@example.com',
        privateKey: legacy2.privateKey,
        encryptedRevocationCertificate: legacy2Cert
    });
    assert(r.status === 200, 'legacy2 submission accepted');
    const tokenLegacy2 = await nextToken();
    await dbRun(workspace.dbPath, 'update Requests set encrypted_revocation_certificate = NULL where token = ?', [tokenLegacy2]);
    r = await fetch(base + '/api/' + tokenLegacy2);
    assert(r.status === 409 && (await r.text()).includes('no revocation certificate'), 'pending request without certificate rejected on activation');
    assert((await dbGet(workspace.dbPath, 'select count(*) as count from Keys where email = ?', ['legacy2@example.com'])).count === 0, 'legacy2 key not published');

    console.log('ALL REVOCATION E2E TESTS PASSED');
} catch (err) {
    console.error('TEST FAILURE:', err.stack || err.message);
    if (server) console.error('--- server log ---\n' + server.getLog());
    process.exitCode = 1;
} finally {
    if (server) await server.stop();
    if (workspace) await cleanupWorkspace(workspace);
}
