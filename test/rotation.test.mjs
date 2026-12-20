import fs from 'node:fs';
import path from 'node:path';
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
    revokeAt,
    spawnServer,
    submitPayload,
    tokenFromMail,
    waitForMail,
    wkdHashFor
} from './helpers.mjs';

async function main() {
    const workspace = await createWorkspace();
    let server;
    let mailCount = 0;

    async function activateLastMail() {
        mailCount += 1;
        const mail = await waitForMail(workspace.mailLog, mailCount);
        const token = await tokenFromMail(mail);
        const r = await fetch(server.base + '/api/' + token);
        assert(r.status === 200, `activation for mail ${mailCount} succeeds`);
    }

    try {
        // --- Initial server key and key created before rotation ---
        let port = await getFreePort();
        server = spawnServer(workspace, port);
        const infoBefore = await server.waitForReady();
        const oldServerFingerprint = infoBefore.server_fingerprint;
        const oldServerPublicKey = infoBefore.server_public_key;

        const oldUser = await generateUser('old@example.com', 'old-pass');
        const oldCert = await encryptToServer(oldUser.revocationCertificate, oldServerPublicKey);
        let r = await submitPayload(server.base, {
            publicKey: oldUser.publicKey,
            email: 'old@example.com',
            privateKey: oldUser.privateKey,
            passphrase: 'old-pass',
            encryptedRevocationCertificate: oldCert
        });
        assert(r.status === 200, 'pre-rotation submission accepted');
        await activateLastMail();

        const oldHash = wkdHashFor('old@example.com');
        let row = await dbGet(workspace.dbPath, 'select * from Keys where wkdHash = ?', [oldHash]);
        assert(row.status === 'published', 'pre-rotation key published');
        assert(row.submission_key_fingerprint === oldServerFingerprint, 'pre-rotation key records old server key fingerprint');

        await server.stop();

        // --- Rotate submission key and keep the previous key configured ---
        const newServerKey = await openpgp.generateKey({
            type: 'ecc',
            curve: 'ed25519',
            userIDs: [{ name: 'YAWKS Submission Key', email: 'key-submission@example.com' }],
            passphrase: 'new-server-pass'
        });

        const submissionKeyPath = path.join(workspace.root, 'submission.key');
        const previousKeyPath = path.join(workspace.root, 'submission.key.previous');
        fs.renameSync(submissionKeyPath, previousKeyPath);
        fs.writeFileSync(submissionKeyPath, newServerKey.privateKey, { mode: 0o600 });
        fs.writeFileSync(submissionKeyPath + '.pub', newServerKey.publicKey, { mode: 0o644 });

        workspace.updateConfig({
            submission_key_passphrase: 'new-server-pass',
            submission_previous_keys: [{ path: './submission.key.previous', passphrase: '' }]
        });

        port = await getFreePort();
        server = spawnServer(workspace, port);
        const infoAfter = await server.waitForReady();

        assert(infoAfter.server_fingerprint !== oldServerFingerprint, 'public config reports new server key fingerprint after rotation');
        assert(infoAfter.server_public_key !== oldServerPublicKey, 'public config serves new server public key after rotation');
        const newServerFingerprint = (await openpgp.readKey({ armoredKey: newServerKey.publicKey })).getFingerprint().toUpperCase();
        assert(infoAfter.server_fingerprint === newServerFingerprint, 'new fingerprint matches new public key');

        // --- Old key can still be revoked using the previous server key ---
        r = await revokeAt(server.base, 'old@example.com');
        assert(r.status === 200, 'old key revoked after rotation using previous server key');
        const oldRevoked = await fetchServedKey(server.base, 'example.com', oldHash);
        assert(await oldRevoked.key.isRevoked(), 'old revoked key served revoked after rotation');
        const oldTombstone = await dbGet(workspace.dbPath, 'select * from RevokedKeys where fingerprint = ?', [
            (await openpgp.readKey({ armoredKey: oldUser.publicKey })).getFingerprint().toLowerCase()
        ]);
        assert(oldTombstone, 'old revoked key tombstone created after rotation');

        // --- New submissions use the current key and can be revoked ---
        const newUser = await generateUser('new@example.com', 'new-pass');
        const newCert = await encryptToServer(newUser.revocationCertificate, infoAfter.server_public_key);
        r = await submitPayload(server.base, {
            publicKey: newUser.publicKey,
            email: 'new@example.com',
            privateKey: newUser.privateKey,
            passphrase: 'new-pass',
            encryptedRevocationCertificate: newCert
        });
        assert(r.status === 200, 'post-rotation submission accepted with new server key');
        await activateLastMail();

        const newHash = wkdHashFor('new@example.com');
        row = await dbGet(workspace.dbPath, 'select * from Keys where wkdHash = ?', [newHash]);
        assert(row.status === 'published', 'post-rotation key published');
        assert(row.submission_key_fingerprint === infoAfter.server_fingerprint, 'post-rotation key records current server key fingerprint');

        r = await revokeAt(server.base, 'new@example.com');
        assert(r.status === 200, 'post-rotation key revoked using current server key');
        const newServed = await fetchServedKey(server.base, 'example.com', newHash);
        assert(await newServed.key.isRevoked(), 'post-rotation revoked key served revoked');

        // --- Certificate encrypted to a different server key than recorded is refused ---
        const tamperedUser = await generateUser('tampered@example.com');
        const tamperedCert = await encryptToServer(tamperedUser.revocationCertificate, infoAfter.server_public_key);
        r = await submitPayload(server.base, {
            publicKey: tamperedUser.publicKey,
            email: 'tampered@example.com',
            privateKey: tamperedUser.privateKey,
            encryptedRevocationCertificate: tamperedCert
        });
        assert(r.status === 200, 'tampered fixture submission accepted');
        await activateLastMail();
        await dbRun(workspace.dbPath, 'update Keys set submission_key_fingerprint = ? where email = ?', ['0'.repeat(40), 'tampered@example.com']);
        r = await revokeAt(server.base, 'tampered@example.com');
        assert(r.status === 500 && (await r.text()).includes('does not match its recorded server key'), 'revocation rejects mismatched recorded server key fingerprint');
        const tamperedRow = await dbGet(workspace.dbPath, 'select status from Keys where email = ?', ['tampered@example.com']);
        assert(tamperedRow.status === 'published', 'mismatched revocation leaves key untouched');

        console.log('KEY ROTATION TESTS PASSED');
    } finally {
        if (server) await server.stop();
        await cleanupWorkspace(workspace);
    }
}

try {
    await main();
} catch (err) {
    console.error('TEST FAILURE:', err.stack || err.message);
    process.exitCode = 1;
}
