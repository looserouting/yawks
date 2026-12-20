import { spawnSync } from 'node:child_process';
import { assert, cleanupWorkspace, createWorkspace, dbAll, dbGet, dbRun, encryptToServer, generateUser, getFreePort, openpgp, spawnServer, submitPayload, tokenFromMail, waitForMail, wkdHashFor } from './helpers.mjs';

async function columnNames(dbPath, table) {
    const rows = await dbAll(dbPath, `select name from pragma_table_info('${table}')`);
    return rows.map(row => row.name);
}

async function testBackfillAndAdditiveMigration() {
    const workspace = await createWorkspace();
    let server;
    try {
        let port = await getFreePort();
        server = spawnServer(workspace, port);
        const info = await server.waitForReady();

        const revokedUser = await generateUser('revoked@example.com');
        const revokedCert = await encryptToServer(revokedUser.revocationCertificate, info.server_public_key);
        let r = await submitPayload(server.base, {
            publicKey: revokedUser.publicKey,
            email: 'revoked@example.com',
            privateKey: revokedUser.privateKey,
            encryptedRevocationCertificate: revokedCert
        });
        assert(r.status === 200, 'pre-migration submission accepted');
        let token = await tokenFromMail(await waitForMail(workspace.mailLog, 1));
        r = await fetch(server.base + '/api/' + token);
        assert(r.status === 200, 'pre-migration key activated');

        const keepUser = await generateUser('keep@example.com');
        const keepCert = await encryptToServer(keepUser.revocationCertificate, info.server_public_key);
        r = await submitPayload(server.base, {
            publicKey: keepUser.publicKey,
            email: 'keep@example.com',
            privateKey: keepUser.privateKey,
            encryptedRevocationCertificate: keepCert
        });
        assert(r.status === 200, 'second pre-migration submission accepted');
        token = await tokenFromMail(await waitForMail(workspace.mailLog, 2));
        r = await fetch(server.base + '/api/' + token);
        assert(r.status === 200, 'second pre-migration key activated');

        const revokedFp = (await openpgp.readKey({ armoredKey: revokedUser.publicKey })).getFingerprint().toLowerCase();
        const revokedHash = wkdHashFor('revoked@example.com');

        await server.stop();
        server = null;

        // Simulate an older database: no tombstone table and no revocation columns.
        const revokedAt = new Date().toISOString();
        await dbRun(workspace.dbPath, "update Keys set status = 'revoked', revoked_at = ? where email = ?", [revokedAt, 'revoked@example.com']);
        await dbRun(workspace.dbPath, 'drop table RevokedKeys');
        for (const column of ['encrypted_revocation_certificate', 'submission_key_fingerprint', 'revoked_at']) {
            await dbRun(workspace.dbPath, `alter table Keys drop column ${column}`);
        }
        for (const column of ['encrypted_revocation_certificate', 'submission_key_fingerprint']) {
            await dbRun(workspace.dbPath, `alter table Requests drop column ${column}`);
        }

        assert(!(await dbAll(workspace.dbPath, "select name from sqlite_master where type='table' and name='RevokedKeys'")).length, 'tombstone table absent before migration');
        assert(!(await columnNames(workspace.dbPath, 'Keys')).includes('revoked_at'), 'revoked_at column absent before migration');

        // Additive migration and tombstone backfill run on startup.
        port = await getFreePort();
        server = spawnServer(workspace, port);
        await server.waitForReady();

        const keyColumns = await columnNames(workspace.dbPath, 'Keys');
        assert(['encrypted_revocation_certificate', 'submission_key_fingerprint', 'revoked_at'].every(column => keyColumns.includes(column)), 'Keys revocation columns restored by additive migration');
        const requestColumns = await columnNames(workspace.dbPath, 'Requests');
        assert(['encrypted_revocation_certificate', 'submission_key_fingerprint'].every(column => requestColumns.includes(column)), 'Requests revocation columns restored by additive migration');

        const tombstones = await dbAll(workspace.dbPath, 'select * from RevokedKeys');
        assert(tombstones.length === 1 && tombstones[0].fingerprint === revokedFp, 'existing revoked row backfilled into permanent tombstone');
        assert(tombstones[0].email === 'revoked@example.com' && tombstones[0].domain === 'example.com', 'backfilled tombstone stores email and domain');

        const keepRow = await dbGet(workspace.dbPath, 'select * from Keys where email = ?', ['keep@example.com']);
        assert(keepRow.status === 'published' && keepRow.revoked_at === null, 'migration leaves published key untouched');

        // Backfilled tombstone blocks re-submission, even before a replacement exists.
        r = await submitPayload(server.base, {
            publicKey: revokedUser.publicKey,
            email: 'revoked@example.com',
            privateKey: revokedUser.privateKey,
            encryptedRevocationCertificate: revokedCert
        });
        assert(r.status === 400 && (await r.text()).includes('Revoked keys'), 'backfilled tombstone blocks resubmission of revoked fingerprint');

        // Replacement key for the same address is still possible, while old fingerprint stays blocked.
        const replacement = await generateUser('revoked@example.com', 'replace-pass');
        const replacementCert = await encryptToServer(replacement.revocationCertificate, info.server_public_key);
        r = await submitPayload(server.base, {
            publicKey: replacement.publicKey,
            email: 'revoked@example.com',
            privateKey: replacement.privateKey,
            passphrase: 'replace-pass',
            encryptedRevocationCertificate: replacementCert
        });
        assert(r.status === 200, 'replacement submission for migrated address accepted');
        token = await tokenFromMail(await waitForMail(workspace.mailLog, 3));
        r = await fetch(server.base + '/api/' + token);
        assert(r.status === 200, 'replacement key activated over migrated revoked row');

        const replacedRow = await dbGet(workspace.dbPath, 'select * from Keys where wkdHash = ?', [revokedHash]);
        assert(replacedRow.status === 'published' && replacedRow.revoked_at === null, 'replacement row resets status');
        const replacementFp = (await openpgp.readKey({ armoredKey: replacement.publicKey })).getFingerprint().toLowerCase();
        assert(replacedRow.fingerprint.toLowerCase() === replacementFp, 'replacement fingerprint stored');

        const originalTombstone = await dbGet(workspace.dbPath, 'select * from RevokedKeys where fingerprint = ?', [revokedFp]);
        assert(originalTombstone, 'original tombstone survives replacement');

        r = await submitPayload(server.base, {
            publicKey: revokedUser.publicKey,
            email: 'revoked@example.com',
            privateKey: revokedUser.privateKey,
            encryptedRevocationCertificate: revokedCert
        });
        assert(r.status === 400 && (await r.text()).includes('Revoked keys'), 'backfilled tombstone still blocks old fingerprint after replacement');

        console.log('MIGRATION BACKFILL TESTS PASSED');
    } finally {
        if (server) await server.stop();
        await cleanupWorkspace(workspace);
    }
}

async function testLegacySchemaHandling() {
    // Empty pre-0.2 schema is dropped and recreated.
    const emptyWorkspace = await createWorkspace();
    let server;
    try {
        await dbRun(emptyWorkspace.dbPath, 'create table Keys (email TEXT, wkdHash TEXT, domain TEXT, publickey TEXT, fingerprint TEXT, keycreationtime DATETIME, status TEXT)');
        await dbRun(emptyWorkspace.dbPath, 'create table Requests (id INTEGER PRIMARY KEY, token TEXT, email TEXT, wkdHash TEXT, publickey TEXT, fingerprint TEXT, keycreationtime DATETIME, status TEXT, expires_at DATETIME, processed_at DATETIME)');

        const port = await getFreePort();
        server = spawnServer(emptyWorkspace, port);
        await server.waitForReady();

        const keyColumns = await columnNames(emptyWorkspace.dbPath, 'Keys');
        assert(keyColumns.includes('id'), 'empty legacy Keys table recreated with id primary key');
        assert(keyColumns.includes('revoked_at'), 'empty legacy Keys table upgraded with new columns');
        const requestColumns = await columnNames(emptyWorkspace.dbPath, 'Requests');
        assert(requestColumns.includes('domain'), 'empty legacy Requests table recreated with domain column');
        assert((await columnNames(emptyWorkspace.dbPath, 'RevokedKeys')).includes('fingerprint'), 'tombstone table created for legacy upgrade');

        console.log('EMPTY LEGACY SCHEMA TEST PASSED');
    } finally {
        if (server) await server.stop();
        await cleanupWorkspace(emptyWorkspace);
    }

    // Non-empty pre-0.2 schema fails clearly rather than silently dropping data.
    const populatedWorkspace = await createWorkspace();
    try {
        await dbRun(populatedWorkspace.dbPath, 'create table Keys (email TEXT, wkdHash TEXT, domain TEXT, publickey TEXT, fingerprint TEXT, keycreationtime DATETIME, status TEXT)');
        await dbRun(populatedWorkspace.dbPath, "insert into Keys values ('legacy@example.com', 'hash', 'example.com', 'key', 'fp', '2024-01-01T00:00:00.000Z', 'published')");

        const port = await getFreePort();
        const result = spawnSync(process.execPath, ['yaws.js'], {
            cwd: populatedWorkspace.root,
            env: { ...process.env, PORT: String(port) },
            encoding: 'utf8',
            timeout: 10000
        });
        const output = `${result.stdout || ''}\n${result.stderr || ''}`;
        assert(result.status === 1, 'non-empty legacy schema aborts startup');
        assert(/Legacy database schema detected/.test(output), 'non-empty legacy schema reports migration error');
        assert((await dbGet(populatedWorkspace.dbPath, 'select count(*) as count from Keys')).count === 1, 'non-empty legacy data was not dropped');

        console.log('POPULATED LEGACY SCHEMA TEST PASSED');
    } finally {
        await cleanupWorkspace(populatedWorkspace);
    }
}

async function main() {
    await testBackfillAndAdditiveMigration();
    await testLegacySchemaHandling();
}

try {
    await main();
} catch (err) {
    console.error('TEST FAILURE:', err.stack || err.message);
    process.exitCode = 1;
}
