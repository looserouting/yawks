import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
    assert,
    cleanupWorkspace,
    createWorkspace,
    dbGet,
    encryptToServer,
    generateUser,
    getFreePort,
    openpgp,
    REPO_ROOT,
    spawnServer,
    submitPayload,
    TEST_ADMIN_KEY,
    tokenFromMail,
    waitForMail
} from './helpers.mjs';

const CLI = path.join(REPO_ROOT, 'scripts', 'yawks-admin.js');

function runCli(args, env = {}) {
    const result = spawnSync(process.execPath, [CLI, ...args], {
        encoding: 'utf8',
        env: { ...process.env, ...env },
        timeout: 15000
    });
    return {
        status: result.status,
        stdout: result.stdout || '',
        stderr: result.stderr || ''
    };
}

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
        const cliEnv = {
            YAWKS_URL: base,
            YAWKS_DB: workspace.dbPath,
            YAWKS_ADMIN_KEY: TEST_ADMIN_KEY
        };

        // Usage/help works without database.
        let r = runCli([]);
        assert(r.status === 0 && r.stdout.includes('YAWKS admin CLI'), 'CLI prints usage without arguments');
        assert(r.stdout.includes('YAWKS_URL') && r.stdout.includes('YAWKS_ADMIN_KEY') && r.stdout.includes('YAWKS_DB'), 'usage documents environment variables');

        // Pending submission.
        const email = 'cli-user@example.com';
        const user = await generateUser(email, 'cli-passphrase', 'CLI User');
        const fp = (await openpgp.readKey({ armoredKey: user.publicKey })).getFingerprint().toUpperCase();
        const cert = await encryptToServer(user.revocationCertificate, config.server_public_key);
        let res = await submitPayload(base, {
            publicKey: user.publicKey,
            email,
            privateKey: user.privateKey,
            passphrase: 'cli-passphrase',
            encryptedRevocationCertificate: cert
        });
        assert(res.status === 200, 'submission accepted');
        const mail = await waitForMail(workspace.mailLog, 1);
        const activationToken = await tokenFromMail(mail, 'https://info.example.com');

        r = runCli(['list', '--status', 'pending', '--domain', 'EXAMPLE.COM'], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 0, 'CLI list pending succeeds without URL/admin key');
        let output = JSON.parse(r.stdout);
        assert(output.requests.length === 1 && output.requests[0].email === email && output.requests[0].status === 'pending', 'CLI lists pending requests filtered by domain');
        assert(!r.stdout.includes('PRIVATE KEY') && !r.stdout.includes('encrypted_revocation_certificate'), 'CLI list omits private and escrow material');

        r = runCli(['list', '--status', 'bogus'], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 1 && r.stderr.includes('--status'), 'CLI rejects invalid status filter');
        r = runCli(['list', '--unknown'], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 1 && r.stderr.includes('Unknown option'), 'CLI rejects unknown options');

        // Activate, then list published key.
        res = await fetch(base + '/api/' + activationToken);
        assert(res.status === 200, 'activation succeeds');

        r = runCli(['list', '--status', 'published', '--domain', 'example.com'], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 0, 'CLI list published succeeds');
        output = JSON.parse(r.stdout);
        assert(output.keys.length === 1 && output.keys[0].email === email && output.keys[0].status === 'published', 'CLI lists published keys');
        assert(output.keys[0].fingerprint.toLowerCase() === fp.toLowerCase(), 'CLI list includes fingerprint');

        r = runCli(['list'], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 0, 'CLI list all succeeds');
        output = JSON.parse(r.stdout);
        assert(output.keys.length === 1 && Array.isArray(output.auditEvents) && output.auditEvents.some(event => event.action === 'key_activated'), 'CLI list all includes keys and audit events');

        // Show by email and by fingerprint.
        r = runCli(['show', email], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 0, 'CLI show by email succeeds');
        output = JSON.parse(r.stdout);
        assert(output.keys.length === 1 && output.requests.length === 1, 'CLI show returns key and submission request');
        assert(output.keys[0].status === 'published' && output.keys[0].email === email, 'CLI show key details');
        assert(output.auditEvents.some(event => event.action === 'key_submitted') && output.auditEvents.some(event => event.action === 'key_activated'), 'CLI show includes audit trail');
        assert(!r.stdout.includes('PRIVATE KEY') && !r.stdout.includes('BEGIN PGP MESSAGE'), 'CLI show never prints secrets or escrow');
        r = runCli(['show', fp], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 0 && JSON.parse(r.stdout).keys.length === 1, 'CLI show resolves fingerprint case-insensitively');
        r = runCli(['show', 'nobody@example.com'], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 0 && JSON.parse(r.stdout).keys.length === 0, 'CLI show returns empty result for unknown identity');
        r = runCli(['show'], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 1 && r.stderr.includes('show requires'), 'CLI show requires identifier');

        // Admin revoke requires environment credentials, never CLI arguments.
        r = runCli(['revoke', email], { YAWKS_DB: workspace.dbPath, YAWKS_URL: base, YAWKS_ADMIN_KEY: '' });
        assert(r.status === 1 && r.stderr.includes('YAWKS_ADMIN_KEY is required'), 'CLI revoke requires YAWKS_ADMIN_KEY in environment');
        r = runCli(['revoke', email], { YAWKS_DB: workspace.dbPath, YAWKS_URL: '', YAWKS_ADMIN_KEY: TEST_ADMIN_KEY });
        assert(r.status === 1 && r.stderr.includes('YAWKS_URL is required'), 'CLI revoke requires YAWKS_URL in environment');
        r = runCli(['revoke', email, '--admin-key', TEST_ADMIN_KEY], { YAWKS_DB: workspace.dbPath, YAWKS_URL: base, YAWKS_ADMIN_KEY: TEST_ADMIN_KEY });
        assert(r.status === 1 && r.stderr.includes('Unknown option'), 'CLI rejects admin key as argument');
        r = runCli(['revoke'], { YAWKS_DB: workspace.dbPath, YAWKS_URL: base, YAWKS_ADMIN_KEY: TEST_ADMIN_KEY });
        assert(r.status === 1 && r.stderr.includes('requires an email'), 'CLI revoke requires email argument');
        r = runCli(['revoke', email], { YAWKS_DB: workspace.dbPath, YAWKS_URL: base, YAWKS_ADMIN_KEY: 'wrong-admin-key' });
        assert(r.status === 1 && r.stderr.includes('HTTP 401'), 'CLI revoke surfaces auth failure');

        // Successful revoke via CLI using environment admin key.
        r = runCli(['revoke', email], cliEnv);
        assert(r.status === 0, `CLI revoke succeeds (stderr: ${r.stderr})`);
        output = JSON.parse(r.stdout);
        assert(output.message === 'Key successfully revoked' && output.email === email && output.fingerprint.toLowerCase() === fp.toLowerCase(), 'CLI revoke prints server result');

        const keyRow = await dbGet(workspace.dbPath, 'select status, revoked_at from Keys where lower(fingerprint) = lower(?)', [fp]);
        assert(keyRow.status === 'revoked' && keyRow.revoked_at !== null, 'CLI revoke revokes key in database');
        r = runCli(['show', email], { YAWKS_DB: workspace.dbPath });
        output = JSON.parse(r.stdout);
        assert(output.keys[0].status === 'revoked', 'CLI show reflects revoked status');
        assert(output.auditEvents.some(event => event.action === 'key_revoked_admin' && event.actor === 'admin'), 'CLI show includes admin audit event');
        r = runCli(['list', '--status', 'revoked'], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 0 && JSON.parse(r.stdout).keys.length === 1, 'CLI lists revoked keys');

        r = runCli(['revoke', email], cliEnv);
        assert(r.status === 1 && r.stderr.includes('HTTP 409'), 'CLI revoke surfaces already-revoked conflict');

        r = runCli(['unknown-command'], { YAWKS_DB: workspace.dbPath });
        assert(r.status === 1 && r.stderr.includes('Unknown command'), 'CLI rejects unknown command');

        console.log('ADMIN CLI TESTS PASSED');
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
