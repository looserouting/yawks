import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { assert, cleanupWorkspace, createWorkspace, getFreePort, openpgp, writeConfig } from './helpers.mjs';

function expectStartupFailure(workspace, port, pattern) {
    const result = spawnSync(process.execPath, ['yaws.js'], {
        cwd: workspace.root,
        env: { ...process.env, PORT: String(port) },
        encoding: 'utf8',
        timeout: 10000
    });
    const output = `${result.stdout || ''}\n${result.stderr || ''}`;
    assert(result.error?.code !== 'ETIMEDOUT', 'startup failure does not hang');
    assert(result.status === 1, `startup exits with status 1 (got ${result.status}): ${output.trim()}`);
    assert(pattern.test(output), `startup error matches ${pattern}: ${output.trim().slice(0, 500)}`);
}

async function main() {
    const workspace = await createWorkspace();
    const port = await getFreePort();
    const original = structuredClone(workspace.config);

    try {
        const patchConfig = (patch) => writeConfig(workspace.root, { ...original, ...patch });
        const omitConfig = (key, extra = {}) => {
            const next = { ...original, ...extra };
            delete next[key];
            writeConfig(workspace.root, next);
        };

        // Weak and placeholder admin keys must be rejected.
        patchConfig({ admin_api_key: 'admin-secret-123' });
        expectStartupFailure(workspace, port, /Invalid configuration: admin_api_key/);

        patchConfig({ admin_api_key: 'change-this-secret' });
        expectStartupFailure(workspace, port, /Invalid configuration: admin_api_key/);

        patchConfig({ admin_api_key: 'a'.repeat(64) });
        expectStartupFailure(workspace, port, /weak or a placeholder/);

        patchConfig({ admin_api_key: ` ${'x'.repeat(40)} ` });
        expectStartupFailure(workspace, port, /without surrounding whitespace/);

        patchConfig({ admin_api_key: '' });
        expectStartupFailure(workspace, port, /Invalid configuration: admin_api_key/);

        omitConfig('admin_api_key');
        expectStartupFailure(workspace, port, /Invalid configuration: admin_api_key/);

        // Required structural settings.
        patchConfig({ domains: [] });
        expectStartupFailure(workspace, port, /Invalid configuration: domains/);

        patchConfig({ domains: ['not a domain'] });
        expectStartupFailure(workspace, port, /Invalid configuration: domains contains an invalid domain/);

        patchConfig({ domains: ['example.com', 'EXAMPLE.COM'] });
        expectStartupFailure(workspace, port, /Invalid configuration: domains contains a duplicate domain/);

        patchConfig({
            domains: [{ name: 'example.com', wkd_url: 'http://openpgpkey.example.com' }]
        });
        expectStartupFailure(workspace, port, /domains\[0\]\.wkd_url must use https/);

        patchConfig({
            domains: [{ name: 'example.com', info_url: 'https://user:pass@keys.example.com' }]
        });
        expectStartupFailure(workspace, port, /domains\[0\]\.info_url must not contain credentials/);

        patchConfig({ max_key_validity_days: 0 });
        expectStartupFailure(workspace, port, /max_key_validity_days/);

        patchConfig({ max_key_validity_days: 366 });
        expectStartupFailure(workspace, port, /max_key_validity_days/);

        patchConfig({ max_key_validity_days: 1.5 });
        expectStartupFailure(workspace, port, /max_key_validity_days/);

        patchConfig({ desktop_downloads: { os: 'linux' } });
        expectStartupFailure(workspace, port, /desktop_downloads must be an array/);

        patchConfig({
            desktop_downloads: [{
                os: 'solaris',
                label: 'Solaris',
                url: 'https://downloads.example.com/yawks.AppImage'
            }]
        });
        expectStartupFailure(workspace, port, /desktop_downloads\[0\]\.os/);

        patchConfig({
            desktop_downloads: [{
                os: 'linux',
                label: 'Linux',
                url: 'http://downloads.example.com/yawks.AppImage',
                sha256: 'a'.repeat(64)
            }]
        });
        expectStartupFailure(workspace, port, /desktop_downloads\[0\]\.url must use https/);

        patchConfig({
            desktop_downloads: [{
                os: 'linux',
                label: 'Linux',
                url: 'https://downloads.example.com/yawks.AppImage',
                sha256: 'not-a-sha256'
            }]
        });
        expectStartupFailure(workspace, port, /desktop_downloads\[0\]\.sha256/);

        patchConfig({ submission_key_path: '' });
        expectStartupFailure(workspace, port, /Invalid configuration: submission_key_path/);

        omitConfig('domains');
        expectStartupFailure(workspace, port, /Invalid configuration: domains/);

        omitConfig('submission_key_path');
        expectStartupFailure(workspace, port, /Invalid configuration: submission_key_path/);

        // public_url must be HTTPS when provided.
        patchConfig({ public_url: 'http://keys.example.com' });
        expectStartupFailure(workspace, port, /public_url must use https/);

        patchConfig({ public_url: 'https://user:pass@keys.example.com' });
        expectStartupFailure(workspace, port, /must not contain credentials/);

        // Rate-limit, CORS and proxy settings.
        patchConfig({ rate_limit_submit_max: 0 });
        expectStartupFailure(workspace, port, /rate_limit_submit_max/);

        patchConfig({ rate_limit_search_max: -5 });
        expectStartupFailure(workspace, port, /rate_limit_search_max/);

        patchConfig({ rate_limit_window_minutes: 0 });
        expectStartupFailure(workspace, port, /rate_limit_window_minutes/);

        patchConfig({ cors_allowed_origins: ['*'] });
        expectStartupFailure(workspace, port, /cors_allowed_origins/);

        patchConfig({ cors_allowed_origins: ['https://allowed.example/path'] });
        expectStartupFailure(workspace, port, /exact http\(s\) origin/);

        patchConfig({ trust_proxy: true });
        expectStartupFailure(workspace, port, /trust_proxy/);

        patchConfig({ trust_proxy: 99 });
        expectStartupFailure(workspace, port, /trust_proxy/);

        patchConfig({ smtp_host: '' });
        expectStartupFailure(workspace, port, /smtp_host/);

        patchConfig({ submission_previous_keys: { path: './old.key' } });
        expectStartupFailure(workspace, port, /submission_previous_keys must be an array/);

        patchConfig({ submission_previous_keys: [{ passphrase: 'x' }] });
        expectStartupFailure(workspace, port, /submission_previous_keys\[0\]\.path/);

        // Invalid configuration must fail before creating keys or a database.
        assert(!fs.existsSync(path.join(workspace.root, 'submission.key')), 'invalid config does not generate a submission key');
        assert(!fs.existsSync(workspace.dbPath), 'invalid config does not create the database');

        // Valid config fails cleanly when a configured previous key is missing.
        patchConfig({ submission_previous_keys: [{ path: './missing.previous.key', passphrase: '' }] });
        expectStartupFailure(workspace, port, /Submission key file not found/);

        // Corrupt existing submission key is rejected instead of overwritten.
        fs.writeFileSync(path.join(workspace.root, 'submission.key'), 'not a pgp key', { mode: 0o600 });
        patchConfig({});
        expectStartupFailure(workspace, port, /not a valid private key/);

        // Wrong passphrase for an encrypted submission key is rejected.
        const generated = await openpgp.generateKey({
            type: 'ecc',
            curve: 'ed25519',
            userIDs: [{ name: 'Encrypted Server Key', email: 'key-submission@example.com' }],
            passphrase: 'correct-passphrase'
        });
        fs.writeFileSync(path.join(workspace.root, 'submission.key'), generated.privateKey, { mode: 0o600 });
        patchConfig({ submission_key_passphrase: 'wrong-passphrase' });
        expectStartupFailure(workspace, port, /Could not unlock submission key/);

        console.log('CONFIG VALIDATION TESTS PASSED');
    } finally {
        await cleanupWorkspace(workspace);
    }
}

try {
    await main();
} catch (err) {
    console.error('TEST FAILURE:', err.stack || err.message);
    process.exitCode = 1;
}
