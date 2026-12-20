#!/usr/bin/env node
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const sqlite3 = require('sqlite3');

function usage() {
    console.log(`YAWKS admin CLI

Usage:
  npm run admin -- revoke <email>
  npm run admin -- list [--status pending|published|revoked] [--domain <domain>]
  npm run admin -- show <email|fingerprint>

Environment:
  YAWKS_URL        Base URL of the YAWKS server, e.g. https://keys.example.com (required for revoke)
  YAWKS_ADMIN_KEY  Admin API key (required for revoke; never pass it as an argument)
  YAWKS_DB         Optional SQLite database path for list/show (default: ./db.sqlite)
`);
}

function resolveDbPath() {
    return process.env.YAWKS_DB
        ? path.resolve(process.env.YAWKS_DB)
        : path.resolve(process.cwd(), 'db.sqlite');
}

function openReadOnlyDb() {
    const dbPath = resolveDbPath();
    return new Promise((resolve, reject) => {
        const db = new sqlite3.Database(dbPath, sqlite3.OPEN_READONLY, err => {
            if (err) reject(new Error(`Could not open database at ${dbPath}: ${err.message}`));
            else resolve(db);
        });
    });
}

function all(db, sql, params = []) {
    return new Promise((resolve, reject) => {
        db.all(sql, params, (err, rows) => err ? reject(err) : resolve(rows));
    });
}

function closeDb(db) {
    return new Promise(resolve => db.close(() => resolve()));
}

function parseOptions(args) {
    const options = {};
    const positional = [];
    for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        if (arg === '--status' || arg === '--domain') {
            const value = args[++i];
            if (!value) throw new Error(`Missing value for ${arg}`);
            options[arg.slice(2)] = value;
        } else if (arg.startsWith('--')) {
            throw new Error(`Unknown option: ${arg}`);
        } else {
            positional.push(arg);
        }
    }
    return { options, positional };
}

async function revoke(email) {
    const baseUrl = process.env.YAWKS_URL;
    const adminKey = process.env.YAWKS_ADMIN_KEY;
    if (!baseUrl) throw new Error('YAWKS_URL is required for revoke');
    if (!adminKey) throw new Error('YAWKS_ADMIN_KEY is required for revoke');

    const response = await fetch(`${baseUrl.replace(/\/+$/, '')}/api/admin/revoke`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'x-admin-key': adminKey
        },
        body: JSON.stringify({ email })
    });

    const text = await response.text();
    if (!response.ok) {
        throw new Error(`Admin revoke failed (HTTP ${response.status}): ${text}`);
    }

    let parsed;
    try {
        parsed = JSON.parse(text);
    } catch {
        parsed = { message: text };
    }
    console.log(JSON.stringify(parsed, null, 2));
}

async function listKeys(options) {
    const { status, domain } = options;
    if (status && !['pending', 'published', 'revoked'].includes(status)) {
        throw new Error('--status must be pending, published or revoked');
    }

    const db = await openReadOnlyDb();
    try {
        if (status === 'pending') {
            const where = ["status = 'pending'"];
            const params = [];
            if (domain) {
                where.push('lower(domain) = ?');
                params.push(domain.toLowerCase());
            }
            const rows = await all(
                db,
                `select id, email, domain, fingerprint, status, expires_at from Requests where ${where.join(' and ')} order by id desc`,
                params
            );
            return { requests: rows };
        }

        const where = [];
        const params = [];
        if (status) {
            where.push('status = ?');
            params.push(status);
        }
        if (domain) {
            where.push('lower(domain) = ?');
            params.push(domain.toLowerCase());
        }
        const clause = where.length ? `where ${where.join(' and ')}` : '';
        const rows = await all(
            db,
            `select id, email, domain, fingerprint, status, key_expires_at, activation_date, revoked_at from Keys ${clause} order by id desc`,
            params
        );
        let auditEvents = [];
        if (!status && !domain) {
            try {
                auditEvents = await all(
                    db,
                    'select id, action, email, fingerprint, domain, actor, ip, createdAt from AuditEvents order by id desc limit 50'
                );
            } catch {
                // Older databases may not have the audit table yet.
            }
        }
        return { keys: rows, ...(auditEvents.length ? { auditEvents } : {}) };
    } finally {
        await closeDb(db);
    }
}

async function showKey(identifier) {
    if (!identifier) throw new Error('show requires an email address or fingerprint');
    const db = await openReadOnlyDb();
    try {
        const keys = await all(
            db,
            `select id, email, domain, fingerprint, status, keycreationtime, key_expires_at, activation_date, revoked_at
             from Keys
             where lower(email) = lower(?) or lower(fingerprint) = lower(?)
             order by id desc`,
            [identifier, identifier]
        );
        const requests = await all(
            db,
            `select id, email, domain, fingerprint, status, expires_at, processed_at
             from Requests
             where lower(email) = lower(?) or lower(fingerprint) = lower(?)
             order by id desc`,
            [identifier, identifier]
        );
        const revocations = await all(
            db,
            `select id, email, domain, fingerprint, status, expires_at, processed_at
             from RevocationRequests
             where lower(email) = lower(?) or lower(fingerprint) = lower(?)
             order by id desc`,
            [identifier, identifier]
        );
        let auditEvents = [];
        try {
            auditEvents = await all(
                db,
                `select id, action, email, fingerprint, domain, actor, ip, details, createdAt
                 from AuditEvents
                 where lower(email) = lower(?) or lower(fingerprint) = lower(?)
                 order by id desc limit 50`,
                [identifier, identifier]
            );
        } catch {
            // Older databases may not have the audit table yet.
        }
        return { keys, requests, revocationRequests: revocations, auditEvents };
    } finally {
        await closeDb(db);
    }
}

async function main() {
    const [command, ...rest] = process.argv.slice(2);
    if (!command || command === '--help' || command === '-h' || command === 'help') {
        usage();
        return;
    }

    const { options, positional } = parseOptions(rest);

    if (command === 'revoke') {
        const email = positional[0];
        if (!email) throw new Error('revoke requires an email address');
        await revoke(email);
        return;
    }
    if (command === 'list') {
        const result = await listKeys(options);
        console.log(JSON.stringify(result, null, 2));
        return;
    }
    if (command === 'show') {
        const result = await showKey(positional[0]);
        console.log(JSON.stringify(result, null, 2));
        return;
    }

    throw new Error(`Unknown command: ${command}`);
}

main().catch(err => {
    console.error(err.message);
    process.exitCode = 1;
});
