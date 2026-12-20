#!/usr/bin/env node
/**
 * Local unsigned release builder.
 *
 * Produces installers in dist/ through electron-builder with publishing
 * explicitly disabled (no GitHub Releases, no auto-update metadata). After a
 * successful build, SHA-256 checksums for the installers are written to
 * dist/SHA256SUMS.txt so they can be published on the YAWKS info page.
 *
 * Usage:
 *   node scripts/build.mjs            # current platform
 *   node scripts/build.mjs linux      # Linux AppImage + .deb
 *   node scripts/build.mjs win        # Windows NSIS installer
 *   node scripts/build.mjs mac        # macOS .dmg
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const distDir = path.join(desktopRoot, 'dist');

const targetFlags = {
    linux: '--linux',
    win: '--win',
    mac: '--mac'
};
const extensionByTarget = {
    linux: ['.AppImage', '.deb'],
    win: ['.exe'],
    mac: ['.dmg']
};

function fail(message) {
    console.error(`YAWKS build: ${message}`);
    process.exit(1);
}

const requestedTarget = process.argv[2];
if (requestedTarget && !targetFlags[requestedTarget]) {
    fail(`Unbekanntes Ziel "${requestedTarget}". Erlaubt: linux, win, mac.`);
}
const hostTarget = process.platform === 'win32' ? 'win' : (process.platform === 'darwin' ? 'mac' : 'linux');
const activeTarget = requestedTarget || hostTarget;

let builderCli;
try {
    const builderPackagePath = require.resolve('electron-builder/package.json');
    const builderPackage = JSON.parse(fs.readFileSync(builderPackagePath, 'utf8'));
    const bin = typeof builderPackage.bin === 'string'
        ? builderPackage.bin
        : builderPackage.bin['electron-builder'];
    if (!bin) throw new Error('electron-builder CLI nicht gefunden');
    builderCli = path.join(path.dirname(builderPackagePath), bin);
} catch (err) {
    fail(`electron-builder ist nicht installiert (${err.message}). Bitte zuerst "npm ci" im Desktop-Projekt ausführen.`);
}

const args = [builderCli, targetFlags[activeTarget], '--publish', 'never'];
const result = spawnSync(process.execPath, args, {
    cwd: desktopRoot,
    stdio: 'inherit',
    env: {
        ...process.env,
        // Builds are intentionally unsigned; do not auto-discover signing identities.
        CSC_IDENTITY_AUTO_DISCOVERY: 'false'
    }
});

if (result.error) fail(`electron-builder konnte nicht gestartet werden: ${result.error.message}`);
if (result.status !== 0) fail(`electron-builder ist mit Status ${result.status} fehlgeschlagen`);

if (!fs.existsSync(distDir)) fail('Build abgeschlossen, aber dist/ wurde nicht gefunden');

const wantedExtensions = extensionByTarget[activeTarget];
const artifacts = fs.readdirSync(distDir)
    .filter(name => wantedExtensions.some(ext => name.endsWith(ext)))
    .filter(name => fs.statSync(path.join(distDir, name)).isFile())
    .sort();

if (artifacts.length === 0) {
    fail(`Keine Build-Artefakte (${wantedExtensions.join(', ')}) in dist/ gefunden`);
}

const lines = [];
console.log('\nSHA-256 der Build-Artefakte:');
for (const artifact of artifacts) {
    const filePath = path.join(distDir, artifact);
    const hash = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
    lines.push(`${hash}  ${artifact}`);
    console.log(`${hash}  ${artifact}`);
}
const checksumPath = path.join(distDir, 'SHA256SUMS.txt');
fs.writeFileSync(checksumPath, `${lines.join('\n')}\n`, { encoding: 'utf8', mode: 0o644 });
console.log(`\nPrüfsummen gespeichert: ${checksumPath}`);
console.log('Die Builds sind nicht signiert und enthalten kein Auto-Update.');
