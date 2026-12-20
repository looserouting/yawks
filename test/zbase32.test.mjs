import crypto from 'node:crypto';
import { assert, wkdHashFor } from './helpers.mjs';
import { encodeZbase32 } from '../src/service/zbase32.js';

const ALPHABET = 'ybndrfg8ejkmcpqxot1uwisza345h769';

function referenceZbase32(bytes) {
    const bits = Array.from(bytes, byte => byte.toString(2).padStart(8, '0')).join('');
    const padded = bits.padEnd(Math.ceil(bits.length / 5) * 5, '0');
    let output = '';
    for (let i = 0; i < padded.length; i += 5) {
        output += ALPHABET[parseInt(padded.slice(i, i + 5), 2)];
    }
    return output;
}

assert(encodeZbase32(Buffer.alloc(0)) === '', 'empty buffer encodes to empty string');
assert(encodeZbase32(Buffer.from([0x00])) === 'yy', 'zero byte encodes to yy');

for (let i = 0; i < 500; i++) {
    const digest = crypto.createHash('sha1').update(`user-${i}`).digest();
    const encoded = encodeZbase32(digest);
    assert(encoded === referenceZbase32(digest), `20-byte digest ${i} matches reference encoding`);
    assert(encoded.length === 32 && /^[a-z0-9]{32}$/.test(encoded), `20-byte digest ${i} has 32 zbase32 characters`);
}

const original = crypto.randomBytes(20);
const copy = Buffer.from(original);
encodeZbase32(original);
assert(original.equals(copy), 'encodeZbase32 does not mutate input');

const expectedHash = referenceZbase32(crypto.createHash('sha1').update('tester').digest());
assert(wkdHashFor('tester@example.com') === expectedHash, 'WKD hash matches reference encoding of lowercase local part');
assert(wkdHashFor('Tester@EXAMPLE.COM') === expectedHash, 'WKD hash lowercases local part');
assert(wkdHashFor('tester@example.com').length === 32, 'WKD hash is 32 characters');

console.log('ZBASE32 TESTS PASSED');
