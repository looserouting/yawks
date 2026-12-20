const ZBASE32_ALPHABET = 'ybndrfg8ejkmcpqxot1uwisza345h769';

/**
 * Encodes a binary buffer using z-base-32 (as required for WKD hashes).
 * @param {Uint8Array | Buffer} input
 * @returns {string}
 */
export function encodeZbase32(input) {
    const bytes = Buffer.from(input);
    let value = 0;
    let bits = 0;
    let output = '';

    for (const byte of bytes) {
        value = (value << 8) | byte;
        bits += 8;

        while (bits >= 5) {
            bits -= 5;
            output += ZBASE32_ALPHABET[(value >>> bits) & 0x1f];
        }
    }

    if (bits > 0) {
        output += ZBASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
    }

    return output;
}

export default encodeZbase32;
