// Wkd Controller
// WKD Funktionality

import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import * as openpgp from 'openpgp';
import { Op } from 'sequelize';
import config from '../../config.js';
import { Keys } from '../../model/index.js';
import { logger } from '../../service/logger.js';

const VALID_HASH = /^[a-zA-Z0-9]{1,64}$/;

function isAllowedDomain(domain) {
    if (typeof domain !== 'string') return false;
    const normalized = domain.toLowerCase();
    return (config.domains || []).some(allowed => String(allowed).toLowerCase() === normalized);
}

/**
 * Appends a valid RFC 9580 Padding packet (Tag 21) to normalize response sizes.
 * Uses the 5-octet packet length format so the total size is a multiple of the block size.
 */
function addPadding(binary, blockSize) {
    const block = Number.isInteger(blockSize) && blockSize >= 64 ? blockSize : 4096;
    let target = Math.ceil(binary.length / block) * block;
    let needed = target - binary.length;

    // A padding packet needs at least 6 bytes (1 header + 5 length octets).
    if (needed < 6) {
        target += block;
        needed = target - binary.length;
    }

    const bodyLength = needed - 6;
    const header = Buffer.alloc(6);
    header[0] = 0xD5; // New-format packet, Tag 21 (Padding)
    header[1] = 0xFF; // 5-octet length follows
    header.writeUInt32BE(bodyLength, 2);

    return Buffer.concat([binary, header, crypto.randomBytes(bodyLength)]);
}

async function getPublicKey(req, res) {
    const { domain, hash } = req.params;

    if (!isAllowedDomain(domain)) {
        return res.status(400).send('Invalid domain');
    }
    if (typeof hash !== 'string' || !VALID_HASH.test(hash)) {
        return res.status(400).send('Invalid hash');
    }

    const normalizedDomain = domain.toLowerCase();
    const wkdHash = hash.toLowerCase();

    logger.info(`Key search request - Hostname: ${req.hostname}, Hash: ${wkdHash}, Domain: ${normalizedDomain}`);

    try {
        const keyEntry = await Keys.findOne({
            where: {
                domain: normalizedDomain,
                wkdHash,
                status: { [Op.in]: ['published', 'revoked'] }
            }
        });

        if (!keyEntry) {
            logger.info(`No published key for ${wkdHash}@${normalizedDomain}`);
            return res.status(404).send('Key not found');
        }

        let key;
        try {
            key = await openpgp.readKey({ armoredKey: keyEntry.publickey });
        } catch (parseErr) {
            logger.error(`Error parsing stored key for ${wkdHash}@${normalizedDomain}: ${parseErr.message}`);
            return res.status(500).send('Error processing key');
        }

        let binary = Buffer.from(key.write());

        if (config.enable_padding) {
            binary = addPadding(binary, config.padding_block_size || 4096);
        }

        res.setHeader('Content-Type', 'application/octet-stream');
        return res.send(binary);
    } catch (err) {
        logger.error(`Error loading key for ${wkdHash}@${normalizedDomain}: ${err.message}`);
        return res.status(500).send('Error processing key');
    }
}

function getSubmissionAddress(req, res) {
    const { domain } = req.params;

    if (!isAllowedDomain(domain)) {
        return res.status(400).send('Invalid domain');
    }

    logger.info(`Request for submission-address (${domain.toLowerCase()})`);
    res.type('text/plain').send(config.smtp_mailaddress);
}

function getPolicy(req, res) {
    const { domain } = req.params;

    if (!isAllowedDomain(domain)) {
        return res.status(400).send('Invalid domain');
    }

    const normalizedDomain = domain.toLowerCase();
    logger.info(`Request for policy (${normalizedDomain})`);

    const fileName = path.resolve(process.cwd(), config.directory || './wkd_data', normalizedDomain, 'policy');

    fs.readFile(fileName, (err, data) => {
        if (!err) {
            res.type('text/plain').send(data);
            return;
        }

        if (err.code !== 'ENOENT') {
            logger.warn(`Could not read policy file for ${normalizedDomain}: ${err.message}`);
        }

        const fallbackPolicy = config.wkd_policy || `Web Key Directory policy for ${normalizedDomain}.\n`;
        res.type('text/plain').send(fallbackPolicy);
    });
}

export default {
    getPublicKey,
    getSubmissionAddress,
    getPolicy,
    isAllowedDomain
};
