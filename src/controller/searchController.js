import { Keys } from '../model/index.js';
import { Op } from 'sequelize';
import { logger } from '../service/logger.js';
import { getInfoUrl, getWkdUrl } from '../service/domainService.js';

async function searchKeys(req, res) {
    const raw = req.query.q;
    const q = Array.isArray(raw) ? raw[0] : raw;

    if (typeof q !== 'string' || q.trim().length < 3) {
        return res.status(400).send("Search query must be at least 3 characters long");
    }
    const query = q.trim();
    if (query.length > 254) {
        return res.status(400).send("Search query is too long");
    }

    try {
        const rows = await Keys.findAll({
            where: {
                [Op.or]: [
                    { email: { [Op.like]: `%${query}%` } },
                    { fingerprint: { [Op.like]: `%${query}%` } },
                    { user_ids: { [Op.like]: `%${query}%` } }
                ],
                status: 'published'
            },
            attributes: ['email', 'fingerprint', 'user_ids', 'keycreationtime', 'key_expires_at', 'domain', 'wkdHash', 'status'],
            limit: 10
        });

        const now = Date.now();
        const keys = rows.map(row => {
            const expiresAt = row.key_expires_at ? new Date(row.key_expires_at) : null;
            const fingerprint = row.fingerprint ? String(row.fingerprint).toUpperCase() : '';
            return {
                email: row.email,
                fingerprint,
                keyId: fingerprint.slice(-16),
                userIds: row.user_ids ? String(row.user_ids).split('\n').filter(Boolean) : [],
                keycreationtime: row.keycreationtime,
                expiresAt: expiresAt ? expiresAt.toISOString() : null,
                expired: expiresAt ? expiresAt.getTime() <= now : false,
                domain: row.domain,
                wkdHash: row.wkdHash,
                status: row.status,
                wkdUrl: getWkdUrl(row.domain, row.wkdHash),
                infoUrl: getInfoUrl(row.domain)
            };
        });

        return res.status(200).json(keys);
    } catch (err) {
        logger.error(`Search error: ${err.message}`);
        return res.status(500).send("Error performing search");
    }
}

export default {
    searchKeys
};
