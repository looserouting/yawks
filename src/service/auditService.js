import { AuditEvent } from '../model/index.js';
import { logger } from './logger.js';

export async function logAuditEvent({
    action,
    email = null,
    fingerprint = null,
    domain = null,
    actor = 'system',
    ip = null,
    details = null
}) {
    try {
        await AuditEvent.create({
            action,
            email,
            fingerprint: typeof fingerprint === 'string' ? fingerprint.toLowerCase() : fingerprint,
            domain,
            actor,
            ip,
            details: details ? String(details).slice(0, 2000) : null
        });
    } catch (err) {
        logger.warn(`Could not write audit event ${action}: ${err.message}`);
    }
}
