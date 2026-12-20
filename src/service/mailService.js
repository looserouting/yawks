import nodemailer from 'nodemailer';
import config from '../config.js';
import { logger } from './logger.js';
import { getInfoUrl } from './domainService.js';

const transporter = (config.mail === 'sendmail') ? nodemailer.createTransport({
    sendmail: true,
    newline: 'unix',
    path: '/usr/sbin/sendmail'
}) : nodemailer.createTransport({
    host: config.smtp_host,
    port: config.smtp_port,
    secure: config.smtp_tls || false,
    auth: {
        user: config.smtp_authuser,
        pass: config.smtp_authpass
    }
});

function baseUrlFor(domain) {
    return getInfoUrl(domain).replace(/\/+$/, '');
}

/**
 * Sends a validation email with a link to activate the PGP key.
 */
export async function sendValidationEmail(email, token, domain) {
    const validationLink = `${baseUrlFor(domain)}/api/${token}`;

    const mailOptions = {
        to: email,
        subject: 'Validation Required for Your OpenPGP Key',
        from: config.smtp_mailaddress,
        text: `Hello,\n\nPlease validate your OpenPGP key by clicking the following link:\n\n${validationLink}\n\nThank you.`,
        html: `<p>Hello,</p><p>Please validate your OpenPGP key by clicking the following link:</p><p><a href="${validationLink}">${validationLink}</a></p><p>Thank you.</p>`,
    };

    try {
        await transporter.sendMail(mailOptions);
        logger.info(`Validation email sent to ${email}`);
    } catch (err) {
        logger.error(`Failed to send validation email to ${email}: ${err.message}`);
        throw err;
    }
}

/**
 * Sends an email allowing the owner to confirm revocation of a published key
 * using the server-escrowed revocation certificate.
 */
export async function sendRevocationEmail(email, token, domain, fingerprint) {
    const confirmationLink = `${baseUrlFor(domain)}/api/key/revoke/confirm/${token}`;

    const mailOptions = {
        to: email,
        subject: 'Confirm OpenPGP Key Revocation',
        from: config.smtp_mailaddress,
        text: `Hello,\n\nA revocation was requested for your OpenPGP key (${fingerprint}).\n\nIf this was you, confirm the revocation by opening this link:\n\n${confirmationLink}\n\nThe link is valid for a limited time and can only be used once. If you did not request this, you can ignore this email.\n`,
        html: `<p>Hello,</p><p>A revocation was requested for your OpenPGP key (<code>${fingerprint}</code>).</p><p>If this was you, confirm the revocation by opening this link:</p><p><a href="${confirmationLink}">${confirmationLink}</a></p><p>The link is valid for a limited time and can only be used once. If you did not request this, you can ignore this email.</p>`,
    };

    try {
        await transporter.sendMail(mailOptions);
        logger.info(`Revocation confirmation email sent to ${email}`);
    } catch (err) {
        logger.error(`Failed to send revocation email to ${email}: ${err.message}`);
        throw err;
    }
}
