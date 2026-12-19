import nodemailer from 'nodemailer';
import config from '../config.js';
import { logger } from './logger.js';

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

/**
 * Sends a validation email with a link to activate the PGP key.
 */
export async function sendValidationEmail(email, token, domain) {
    const defaultDomain = (config.domains && config.domains[0]) || domain;
    const baseUrl = String(config.public_url || `https://${domain || defaultDomain}`).replace(/\/+$/, '');
    const validationLink = `${baseUrl}/api/${token}`;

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
