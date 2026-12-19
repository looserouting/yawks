export default {
    // --- Mail Configuration (Outgoing Only) ---
    mail: 'sendmail', // 'sendmail' or 'smtp'
    smtp_mailaddress: 'key-submission@positron-it.de',
    
    // if mail = 'smtp'
    smtp_host: 'smtp.example.com',
    smtp_port: 587,
    smtp_tls: true,
    smtp_authuser: 'user@example.com',
    smtp_authpass: 'password',

    // --- Key Management ---
    // Server key: its public key is published to browsers to encrypt
    // revocation certificates; its private key decrypts them for admin revocations.
    // Back this key up. Without it, stored revocation certificates cannot
    // be decrypted and keys can no longer be revoked.
    submission_key_path: './submission.key',
    submission_key_passphrase: '', 

    // --- Domain & WKD ---
    domains: ['positron-it.de'],
    directory: './wkd_data', // Root directory for WKD files

    // --- Corporate & Privacy ---
    admin_api_key: 'admin-secret-123',
    
    enable_padding: true,
    padding_block_size: 4096,

    // --- Database ---
    database_uri: 'sqlite://db.sqlite'
}