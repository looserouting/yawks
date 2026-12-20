
import config from './src/config.js';
import { logger } from './src/service/logger.js';
import { validateConfig } from './src/service/configValidation.js';
import { ensureSubmissionKey } from './src/service/keyService.js';

async function start() {
    logger.info('Starting YAWKS Corporate Edition...');

    try {
        // 1. Validate configuration before touching keys or the database
        validateConfig(config);

        // 2. Ensure the server key is present. Its public key encrypts
        //    revocation certificates on the desktop client, its private key
        //    decrypts them for user self-revocations and admin revocations
        //    (plus configured previous keys).
        await ensureSubmissionKey();

        // 3. Load routes (and initialize the database) only after validation
        const { default: httpsServer } = await import('./src/service/httpsServer/index.js');

        // 4. Start the HTTP server behind the TLS reverse proxy (public
        //    info portal & WKD/WKS API)
        const port = process.env.PORT || 3000;
        httpsServer.listen(port, () => {
            logger.info(`HTTP server started on port ${port}`);
            logger.info(`Public key portal: http://localhost:${port}/`);
        }).on('error', (err) => {
            logger.error(`Error starting HTTPS server: ${err.message}`);
            process.exit(1);
        });

    } catch (err) {
        logger.error(`Critical startup error: ${err.message}`);
        process.exit(1);
    }
}

start();
