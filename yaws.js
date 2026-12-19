
import { logger } from './src/service/logger.js';
import { ensureSubmissionKey } from './src/service/keyService.js';
import httpsServer from './src/service/httpsServer/index.js';

async function start() {
    logger.info('Starting YAWKS Corporate Edition...');

    try {
        // 1. Ensure the server key is present. Its public key encrypts
        //    revocation certificates in the browser, its private key decrypts
        //    them for admin revocations.
        await ensureSubmissionKey();

        // 2. Start the HTTPS Server (Dashboard & WKD/WKS API)
        const port = process.env.PORT || 3000;
        httpsServer.listen(port, () => {
            logger.info(`HTTPS server started on port ${port}`);
            logger.info(`Admin Dashboard: http://localhost:${port}/?admin=true`);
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
