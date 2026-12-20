// httpsServer.js
import express from 'express';
import http from 'http';
import helmet from 'helmet';
import config from '../../config.js';
import routes from './routes.js';

const app = express();

app.disable('x-powered-by');

if (Number.isInteger(config.trust_proxy) && config.trust_proxy > 0) {
    app.set('trust proxy', config.trust_proxy);
}

app.use(helmet({
    contentSecurityPolicy: {
        useDefaults: true,
        directives: {
            defaultSrc: ["'self'"],
            baseUri: ["'self'"],
            fontSrc: ["'self'"],
            formAction: ["'self'"],
            frameAncestors: ["'none'"],
            imgSrc: ["'self'", 'data:'],
            objectSrc: ["'none'"],
            scriptSrc: ["'self'"],
            scriptSrcAttr: ["'none'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            connectSrc: ["'self'"],
            upgradeInsecureRequests: null
        }
    },
    referrerPolicy: { policy: 'no-referrer' },
    crossOriginResourcePolicy: { policy: 'cross-origin' }
}));

app.use(routes);

const httpService = http.createServer(app);

export default httpService;
