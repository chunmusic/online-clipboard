import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ClipStore } from './store.js';
import { createApp } from './app.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const DB_PATH = process.env.DB_PATH || path.join(PROJECT_ROOT, 'data', 'online-clipboard.sqlite');
const TRUST_PROXY = process.env.TRUST_PROXY === '1' || process.env.TRUST_PROXY === 'true';
const ENABLE_HSTS = process.env.ENABLE_HSTS !== '0' && process.env.ENABLE_HSTS !== 'false';
const TLS_CERT = process.env.TLS_CERT || '';
const TLS_KEY = process.env.TLS_KEY || '';
const HTTP_REDIRECT_PORT = Number(process.env.HTTP_REDIRECT_PORT || 0);

if (DB_PATH !== ':memory:') {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
}

const store = new ClipStore(DB_PATH);
const app = createApp({ store, trustProxy: TRUST_PROXY, enableHsts: ENABLE_HSTS });

const useTls = Boolean(TLS_CERT && TLS_KEY);
const server = useTls
  ? https.createServer(
      {
        cert: fs.readFileSync(TLS_CERT),
        key: fs.readFileSync(TLS_KEY),
      },
      app,
    )
  : http.createServer(app);

let redirectServer = null;
if (useTls && HTTP_REDIRECT_PORT > 0) {
  redirectServer = http.createServer((req, res) => {
    const rawHost = String(req.headers.host || HOST).replace(/:\d+$/, '');
    const safeHost = /^[A-Za-z0-9.\-:\[\]]+$/.test(rawHost) ? rawHost : HOST;
    const rawUrl = req.url && req.url.startsWith('/') ? req.url : '/';
    const location = `https://${safeHost}:${PORT}${rawUrl}`;
    res.writeHead(307, {
      Location: location,
      'Cache-Control': 'no-store',
    });
    res.end();
  });
}

// Periodic expiry janitor & rate-limiter memory pruner (every 60s)
const janitor = setInterval(() => {
  try {
    store.purgeExpired();
    app.limiters.createLimiter.prune();
    app.limiters.claimLimiter.prune();
    app.limiters.codeLookupLimiter.prune();
  } catch {
    // Keep janitor resilient
  }
}, 60_000);
janitor.unref();

const scheme = useTls ? 'https' : 'http';
server.listen(PORT, HOST, () => {
  console.log(`Online Clipboard listening on ${scheme}://${HOST}:${PORT}`);
  console.log(`Database: ${DB_PATH}`);
});

if (redirectServer) {
  redirectServer.listen(HTTP_REDIRECT_PORT, HOST, () => {
    console.log(`HTTP redirect listening on http://${HOST}:${HTTP_REDIRECT_PORT} -> https://${HOST}:${PORT}`);
  });
}

function shutdown(signal) {
  console.log(`\nReceived ${signal}, shutting down Online Clipboard cleanly...`);
  clearInterval(janitor);
  const closeMain = () =>
    server.close(() => {
      store.close();
      process.exit(0);
    });
  if (redirectServer) {
    redirectServer.close(closeMain);
  } else {
    closeMain();
  }
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
