import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  validateCreateClipPayload,
  validateClipId,
  validateLookupHash,
  validateDeleteToken,
} from './validation.js';
import { RateLimiter } from './rate-limit.js';
import { applySecurityHeaders } from './security-headers.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const DIST_DIR = path.join(PROJECT_ROOT, 'dist');
const DIST_ASSETS_DIR = path.join(DIST_DIR, 'assets');
const MAX_BODY_BYTES = 262_144; // 256 KB strict request ceiling

const ASSET_MIME_TYPES = {
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function getClientIp(req, trustProxy) {
  if (trustProxy) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim().length > 0) {
      return xff.split(',')[0].trim();
    }
  }
  return req.socket?.remoteAddress || 'unknown';
}

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function readJsonBody(req) {
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (!ct.startsWith('application/json')) {
    throw new HttpError(415, 'Content-Type must be application/json');
  }

  const contentLength = Number(req.headers['content-length']);
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    throw new HttpError(413, 'Payload exceeds 256 KB limit');
  }

  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      throw new HttpError(413, 'Payload exceeds 256 KB limit');
    }
    chunks.push(chunk);
  }

  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) {
    throw new HttpError(400, 'Empty JSON body');
  }
  try {
    return JSON.parse(raw);
  } catch {
    throw new HttpError(400, 'Malformed JSON payload');
  }
}

export function createApp({ store, trustProxy = false, enableHsts = true, rateLimits = {}, distDir = DIST_DIR } = {}) {
  if (!store) {
    throw new Error('createApp requires a ClipStore instance');
  }

  const resolvedDistDir = path.resolve(distDir);
  const resolvedAssetsDir = path.join(resolvedDistDir, 'assets');
  const indexHtmlPath = path.join(resolvedDistDir, 'index.html');

  const createLimiter = new RateLimiter({
    windowMs: 60_000,
    maxRequests: 25,
    ...rateLimits.create,
  });

  const claimLimiter = new RateLimiter({
    windowMs: 60_000,
    maxRequests: 60,
    ...rateLimits.claim,
  });

  const codeLookupLimiter = new RateLimiter({
    windowMs: 60_000,
    maxRequests: 12,
    maxConsecutiveFailures: 5,
    lockoutMs: 120_000,
    ...rateLimits.codeLookup,
  });

  function sendJson(req, res, statusCode, body, extraHeaders = {}) {
    applySecurityHeaders(req, res, { isApi: true, enableHsts });
    for (const [k, v] of Object.entries(extraHeaders)) {
      res.setHeader(k, v);
    }
    const payload = JSON.stringify(body);
    res.writeHead(statusCode, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(payload),
    });
    res.end(payload);
  }

  function sendText(req, res, statusCode, text, contentType = 'text/plain; charset=utf-8', isApi = false) {
    applySecurityHeaders(req, res, { isApi, enableHsts });
    res.writeHead(statusCode, {
      'Content-Type': contentType,
      'Content-Length': Buffer.byteLength(text),
    });
    res.end(text);
  }

  function serveFile(req, res, filePath, contentType, immutable = false) {
    if (!fs.existsSync(filePath)) {
      sendText(req, res, 404, 'Not found');
      return;
    }
    const content = fs.readFileSync(filePath);
    applySecurityHeaders(req, res, { isApi: false, enableHsts });
    res.setHeader(
      'Cache-Control',
      immutable ? 'public, max-age=31536000, immutable' : 'no-cache',
    );
    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': content.length,
    });
    if ((req.method || 'GET').toUpperCase() === 'HEAD') {
      res.end();
      return;
    }
    res.end(content);
  }

  const handler = async (req, res) => {
    try {
      const method = (req.method || 'GET').toUpperCase();
      const rawUrl = req.url || '/';

      // Reject raw traversal probes before URL normalization can collapse them
      if (/(^|\/)\.\.(\/|$)|%2e%2e|\0/i.test(rawUrl)) {
        sendText(req, res, 404, 'Not found');
        return;
      }

      let pathname;
      try {
        pathname = new URL(rawUrl, 'http://localhost').pathname;
      } catch {
        sendJson(req, res, 400, { error: 'Malformed URL' });
        return;
      }

      const ip = getClientIp(req, trustProxy);

      // 1. Health check
      if (pathname === '/api/health') {
        if (method !== 'GET' && method !== 'HEAD') {
          sendJson(req, res, 405, { error: 'Method not allowed' }, { Allow: 'GET, HEAD' });
          return;
        }
        if (method === 'HEAD') {
          const payload = JSON.stringify({ status: 'ok' });
          applySecurityHeaders(req, res, { isApi: true, enableHsts });
          res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': Buffer.byteLength(payload),
          });
          res.end();
          return;
        }
        sendJson(req, res, 200, { status: 'ok' });
        return;
      }

      // 2. Create clip: POST /api/clips
      if (pathname === '/api/clips') {
        if (method !== 'POST') {
          sendJson(req, res, 405, { error: 'Method not allowed' }, { Allow: 'POST' });
          return;
        }
        const rl = createLimiter.check(ip);
        if (!rl.allowed) {
          sendJson(
            req,
            res,
            429,
            { error: 'Too many clips created. Please wait before trying again.' },
            { 'Retry-After': String(rl.retryAfterSeconds) },
          );
          return;
        }
        const body = await readJsonBody(req);
        const validation = validateCreateClipPayload(body);
        if (!validation.ok) {
          sendJson(req, res, 400, { error: validation.error });
          return;
        }
        try {
          const created = store.create(validation.value);
          sendJson(req, res, 201, created);
        } catch (err) {
          if (String(err?.message || '').includes('UNIQUE constraint failed')) {
            sendJson(req, res, 409, { error: 'Code collision; please regenerate and retry.' });
            return;
          }
          throw err;
        }
        return;
      }

      // 3. Read-only clip meta: GET /api/clips/:id/meta (NEVER burns!)
      const metaMatch = pathname.match(/^\/api\/clips\/([^/]+)\/meta$/);
      if (metaMatch) {
        if (method !== 'GET') {
          sendJson(req, res, 405, { error: 'Method not allowed' }, { Allow: 'GET' });
          return;
        }
        const rl = claimLimiter.check(ip);
        if (!rl.allowed) {
          sendJson(
            req,
            res,
            429,
            { error: 'Rate limit exceeded' },
            { 'Retry-After': String(rl.retryAfterSeconds) },
          );
          return;
        }
        let id;
        try {
          id = decodeURIComponent(metaMatch[1]);
        } catch {
          sendJson(req, res, 400, { error: 'Invalid clip ID encoding' });
          return;
        }
        if (!validateClipId(id)) {
          sendJson(req, res, 400, { error: 'Invalid clip ID format' });
          return;
        }
        const meta = store.getMeta(id);
        if (!meta) {
          sendJson(req, res, 404, { error: 'Clip not found, expired, or already burned' });
          return;
        }
        sendJson(req, res, 200, meta);
        return;
      }

      // 4. Atomic claim/burn by ID: POST /api/clips/:id/claim
      const claimMatch = pathname.match(/^\/api\/clips\/([^/]+)\/claim$/);
      if (claimMatch) {
        if (method !== 'POST') {
          sendJson(req, res, 405, { error: 'Method not allowed' }, { Allow: 'POST' });
          return;
        }
        if (req.headers['x-clipvault-claim'] !== '1') {
          sendJson(req, res, 403, { error: 'Missing required X-ClipVault-Claim header' });
          return;
        }
        const rl = claimLimiter.check(ip);
        if (!rl.allowed) {
          sendJson(
            req,
            res,
            429,
            { error: 'Rate limit exceeded' },
            { 'Retry-After': String(rl.retryAfterSeconds) },
          );
          return;
        }
        let id;
        try {
          id = decodeURIComponent(claimMatch[1]);
        } catch {
          sendJson(req, res, 400, { error: 'Invalid clip ID encoding' });
          return;
        }
        if (!validateClipId(id)) {
          sendJson(req, res, 400, { error: 'Invalid clip ID format' });
          return;
        }
        const clip = store.claimById(id);
        if (!clip) {
          sendJson(req, res, 404, { error: 'Clip not found, expired, or already burned' });
          return;
        }
        sendJson(req, res, 200, clip);
        return;
      }

      // 5. Manual delete with deleteToken: DELETE /api/clips/:id
      const clipIdMatch = pathname.match(/^\/api\/clips\/([^/]+)$/);
      if (clipIdMatch) {
        if (method !== 'DELETE') {
          sendJson(req, res, 405, { error: 'Method not allowed' }, { Allow: 'DELETE' });
          return;
        }
        let id;
        try {
          id = decodeURIComponent(clipIdMatch[1]);
        } catch {
          sendJson(req, res, 400, { error: 'Invalid clip ID encoding' });
          return;
        }
        if (!validateClipId(id)) {
          sendJson(req, res, 400, { error: 'Invalid clip ID format' });
          return;
        }
        const deleteToken = String(req.headers['x-delete-token'] || '');
        if (!validateDeleteToken(deleteToken)) {
          sendJson(req, res, 401, { error: 'Missing or invalid X-Delete-Token header' });
          return;
        }
        const deleted = store.deleteByToken(id, deleteToken);
        if (!deleted) {
          sendJson(req, res, 403, { error: 'Invalid delete token or clip not found' });
          return;
        }
        sendJson(req, res, 200, { deleted: true });
        return;
      }

      // 6. Short-code read-only meta: POST /api/codes/meta
      if (pathname === '/api/codes/meta') {
        if (method !== 'POST') {
          sendJson(req, res, 405, { error: 'Method not allowed' }, { Allow: 'POST' });
          return;
        }
        const rl = codeLookupLimiter.check(ip);
        if (!rl.allowed) {
          sendJson(
            req,
            res,
            429,
            { error: 'Too many code lookup attempts. Temporarily locked for security.' },
            { 'Retry-After': String(rl.retryAfterSeconds) },
          );
          return;
        }
        const body = await readJsonBody(req);
        if (!validateLookupHash(body?.lookupHash)) {
          codeLookupLimiter.recordFailure(ip);
          sendJson(req, res, 400, { error: 'Invalid lookupHash format' });
          return;
        }
        const meta = store.getMetaByLookupHash(body.lookupHash);
        if (!meta) {
          codeLookupLimiter.recordFailure(ip);
          sendJson(req, res, 404, { error: 'No active clip matches that code' });
          return;
        }
        codeLookupLimiter.recordSuccess(ip);
        sendJson(req, res, 200, meta);
        return;
      }

      // 7. Short-code atomic claim: POST /api/codes/claim
      if (pathname === '/api/codes/claim') {
        if (method !== 'POST') {
          sendJson(req, res, 405, { error: 'Method not allowed' }, { Allow: 'POST' });
          return;
        }
        if (req.headers['x-clipvault-claim'] !== '1') {
          sendJson(req, res, 403, { error: 'Missing required X-ClipVault-Claim header' });
          return;
        }
        const rl = codeLookupLimiter.check(ip);
        if (!rl.allowed) {
          sendJson(
            req,
            res,
            429,
            { error: 'Too many code lookup attempts. Temporarily locked for security.' },
            { 'Retry-After': String(rl.retryAfterSeconds) },
          );
          return;
        }
        const body = await readJsonBody(req);
        if (!validateLookupHash(body?.lookupHash)) {
          codeLookupLimiter.recordFailure(ip);
          sendJson(req, res, 400, { error: 'Invalid lookupHash format' });
          return;
        }
        const clip = store.claimByLookupHash(body.lookupHash);
        if (!clip) {
          codeLookupLimiter.recordFailure(ip);
          sendJson(req, res, 404, { error: 'No active clip matches that code' });
          return;
        }
        codeLookupLimiter.recordSuccess(ip);
        sendJson(req, res, 200, clip);
        return;
      }

      // 8. Vue SPA shell: GET/HEAD / or /c/:id (NEVER burns!)
      if (
        (method === 'GET' || method === 'HEAD') &&
        (pathname === '/' || pathname === '/index.html' || /^\/c\/[A-Za-z0-9_-]{22,44}$/.test(pathname))
      ) {
        serveFile(req, res, indexHtmlPath, 'text/html; charset=utf-8', false);
        return;
      }

      // 9. Strictly allowlisted Vite production assets (/assets/*.js|css|svg)
      if ((method === 'GET' || method === 'HEAD') && /^\/assets\/[A-Za-z0-9._-]+\.(js|css|svg)$/.test(pathname)) {
        const fileName = pathname.slice('/assets/'.length);
        const resolvedFile = path.resolve(resolvedAssetsDir, fileName);
        if (resolvedFile.startsWith(resolvedAssetsDir + path.sep)) {
          const ext = path.extname(fileName);
          const mime = ASSET_MIME_TYPES[ext];
          if (mime) {
            serveFile(req, res, resolvedFile, mime, true);
            return;
          }
        }
      }

      if (pathname.startsWith('/api/')) {
        sendJson(req, res, 404, { error: 'Endpoint not found' });
        return;
      }
      sendText(req, res, 404, 'Not found');
    } catch (err) {
      if (err instanceof HttpError) {
        const extraHeaders = err.status === 413 ? { Connection: 'close' } : {};
        sendJson(req, res, err.status, { error: err.message }, extraHeaders);
        if (err.status === 413) {
          req.resume();
          res.once('finish', () => req.socket?.destroy());
        }
        return;
      }
      // Never leak stack traces or internal DB details to clients
      sendJson(req, res, 500, { error: 'Internal server error' });
    }
  };

  handler.limiters = { createLimiter, claimLimiter, codeLookupLimiter };
  return handler;
}
