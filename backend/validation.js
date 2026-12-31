export const PROTOCOL_VERSION = 'online-clipboard-v1';
export const MAX_CIPHERTEXT_B64_LENGTH = 200_000;
export const MIN_TTL_SECONDS = 60;
export const MAX_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days
export const MAX_ALLOWED_VIEWS = 100;
export const MIN_KDF_ITERATIONS = 100_000;
export const MAX_KDF_ITERATIONS = 1_000_000;

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const CLIP_ID_RE = /^[A-Za-z0-9_-]{22,44}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

function decodedByteLength(b64url) {
  if (typeof b64url !== 'string' || b64url.length === 0 || !BASE64URL_RE.test(b64url)) {
    return -1;
  }
  const rem = b64url.length % 4;
  if (rem === 1) return -1;
  return Math.floor((b64url.length * 3) / 4);
}

export function validateClipId(id) {
  return typeof id === 'string' && CLIP_ID_RE.test(id);
}

export function validateLookupHash(hash) {
  return typeof hash === 'string' && SHA256_HEX_RE.test(hash);
}

export function validateDeleteToken(token) {
  return typeof token === 'string' && BASE64URL_RE.test(token) && token.length >= 32 && token.length <= 128;
}

export function validateCreateClipPayload(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, error: 'Request body must be a JSON object' };
  }

  if (body.version !== PROTOCOL_VERSION) {
    return { ok: false, error: `Unsupported protocol version; expected ${PROTOCOL_VERSION}` };
  }

  const accessMode = body.accessMode === 'code' ? 'code' : body.accessMode === 'link' ? 'link' : null;
  if (!accessMode) {
    return { ok: false, error: 'accessMode must be "link" or "code"' };
  }

  if (typeof body.ciphertext !== 'string' || body.ciphertext.length > MAX_CIPHERTEXT_B64_LENGTH) {
    return { ok: false, error: 'ciphertext exceeds maximum allowed size or is missing' };
  }
  const cipherLen = decodedByteLength(body.ciphertext);
  if (cipherLen < 16) {
    return { ok: false, error: 'ciphertext must be valid base64url containing at least an AES-GCM auth tag' };
  }

  if (decodedByteLength(body.iv) !== 12) {
    return { ok: false, error: 'iv must be a 12-byte base64url string' };
  }

  const hasPassphrase = Boolean(body.hasPassphrase);
  const needsKdf = accessMode === 'code' || hasPassphrase;

  let salt = null;
  let kdfIterations = null;
  if (needsKdf) {
    if (decodedByteLength(body.salt) !== 16) {
      return { ok: false, error: 'salt must be a 16-byte base64url string when passphrase or code mode is used' };
    }
    if (
      !Number.isInteger(body.kdfIterations) ||
      body.kdfIterations < MIN_KDF_ITERATIONS ||
      body.kdfIterations > MAX_KDF_ITERATIONS
    ) {
      return {
        ok: false,
        error: `kdfIterations must be an integer between ${MIN_KDF_ITERATIONS} and ${MAX_KDF_ITERATIONS}`,
      };
    }
    salt = body.salt;
    kdfIterations = body.kdfIterations;
  } else if (body.salt !== undefined && body.salt !== null) {
    return { ok: false, error: 'salt must be omitted when KDF is not used' };
  }

  let lookupHash = null;
  if (accessMode === 'code') {
    if (!validateLookupHash(body.lookupHash)) {
      return { ok: false, error: 'lookupHash must be a 64-char lowercase hex SHA-256 hash in code mode' };
    }
    lookupHash = body.lookupHash;
  } else if (body.lookupHash !== undefined && body.lookupHash !== null) {
    return { ok: false, error: 'lookupHash is only allowed in code mode' };
  }

  const ttlSeconds = Number(body.ttlSeconds);
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < MIN_TTL_SECONDS || ttlSeconds > MAX_TTL_SECONDS) {
    return {
      ok: false,
      error: `ttlSeconds must be an integer between ${MIN_TTL_SECONDS} and ${MAX_TTL_SECONDS}`,
    };
  }

  const burnAfterRead = body.burnAfterRead === undefined ? true : Boolean(body.burnAfterRead);
  let maxViews = null;
  if (body.maxViews !== undefined && body.maxViews !== null) {
    const parsedMax = Number(body.maxViews);
    if (!Number.isInteger(parsedMax) || parsedMax < 1 || parsedMax > MAX_ALLOWED_VIEWS) {
      return { ok: false, error: `maxViews must be an integer between 1 and ${MAX_ALLOWED_VIEWS}` };
    }
    maxViews = burnAfterRead ? 1 : parsedMax;
  } else if (burnAfterRead) {
    maxViews = 1;
  }

  return {
    ok: true,
    value: {
      version: PROTOCOL_VERSION,
      accessMode,
      lookupHash,
      ciphertext: body.ciphertext,
      iv: body.iv,
      salt,
      kdfIterations,
      hasPassphrase,
      ttlSeconds,
      burnAfterRead,
      maxViews,
    },
  };
}
