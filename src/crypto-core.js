export const PROTOCOL_VERSION = 'clipvault-v1';
export const PBKDF2_ITERATIONS = 310_000;
export const CODE_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
export const CODE_LENGTH = 8;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function getCrypto() {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API is unavailable in this environment (HTTPS or localhost required)');
  }
  return globalThis.crypto;
}

export function bytesToBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunkSize = 8192;
  for (let i = 0; i < arr.length; i += chunkSize) {
    const chunk = arr.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) {
    throw new Error('Invalid base64url string');
  }
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function generateKeyBytes(length = 32) {
  const bytes = new Uint8Array(length);
  getCrypto().getRandomValues(bytes);
  return bytes;
}

export function generateShortCode() {
  const cryptoApi = getCrypto();
  const alphabetLen = CODE_ALPHABET.length;
  const maxUnbiased = Math.floor(256 / alphabetLen) * alphabetLen;
  const chars = [];
  const buf = new Uint8Array(16);

  while (chars.length < CODE_LENGTH) {
    cryptoApi.getRandomValues(buf);
    for (let i = 0; i < buf.length && chars.length < CODE_LENGTH; i++) {
      if (buf[i] < maxUnbiased) {
        chars.push(CODE_ALPHABET[buf[i] % alphabetLen]);
      }
    }
  }
  return `${chars.slice(0, 4).join('')}-${chars.slice(4, 8).join('')}`;
}

export function normalizeShortCode(code) {
  if (typeof code !== 'string') return '';
  return code.toUpperCase().replace(/[^A-Z0-9]/g, '');
}

export async function computeLookupHash(code) {
  const normalized = normalizeShortCode(code);
  const data = encoder.encode(`${PROTOCOL_VERSION}-lookup:${normalized}`);
  const digest = await getCrypto().subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function deriveAesKeyFromMaterial(materialBytes, saltBytes, iterations, usages) {
  const subtle = getCrypto().subtle;
  const baseKey = await subtle.importKey('raw', materialBytes, 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  );
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

export async function encryptLinkClip(plaintext, passphrase = '') {
  if (typeof plaintext !== 'string' || plaintext.length === 0) {
    throw new Error('Plaintext must be a non-empty string');
  }
  const subtle = getCrypto().subtle;
  const rawKey = generateKeyBytes(32);
  const iv = generateKeyBytes(12);
  const hasPassphrase = typeof passphrase === 'string' && passphrase.length > 0;

  let aesKey;
  let saltB64 = null;
  let kdfIterations = null;

  if (hasPassphrase) {
    const salt = generateKeyBytes(16);
    saltB64 = bytesToBase64Url(salt);
    kdfIterations = PBKDF2_ITERATIONS;
    const material = concatBytes(rawKey, encoder.encode(`:${passphrase}`));
    aesKey = await deriveAesKeyFromMaterial(material, salt, kdfIterations, ['encrypt']);
  } else {
    aesKey = await subtle.importKey('raw', rawKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  }

  const aad = encoder.encode(`${PROTOCOL_VERSION}:link`);
  const cipherBuffer = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    encoder.encode(plaintext),
  );

  return {
    fragmentKey: bytesToBase64Url(rawKey),
    payload: {
      version: PROTOCOL_VERSION,
      accessMode: 'link',
      ciphertext: bytesToBase64Url(new Uint8Array(cipherBuffer)),
      iv: bytesToBase64Url(iv),
      salt: saltB64,
      kdfIterations,
      hasPassphrase,
    },
  };
}

export async function decryptLinkClip(payload, fragmentKey, passphrase = '') {
  if (!payload || payload.version !== PROTOCOL_VERSION) {
    throw new Error('Unsupported clip version');
  }
  const rawKey = base64UrlToBytes(fragmentKey);
  if (rawKey.length !== 32) {
    throw new Error('Invalid decryption key length');
  }
  const iv = base64UrlToBytes(payload.iv);
  if (iv.length !== 12) {
    throw new Error('Invalid IV length');
  }
  const ciphertext = base64UrlToBytes(payload.ciphertext);
  const subtle = getCrypto().subtle;

  let aesKey;
  if (payload.hasPassphrase) {
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
      throw new Error('Passphrase is required');
    }
    const salt = base64UrlToBytes(payload.salt);
    const iterations = Number(payload.kdfIterations);
    if (salt.length !== 16 || !Number.isInteger(iterations) || iterations < 100_000) {
      throw new Error('Invalid KDF parameters');
    }
    const material = concatBytes(rawKey, encoder.encode(`:${passphrase}`));
    aesKey = await deriveAesKeyFromMaterial(material, salt, iterations, ['decrypt']);
  } else {
    aesKey = await subtle.importKey('raw', rawKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  }

  const aad = encoder.encode(`${PROTOCOL_VERSION}:link`);
  const plainBuffer = await subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    ciphertext,
  );
  return decoder.decode(plainBuffer);
}

export async function encryptCodeClip(plaintext, passphrase = '') {
  if (typeof plaintext !== 'string' || plaintext.length === 0) {
    throw new Error('Plaintext must be a non-empty string');
  }
  const shortCode = generateShortCode();
  const normalized = normalizeShortCode(shortCode);
  const lookupHash = await computeLookupHash(normalized);
  const iv = generateKeyBytes(12);
  const salt = generateKeyBytes(16);
  const hasPassphrase = typeof passphrase === 'string' && passphrase.length > 0;
  const material = encoder.encode(`${normalized}:${hasPassphrase ? passphrase : ''}`);
  const aesKey = await deriveAesKeyFromMaterial(material, salt, PBKDF2_ITERATIONS, ['encrypt']);

  const aad = encoder.encode(`${PROTOCOL_VERSION}:code`);
  const cipherBuffer = await getCrypto().subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    encoder.encode(plaintext),
  );

  return {
    shortCode,
    lookupHash,
    payload: {
      version: PROTOCOL_VERSION,
      accessMode: 'code',
      lookupHash,
      ciphertext: bytesToBase64Url(new Uint8Array(cipherBuffer)),
      iv: bytesToBase64Url(iv),
      salt: bytesToBase64Url(salt),
      kdfIterations: PBKDF2_ITERATIONS,
      hasPassphrase,
    },
  };
}

export async function decryptCodeClip(payload, shortCode, passphrase = '') {
  if (!payload || payload.version !== PROTOCOL_VERSION) {
    throw new Error('Unsupported clip version');
  }
  const normalized = normalizeShortCode(shortCode);
  if (normalized.length !== CODE_LENGTH) {
    throw new Error('Invalid retrieval code format');
  }
  const iv = base64UrlToBytes(payload.iv);
  const salt = base64UrlToBytes(payload.salt);
  const iterations = Number(payload.kdfIterations);
  if (iv.length !== 12 || salt.length !== 16 || !Number.isInteger(iterations) || iterations < 100_000) {
    throw new Error('Invalid cryptographic parameters');
  }
  if (payload.hasPassphrase && (!passphrase || typeof passphrase !== 'string')) {
    throw new Error('Passphrase is required');
  }

  const material = encoder.encode(`${normalized}:${payload.hasPassphrase ? passphrase : ''}`);
  const aesKey = await deriveAesKeyFromMaterial(material, salt, iterations, ['decrypt']);
  const aad = encoder.encode(`${PROTOCOL_VERSION}:code`);
  const plainBuffer = await getCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    base64UrlToBytes(payload.ciphertext),
  );
  return decoder.decode(plainBuffer);
}
