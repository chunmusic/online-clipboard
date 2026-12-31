import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

function sha256Hex(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class ClipStore {
  constructor(dbPath = ':memory:', { clock = () => Date.now() } = {}) {
    this.clock = clock;
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = NORMAL;');
    }
    this.db.exec('PRAGMA secure_delete = ON;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS clips (
        id TEXT PRIMARY KEY,
        lookup_hash TEXT UNIQUE,
        version TEXT NOT NULL,
        access_mode TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        iv TEXT NOT NULL,
        salt TEXT,
        kdf_iterations INTEGER,
        has_passphrase INTEGER NOT NULL,
        burn_after_read INTEGER NOT NULL,
        max_views INTEGER,
        views_used INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        delete_token_hash TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_clips_expires_at ON clips(expires_at);
    `);

    this.stmts = {
      insert: this.db.prepare(`
        INSERT INTO clips (
          id, lookup_hash, version, access_mode, ciphertext, iv, salt,
          kdf_iterations, has_passphrase, burn_after_read, max_views,
          views_used, expires_at, created_at, delete_token_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
      `),
      selectById: this.db.prepare('SELECT * FROM clips WHERE id = ?'),
      selectByLookupHash: this.db.prepare('SELECT * FROM clips WHERE lookup_hash = ?'),
      incrementViews: this.db.prepare('UPDATE clips SET views_used = ? WHERE id = ?'),
      deleteById: this.db.prepare('DELETE FROM clips WHERE id = ?'),
      purgeExpired: this.db.prepare('DELETE FROM clips WHERE expires_at <= ?'),
      countActive: this.db.prepare('SELECT COUNT(*) AS cnt FROM clips WHERE expires_at > ?'),
    };
  }

  create(clip) {
    const now = this.clock();
    const id = crypto.randomBytes(16).toString('base64url'); // 128-bit unguessable ID
    const deleteToken = crypto.randomBytes(24).toString('base64url'); // 192-bit delete secret
    const deleteTokenHash = sha256Hex(deleteToken);
    const expiresAt = now + clip.ttlSeconds * 1000;

    this.stmts.insert.run(
      id,
      clip.lookupHash ?? null,
      clip.version,
      clip.accessMode,
      clip.ciphertext,
      clip.iv,
      clip.salt ?? null,
      clip.kdfIterations ?? null,
      clip.hasPassphrase ? 1 : 0,
      clip.burnAfterRead ? 1 : 0,
      clip.maxViews ?? null,
      expiresAt,
      now,
      deleteTokenHash,
    );

    return {
      id,
      deleteToken,
      expiresAt,
      createdAt: now,
      burnAfterRead: Boolean(clip.burnAfterRead),
      maxViews: clip.maxViews ?? null,
      accessMode: clip.accessMode,
    };
  }

  #formatMeta(row) {
    const remainingViews =
      row.max_views === null ? null : Math.max(0, Number(row.max_views) - Number(row.views_used));
    return {
      exists: true,
      id: row.id,
      version: row.version,
      accessMode: row.access_mode,
      hasPassphrase: row.has_passphrase === 1,
      burnAfterRead: row.burn_after_read === 1,
      remainingViews,
      maxViews: row.max_views === null ? null : Number(row.max_views),
      expiresAt: Number(row.expires_at),
      createdAt: Number(row.created_at),
    };
  }

  getMeta(id) {
    const now = this.clock();
    const row = this.stmts.selectById.get(id);
    if (!row) return null;
    if (Number(row.expires_at) <= now) {
      this.stmts.deleteById.run(row.id);
      return null;
    }
    return this.#formatMeta(row);
  }

  getMetaByLookupHash(lookupHash) {
    const now = this.clock();
    const row = this.stmts.selectByLookupHash.get(lookupHash);
    if (!row) return null;
    if (Number(row.expires_at) <= now) {
      this.stmts.deleteById.run(row.id);
      return null;
    }
    return this.#formatMeta(row);
  }

  #atomicClaim(selectFn) {
    const now = this.clock();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = selectFn();
      if (!row) {
        this.db.exec('COMMIT');
        return null;
      }

      if (Number(row.expires_at) <= now) {
        this.stmts.deleteById.run(row.id);
        this.db.exec('COMMIT');
        return null;
      }

      const maxViews = row.max_views === null ? null : Number(row.max_views);
      const nextViews = Number(row.views_used) + 1;
      if (maxViews !== null && Number(row.views_used) >= maxViews) {
        this.stmts.deleteById.run(row.id);
        this.db.exec('COMMIT');
        return null;
      }

      const shouldBurn = row.burn_after_read === 1 || (maxViews !== null && nextViews >= maxViews);
      if (shouldBurn) {
        this.stmts.deleteById.run(row.id);
      } else {
        this.stmts.incrementViews.run(nextViews, row.id);
      }
      this.db.exec('COMMIT');

      return {
        id: row.id,
        version: row.version,
        accessMode: row.access_mode,
        ciphertext: row.ciphertext,
        iv: row.iv,
        salt: row.salt ?? null,
        kdfIterations: row.kdf_iterations === null ? null : Number(row.kdf_iterations),
        hasPassphrase: row.has_passphrase === 1,
        burnAfterRead: row.burn_after_read === 1,
        burned: shouldBurn,
        remainingViews: shouldBurn ? 0 : maxViews === null ? null : Math.max(0, maxViews - nextViews),
        expiresAt: Number(row.expires_at),
      };
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  claimById(id) {
    return this.#atomicClaim(() => this.stmts.selectById.get(id));
  }

  claimByLookupHash(lookupHash) {
    return this.#atomicClaim(() => this.stmts.selectByLookupHash.get(lookupHash));
  }

  deleteByToken(id, deleteToken) {
    const row = this.stmts.selectById.get(id);
    if (!row) return false;
    const candidateHash = sha256Hex(deleteToken);
    if (!timingSafeHexEqual(candidateHash, row.delete_token_hash)) {
      return false;
    }
    const res = this.stmts.deleteById.run(id);
    return Number(res.changes) > 0;
  }

  purgeExpired() {
    const res = this.stmts.purgeExpired.run(this.clock());
    return Number(res.changes);
  }

  countActive() {
    const row = this.stmts.countActive.get(this.clock());
    return Number(row?.cnt ?? 0);
  }

  close() {
    this.db.close();
  }
}
