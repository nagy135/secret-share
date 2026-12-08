import { randomBytes } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'

const SCHEMA = `
CREATE TABLE IF NOT EXISTS shares (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  size INTEGER NOT NULL,
  ciphertext BLOB,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  max_views INTEGER NOT NULL,
  views INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'consumed', 'expired', 'deleted')),
  closed_at INTEGER
);
CREATE INDEX IF NOT EXISTS shares_status_expiry ON shares (status, expires_at);
CREATE INDEX IF NOT EXISTS shares_created ON shares (created_at);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  share_id TEXT NOT NULL REFERENCES shares (id),
  at INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('created', 'viewed', 'consumed', 'expired', 'deleted')),
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS events_share ON events (share_id, at);
`

const SHARE_COLUMNS = 'id, label, size, created_at, expires_at, max_views, views, status, closed_at'

export function newShareId() {
  return randomBytes(16).toString('base64url')
}

function toShare(row) {
  return {
    id: row.id,
    label: row.label,
    size: row.size,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    maxViews: row.max_views,
    views: row.views,
    remainingViews: row.status === 'active' ? row.max_views - row.views : 0,
    status: row.status,
    closedAt: row.closed_at ?? null,
  }
}

function toEvent(row) {
  return { at: row.at, kind: row.kind, ip: row.ip ?? null, userAgent: row.user_agent ?? null }
}

export function openStore(path) {
  const db = new DatabaseSync(path)
  db.exec('PRAGMA journal_mode = WAL; PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON;')
  db.exec(SCHEMA)

  const statements = {
    insert: db.prepare(
      `INSERT INTO shares (id, label, size, ciphertext, created_at, expires_at, max_views)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ),
    get: db.prepare(`SELECT ${SHARE_COLUMNS} FROM shares WHERE id = ?`),
    getWithBlob: db.prepare(`SELECT ${SHARE_COLUMNS}, ciphertext FROM shares WHERE id = ?`),
    list: db.prepare(`SELECT ${SHARE_COLUMNS} FROM shares ORDER BY created_at DESC, rowid DESC LIMIT ?`),
    events: db.prepare('SELECT at, kind, ip, user_agent FROM events WHERE share_id = ? ORDER BY at, id'),
    event: db.prepare('INSERT INTO events (share_id, at, kind, ip, user_agent) VALUES (?, ?, ?, ?, ?)'),
    view: db.prepare('UPDATE shares SET views = views + 1 WHERE id = ?'),
    close: db.prepare(
      `UPDATE shares SET status = ?, ciphertext = NULL, closed_at = ? WHERE id = ? AND status = 'active'`,
    ),
    due: db.prepare(`SELECT id FROM shares WHERE status = 'active' AND expires_at <= ?`),
  }

  function transaction(fn) {
    db.exec('BEGIN IMMEDIATE')
    try {
      const result = fn()
      db.exec('COMMIT')
      return result
    } catch (error) {
      db.exec('ROLLBACK')
      throw error
    }
  }

  function close(id, status, now, meta = {}) {
    const changed = statements.close.run(status, now, id).changes > 0
    if (changed) statements.event.run(id, now, status, meta.ip ?? null, meta.userAgent ?? null)
    return changed
  }

  // Expired shares are closed lazily on access and by the periodic sweep.
  function expireIfDue(row, now) {
    if (row.status === 'active' && row.expires_at <= now) {
      close(row.id, 'expired', now)
      return true
    }
    return false
  }

  return {
    create({ label, ciphertext, ttlMs, maxViews, now = Date.now(), ip, userAgent }) {
      const id = newShareId()
      transaction(() => {
        statements.insert.run(id, label, ciphertext.length, ciphertext, now, now + ttlMs, maxViews)
        statements.event.run(id, now, 'created', ip ?? null, userAgent ?? null)
      })
      return toShare(statements.get.get(id))
    },

    get(id, now = Date.now()) {
      return transaction(() => {
        const row = statements.get.get(id)
        if (!row) return null
        expireIfDue(row, now)
        return toShare(statements.get.get(id))
      })
    },

    events(id) {
      return statements.events.all(id).map(toEvent)
    },

    list({ limit = 200, now = Date.now() } = {}) {
      this.expireDue(now)
      return statements.list.all(limit).map((row) => ({ ...toShare(row), events: this.events(row.id) }))
    },

    // Counts one view and returns the ciphertext. The final permitted view
    // removes the ciphertext in the same transaction.
    reveal(id, { now = Date.now(), ip, userAgent } = {}) {
      return transaction(() => {
        const row = statements.getWithBlob.get(id)
        if (!row || row.status !== 'active' || expireIfDue(row, now)) return null

        statements.view.run(id)
        statements.event.run(id, now, 'viewed', ip ?? null, userAgent ?? null)
        const remainingViews = row.max_views - row.views - 1
        if (remainingViews <= 0) close(id, 'consumed', now)
        return { ciphertext: Buffer.from(row.ciphertext), remainingViews }
      })
    },

    delete(id, { now = Date.now(), ip, userAgent } = {}) {
      return transaction(() => close(id, 'deleted', now, { ip, userAgent }))
    },

    expireDue(now = Date.now()) {
      return transaction(() => {
        const ids = statements.due.all(now).map((row) => row.id)
        for (const id of ids) close(id, 'expired', now)
        return ids.length
      })
    },

    close() {
      db.close()
    },
  }
}
