import { createHash, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'

const scrypt = promisify(scryptCallback)
const SCRYPT_OPTIONS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }
const KEY_LENGTH = 64

export async function hashPassword(password) {
  const salt = randomBytes(16)
  const digest = await scrypt(password, salt, KEY_LENGTH, SCRYPT_OPTIONS)
  return `scrypt-v1:${salt.toString('hex')}:${digest.toString('hex')}`
}

export async function verifyPassword(password, encoded) {
  const [scheme, saltHex, digestHex] = String(encoded).split(':')
  if (scheme !== 'scrypt-v1' || !saltHex || !digestHex) return false
  const expected = Buffer.from(digestHex, 'hex')
  if (expected.length !== KEY_LENGTH) return false
  const actual = await scrypt(password, Buffer.from(saltHex, 'hex'), KEY_LENGTH, SCRYPT_OPTIONS)
  return timingSafeEqual(actual, expected)
}

export function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex')
}

// Compares fixed-length digests so neither length nor content leaks by timing.
export function safeEqual(a, b) {
  return timingSafeEqual(createHash('sha256').update(String(a)).digest(), createHash('sha256').update(String(b)).digest())
}

export function verifyApiToken(token, expectedHash) {
  if (!token || !expectedHash) return false
  return safeEqual(sha256Hex(token), expectedHash.toLowerCase())
}

export class Sessions {
  #sessions = new Map()

  constructor({ ttlMs = 12 * 60 * 60 * 1000 } = {}) {
    this.ttlMs = ttlMs
  }

  create(now = Date.now()) {
    const token = randomBytes(32).toString('base64url')
    this.#sessions.set(token, now + this.ttlMs)
    return token
  }

  valid(token, now = Date.now()) {
    if (!token) return false
    const expiresAt = this.#sessions.get(token)
    if (!expiresAt) return false
    if (expiresAt <= now) {
      this.#sessions.delete(token)
      return false
    }
    return true
  }

  destroy(token) {
    this.#sessions.delete(token)
  }

  prune(now = Date.now()) {
    for (const [token, expiresAt] of this.#sessions) if (expiresAt <= now) this.#sessions.delete(token)
  }
}

// Fixed-window limiter keyed by client address.
export class RateLimiter {
  #hits = new Map()

  constructor({ limit, windowMs }) {
    this.limit = limit
    this.windowMs = windowMs
  }

  blocked(key, now = Date.now()) {
    const entry = this.#hits.get(key)
    return Boolean(entry && entry.resetAt > now && entry.count >= this.limit)
  }

  hit(key, now = Date.now()) {
    const entry = this.#hits.get(key)
    if (!entry || entry.resetAt <= now) this.#hits.set(key, { count: 1, resetAt: now + this.windowMs })
    else entry.count += 1
  }

  prune(now = Date.now()) {
    for (const [key, entry] of this.#hits) if (entry.resetAt <= now) this.#hits.delete(key)
  }
}
