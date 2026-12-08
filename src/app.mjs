import { readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { RateLimiter, safeEqual, Sessions, verifyApiToken, verifyPassword } from './auth.mjs'
import { dashboardPage, gonePage, loginPage, notFoundPage, viewerPage } from './views.mjs'

const PUBLIC_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'public')
const STATIC_FILES = {
  'app.css': 'text/css; charset=utf-8',
  'viewer.js': 'text/javascript; charset=utf-8',
  'envelope.js': 'text/javascript; charset=utf-8',
  'favicon.svg': 'image/svg+xml',
}

const SHARE_ID = /^[A-Za-z0-9_-]{22}$/

export const LIMITS = {
  maxCiphertextBytes: 10 * 1024 * 1024,
  maxApiBodyBytes: 15 * 1024 * 1024,
  maxFormBytes: 8 * 1024,
  maxLabelLength: 120,
  defaultTtlSeconds: 24 * 60 * 60,
  minTtlSeconds: 60,
  maxTtlSeconds: 30 * 24 * 60 * 60,
  defaultMaxViews: 1,
  maxViews: 20,
}

// Every public page is uncacheable, unframeable and may load only its own
// scripts. Shared HTML renders in a sandboxed srcdoc iframe that inherits this
// policy, so it cannot run scripts or contact other hosts.
const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; " +
    "font-src data:; connect-src 'self'; frame-src 'self' blob:; media-src blob:; form-action 'self'; " +
    "base-uri 'none'; frame-ancestors 'none'",
  'Cache-Control': 'no-store',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
  // no-referrer would make browsers send `Origin: null` on same-origin form posts.
  'Referrer-Policy': 'same-origin',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'X-Robots-Tag': 'noindex, nofollow, noarchive',
}

class HttpError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, { ...SECURITY_HEADERS, ...headers })
  res.end(body)
}

function sendHtml(res, status, html, headers = {}) {
  send(res, status, html, { 'Content-Type': 'text/html; charset=utf-8', ...headers })
}

function sendJson(res, status, value, headers = {}) {
  send(res, status, JSON.stringify(value), { 'Content-Type': 'application/json; charset=utf-8', ...headers })
}

function redirect(res, location, headers = {}) {
  send(res, 303, '', { Location: location, ...headers })
}

async function readBody(req, limit) {
  const declared = Number(req.headers['content-length'])
  if (declared > limit) throw new HttpError(413, 'Request body is too large')
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > limit) throw new HttpError(413, 'Request body is too large')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

function parseCookies(header = '') {
  const cookies = {}
  for (const part of header.split(';')) {
    const index = part.indexOf('=')
    if (index > 0) cookies[part.slice(0, index).trim()] = part.slice(index + 1).trim()
  }
  return cookies
}

// nginx on the same host sets X-Real-IP; trust it only on loopback connections.
function clientIp(req) {
  const remote = req.socket.remoteAddress ?? ''
  const loopback = remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1'
  const forwarded = req.headers['x-real-ip']
  return loopback && typeof forwarded === 'string' && forwarded ? forwarded.slice(0, 64) : remote
}

function userAgent(req) {
  const value = req.headers['user-agent']
  return typeof value === 'string' ? value.slice(0, 300) : null
}

function parseIntegerField(value, { name, fallback, min, max }) {
  if (value === undefined || value === null) return fallback
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new HttpError(400, `${name} must be an integer from ${min} to ${max}`)
  }
  return value
}

function shareUrl(config, id) {
  return `${config.publicUrl}/${id}`
}

export function createApp(config) {
  const { store } = config
  const publicOrigin = new URL(config.publicUrl).origin
  const sessions = new Sessions()
  const loginLimiter = new RateLimiter({ limit: 10, windowMs: 15 * 60 * 1000 })
  const revealLimiter = new RateLimiter({ limit: 60, windowMs: 60 * 1000 })
  const staticCache = new Map()

  // The __Host- prefix requires Secure, which plain-HTTP local development lacks.
  const https = config.publicUrl.startsWith('https:')
  const SESSION_COOKIE = https ? '__Host-secret-share' : 'secret-share'
  const sessionCookie = (value, maxAge) =>
    `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${https ? '; Secure' : ''}`

  function sessionToken(req) {
    return parseCookies(req.headers.cookie)[SESSION_COOKIE]
  }

  function signedIn(req) {
    return sessions.valid(sessionToken(req))
  }

  // Browsers send Origin (and Sec-Fetch-Site) on POST; reject cross-site form posts and fetches.
  function assertSameOrigin(req) {
    const site = req.headers['sec-fetch-site']
    const origin = req.headers.origin
    if ((site !== undefined && site !== 'same-origin') || (origin !== undefined && origin !== publicOrigin)) {
      throw new HttpError(403, 'Cross-origin request refused')
    }
  }

  async function serveStatic(res, name) {
    const type = STATIC_FILES[name]
    if (!type) return sendHtml(res, 404, notFoundPage())
    let body = staticCache.get(name)
    if (!body) {
      body = await readFile(join(PUBLIC_DIR, name))
      staticCache.set(name, body)
    }
    send(res, 200, body, { 'Content-Type': type, 'Cache-Control': 'no-cache' })
  }

  async function login(req, res) {
    assertSameOrigin(req)
    const ip = clientIp(req)
    if (loginLimiter.blocked(ip)) {
      return sendHtml(res, 429, loginPage({ error: 'Too many failed attempts. Try again in 15 minutes.' }))
    }
    const form = new URLSearchParams((await readBody(req, LIMITS.maxFormBytes)).toString('utf8'))
    const username = form.get('username') ?? ''
    const password = form.get('password') ?? ''
    const usernameOk = safeEqual(username, config.dashboardUsername)
    const passwordOk = await verifyPassword(password, config.dashboardPasswordHash)
    if (!usernameOk || !passwordOk) {
      loginLimiter.hit(ip)
      return sendHtml(res, 401, loginPage({ error: 'Wrong username or password.' }))
    }
    const token = sessions.create()
    redirect(res, '/dashboard', { 'Set-Cookie': sessionCookie(token, Math.floor(sessions.ttlMs / 1000)) })
  }

  async function reveal(req, res, id) {
    assertSameOrigin(req)
    const ip = clientIp(req)
    if (revealLimiter.blocked(ip)) throw new HttpError(429, 'Too many requests')
    revealLimiter.hit(ip)
    const result = store.reveal(id, { ip, userAgent: userAgent(req) })
    if (!result) return sendJson(res, 410, { error: 'This link is no longer available.' })
    send(res, 200, result.ciphertext, {
      'Content-Type': 'application/octet-stream',
      'X-Remaining-Views': String(result.remainingViews),
    })
  }

  async function handlePublic(req, res) {
    const url = new URL(req.url, publicOrigin)
    const path = url.pathname
    const method = req.method

    if (method === 'GET' && path === '/healthz') return send(res, 200, 'ok', { 'Content-Type': 'text/plain' })
    if (method === 'GET' && path.startsWith('/static/')) return serveStatic(res, path.slice('/static/'.length))
    if (method === 'GET' && path === '/favicon.ico') return serveStatic(res, 'favicon.svg')
    if (method === 'GET' && path === '/') return redirect(res, signedIn(req) ? '/dashboard' : '/login')

    if (path === '/login') {
      if (method === 'GET') return signedIn(req) ? redirect(res, '/dashboard') : sendHtml(res, 200, loginPage())
      if (method === 'POST') return login(req, res)
    }

    if (path === '/logout' && method === 'POST') {
      assertSameOrigin(req)
      sessions.destroy(sessionToken(req))
      return redirect(res, '/login', { 'Set-Cookie': sessionCookie('', 0) })
    }

    if (path === '/dashboard' && method === 'GET') {
      if (!signedIn(req)) return redirect(res, '/login')
      return sendHtml(res, 200, dashboardPage({ shares: store.list() }))
    }

    const deleteMatch = path.match(/^\/dashboard\/shares\/([A-Za-z0-9_-]{22})\/delete$/)
    if (deleteMatch && method === 'POST') {
      assertSameOrigin(req)
      if (!signedIn(req)) return redirect(res, '/login')
      store.delete(deleteMatch[1], { ip: clientIp(req), userAgent: userAgent(req) })
      return redirect(res, '/dashboard')
    }

    const revealMatch = path.match(/^\/([A-Za-z0-9_-]{22})\/reveal$/)
    if (revealMatch && method === 'POST') return reveal(req, res, revealMatch[1])

    const id = path.slice(1)
    if (SHARE_ID.test(id) && (method === 'GET' || method === 'HEAD')) {
      // Opening the page does not count as a view, so link previews are harmless.
      const share = store.get(id)
      if (!share || share.status !== 'active') return sendHtml(res, share ? 410 : 404, gonePage())
      return sendHtml(res, 200, viewerPage({ share }))
    }

    sendHtml(res, 404, notFoundPage())
  }

  function requireApiToken(req) {
    const header = req.headers.authorization ?? ''
    const token = header.startsWith('Bearer ') ? header.slice('Bearer '.length).trim() : ''
    if (!verifyApiToken(token, config.apiTokenHash)) throw new HttpError(401, 'Missing or invalid API token')
  }

  function apiShare(share, { events = false } = {}) {
    const value = { ...share, url: shareUrl(config, share.id) }
    if (events) value.events = store.events(share.id)
    return value
  }

  async function createShare(req, res) {
    let input
    try {
      input = JSON.parse((await readBody(req, LIMITS.maxApiBodyBytes)).toString('utf8'))
    } catch (error) {
      if (error instanceof HttpError) throw error
      throw new HttpError(400, 'Body must be JSON')
    }
    if (!input || typeof input !== 'object') throw new HttpError(400, 'Body must be a JSON object')

    const label = typeof input.label === 'string' ? input.label.trim() : ''
    if (!label || label.length > LIMITS.maxLabelLength) {
      throw new HttpError(400, `label must be 1 to ${LIMITS.maxLabelLength} characters`)
    }
    if (typeof input.ciphertext !== 'string' || !/^[A-Za-z0-9_-]+$/.test(input.ciphertext)) {
      throw new HttpError(400, 'ciphertext must be base64url text')
    }
    const ciphertext = Buffer.from(input.ciphertext, 'base64url')
    if (ciphertext.length < 30) throw new HttpError(400, 'ciphertext is too short')
    if (ciphertext.length > LIMITS.maxCiphertextBytes) throw new HttpError(413, 'ciphertext is too large')

    const ttlSeconds = parseIntegerField(input.ttlSeconds, {
      name: 'ttlSeconds',
      fallback: LIMITS.defaultTtlSeconds,
      min: LIMITS.minTtlSeconds,
      max: LIMITS.maxTtlSeconds,
    })
    const maxViews = parseIntegerField(input.maxViews, {
      name: 'maxViews',
      fallback: LIMITS.defaultMaxViews,
      min: 1,
      max: LIMITS.maxViews,
    })

    const share = store.create({
      label,
      ciphertext,
      ttlMs: ttlSeconds * 1000,
      maxViews,
      ip: clientIp(req),
      userAgent: userAgent(req),
    })
    sendJson(res, 201, apiShare(share), { Location: `/api/shares/${share.id}` })
  }

  async function handleApi(req, res) {
    const url = new URL(req.url, 'http://api.invalid')
    const path = url.pathname
    const method = req.method

    if (method === 'GET' && path === '/api/health') return sendJson(res, 200, { ok: true })
    requireApiToken(req)

    if (path === '/api/shares') {
      if (method === 'POST') return createShare(req, res)
      if (method === 'GET') {
        const shares = store.list().map((share) => ({ ...share, url: shareUrl(config, share.id) }))
        return sendJson(res, 200, { shares })
      }
    }

    const match = path.match(/^\/api\/shares\/([A-Za-z0-9_-]{22})$/)
    if (match) {
      const share = store.get(match[1])
      if (!share) throw new HttpError(404, 'Share not found')
      if (method === 'GET') return sendJson(res, 200, apiShare(share, { events: true }))
      if (method === 'DELETE') {
        store.delete(share.id, { ip: clientIp(req), userAgent: userAgent(req) })
        return sendJson(res, 200, apiShare(store.get(share.id), { events: true }))
      }
    }

    throw new HttpError(404, 'Not found')
  }

  function wrap(handler, { json }) {
    return async (req, res) => {
      try {
        await handler(req, res)
      } catch (error) {
        const status = error instanceof HttpError ? error.status : 500
        if (status === 500) console.error(error)
        const message = status === 500 ? 'Internal server error' : error.message
        if (res.headersSent) return res.destroy()
        if (json) sendJson(res, status, { error: message })
        else send(res, status, message, { 'Content-Type': 'text/plain; charset=utf-8' })
      }
    }
  }

  return {
    public: wrap(handlePublic, { json: false }),
    api: wrap(handleApi, { json: true }),
    housekeeping() {
      const now = Date.now()
      store.expireDue(now)
      sessions.prune(now)
      loginLimiter.prune(now)
      revealLimiter.prune(now)
    },
  }
}
