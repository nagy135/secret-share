#!/usr/bin/env node
// Client for secret-share: encrypts content locally and uploads only ciphertext.
// The decryption key is returned in the link's #fragment and never sent to the server.

import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, extname, join } from 'node:path'
import { parseArgs } from 'node:util'

import { hashPassword, sha256Hex } from '../src/auth.mjs'
import { encryptShare, FIELDS_TYPE, toBase64Url } from '../public/envelope.js'

const CONFIG_PATH = process.env.SECRET_SHARE_CONFIG || join(homedir(), '.config', 'secret-share', 'client.json')

const TYPES = {
  '.txt': 'text/plain',
  '.html': 'text/html',
  '.htm': 'text/html',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
}

const USAGE = `Usage:
  secret-share create --label LABEL --field 'NAME=@PATH' [--field 'NAME=@PATH' ...]
                      [--ttl 24h] [--views 1]
  secret-share create --label LABEL (--file PATH | --stdin) [--type MIME] [--name NAME]
                      [--ttl 24h] [--views 1] [--keep-newline]
  secret-share list
  secret-share status ID
  secret-share delete ID
  secret-share init --api-url URL --public-url URL [--force]
  secret-share hash-password (--file PATH | --stdin)

--label is shown to the recipient and on the dashboard; it is not encrypted.
--field adds a named value read from a file (one trailing newline is removed),
in the order given, e.g. --field 'Login=@/tmp/a' --field 'Password=@/tmp/b'.
Values are never accepted on the command line itself.
TTL accepts seconds or a number with s, m, h or d (max 30d). Views: 1 to 20.
Config: ${CONFIG_PATH} (override with SECRET_SHARE_CONFIG).`

function fail(message, code = 1) {
  console.error(message)
  process.exit(code)
}

function parseTtl(value) {
  const match = /^(\d+)([smhd]?)$/.exec(value)
  if (!match) fail(`Invalid --ttl: ${value}`)
  const factor = { '': 1, s: 1, m: 60, h: 3600, d: 86400 }[match[2]]
  return Number(match[1]) * factor
}

function loadConfig() {
  let config = {}
  if (existsSync(CONFIG_PATH)) config = JSON.parse(readFileSync(CONFIG_PATH, 'utf8'))
  const apiUrl = (process.env.SECRET_SHARE_API_URL || config.apiUrl || '').replace(/\/+$/, '')
  const token = process.env.SECRET_SHARE_TOKEN || config.token
  if (!apiUrl || !token) fail(`Missing apiUrl or token. Run "secret-share init" or check ${CONFIG_PATH}.`)
  return { apiUrl, token, publicUrl: config.publicUrl }
}

async function api(config, method, path, body) {
  let response
  try {
    response = await fetch(`${config.apiUrl}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${config.token}`,
        ...(body ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(120_000),
    })
  } catch (error) {
    fail(`Could not reach ${config.apiUrl}: ${error.cause?.message ?? error.message}`)
  }
  const text = await response.text()
  let data
  try {
    data = JSON.parse(text)
  } catch {
    data = { error: text }
  }
  if (!response.ok) fail(`HTTP ${response.status}: ${data.error ?? text}`, 2)
  return data
}

function readInput(values) {
  if (values.file && values.stdin) fail('Use either --file or --stdin, not both.')
  if (values.file) return readFileSync(values.file)
  if (values.stdin) return readFileSync(0)
  fail('Provide --file PATH or --stdin.')
}

function print(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`)
}

function readFields(specs) {
  return specs.map((spec) => {
    const match = /^([^=]{1,60})=@(.+)$/s.exec(spec)
    if (!match || !match[1].trim()) fail(`Invalid --field "${spec.split('=')[0]}": use NAME=@PATH.`)
    const value = readFileSync(match[2], 'utf8').replace(/\r?\n$/, '')
    if (!value) fail(`Field "${match[1].trim()}" is empty.`)
    return { name: match[1].trim(), value }
  })
}

async function upload(values, { type, name, body }) {
  const config = loadConfig()
  const { key, blob } = await encryptShare({ type, name, body })
  const share = await api(config, 'POST', '/api/shares', {
    label: values.label,
    ciphertext: toBase64Url(blob),
    ttlSeconds: parseTtl(values.ttl ?? '24h'),
    maxViews: Number(values.views ?? 1),
  })
  print({
    id: share.id,
    label: share.label,
    url: `${share.url}#${key}`,
    type,
    expiresAt: new Date(share.expiresAt).toISOString(),
    maxViews: share.maxViews,
  })
}

async function create(values) {
  if (!values.label) fail('--label is required.')
  if (values.field?.length) {
    if (values.file || values.stdin) fail('Use either --field or --file/--stdin, not both.')
    const fields = readFields(values.field)
    return upload(values, { type: FIELDS_TYPE, name: '', body: new TextEncoder().encode(JSON.stringify(fields)) })
  }
  let body = readInput(values)
  const type = values.type || (values.file ? TYPES[extname(values.file).toLowerCase()] : null) || 'text/plain'
  if (type === 'text/plain' && !values['keep-newline']) {
    body = Buffer.from(body.toString('utf8').replace(/\r?\n$/, ''), 'utf8')
  }
  if (body.length === 0) fail('Refusing to share empty content.')
  // Plain-text secrets often come from temporary files; their names carry no meaning.
  const name = values.name ?? (values.file && type !== 'text/plain' ? basename(values.file) : '')

  return upload(values, { type, name, body: new Uint8Array(body) })
}

function summarize(share) {
  return {
    id: share.id,
    label: share.label,
    status: share.status,
    views: `${share.views}/${share.maxViews}`,
    createdAt: new Date(share.createdAt).toISOString(),
    expiresAt: new Date(share.expiresAt).toISOString(),
    closedAt: share.closedAt ? new Date(share.closedAt).toISOString() : null,
    ...(share.events
      ? {
          events: share.events.map((event) => ({
            kind: event.kind,
            at: new Date(event.at).toISOString(),
            ip: event.ip,
            userAgent: event.userAgent,
          })),
        }
      : {}),
  }
}

function init(values) {
  if (!values['api-url'] || !values['public-url']) fail('--api-url and --public-url are required.')
  if (existsSync(CONFIG_PATH) && !values.force) fail(`${CONFIG_PATH} already exists. Use --force to replace it.`)
  const token = randomBytes(32).toString('base64url')
  mkdirSync(dirname(CONFIG_PATH), { recursive: true, mode: 0o700 })
  writeFileSync(
    CONFIG_PATH,
    `${JSON.stringify({ apiUrl: values['api-url'], publicUrl: values['public-url'], token }, null, 2)}\n`,
    { mode: 0o600 },
  )
  // Only the hash goes to the server's .env file.
  process.stdout.write(`API_TOKEN_HASH=${sha256Hex(token)}\n`)
}

async function main() {
  const [command, ...rest] = process.argv.slice(2)
  const { values, positionals } = parseArgs({
    args: rest,
    allowPositionals: true,
    options: {
      label: { type: 'string' },
      file: { type: 'string' },
      field: { type: 'string', multiple: true },
      stdin: { type: 'boolean' },
      type: { type: 'string' },
      name: { type: 'string' },
      ttl: { type: 'string' },
      views: { type: 'string' },
      'keep-newline': { type: 'boolean' },
      'api-url': { type: 'string' },
      'public-url': { type: 'string' },
      force: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (!command || values.help || command === 'help') return console.log(USAGE)

  switch (command) {
    case 'create':
      return create(values)
    case 'list': {
      const { shares } = await api(loadConfig(), 'GET', '/api/shares')
      return print(shares.map(summarize))
    }
    case 'status':
    case 'delete': {
      const id = positionals[0]
      if (!/^[A-Za-z0-9_-]{22}$/.test(id ?? '')) fail('Provide a share ID (22 characters).')
      return print(summarize(await api(loadConfig(), command === 'delete' ? 'DELETE' : 'GET', `/api/shares/${id}`)))
    }
    case 'init':
      return init(values)
    case 'hash-password': {
      const password = readInput(values).toString('utf8').replace(/\r?\n$/, '')
      if (!password || /[\r\n]/.test(password)) fail('Provide a nonempty single-line password.')
      return process.stdout.write(`${await hashPassword(password)}\n`)
    }
    default:
      fail(USAGE)
  }
}

await main()
