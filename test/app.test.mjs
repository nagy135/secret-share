import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createServer } from 'node:http'
import { after, before, describe, test } from 'node:test'
import { promisify } from 'node:util'

import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { decryptShare, encryptShare, FIELDS_TYPE, fromBase64Url, toBase64Url } from '../public/envelope.js'
import { createApp } from '../src/app.mjs'
import { hashPassword, sha256Hex } from '../src/auth.mjs'
import { openStore } from '../src/store.mjs'

const run = promisify(execFile)
const TOKEN = 'test-token-with-enough-entropy-0123456789'
const USERNAME = 'owner'
const PASSWORD = 'correct horse battery staple'

let store
let publicUrl
let apiUrl
const servers = []

function listen(handler) {
  return new Promise((resolve) => {
    const server = createServer(handler).listen(0, '127.0.0.1', () => resolve(server))
    servers.push(server)
  })
}

before(async () => {
  store = openStore(':memory:')
  const publicServer = await listen((req, res) => app.public(req, res))
  const apiServer = await listen((req, res) => app.api(req, res))
  publicUrl = `http://127.0.0.1:${publicServer.address().port}`
  apiUrl = `http://127.0.0.1:${apiServer.address().port}`
  var app = createApp({
    store,
    publicUrl,
    dashboardUsername: USERNAME,
    dashboardPasswordHash: await hashPassword(PASSWORD),
    apiTokenHash: sha256Hex(TOKEN),
  })
})

after(() => {
  for (const server of servers) server.close()
  store.close()
})

async function createShare({ text = 'hunter2', maxViews, ttlSeconds, label = 'Test share' } = {}) {
  const { key, blob } = await encryptShare({ type: 'text/plain', body: new TextEncoder().encode(text) })
  const response = await fetch(`${apiUrl}/api/shares`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ label, ciphertext: toBase64Url(blob), maxViews, ttlSeconds }),
  })
  assert.equal(response.status, 201)
  return { share: await response.json(), key }
}

async function login() {
  const response = await fetch(`${publicUrl}/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: publicUrl },
    body: new URLSearchParams({ username: USERNAME, password: PASSWORD }),
  })
  assert.equal(response.status, 303)
  return response.headers.get('set-cookie').split(';')[0]
}

describe('envelope', () => {
  test('round-trips content and rejects a wrong key', async () => {
    const body = new Uint8Array([0, 1, 2, 250, 255])
    const { key, blob } = await encryptShare({ type: 'image/png', name: 'a.png', body })
    const share = await decryptShare(blob, key)
    assert.equal(share.type, 'image/png')
    assert.equal(share.name, 'a.png')
    assert.deepEqual([...share.body], [...body])
    assert.equal(fromBase64Url(key).length, 32)
    const wrongKey = toBase64Url(new Uint8Array(32))
    await assert.rejects(decryptShare(blob, wrongKey))
  })
})

describe('api', () => {
  test('requires the bearer token', async () => {
    const response = await fetch(`${apiUrl}/api/shares`, { headers: { Authorization: 'Bearer wrong' } })
    assert.equal(response.status, 401)
  })

  test('is not served on the public listener', async () => {
    const response = await fetch(`${publicUrl}/api/shares`, { headers: { Authorization: `Bearer ${TOKEN}` } })
    assert.equal(response.status, 404)
  })

  test('validates input', async () => {
    const response = await fetch(`${apiUrl}/api/shares`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ label: 'x', ciphertext: 'AAAA', maxViews: 99 }),
    })
    assert.equal(response.status, 400)
  })
})

describe('viewing', () => {
  test('page load does not consume; the last reveal burns the share', async () => {
    const { share, key } = await createShare()
    assert.match(share.url, new RegExp(`^${publicUrl}/[A-Za-z0-9_-]{22}$`))

    for (let i = 0; i < 2; i++) assert.equal((await fetch(share.url)).status, 200)

    const reveal = await fetch(`${share.url}/reveal`, { method: 'POST' })
    assert.equal(reveal.status, 200)
    assert.equal(reveal.headers.get('x-remaining-views'), '0')
    const decrypted = await decryptShare(new Uint8Array(await reveal.arrayBuffer()), key)
    assert.equal(new TextDecoder().decode(decrypted.body), 'hunter2')

    assert.equal((await fetch(`${share.url}/reveal`, { method: 'POST' })).status, 410)
    assert.equal((await fetch(share.url)).status, 410)

    const status = store.get(share.id)
    assert.equal(status.status, 'consumed')
    assert.deepEqual(
      store.events(share.id).map((event) => event.kind),
      ['created', 'viewed', 'consumed'],
    )
  })

  test('allows several views when requested', async () => {
    const { share } = await createShare({ maxViews: 2 })
    const first = await fetch(`${share.url}/reveal`, { method: 'POST' })
    assert.equal(first.headers.get('x-remaining-views'), '1')
    await first.arrayBuffer()
    assert.equal((await fetch(`${share.url}/reveal`, { method: 'POST' })).status, 200)
    assert.equal((await fetch(`${share.url}/reveal`, { method: 'POST' })).status, 410)
  })

  test('rejects cross-origin reveals', async () => {
    const { share } = await createShare()
    const response = await fetch(`${share.url}/reveal`, { method: 'POST', headers: { Origin: 'https://evil.example' } })
    assert.equal(response.status, 403)
    assert.equal(store.get(share.id).views, 0)
  })

  test('shows the escaped label to the recipient but not in the page title', async () => {
    const { share } = await createShare({ label: 'Facebook <login>' })
    const page = await (await fetch(share.url)).text()
    assert.match(page, /<h1>Facebook &lt;login&gt;<\/h1>/)
    assert.doesNotMatch(page.match(/<title>.*<\/title>/)[0], /Facebook/)
  })

  test('sends a restrictive content security policy', async () => {
    const { share } = await createShare()
    const csp = (await fetch(share.url)).headers.get('content-security-policy')
    assert.match(csp, /default-src 'none'/)
    assert.match(csp, /script-src 'self'/)
  })
})

describe('store', () => {
  test('expires shares and drops their ciphertext', () => {
    const now = Date.now()
    const share = store.create({ label: 'ttl', ciphertext: Buffer.alloc(40), ttlMs: 1000, maxViews: 1, now })
    assert.equal(store.reveal(share.id, { now: now + 1000 }), null)
    assert.equal(store.get(share.id).status, 'expired')
  })
})

describe('dashboard', () => {
  test('rejects wrong credentials', async () => {
    const response = await fetch(`${publicUrl}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ username: USERNAME, password: 'nope' }),
    })
    assert.equal(response.status, 401)
  })

  test('requires a session', async () => {
    const response = await fetch(`${publicUrl}/dashboard`, { redirect: 'manual' })
    assert.equal(response.status, 303)
    assert.equal(response.headers.get('location'), '/login')
  })

  test('lists history and deletes active shares', async () => {
    const cookie = await login()
    const { share } = await createShare({ label: 'Dashboard <b>label</b>' })

    const page = await (await fetch(`${publicUrl}/dashboard`, { headers: { Cookie: cookie } })).text()
    assert.match(page, /Dashboard &lt;b&gt;label&lt;\/b&gt;/)
    assert.ok(page.includes(share.id))

    const crossSite = await fetch(`${publicUrl}/dashboard/shares/${share.id}/delete`, {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://evil.example' },
    })
    assert.equal(crossSite.status, 403)

    const removed = await fetch(`${publicUrl}/dashboard/shares/${share.id}/delete`, {
      method: 'POST',
      redirect: 'manual',
      headers: { Cookie: cookie, Origin: publicUrl },
    })
    assert.equal(removed.status, 303)
    assert.equal(store.get(share.id).status, 'deleted')
    assert.equal((await fetch(`${share.url}/reveal`, { method: 'POST' })).status, 410)
  })
})

describe('cli', () => {
  test('creates a share whose link decrypts, then deletes it', async () => {
    const env = { ...process.env, SECRET_SHARE_API_URL: apiUrl, SECRET_SHARE_TOKEN: TOKEN, SECRET_SHARE_CONFIG: '/nonexistent' }
    const cli = new URL('../bin/secret-share.mjs', import.meta.url).pathname
    const child = execFile(process.execPath, [cli, 'create', '--label', 'CLI', '--stdin', '--ttl', '1h'], { env })
    child.stdin.end('s3cret\n')
    const output = await new Promise((resolve, reject) => {
      let stdout = ''
      child.stdout.on('data', (chunk) => (stdout += chunk))
      child.on('error', reject)
      child.on('close', (code) => (code === 0 ? resolve(stdout) : reject(new Error(`exit ${code}`))))
    })
    const created = JSON.parse(output)
    const [link, key] = created.url.split('#')
    const blob = new Uint8Array(await (await fetch(`${link}/reveal`, { method: 'POST' })).arrayBuffer())
    const share = await decryptShare(blob, key)
    assert.equal(share.type, 'text/plain')
    assert.equal(new TextDecoder().decode(share.body), 's3cret')

    const dir = mkdtempSync(join(tmpdir(), 'secret-share-test-'))
    writeFileSync(join(dir, 'login'), 'anna@example.com\n')
    writeFileSync(join(dir, 'password'), 'p=ss word\n')
    const { stdout: fieldsOut } = await run(
      process.execPath,
      [cli, 'create', '--label', 'Facebook login', '--field', `Login=@${join(dir, 'login')}`, '--field', `Password=@${join(dir, 'password')}`],
      { env },
    )
    const fieldsShare = JSON.parse(fieldsOut)
    assert.equal(fieldsShare.label, 'Facebook login')
    const [fieldsLink, fieldsKey] = fieldsShare.url.split('#')
    const fieldsBlob = new Uint8Array(await (await fetch(`${fieldsLink}/reveal`, { method: 'POST' })).arrayBuffer())
    const decryptedFields = await decryptShare(fieldsBlob, fieldsKey)
    assert.equal(decryptedFields.type, FIELDS_TYPE)
    assert.deepEqual(JSON.parse(new TextDecoder().decode(decryptedFields.body)), [
      { name: 'Login', value: 'anna@example.com' },
      { name: 'Password', value: 'p=ss word' },
    ])

    const second = await createShare()
    const { stdout } = await run(process.execPath, [cli, 'delete', second.share.id], { env })
    assert.equal(JSON.parse(stdout).status, 'deleted')
  })
})
