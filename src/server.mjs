import { mkdirSync } from 'node:fs'
import { createServer } from 'node:http'
import { join } from 'node:path'

import { createApp } from './app.mjs'
import { openStore } from './store.mjs'

function required(name) {
  const value = process.env[name]
  if (!value) {
    console.error(`${name} is not set`)
    process.exit(1)
  }
  return value
}

const host = process.env.HOST || '127.0.0.1'
const publicPort = Number(process.env.PUBLIC_PORT || 13090)
const apiPort = Number(process.env.API_PORT || 13091)
const dataDir = process.env.DATA_DIR || 'data'
mkdirSync(dataDir, { recursive: true, mode: 0o700 })

const store = openStore(join(dataDir, 'secret-share.sqlite'))
const app = createApp({
  store,
  publicUrl: (process.env.PUBLIC_URL || `http://localhost:${publicPort}`).replace(/\/+$/, ''),
  dashboardUsername: required('DASHBOARD_USERNAME'),
  dashboardPasswordHash: required('DASHBOARD_PASSWORD_HASH'),
  apiTokenHash: required('API_TOKEN_HASH'),
})

// Public pages and the agent API listen separately so a proxy exposes only
// what it forwards: the public site, or the tailnet-only API.
const publicServer = createServer(app.public).listen(publicPort, host, () =>
  console.log(`Public site on http://${host}:${publicPort}`),
)
const apiServer = createServer(app.api).listen(apiPort, host, () => console.log(`API on http://${host}:${apiPort}`))

app.housekeeping()
const timer = setInterval(() => app.housekeeping(), 60 * 1000)

function shutdown() {
  clearInterval(timer)
  publicServer.close()
  apiServer.close()
  store.close()
  process.exit(0)
}
process.on('SIGTERM', shutdown)
process.on('SIGINT', shutdown)
