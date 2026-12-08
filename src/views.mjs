const dateFormat = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'short' })

export function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function formatTime(ms) {
  const date = new Date(ms)
  return `<time datetime="${date.toISOString()}">${escapeHtml(dateFormat.format(date))}</time>`
}

function formatRelative(ms, now) {
  const minutes = Math.round((ms - now) / 60000)
  const abs = Math.abs(minutes)
  const text = abs < 60 ? `${abs} min` : abs < 48 * 60 ? `${Math.round(abs / 60)} h` : `${Math.round(abs / 1440)} d`
  return minutes >= 0 ? `in ${text}` : `${text} ago`
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`
}

export function describeUserAgent(userAgent) {
  if (!userAgent) return 'Unknown client'
  const bot = userAgent.match(/(Slackbot|WhatsApp|TelegramBot|Twitterbot|facebookexternalhit|Discordbot|SkypeUriPreview|curl|Wget|python-requests|node)/i)
  if (bot) return bot[1]
  const os = /Android/.test(userAgent)
    ? 'Android'
    : /iPhone|iPad|iPod/.test(userAgent)
      ? 'iOS'
      : /Mac OS X|Macintosh/.test(userAgent)
        ? 'macOS'
        : /Windows/.test(userAgent)
          ? 'Windows'
          : /Linux/.test(userAgent)
            ? 'Linux'
            : 'Unknown OS'
  const browser = /Edg\//.test(userAgent)
    ? 'Edge'
    : /Firefox\//.test(userAgent)
      ? 'Firefox'
      : /Chrome\//.test(userAgent)
        ? 'Chrome'
        : /Safari\//.test(userAgent)
          ? 'Safari'
          : 'Browser'
  return `${browser} on ${os}`
}

function layout({ title, body, scripts = [], bodyClass = '' }) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="same-origin">
<title>${escapeHtml(title)}</title>
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/app.css">
${scripts.map((src) => `<script type="module" src="${escapeHtml(src)}"></script>`).join('\n')}
</head>
<body class="${escapeHtml(bodyClass)}">
${body}
</body>
</html>`
}

export function loginPage({ error = '' } = {}) {
  return layout({
    title: 'Sign in · Secret Share',
    bodyClass: 'centered',
    body: `<main class="card narrow">
  <h1>Secret Share</h1>
  <p class="muted">Sign in to see your shares and their history.</p>
  ${error ? `<p class="alert" role="alert">${escapeHtml(error)}</p>` : ''}
  <form method="post" action="/login" class="stack">
    <label>Username <input name="username" autocomplete="username" required autofocus></label>
    <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
    <button type="submit">Sign in</button>
  </form>
</main>`,
  })
}

const STATUS_TEXT = {
  active: 'Active',
  consumed: 'Viewed',
  expired: 'Expired',
  deleted: 'Deleted',
}

const EVENT_TEXT = {
  created: 'Created',
  viewed: 'Opened',
  consumed: 'Used up',
  expired: 'Expired',
  deleted: 'Deleted',
}

function eventItem(event) {
  const client =
    event.kind === 'viewed'
      ? ` · <span title="${escapeHtml(event.userAgent ?? '')}">${escapeHtml(describeUserAgent(event.userAgent))}</span>${event.ip ? ` · ${escapeHtml(event.ip)}` : ''}`
      : ''
  return `<li class="event event-${escapeHtml(event.kind)}">${escapeHtml(EVENT_TEXT[event.kind] ?? event.kind)} ${formatTime(event.at)}${client}</li>`
}

function shareCard(share, now) {
  const timing =
    share.status === 'active'
      ? `Expires ${formatTime(share.expiresAt)} (${formatRelative(share.expiresAt, now)})`
      : `Closed ${formatTime(share.closedAt ?? share.expiresAt)}`
  const actions =
    share.status === 'active'
      ? `<form method="post" action="/dashboard/shares/${escapeHtml(share.id)}/delete" class="inline-form">
          <button type="submit" class="danger small">Delete now</button>
        </form>`
      : ''
  return `<article class="share status-${escapeHtml(share.status)}">
  <header>
    <h2>${escapeHtml(share.label)}</h2>
    <span class="badge">${escapeHtml(STATUS_TEXT[share.status] ?? share.status)}</span>
  </header>
  <p class="meta">Views ${share.views}/${share.maxViews} · ${formatSize(share.size)} · ${timing}</p>
  <p class="meta mono">/${escapeHtml(share.id)}</p>
  <ol class="events">${share.events.map(eventItem).join('')}</ol>
  ${actions}
</article>`
}

export function dashboardPage({ shares, now = Date.now() }) {
  const counts = { active: 0, consumed: 0, expired: 0, deleted: 0 }
  for (const share of shares) counts[share.status] = (counts[share.status] ?? 0) + 1
  const list = shares.length
    ? shares.map((share) => shareCard(share, now)).join('\n')
    : '<p class="muted empty">Nothing has been shared yet.</p>'
  return layout({
    title: 'Dashboard · Secret Share',
    body: `<main class="wide">
  <div class="toolbar">
    <h1>Secret Share</h1>
    <div class="toolbar-actions">
      <a class="button secondary small" href="/dashboard">Refresh</a>
      <form method="post" action="/logout" class="inline-form"><button type="submit" class="secondary small">Sign out</button></form>
    </div>
  </div>
  <p class="summary">${counts.active} active · ${counts.consumed} viewed · ${counts.expired} expired · ${counts.deleted} deleted</p>
  <section class="shares">
${list}
  </section>
</main>`,
  })
}

export function viewerPage({ share }) {
  const views = share.remainingViews === 1 ? 'This link can be opened only once.' : `This link can be opened ${share.remainingViews} more times.`
  return layout({
    title: 'Shared with you · Secret Share',
    bodyClass: 'centered',
    scripts: ['/static/viewer.js'],
    // The label names the share for the recipient. It stays out of <title> so
    // chat link previews do not display it.
    body: `<main class="card viewer" data-share-id="${escapeHtml(share.id)}">
  <p class="eyebrow">Shared with you</p>
  <h1>${escapeHtml(share.label)}</h1>
  <p class="muted">${escapeHtml(views)} It expires ${formatTime(share.expiresAt)}.</p>
  <p class="muted">The content is encrypted. Your browser decrypts it after you choose Reveal.</p>
  <p class="alert" id="viewer-error" role="alert" hidden></p>
  <button type="button" id="reveal">Reveal</button>
  <section id="result" hidden></section>
</main>`,
  })
}

export function gonePage() {
  return layout({
    title: 'Unavailable · Secret Share',
    bodyClass: 'centered',
    body: `<main class="card narrow">
  <h1>This link is no longer available</h1>
  <p class="muted">It was already opened, has expired, or was deleted. Ask the sender for a new link.</p>
</main>`,
  })
}

export function notFoundPage() {
  return layout({
    title: 'Not found · Secret Share',
    bodyClass: 'centered',
    body: `<main class="card narrow">
  <h1>Not found</h1>
  <p class="muted">Check the link you were given.</p>
</main>`,
  })
}
