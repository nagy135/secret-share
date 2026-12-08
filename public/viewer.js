import { decryptShare, FIELDS_TYPE } from './envelope.js'

const root = document.querySelector('[data-share-id]')
const button = document.getElementById('reveal')
const errorBox = document.getElementById('viewer-error')
const result = document.getElementById('result')
const shareId = root.dataset.shareId
const key = location.hash.slice(1)

const EXTENSIONS = {
  'text/plain': '.txt',
  'text/html': '.html',
  'image/png': '.png',
  'image/jpeg': '.jpg',
  'image/gif': '.gif',
  'image/webp': '.webp',
  'image/svg+xml': '.svg',
}

function showError(message) {
  errorBox.textContent = message
  errorBox.hidden = false
}

function element(tag, props = {}, children = []) {
  const node = Object.assign(document.createElement(tag), props)
  for (const child of children) node.append(child)
  return node
}

function downloadLink(blob, name, type) {
  const filename = name || `shared${EXTENSIONS[type] ?? ''}`
  return element('a', {
    className: 'button secondary small',
    href: URL.createObjectURL(blob),
    download: filename,
    textContent: 'Download',
  })
}

function copyButton(text, label = 'Copy') {
  const button = element('button', { type: 'button', className: 'small', textContent: label })
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text)
      button.textContent = 'Copied'
    } catch {
      button.textContent = 'Copy failed: select the text instead'
    }
  })
  return button
}

function parseFields(body) {
  const fields = JSON.parse(new TextDecoder().decode(body))
  if (!Array.isArray(fields)) throw new Error('Invalid fields')
  return fields.map((field) => ({ name: String(field.name ?? ''), value: String(field.value ?? '') }))
}

function render({ type, name, body }, remainingViews) {
  let blob = new Blob([body], { type })
  const actions = element('div', { className: 'actions' })

  if (type === FIELDS_TYPE) {
    const fields = parseFields(body)
    const list = element('dl', { className: 'fields' })
    for (const field of fields) {
      list.append(
        element('div', { className: 'field' }, [
          element('dt', { textContent: field.name }),
          element('dd', {}, [element('pre', { className: 'secret-text', textContent: field.value }), copyButton(field.value)]),
        ]),
      )
    }
    result.append(list)
    blob = new Blob([fields.map((field) => `${field.name}: ${field.value}`).join('\n') + '\n'], { type: 'text/plain' })
    type = 'text/plain'
  } else if (type === 'text/plain') {
    const text = new TextDecoder().decode(body)
    result.append(element('pre', { className: 'secret-text', textContent: text }))
    actions.append(copyButton(text))
  } else if (type === 'text/html') {
    // No allow-scripts or allow-same-origin: the page renders as a static document.
    const frame = element('iframe', { className: 'shared-html', title: name || 'Shared page' })
    frame.setAttribute('sandbox', '')
    frame.srcdoc = new TextDecoder().decode(body)
    result.append(frame)
  } else if (type.startsWith('image/')) {
    result.append(element('img', { className: 'shared-image', src: URL.createObjectURL(blob), alt: name || 'Shared image' }))
  } else {
    result.append(element('p', { textContent: `A file was shared${name ? `: ${name}` : ''}.` }))
  }

  actions.append(downloadLink(blob, name, type))
  result.append(actions)
  result.append(
    element('p', {
      className: 'muted',
      textContent:
        remainingViews > 0
          ? `This link can be opened ${remainingViews} more time${remainingViews === 1 ? '' : 's'}.`
          : 'This link is now used up. Save what you need before you close this page.',
    }),
  )
  result.hidden = false
}

if (!/^[A-Za-z0-9_-]{43}$/.test(key)) {
  button.disabled = true
  showError('This link is incomplete: the part after # is missing or damaged. Ask the sender for the full link.')
}

button.addEventListener('click', async () => {
  button.disabled = true
  button.textContent = 'Opening…'
  try {
    const response = await fetch(`/${shareId}/reveal`, { method: 'POST' })
    if (!response.ok) {
      let message = 'This link is no longer available.'
      try {
        message = (await response.json()).error ?? message
      } catch {}
      throw new Error(message)
    }
    const remainingViews = Number(response.headers.get('X-Remaining-Views') ?? 0)
    const blob = new Uint8Array(await response.arrayBuffer())
    let share
    try {
      share = await decryptShare(blob, key)
    } catch {
      throw new Error('The content could not be decrypted. The link may be damaged.')
    }
    // Drop the key from the address bar and history once it has been used.
    history.replaceState(null, '', location.pathname)
    button.remove()
    for (const intro of root.querySelectorAll(':scope > p.muted')) intro.remove()
    render(share, remainingViews)
  } catch (error) {
    button.remove()
    showError(error.message)
  }
})
