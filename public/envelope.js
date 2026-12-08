// Share encryption format, used by both the browser viewer and the CLI.
//
// blob = version (1 byte) || iv (12 bytes) || AES-256-GCM ciphertext
// plaintext = header length (4 bytes, big-endian) || header JSON || body
//
// The 32-byte key travels only in the URL fragment, which browsers never send
// to the server, so the server stores ciphertext it cannot decrypt.

// Named values (login, password, API key, note…), stored as JSON
// [{ "name": "Login", "value": "..." }] and shown with one Copy button each.
export const FIELDS_TYPE = 'application/vnd.secret-share.fields+json'

const VERSION = 1
const IV_BYTES = 12
const KEY_BYTES = 32
const MAX_HEADER_BYTES = 4096

export function toBase64Url(bytes) {
  let binary = ''
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

export function fromBase64Url(text) {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('Invalid base64url text')
  const padded = text.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - (text.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

async function importKey(raw, usage) {
  if (raw.length !== KEY_BYTES) throw new Error('Invalid key length')
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [usage])
}

export async function encryptShare({ type, name = '', body }) {
  const header = new TextEncoder().encode(JSON.stringify({ type, name }))
  if (header.length > MAX_HEADER_BYTES) throw new Error('Share header is too long')

  const plaintext = new Uint8Array(4 + header.length + body.length)
  new DataView(plaintext.buffer).setUint32(0, header.length)
  plaintext.set(header, 4)
  plaintext.set(body, 4 + header.length)

  const rawKey = crypto.getRandomValues(new Uint8Array(KEY_BYTES))
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES))
  const version = new Uint8Array([VERSION])
  const key = await importKey(rawKey, 'encrypt')
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: version }, key, plaintext),
  )

  const blob = new Uint8Array(1 + IV_BYTES + ciphertext.length)
  blob.set(version, 0)
  blob.set(iv, 1)
  blob.set(ciphertext, 1 + IV_BYTES)
  return { key: toBase64Url(rawKey), blob }
}

export async function decryptShare(blob, keyText) {
  if (blob.length < 1 + IV_BYTES + 16 || blob[0] !== VERSION) throw new Error('Unsupported share format')
  const key = await importKey(fromBase64Url(keyText), 'decrypt')
  const plaintext = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: blob.subarray(1, 1 + IV_BYTES), additionalData: blob.subarray(0, 1) },
      key,
      blob.subarray(1 + IV_BYTES),
    ),
  )

  const headerLength = new DataView(plaintext.buffer, plaintext.byteOffset).getUint32(0)
  if (headerLength > MAX_HEADER_BYTES || 4 + headerLength > plaintext.length) throw new Error('Corrupt share')
  const header = JSON.parse(new TextDecoder().decode(plaintext.subarray(4, 4 + headerLength)))
  return {
    type: typeof header.type === 'string' ? header.type : 'application/octet-stream',
    name: typeof header.name === 'string' ? header.name : '',
    body: plaintext.subarray(4 + headerLength),
  }
}
