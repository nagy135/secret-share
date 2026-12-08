# secret-share

Self-hosted, end-to-end encrypted, expiring links for sharing a secret, an HTML
page or an image, with a private dashboard that keeps the access history.

- The client encrypts content locally (AES-256-GCM). The server stores only
  ciphertext; the key lives in the link's `#fragment`, which browsers never send.
- Links look like `https://secret.example/<22-char id>#<key>`. Opening the page
  shows the share's title and a **Reveal** button; only Reveal counts as a view,
  so chat link previews do not use links up. The title (`label`) is stored
  unencrypted and is kept out of the page's `<title>`.
- A share holds named values (login, password, API key, note…), each shown with
  its own Copy button, or plain text, an HTML page, an image or another file.
- Each share has a view limit (default 1, max 20) and a lifetime (default 24 h,
  max 30 days). The final view, expiry or a delete erases the ciphertext.
- The dashboard, protected by a username and password, lists every share with
  its history: created, opened (client and IP), used up, expired, deleted.
- Shared HTML renders in a sandboxed `srcdoc` frame under a strict CSP: no
  scripts and no requests to other hosts. Images are shown inline; other files
  are offered as downloads.
- The agent API listens on a separate port, meant to be exposed only on a
  private network (here: Tailscale), and requires a bearer token.

No npm dependencies: Node.js 22.13+ with `node:sqlite`.

## Server

```sh
DASHBOARD_USERNAME=me \
DASHBOARD_PASSWORD_HASH="$(printf %s 'password' | node bin/secret-share.mjs hash-password --stdin)" \
API_TOKEN_HASH=<sha256 hex of the API token> \
PUBLIC_URL=https://secret.example \
DATA_DIR=/var/lib/secret-share \
node src/server.mjs
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Bind address for both listeners |
| `PUBLIC_PORT` | `13090` | Viewer pages and dashboard |
| `API_PORT` | `13091` | Agent API (`/api/...`) |
| `PUBLIC_URL` | `http://localhost:13090` | Origin used in links and the same-origin check |
| `DATA_DIR` | `data` | SQLite database |
| `DASHBOARD_USERNAME` | (required) | Dashboard login |
| `DASHBOARD_PASSWORD_HASH` | (required) | `scrypt-v1:<salt>:<digest>` from `hash-password` |
| `API_TOKEN_HASH` | (required) | SHA-256 hex of the API token, printed by `init` |

Put a TLS-terminating reverse proxy in front of the public port that sets
`X-Real-IP`. Expose the API port only on a trusted network.

## Client

```sh
node bin/secret-share.mjs init --api-url http://host:port --public-url https://secret.example
# prints API_TOKEN_HASH=... for the server; the token stays in ~/.config/secret-share/client.json

node bin/secret-share.mjs create --label 'Facebook login' \
  --field 'Login=@/path/to/login' --field 'Password=@/path/to/password'
printf 'hunter2' | node bin/secret-share.mjs create --label 'Wi-Fi' --stdin
node bin/secret-share.mjs create --label 'Plan' --file plan.png --views 3 --ttl 7d
node bin/secret-share.mjs list
node bin/secret-share.mjs status <id>
node bin/secret-share.mjs delete <id>
```

`skill/SKILL.md` is an agent skill that wraps the CLI and keeps secret values
out of the agent's context.

## API

All endpoints except `/api/health` need `Authorization: Bearer <token>`.

| Method | Path | Body / result |
| --- | --- | --- |
| `POST` | `/api/shares` | `{label, ciphertext (base64url), ttlSeconds?, maxViews?}` → share |
| `GET` | `/api/shares` | `{shares: [...]}` with events |
| `GET` | `/api/shares/:id` | share with events |
| `DELETE` | `/api/shares/:id` | erases the ciphertext, returns the share |

## Tests

```sh
npm test
```
