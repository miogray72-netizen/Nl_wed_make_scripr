# Private Raw Script Hosting (PRSH)

Private text/script hosting built with Node.js, Express, better-sqlite3 and a dark admin UI.

## Requirements
- Node.js 20+
- npm

## Local setup
1. Extract the project.
2. Run `npm install`.
3. Copy `.env.example` to `.env`.
4. Set `ADMIN_PASSWORD` to a long unique password (at least 14 characters).
5. Set `SESSION_SECRET` to a random secret of at least 32 characters. Example generator:
   - macOS/Linux: `openssl rand -hex 32`
   - PowerShell: `[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))`
6. Keep `NODE_ENV=development`, `BASE_URL=http://localhost:3000`, and `TRUST_PROXY=false` for local testing.
7. Run `npm start`.
8. Open `http://localhost:3000/login`.

The SQLite database is created automatically in `data/app.sqlite`; the session store is `data/sessions.sqlite`.

## Admin workflow
- Sign in at `/login`; `/admin` redirects to login when unauthenticated.
- Create a script with a slug containing only letters, digits and hyphens.
- Open **Keys** to create one or more script-specific API keys.
- Optional max uses and expiry can be configured. Empty values mean unlimited.
- The full key and raw URL are shown only once after creation. Copy and store them safely.
- Revoke a key to block it immediately. Delete removes its key record.
- Lock a script to block all non-admin key requests.
- Access logs include allowed and blocked requests. The full API key is never stored in logs.

## Raw endpoint
`GET /raw/:id?key=YOUR_KEY`

Alternatively send the key in the `x-api-key` header. Admin sessions can also read raw content. Responses use `text/plain; charset=utf-8`.

Example:
```bash
curl "http://localhost:3000/raw/example?key=YOUR_KEY"
```
Header example:
```bash
curl -H "x-api-key: YOUR_KEY" http://localhost:3000/raw/example
```

## Deployment notes
### VPS (recommended for SQLite)
1. Install Node.js 20+ and a reverse proxy such as Caddy or Nginx.
2. Upload the project, run `npm ci` (or `npm install`), and create `.env`.
3. Set `NODE_ENV=production`, `BASE_URL=https://your-domain.example`, a strong `ADMIN_PASSWORD`, and a random `SESSION_SECRET`.
4. Set `TRUST_PROXY=true` only when Express is behind your trusted reverse proxy.
5. Run with a process manager such as systemd or PM2.
6. Configure HTTPS at the reverse proxy. With Caddy, a basic site block can reverse-proxy your domain to `127.0.0.1:3000`.
7. Persist the `data/` directory and back it up. Do not put `.env`, SQLite files, or backups in a public static directory.

### Render
Use a persistent disk mounted at `/var/data`, set `DATABASE_FILE=/var/data/app.sqlite`, and set `NODE_ENV=production`, `TRUST_PROXY=true`, `BASE_URL=https://your-service.onrender.com`, `ADMIN_PASSWORD`, and `SESSION_SECRET` as environment variables. Set the start command to `npm start`. Attach the persistent disk to the service; without persistent storage, SQLite data can be lost on redeploy/restart. Confirm your plan supports persistent disks before deployment.

## Security notes
- This project uses session cookies with HttpOnly, SameSite=Strict and Secure in production.
- Mutating admin API calls require a session-bound CSRF token.
- SQL uses prepared statements; admin-rendered data is HTML-escaped.
- Login and raw endpoints are rate limited.
- API keys are stored as SHA-256 hashes; the original key is shown only once.
- Every raw request is logged, including denied requests. IP and User-Agent are operational metadata; disclose this in your own privacy notice if you share the service.
- Do not treat User-Agent or Fetch Metadata headers as authentication. They are client-controlled signals, not proof of identity.
- Query-string keys can appear in browser history, proxy logs and copied URLs. Prefer `x-api-key` for clients that can set headers. Use HTTPS outside localhost.
- This is a starter project, not a formal security audit. Keep Node.js/dependencies updated, restrict server access, use backups, and review logs.
