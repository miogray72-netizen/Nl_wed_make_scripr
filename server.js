require('dotenv').config();

const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const crypto = require('crypto');
const path = require('path');
const db = require('./database');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const BASE_URL = (process.env.BASE_URL || `http://localhost:${PORT}`).replace(/\/$/, '');

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 14) {
  throw new Error('Set ADMIN_PASSWORD in .env (at least 14 characters).');
}
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  throw new Error('Set SESSION_SECRET in .env (at least 32 characters).');
}

if (process.env.TRUST_PROXY === 'true') app.set('trust proxy', 1);
app.disable('x-powered-by');

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"],
      formAction: ["'self'"]
    }
  },
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '32kb' }));

app.use(session({
  name: 'prsh.sid',
  store: new SQLiteStore({
    db: 'sessions.sqlite',
    dir: path.resolve('./data'),
    table: 'sessions'
  }),
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Try again later.' }
});
const rawLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 60,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: 'Too many requests'
});

const slugPattern = /^[a-zA-Z0-9-]{1,64}$/;
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const now = () => new Date().toISOString();

function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function requireAdmin(req, res, next) {
  if (!req.session?.isAdmin) return res.status(401).json({ error: 'Admin login required.' });
  next();
}
function requireCsrf(req, res, next) {
  const supplied = req.get('x-csrf-token') || '';
  if (!req.session.csrfToken || !safeEqual(supplied, req.session.csrfToken)) {
    return res.status(403).json({ error: 'Invalid CSRF token.' });
  }
  next();
}
function logAccess(req, id, status, reason, key) {
  const rawKey = String(key || '');
  db.prepare(`
    INSERT INTO access_logs (created_at, script_id, ip, user_agent, key_hint, status, reason)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(
    now(), String(id).slice(0, 64), String(req.ip || '').slice(0, 80),
    String(req.get('user-agent') || '').slice(0, 500),
    rawKey ? `${rawKey.slice(0, 5)}…` : '',
    status, String(reason || '').slice(0, 120)
  );
}
function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

app.get('/', (req, res) => res.redirect(req.session?.isAdmin ? '/admin' : '/login'));
app.get('/login', (req, res) => {
  if (req.session?.isAdmin) return res.redirect('/admin');
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});
app.post('/login', loginLimiter, (req, res, next) => {
  const password = String(req.body.password || '');
  if (!safeEqual(password, ADMIN_PASSWORD)) {
    return res.status(401).json({ error: 'Incorrect password.' });
  }
  req.session.regenerate(err => {
    if (err) return next(err);
    req.session.isAdmin = true;
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    req.session.save(err2 => {
      if (err2) return next(err2);
      res.json({ ok: true, redirect: '/admin' });
    });
  });
});
app.post('/logout', requireAdmin, requireCsrf, (req, res, next) => {
  req.session.destroy(err => {
    if (err) return next(err);
    res.clearCookie('prsh.sid');
    res.json({ ok: true });
  });
});

app.get('/admin', (req, res) => {
  if (!req.session?.isAdmin) return res.redirect('/login');
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});
app.use('/assets', express.static(path.join(__dirname, 'public'), {
  dotfiles: 'deny',
  index: false,
  maxAge: '1h'
}));

app.get('/api/session', requireAdmin, (req, res) => {
  res.json({ csrfToken: req.session.csrfToken });
});
app.get('/api/scripts', requireAdmin, (req, res) => {
  const scripts = db.prepare(`
    SELECT s.*,
      (SELECT COUNT(*) FROM api_keys k WHERE k.script_id=s.id AND k.revoked=0) AS active_keys
    FROM scripts s ORDER BY s.created_at DESC
  `).all();
  res.json(scripts);
});
app.post('/api/scripts', requireAdmin, requireCsrf, (req, res) => {
  const id = String(req.body.id || '').trim();
  const title = String(req.body.title || '').trim();
  const content = String(req.body.content || '');
  if (!slugPattern.test(id)) return res.status(400).json({ error: 'ID must use 1-64 letters, numbers or hyphens.' });
  if (!title || title.length > 120) return res.status(400).json({ error: 'Title is required (max 120 characters).' });
  if (!content || content.length > 500000) return res.status(400).json({ error: 'Content is required (max 500 KB).' });

  const stamp = now();
  try {
    db.prepare('INSERT INTO scripts (id,title,content,status,created_at,updated_at) VALUES (?,?,?,\'active\',?,?)')
      .run(id, title, content, stamp, stamp);
    res.status(201).json({ ok: true });
  } catch (error) {
    if (String(error.code).startsWith('SQLITE_CONSTRAINT')) return res.status(409).json({ error: 'That script ID already exists.' });
    throw error;
  }
});
app.get('/api/scripts/:id', requireAdmin, (req, res) => {
  const script = db.prepare('SELECT * FROM scripts WHERE id=?').get(req.params.id);
  if (!script) return res.status(404).json({ error: 'Script not found.' });
  res.json(script);
});
app.put('/api/scripts/:id', requireAdmin, requireCsrf, (req, res) => {
  const title = String(req.body.title || '').trim();
  const content = String(req.body.content || '');
  if (!title || title.length > 120 || !content || content.length > 500000) {
    return res.status(400).json({ error: 'Invalid title or content.' });
  }
  const result = db.prepare('UPDATE scripts SET title=?,content=?,updated_at=? WHERE id=?')
    .run(title, content, now(), req.params.id);
  if (!result.changes) return res.status(404).json({ error: 'Script not found.' });
  res.json({ ok: true });
});
app.delete('/api/scripts/:id', requireAdmin, requireCsrf, (req, res) => {
  const result = db.prepare('DELETE FROM scripts WHERE id=?').run(req.params.id);
  if (!result.changes) return res.status(404).json({ error: 'Script not found.' });
  res.json({ ok: true });
});
app.post('/api/scripts/:id/lock', requireAdmin, requireCsrf, (req, res) => {
  const status = req.body.locked ? 'locked' : 'active';
  const result = db.prepare('UPDATE scripts SET status=?,updated_at=? WHERE id=?')
    .run(status, now(), req.params.id);
  if (!result.changes) return res.status(404).json({ error: 'Script not found.' });
  res.json({ ok: true, status });
});

app.get('/api/scripts/:id/keys', requireAdmin, (req, res) => {
  const rows = db.prepare(`
    SELECT id,script_id,label,max_uses,uses,expires_at,revoked,created_at
    FROM api_keys WHERE script_id=? ORDER BY created_at DESC
  `).all(req.params.id);
  res.json(rows);
});
app.post('/api/scripts/:id/keys', requireAdmin, requireCsrf, (req, res) => {
  const exists = db.prepare('SELECT id FROM scripts WHERE id=?').get(req.params.id);
  if (!exists) return res.status(404).json({ error: 'Script not found.' });

  const label = String(req.body.label || '').trim().slice(0, 80);
  const maxUsesInput = req.body.maxUses;
  const maxUses = maxUsesInput === '' || maxUsesInput == null ? null : Number(maxUsesInput);
  const expiresInput = String(req.body.expiresAt || '').trim();
  if (maxUses !== null && (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 1000000)) {
    return res.status(400).json({ error: 'Max uses must be a positive integer.' });
  }
  if (expiresInput && (!Number.isFinite(Date.parse(expiresInput)) || Date.parse(expiresInput) <= Date.now())) {
    return res.status(400).json({ error: 'Expiry must be a valid future date.' });
  }
  const expiresAt = expiresInput ? new Date(expiresInput).toISOString() : null;

  const key = `prsh_${crypto.randomBytes(24).toString('hex')}`;
  const result = db.prepare(`
    INSERT INTO api_keys (script_id,label,key_hash,max_uses,uses,expires_at,created_at)
    VALUES (?,?,?,?,0,?,?)
  `).run(req.params.id, label, sha256(key), maxUses, expiresAt, now());

  res.status(201).json({
    ok: true,
    id: Number(result.lastInsertRowid),
    key,
    rawUrl: `${BASE_URL}/raw/${encodeURIComponent(req.params.id)}?key=${encodeURIComponent(key)}`
  });
});
app.post('/api/keys/:keyId/revoke', requireAdmin, requireCsrf, (req, res) => {
  const result = db.prepare('UPDATE api_keys SET revoked=1 WHERE id=?').run(req.params.keyId);
  if (!result.changes) return res.status(404).json({ error: 'Key not found.' });
  res.json({ ok: true });
});
app.delete('/api/keys/:keyId', requireAdmin, requireCsrf, (req, res) => {
  const result = db.prepare('DELETE FROM api_keys WHERE id=?').run(req.params.keyId);
  if (!result.changes) return res.status(404).json({ error: 'Key not found.' });
  res.json({ ok: true });
});
app.get('/api/logs', requireAdmin, (req, res) => {
  const rows = db.prepare('SELECT * FROM access_logs ORDER BY id DESC LIMIT 250').all();
  res.json(rows);
});

// A raw request is authorized by the Admin session OR a script-specific API key.
// No User-Agent / browser fingerprint check is used as an authorization boundary.
app.get('/raw/:id', rawLimiter, (req, res) => {
  const id = String(req.params.id);
  const key = String(req.get('x-api-key') || req.query.key || '');
  const script = db.prepare('SELECT * FROM scripts WHERE id=?').get(id);

  if (!script) {
    logAccess(req, id, 'blocked', 'script_not_found', key);
    return res.status(404).type('text/plain').send('Not Found');
  }
  if (req.session?.isAdmin) {
    logAccess(req, id, 'allowed', 'admin_session', key);
    res.set('Cache-Control', 'no-store');
    return res.type('text/plain; charset=utf-8').send(script.content);
  }
  if (script.status !== 'active') {
    logAccess(req, id, 'blocked', 'script_locked', key);
    return res.status(403).type('text/plain').send('Access Denied');
  }
  if (!key) {
    logAccess(req, id, 'blocked', 'missing_key', '');
    return res.status(403).type('text/plain').send('Access Denied');
  }

  const keyRow = db.prepare('SELECT * FROM api_keys WHERE script_id=? AND key_hash=?')
    .get(id, sha256(key));
  if (!keyRow || keyRow.revoked) {
    logAccess(req, id, 'blocked', 'invalid_or_revoked_key', key);
    return res.status(403).type('text/plain').send('Access Denied');
  }
  if (keyRow.expires_at && Date.parse(keyRow.expires_at) <= Date.now()) {
    logAccess(req, id, 'blocked', 'key_expired', key);
    return res.status(403).type('text/plain').send('Access Denied');
  }

  // Atomic conditional increment prevents simultaneous requests exceeding max_uses.
  const useUpdate = db.prepare(`
    UPDATE api_keys SET uses=uses+1
    WHERE id=? AND revoked=0 AND (max_uses IS NULL OR uses < max_uses)
  `).run(keyRow.id);
  if (!useUpdate.changes) {
    logAccess(req, id, 'blocked', 'usage_limit_reached', key);
    return res.status(403).type('text/plain').send('Access Denied');
  }

  logAccess(req, id, 'allowed', 'valid_key', key);
  res.set('Cache-Control', 'no-store');
  return res.type('text/plain; charset=utf-8').send(script.content);
});

app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: 'Internal server error.' });
});

app.listen(PORT, () => {
  console.log(`Private Raw Script Hosting running at ${BASE_URL}`);
});
