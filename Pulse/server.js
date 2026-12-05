const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const jwt = require('jsonwebtoken');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'pulse-dev-secret-change-in-prod';

if (process.env.NODE_ENV === 'production' && JWT_SECRET === 'pulse-dev-secret-change-in-prod') {
  console.warn('WARNING: Set a strong JWT_SECRET environment variable in production!');
}

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: process.env.CORS_ORIGIN || true }));
app.use(express.json({ limit: '2mb' }));

const uploadDir = path.join(__dirname, 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });
app.use('/uploads', express.static(uploadDir));
app.use(express.static(path.join(__dirname, 'public')));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false
});

const upload = multer({
  dest: uploadDir,
  limits: { fileSize: 50 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const ok = ['video/mp4', 'video/webm', 'video/quicktime'].includes(file.mimetype);
    cb(ok ? null : new Error('Only MP4, WebM, or MOV videos allowed'), ok);
  }
});

function sanitizeUser(u) {
  const { passwordHash, ...rest } = u;
  return rest;
}

function filterText(text, keywords) {
  let out = String(text || '');
  (keywords || []).forEach(kw => {
    if (!kw) return;
    const re = new RegExp(kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
    out = out.replace(re, '***');
  });
  return out;
}

async function getUserById(id) {
  if (db.USE_PG) {
    const { rows } = await db.pool.query('SELECT * FROM users WHERE id = $1', [id]);
    return db.mapPgUser(rows[0]);
  }
  return db.readJsonDb().users.find(u => u.id === id) || null;
}

async function isTokenRevoked(token) {
  if (db.USE_PG) {
    const { rows } = await db.pool.query('SELECT 1 FROM revoked_tokens WHERE token = $1', [token]);
    return rows.length > 0;
  }
  return db.readJsonDb().revokedTokens.includes(token);
}

async function authenticate(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Authentication required' });
    if (await isTokenRevoked(token)) return res.status(401).json({ error: 'Session logged out' });

    const payload = jwt.verify(token, JWT_SECRET);
    const user = await getUserById(payload.userId);
    if (!user) return res.status(401).json({ error: 'User not found' });
    req.user = user;
    req.token = token;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

async function optionalAuth(req, _res, next) {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (token && !(await isTokenRevoked(token))) {
      const payload = jwt.verify(token, JWT_SECRET);
      req.user = await getUserById(payload.userId);
    }
  } catch {}
  next();
}

app.get('/health', (_req, res) => {
  res.json({ ok: true, database: db.USE_PG ? 'postgresql' : 'json-local' });
});

// ---------- AUTH ROUTES ----------
app.post('/api/auth/signup', authLimiter, async (req, res) => {
  try {
    const { name, email, password } = req.body || {};
    if (!email || !password || String(password).length < 6) {
      return res.status(400).json({ error: 'Valid email/username and password (min 6 chars) required' });
    }
    const cleanEmail = String(email).trim().toLowerCase();
    const base = cleanEmail.split('@')[0].replace(/[^a-zA-Z0-9_]/g, '') || 'creator';
    const handle = '@' + base + '_' + Math.floor(100 + Math.random() * 900);
    const id = 'u_' + Date.now();
    const passwordHash = db.hashPassword(String(password));
    const newUser = {
      id,
      name: String(name || base).trim().slice(0, 60),
      handle,
      email: cleanEmail,
      passwordHash,
      twoFactor: false,
      safeMode: true,
      screenLimitMin: 30,
      blockedKeywords: ['scam', 'spam', 'hate'],
      blockedUsers: []
    };

    if (db.USE_PG) {
      const existing = await db.pool.query('SELECT 1 FROM users WHERE LOWER(email) = $1', [cleanEmail]);
      if (existing.rows.length > 0) return res.status(409).json({ error: 'Account already exists' });
      await db.pool.query(
        `INSERT INTO users (id, name, handle, email, password_hash, two_factor, safe_mode, screen_limit_min, blocked_keywords, blocked_users)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [newUser.id, newUser.name, newUser.handle, newUser.email, newUser.passwordHash, false, true, 30, JSON.stringify(newUser.blockedKeywords), '[]']
      );
    } else {
      const data = db.readJsonDb();
      if (data.users.some(u => u.email.toLowerCase() === cleanEmail)) {
        return res.status(409).json({ error: 'Account already exists' });
      }
      data.users.push(newUser);
      db.writeJsonDb(data);
    }

    const token = jwt.sign({ userId: id }, JWT_SECRET, { expiresIn: '7d' });
    res.status(201).json({ token, user: sanitizeUser(newUser) });
  } catch (err) {
    res.status(500).json({ error: 'Signup failed' });
  }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body || {};
    const key = String(email || '').trim().toLowerCase();
    let user = null;
    if (db.USE_PG) {
      const { rows } = await db.pool.query(
        'SELECT * FROM users WHERE LOWER(email) = $1 OR LOWER(handle) = $1',
        [key]
      );
      user = db.mapPgUser(rows[0]);
    } else {
      user = db.readJsonDb().users.find(u => u.email.toLowerCase() === key || u.handle.toLowerCase() === key) || null;
    }

    if (!user || !db.verifyPassword(String(password || ''), user.passwordHash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: sanitizeUser(user) });
  } catch {
    res.status(500).json({ error: 'Login failed' });
  }
});

app.post('/api/auth/logout', authenticate, async (req, res) => {
  if (db.USE_PG) {
    await db.pool.query('INSERT INTO revoked_tokens (token) VALUES ($1) ON CONFLICT DO NOTHING', [req.token]);
  } else {
    const data = db.readJsonDb();
    if (!data.revokedTokens.includes(req.token)) {
      data.revokedTokens.push(req.token);
      db.writeJsonDb(data);
    }
  }
  res.json({ ok: true });
});

app.get('/api/auth/me', authenticate, (req, res) => {
  res.json({ user: sanitizeUser(req.user) });
});

// ---------- CLIPS, VIDEO UPLOAD & FEED ----------
app.get('/api/clips', optionalAuth, async (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const blocked = req.user ? req.user.blockedUsers : [];
  const keywords = req.user ? req.user.blockedKeywords : ['scam', 'spam', 'hate'];

  let rawClips = [];
  if (db.USE_PG) {
    const { rows } = await db.pool.query('SELECT * FROM clips ORDER BY created_at DESC');
    rawClips = rows.map(db.mapPgClip);
  } else {
    rawClips = db.readJsonDb().clips;
  }

  const clips = rawClips
    .filter(c => !blocked.includes(c.handle))
    .filter(c => {
      if (!q) return true;
      return c.caption.toLowerCase().includes(q)
        || c.handle.toLowerCase().includes(q)
        || c.tags.some(t => t.toLowerCase().includes(q));
    })
    .map(c => ({
      ...c,
      liked: req.user ? c.likedBy.includes(req.user.id) : false,
      saved: req.user ? c.savedBy.includes(req.user.id) : false,
      comments: c.comments.map(cm => ({ ...cm, text: filterText(cm.text, keywords) }))
    }));

  res.json({ clips });
});

app.post('/api/clips/upload', authenticate, upload.single('video'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Video file required' });
  res.status(201).json({ videoUrl: `/uploads/${req.file.filename}` });
});

app.post('/api/clips', authenticate, async (req, res) => {
  const { caption, tags, filter, beat, sensitive, videoUrl } = req.body || {};
  const clip = {
    id: 'c_' + Date.now(),
    author: req.user.name,
    handle: req.user.handle,
    caption: String(caption || 'Fresh studio clip!').slice(0, 140),
    tags: Array.isArray(tags) && tags.length ? tags : ['#pulse'],
    filter: filter || 'neon',
    beat: beat || 'synth',
    videoUrl: videoUrl || null,
    likes: 1,
    likedBy: [req.user.id],
    savedBy: [],
    sensitive: Boolean(sensitive),
    palette: ['#ec4899', '#06b6d4'],
    comments: []
  };

  if (db.USE_PG) {
    await db.pool.query(
      `INSERT INTO clips (id, author, handle, caption, tags, filter, beat, video_url, likes, liked_by, saved_by, sensitive, palette, comments)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
      [clip.id, clip.author, clip.handle, clip.caption, JSON.stringify(clip.tags), clip.filter, clip.beat, clip.videoUrl, clip.likes, JSON.stringify(clip.likedBy), '[]', clip.sensitive, JSON.stringify(clip.palette), '[]']
    );
  } else {
    const data = db.readJsonDb();
    data.clips.unshift(clip);
    db.writeJsonDb(data);
  }
  res.status(201).json({ clip });
});

app.post('/api/clips/:id/like', authenticate, async (req, res) => {
  if (db.USE_PG) {
    const { rows } = await db.pool.query('SELECT likes, liked_by FROM clips WHERE id = $1', [req.params.id]);
    if (!rows[0]) return res.status(404).json({ error: 'Clip not found' });
    const likedBy = rows[0].liked_by || [];
    const idx = likedBy.indexOf(req.user.id);
    let likes = rows[0].likes;
    if (idx >= 0) { likedBy.splice(idx, 1); likes = Math.max(0, likes - 1); }
    else { likedBy.push(req.user.id); likes += 1; }
    await db.pool.query('UPDATE clips SET likes = $1, liked_by = $2 WHERE id = $3', [likes, JSON.stringify(likedBy), req.params.id]);
    return res.json({ likes, liked: idx < 0 });
  }
  const data = db.readJsonDb();
  const clip = data.clips.find(c => c.id === req.params.id);
  if (!clip) return res.status(404).json({ error: 'Clip not found' });
  const idx = clip.likedBy.indexOf(req.user.id);
  if (idx >= 0) { clip.likedBy.splice(idx, 1); clip.likes = Math.max(0, clip.likes - 1); }
  else { clip.likedBy.push(req.user.id); clip.likes += 1; }
  db.writeJsonDb(data);
  res.json({ likes: clip.likes, liked: idx < 0 });
});

app.post('/api/clips/:id/comments', authenticate, async (req, res) => {
  const { text } = req.body || {};
  if (!text || !String(text).trim()) return res.status(400).json({ error: 'Comment required' });
  const comment = { id: 'cm_' + Date.now(), user: req.user.handle, text: String(text).trim().slice(0, 300) };

  if (db.USE_PG) {
    const { rows } = await db.pool.query('SELECT comments FROM clips WHERE id = $1', [req.params.id]);
    if (!rows[0]) return res.status(404).json({ error: 'Clip not found' });
    const comments = [comment, ...(rows[0].comments || [])];
    await db.pool.query('UPDATE clips SET comments = $1 WHERE id = $2', [JSON.stringify(comments), req.params.id]);
    return res.status(201).json({ comment });
  }
  const data = db.readJsonDb();
  const clip = data.clips.find(c => c.id === req.params.id);
  if (!clip) return res.status(404).json({ error: 'Clip not found' });
  clip.comments.unshift(comment);
  db.writeJsonDb(data);
  res.status(201).json({ comment });
});

// ---------- SAFETY & MODERATION ----------
app.put('/api/safety', authenticate, async (req, res) => {
  const { safeMode, twoFactor, screenLimitMin, blockedKeywords } = req.body || {};
  if (db.USE_PG) {
    await db.pool.query(
      `UPDATE users SET
         safe_mode = COALESCE($1, safe_mode),
         two_factor = COALESCE($2, two_factor),
         screen_limit_min = COALESCE($3, screen_limit_min),
         blocked_keywords = COALESCE($4, blocked_keywords)
       WHERE id = $5`,
      [
        typeof safeMode === 'boolean' ? safeMode : null,
        typeof twoFactor === 'boolean' ? twoFactor : null,
        typeof screenLimitMin === 'number' ? screenLimitMin : null,
        Array.isArray(blockedKeywords) ? JSON.stringify(blockedKeywords) : null,
        req.user.id
      ]
    );
    return res.json({ user: sanitizeUser(await getUserById(req.user.id)) });
  }
  const data = db.readJsonDb();
  const user = data.users.find(u => u.id === req.user.id);
  if (typeof safeMode === 'boolean') user.safeMode = safeMode;
  if (typeof twoFactor === 'boolean') user.twoFactor = twoFactor;
  if (typeof screenLimitMin === 'number') user.screenLimitMin = screenLimitMin;
  if (Array.isArray(blockedKeywords)) user.blockedKeywords = blockedKeywords;
  db.writeJsonDb(data);
  res.json({ user: sanitizeUser(user) });
});

app.post('/api/safety/block', authenticate, async (req, res) => {
  const { handle } = req.body || {};
  if (!handle) return res.status(400).json({ error: 'Handle required' });
  if (db.USE_PG) {
    const list = Array.from(new Set([...req.user.blockedUsers, handle]));
    await db.pool.query('UPDATE users SET blocked_users = $1 WHERE id = $2', [JSON.stringify(list), req.user.id]);
    return res.json({ blockedUsers: list });
  }
  const data = db.readJsonDb();
  const user = data.users.find(u => u.id === req.user.id);
  if (!user.blockedUsers.includes(handle)) user.blockedUsers.push(handle);
  db.writeJsonDb(data);
  res.json({ blockedUsers: user.blockedUsers });
});

app.post('/api/reports', optionalAuth, async (req, res) => {
  const { targetType, targetId, reason } = req.body || {};
  const report = {
    id: 'rep_' + Date.now(),
    reporter: req.user ? req.user.handle : 'guest',
    targetType: targetType || 'clip',
    targetId: targetId || null,
    reason: reason || 'Inappropriate content'
  };
  if (db.USE_PG) {
    await db.pool.query(
      'INSERT INTO reports (id, reporter, target_type, target_id, reason) VALUES ($1,$2,$3,$4,$5)',
      [report.id, report.reporter, report.targetType, report.targetId, report.reason]
    );
  } else {
    const data = db.readJsonDb();
    data.reports.unshift({ ...report, at: new Date().toISOString() });
    db.writeJsonDb(data);
  }
  res.status(201).json({ report });
});

// ---------- LIVE CHAT & STACK ----------
app.get('/api/live/messages', optionalAuth, async (req, res) => {
  const keywords = req.user ? req.user.blockedKeywords : ['scam', 'spam', 'hate'];
  let msgs = [];
  if (db.USE_PG) {
    const { rows } = await db.pool.query('SELECT id, user_handle AS user, text, created_at AS at FROM live_messages ORDER BY created_at ASC LIMIT 100');
    msgs = rows;
  } else {
    msgs = db.readJsonDb().liveMessages;
  }
  res.json({ messages: msgs.map(m => ({ ...m, text: filterText(m.text, keywords) })) });
});

app.post('/api/live/messages', authenticate, async (req, res) => {
  const { text } = req.body || {};
  if (!text || !String(text).trim()) return res.status(400).json({ error: 'Message required' });
  const msg = { id: 'lm_' + Date.now(), user: req.user.handle, text: String(text).trim().slice(0, 240), at: Date.now() };
  if (db.USE_PG) {
    await db.pool.query('INSERT INTO live_messages (id, user_handle, text, created_at) VALUES ($1,$2,$3,$4)', [msg.id, msg.user, msg.text, msg.at]);
  } else {
    const data = db.readJsonDb();
    data.liveMessages.push(msg);
    if (data.liveMessages.length > 100) data.liveMessages.shift();
    db.writeJsonDb(data);
  }
  res.status(201).json({ message: msg });
});

app.get('/api/stack', async (_req, res) => {
  if (db.USE_PG) {
    const { rows } = await db.pool.query("SELECT value FROM app_config WHERE key = 'stackChoice'");
    return res.json({ stackChoice: rows[0] ? rows[0].value : {} });
  }
  res.json({ stackChoice: db.readJsonDb().stackChoice });
});

app.put('/api/stack', async (req, res) => {
  const next = (req.body && req.body.stackChoice) || {};
  if (db.USE_PG) {
    await db.pool.query(
      `INSERT INTO app_config (key, value) VALUES ('stackChoice', $1)
       ON CONFLICT (key) DO UPDATE SET value = $1`,
      [JSON.stringify(next)]
    );
    return res.json({ stackChoice: next });
  }
  const data = db.readJsonDb();
  data.stackChoice = { ...data.stackChoice, ...next };
  db.writeJsonDb(data);
  res.json({ stackChoice: data.stackChoice });
});

db.initDb().then(() => {
  app.listen(PORT, () => {
    console.log(`Pulse production server running on port ${PORT} (${db.USE_PG ? 'PostgreSQL' : 'Local JSON'})`);
  });
}).catch(err => {
  console.error('Database initialization failed:', err);
  process.exit(1);
});
