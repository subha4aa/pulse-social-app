const { Pool } = require('pg');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DB_PATH = path.join(__dirname, 'data', 'db.json');
const USE_PG = Boolean(process.env.DATABASE_URL);

let pool = null;
if (USE_PG) {
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.PGSSL === 'disable' ? false : { rejectUnauthorized: false }
  });
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(key, 'hex'), Buffer.from(hash, 'hex'));
}

async function initDb() {
  if (USE_PG) {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        handle TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        two_factor BOOLEAN DEFAULT FALSE,
        safe_mode BOOLEAN DEFAULT TRUE,
        screen_limit_min INTEGER DEFAULT 30,
        blocked_keywords JSONB DEFAULT '["scam","spam","hate"]'::jsonb,
        blocked_users JSONB DEFAULT '[]'::jsonb,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS revoked_tokens (
        token TEXT PRIMARY KEY,
        revoked_at TIMESTAMPTZ DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS clips (
        id TEXT PRIMARY KEY,
        author TEXT NOT NULL,
        handle TEXT NOT NULL,
        caption TEXT NOT NULL,
        tags JSONB DEFAULT '[]'::jsonb,
        filter TEXT DEFAULT 'neon',
        beat TEXT DEFAULT 'synth',
        video_url TEXT,
        likes INTEGER DEFAULT 0,
        liked_by JSONB DEFAULT '[]'::jsonb,
        saved_by JSONB DEFAULT '[]'::jsonb,
        sensitive BOOLEAN DEFAULT FALSE,
        palette JSONB DEFAULT '["#ec4899","#06b6d4"]'::jsonb,
        comments JSONB DEFAULT '[]'::jsonb,
        created_at BIGINT DEFAULT (EXTRACT(EPOCH FROM NOW()) * 1000)
      );
      CREATE TABLE IF NOT EXISTS reports (
        id TEXT PRIMARY KEY,
        reporter TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT,
        reason TEXT NOT NULL,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS live_messages (
        id TEXT PRIMARY KEY,
        user_handle TEXT NOT NULL,
        text TEXT NOT NULL,
        created_at BIGINT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS app_config (
        key TEXT PRIMARY KEY,
        value JSONB NOT NULL
      );
    `);

    const { rows } = await pool.query('SELECT COUNT(*)::int AS cnt FROM clips');
    if (rows[0].cnt === 0) {
      await seedInitialDataPg();
    }
    return;
  }

  // Local JSON fallback for quick dev without DATABASE_URL
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  if (!fs.existsSync(DB_PATH)) {
    const seed = buildSeedData();
    fs.writeFileSync(DB_PATH, JSON.stringify(seed, null, 2));
  }
}

function buildSeedData() {
  const seedDemo = process.env.NODE_ENV !== 'production' || process.env.SEED_DEMO === 'true';
  return {
    users: seedDemo ? [{
      id: 'u_demo',
      name: 'Alex Rivera',
      handle: '@alex_creator',
      email: 'alex@pulse.app',
      passwordHash: hashPassword('pulse123'),
      twoFactor: false,
      safeMode: true,
      screenLimitMin: 30,
      blockedKeywords: ['scam', 'spam', 'hate'],
      blockedUsers: []
    }] : [],
    revokedTokens: [],
    reports: [],
    stackChoice: { streaming: 'paid', editor: 'paid', ar: 'paid', live: 'paid', search: 'paid' },
    liveMessages: [
      { id: 'lm1', user: '@kiran_builds', text: 'Audio is crystal clear!', at: Date.now() - 120000 },
      { id: 'lm2', user: '@maya_vfx', text: 'Love the neon shader effect', at: Date.now() - 60000 }
    ],
    clips: [
      {
        id: 'c1',
        author: 'Aria Vance',
        handle: '@aria_creates',
        caption: 'Midnight rooftop synth jam with Cyber Visor AR',
        tags: ['#synthwave', '#ar', '#music'],
        filter: 'cyber',
        beat: 'synth',
        videoUrl: null,
        likes: 1420,
        likedBy: [],
        savedBy: [],
        sensitive: false,
        palette: ['#f43f5e', '#7c3aed'],
        comments: [
          { id: 'cm1', user: '@dev_kiran', text: 'The AR visor tracking is super clean!' },
          { id: 'cm2', user: '@maya_vfx', text: 'Drop the synth patch please' }
        ]
      },
      {
        id: 'c2',
        author: 'Kiran Dev',
        handle: '@kiran_builds',
        caption: 'Testing low-latency HLS vs WebRTC on mobile 5G',
        tags: ['#tech', '#streaming', '#dev'],
        filter: 'neon',
        beat: 'trap',
        videoUrl: null,
        likes: 892,
        likedBy: [],
        savedBy: [],
        sensitive: false,
        palette: ['#06b6d4', '#3b82f6'],
        comments: [
          { id: 'cm3', user: '@sam_ops', text: 'LiveKit + MinIO has been rock solid for us.' }
        ]
      },
      {
        id: 'c3',
        author: 'Nova Stunts',
        handle: '@nova_parkour',
        caption: 'Urban rooftop jump sequence — Safe Mode gated clip',
        tags: ['#parkour', '#stunts', '#extreme'],
        filter: 'retro',
        beat: 'lofi',
        videoUrl: null,
        likes: 2310,
        likedBy: [],
        savedBy: [],
        sensitive: true,
        palette: ['#f59e0b', '#ef4444'],
        comments: [
          { id: 'cm4', user: '@alex_creator', text: 'Glad this has a content warning gate!' }
        ]
      }
    ]
  };
}

async function seedInitialDataPg() {
  const seed = buildSeedData();
  for (const u of seed.users) {
    await pool.query(
      `INSERT INTO users (id, name, handle, email, password_hash, two_factor, safe_mode, screen_limit_min, blocked_keywords, blocked_users)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`,
      [u.id, u.name, u.handle, u.email, u.passwordHash, u.twoFactor, u.safeMode, u.screenLimitMin, JSON.stringify(u.blockedKeywords), JSON.stringify(u.blockedUsers)]
    );
  }
  for (const c of seed.clips) {
    await pool.query(
      `INSERT INTO clips (id, author, handle, caption, tags, filter, beat, video_url, likes, liked_by, saved_by, sensitive, palette, comments)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT DO NOTHING`,
      [c.id, c.author, c.handle, c.caption, JSON.stringify(c.tags), c.filter, c.beat, c.videoUrl, c.likes, JSON.stringify(c.likedBy), JSON.stringify(c.savedBy), c.sensitive, JSON.stringify(c.palette), JSON.stringify(c.comments)]
    );
  }
  for (const m of seed.liveMessages) {
    await pool.query(
      `INSERT INTO live_messages (id, user_handle, text, created_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
      [m.id, m.user, m.text, m.at]
    );
  }
  await pool.query(
    `INSERT INTO app_config (key, value) VALUES ('stackChoice', $1) ON CONFLICT DO NOTHING`,
    [JSON.stringify(seed.stackChoice)]
  );
}

function readJsonDb() {
  return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
}
function writeJsonDb(db) {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

function mapPgUser(r) {
  if (!r) return null;
  return {
    id: r.id,
    name: r.name,
    handle: r.handle,
    email: r.email,
    passwordHash: r.password_hash,
    twoFactor: r.two_factor,
    safeMode: r.safe_mode,
    screenLimitMin: r.screen_limit_min,
    blockedKeywords: r.blocked_keywords || [],
    blockedUsers: r.blocked_users || []
  };
}

function mapPgClip(r) {
  return {
    id: r.id,
    author: r.author,
    handle: r.handle,
    caption: r.caption,
    tags: r.tags || [],
    filter: r.filter,
    beat: r.beat,
    videoUrl: r.video_url || null,
    likes: r.likes,
    likedBy: r.liked_by || [],
    savedBy: r.saved_by || [],
    sensitive: r.sensitive,
    palette: r.palette || ['#ec4899', '#06b6d4'],
    comments: r.comments || []
  };
}

module.exports = {
  USE_PG,
  pool,
  initDb,
  hashPassword,
  verifyPassword,
  readJsonDb,
  writeJsonDb,
  mapPgUser,
  mapPgClip
};
