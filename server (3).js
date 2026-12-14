const express = require('express'), session = require('express-session'), PgStore = require('connect-pg-simple')(session);
const { Pool } = require('pg'), { OAuth2Client } = require('google-auth-library'), crypto = require('crypto'), path = require('path');
const E = process.env, PROD = E.NODE_ENV === 'production' || !!E.RENDER;
const BASE = (E.BASE_URL || E.RENDER_EXTERNAL_URL || 'http://localhost:3000').replace(/\/$/, '');
const ADMINS = (E.ADMIN_EMAILS || '').toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
const CATS = ['Fortnite', 'Brawl Stars', 'Minecraft', 'Roblox', 'EA Sports FC', 'GTA', 'Clash Royale', 'Rocket League', 'משחקים נוספים'];
const EMOJI = ['👍', '❤️', '😂', '🔥', '😮', '😢'];
const pool = new Pool({ connectionString: E.DATABASE_URL, ssl: E.PGSSL === 'off' ? false : { rejectUnauthorized: false } });
const q = (t, p) => pool.query(t, p);
const g = new OAuth2Client(E.GOOGLE_CLIENT_ID, E.GOOGLE_CLIENT_SECRET, BASE + '/auth/google/callback');
const BAD = ['http://bit.ly', 'כתובת מגורים', 'מספר טלפון שלי'];
const spam = t => ((t.match(/https?:\/\//g) || []).length > 2) || BAD.some(w => t.includes(w)) || /(\d[\s-]?){9,}/.test(t);
const clean = (s, n) => String(s || '').trim().slice(0, n);

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users(id serial PRIMARY KEY, sub text UNIQUE NOT NULL, email text, name text NOT NULL, av text DEFAULT '🎮', role text DEFAULT 'user', banned boolean DEFAULT false, setup boolean DEFAULT false, created timestamptz DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS users_name_uq ON users(lower(name));
CREATE TABLE IF NOT EXISTS media(id uuid PRIMARY KEY, mime text, data bytea, owner int, created timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS posts(id serial PRIMARY KEY, title text NOT NULL, body text NOT NULL, cat text NOT NULL, media_id uuid, author_id int REFERENCES users(id), created timestamptz DEFAULT now());
CREATE INDEX IF NOT EXISTS posts_cat ON posts(cat, created DESC);
CREATE TABLE IF NOT EXISTS suggestions(id serial PRIMARY KEY, title text, body text, cat text, media_id uuid, user_id int REFERENCES users(id), status text DEFAULT 'pending', created timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS comments(id serial PRIMARY KEY, post_id int REFERENCES posts(id) ON DELETE CASCADE, parent_id int REFERENCES comments(id) ON DELETE CASCADE, user_id int REFERENCES users(id), body text, created timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS reactions(post_id int REFERENCES posts(id) ON DELETE CASCADE, user_id int REFERENCES users(id), emoji text, PRIMARY KEY(post_id,user_id));
CREATE TABLE IF NOT EXISTS reports(id serial PRIMARY KEY, type text, target_id int, label text, reason text, user_id int REFERENCES users(id), open boolean DEFAULT true, created timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS notifications(id serial PRIMARY KEY, user_id int REFERENCES users(id), text text, read boolean DEFAULT false, created timestamptz DEFAULT now());`;

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => { res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' }); next() });
app.get('/healthz', (_, res) => res.send('ok'));
app.use(session({ store: new PgStore({ pool, createTableIfMissing: true }), secret: E.SESSION_SECRET || 'dev-secret', resave: false, saveUninitialized: false, cookie: { httpOnly: true, sameSite: 'lax', secure: PROD, maxAge: 30 * 864e5 } }));
const hits = new Map();
setInterval(() => hits.clear(), 60000).unref();
app.use('/api', (req, res, next) => { const k = req.ip; const n = (hits.get(k) || 0) + 1; hits.set(k, n); if (n > 240) return res.status(429).json({ error: 'יותר מדי בקשות, נסה שוב עוד דקה' }); if (req.method !== 'GET' && req.get('X-App') !== '1') return res.status(403).json({ error: 'forbidden' }); next() });
const A = f => (req, res, next) => f(req, res, next).catch(e => { console.error(e); res.status(500).json({ error: 'שגיאת שרת' }) });
const load = A(async (req, res, next) => { if (req.session.uid) { const r = await q('SELECT * FROM users WHERE id=$1', [req.session.uid]); req.u = r.rows[0] } next() });
const need = (req, res, next) => req.u ? next() : res.status(401).json({ error: 'צריך להתחבר' });
const live = (req, res, next) => req.u.banned ? res.status(403).json({ error: 'החשבון שלך חסום' }) : next();
const adm = (req, res, next) => req.u && req.u.role === 'admin' ? next() : res.status(403).json({ error: 'אין הרשאה' });
const notify = (uid, text) => uid && q('INSERT INTO notifications(user_id,text) VALUES($1,$2)', [uid, text]);
app.use(express.json({ limit: '50kb' }));
app.use(load);

// ---------- Google login ----------
app.get('/auth/google', (req, res) => {
  if (!E.GOOGLE_CLIENT_ID) return res.status(500).send('GOOGLE_CLIENT_ID חסר בהגדרות');
  const state = crypto.randomBytes(16).toString('hex'); req.session.state = state;
  res.redirect(g.generateAuthUrl({ scope: ['openid', 'email'], state, prompt: 'select_account' }));
});
app.get('/auth/google/callback', A(async (req, res) => {
  if (!req.query.code || req.query.state !== req.session.state) return res.redirect('/?err=login');
  const { tokens } = await g.getToken(req.query.code);
  const t = await g.verifyIdToken({ idToken: tokens.id_token, audience: E.GOOGLE_CLIENT_ID });
  const p = t.getPayload(); const email = (p.email || '').toLowerCase();
  const role = p.email_verified && ADMINS.includes(email) ? 'admin' : null;
  let r = await q('SELECT * FROM users WHERE sub=$1', [p.sub]);
  if (!r.rows[0]) r = await q('INSERT INTO users(sub,email,name,role) VALUES($1,$2,$3,$4) RETURNING *', [p.sub, email, 'גיימר' + crypto.randomInt(1000, 99999), role || 'user']);
  else if (role && r.rows[0].role !== 'admin') await q("UPDATE users SET role='admin' WHERE id=$1", [r.rows[0].id]);
  req.session.regenerate(err => { if (err) return res.redirect('/?err=login'); req.session.uid = r.rows[0].id; res.redirect('/') });
}));
app.post('/auth/logout', (req, res) => req.session.destroy(() => res.json({ ok: 1 })));

// ---------- me / users ----------
const pub = u => u && { id: u.id, name: u.name, av: u.av, role: u.role, banned: u.banned, setup: u.setup };
app.get('/api/me', (req, res) => res.json({ me: pub(req.u), cats: CATS, emoji: EMOJI }));
app.put('/api/me', need, live, A(async (req, res) => {
  const name = clean(req.body.name, 20), av = clean(req.body.av, 8) || '🎮';
  if (name.length < 2 || spam(name) || /@|\d{7,}/.test(name)) return res.status(400).json({ error: 'שם לא תקין. אל תכתוב אימייל או טלפון' });
  try { await q('UPDATE users SET name=$1, av=$2, setup=true WHERE id=$3', [name, av, req.u.id]) } catch (e) { return res.status(409).json({ error: 'השם תפוס' }) }
  res.json({ ok: 1 });
}));
app.get('/api/users/:id', need, A(async (req, res) => {
  const id = +req.params.id; const u = (await q('SELECT id,name,av,created FROM users WHERE id=$1', [id])).rows[0];
  if (!u) return res.status(404).json({ error: 'לא נמצא' });
  const act = (await q(`(SELECT 'comment' k, left(body,80) t, created FROM comments WHERE user_id=$1) UNION ALL (SELECT 'suggest', title, created FROM suggestions WHERE user_id=$1 AND ($2 OR $1=$3)) ORDER BY created DESC LIMIT 30`, [id, req.u.role === 'admin', req.u.id])).rows;
  res.json({ user: u, activity: act });
}));

// ---------- media ----------
app.post('/api/upload', need, live, express.raw({ type: ['image/png', 'image/jpeg', 'image/gif', 'image/webp'], limit: '3mb' }), A(async (req, res) => {
  if (!Buffer.isBuffer(req.body) || !req.body.length) return res.status(400).json({ error: 'רק תמונות PNG, JPG, GIF או WEBP עד 3MB' });
  const id = crypto.randomUUID(); await q('INSERT INTO media(id,mime,data,owner) VALUES($1,$2,$3,$4)', [id, req.get('content-type'), req.body, req.u.id]); res.json({ id });
}));
app.get('/media/:id', A(async (req, res) => {
  if (!/^[0-9a-f-]{36}$/.test(req.params.id)) return res.sendStatus(404);
  const r = (await q('SELECT mime,data FROM media WHERE id=$1', [req.params.id])).rows[0]; if (!r) return res.sendStatus(404);
  res.set({ 'Content-Type': r.mime, 'Cache-Control': 'public,max-age=31536000,immutable', 'Content-Security-Policy': "default-src 'none'" }).send(r.data);
}));

// ---------- posts ----------
const POSTQ = `SELECT p.id,p.title,p.body,p.cat,p.media_id,p.created,u.id uid,u.name,u.av,
 (SELECT count(*) FROM comments c WHERE c.post_id=p.id)::int cc,
 (SELECT coalesce(json_object_agg(emoji,n),'{}'::json) FROM (SELECT emoji,count(*)::int n FROM reactions r WHERE r.post_id=p.id GROUP BY emoji) x) rx,
 (SELECT emoji FROM reactions r WHERE r.post_id=p.id AND r.user_id=$1) mine
 FROM posts p JOIN users u ON u.id=p.author_id`;
app.get('/api/posts', need, A(async (req, res) => {
  const cat = CATS.includes(req.query.cat) ? req.query.cat : null;
  const s = clean(req.query.q, 60).replace(/[%_\\]/g, m => '\\' + m); const days = [1, 7, 30].includes(+req.query.days) ? +req.query.days : null;
  const before = req.query.before && !isNaN(Date.parse(req.query.before)) ? req.query.before : null;
  const r = await q(POSTQ + ` WHERE ($2::text IS NULL OR p.cat=$2) AND ($3::text IS NULL OR p.title ILIKE $3 OR p.body ILIKE $3 OR p.cat ILIKE $3 OR u.name ILIKE $3) AND ($4::int IS NULL OR p.created > now()-($4::int*interval '1 day')) AND ($5::timestamptz IS NULL OR p.created<$5) ORDER BY p.created DESC LIMIT 20`, [req.u.id, cat, s ? '%' + s + '%' : null, days, before]);
  res.json(r.rows);
}));
app.get('/api/featured', need, A(async (req, res) => {
  const r = await q(POSTQ + ` WHERE p.created > now()-interval '30 days' ORDER BY ((SELECT count(*) FROM reactions r WHERE r.post_id=p.id)*2+(SELECT count(*) FROM comments c WHERE c.post_id=p.id)) DESC, p.created DESC LIMIT 1`, [req.u.id]);
  const pop = await q('SELECT cat,count(*)::int n FROM posts GROUP BY cat ORDER BY n DESC'); res.json({ post: r.rows[0] || null, pop: pop.rows });
}));
const mediaOk = async (id, uid) => !id || (/^[0-9a-f-]{36}$/.test(id) && (await q('SELECT 1 FROM media WHERE id=$1 AND owner=$2', [id, uid])).rowCount > 0);
const postBody = async (req, res) => {
  const title = clean(req.body.title, 100), body = clean(req.body.body, 3000), cat = req.body.cat, mid = req.body.media_id || null;
  if (!title || !body || !CATS.includes(cat)) { res.status(400).json({ error: 'חסרה כותרת, תוכן או קטגוריה' }); return null }
  if (spam(title + ' ' + body)) { res.status(400).json({ error: 'התוכן נחסם על ידי מסנן הספאם' }); return null }
  if (!await mediaOk(mid, req.u.id)) { res.status(400).json({ error: 'קובץ לא תקין' }); return null }
  return { title, body, cat, mid };
};
app.post('/api/posts', need, adm, A(async (req, res) => {
  const d = await postBody(req, res); if (!d) return;
  const dup = await q("SELECT 1 FROM posts WHERE title=$1 AND created>now()-interval '1 minute'", [d.title]); if (dup.rowCount) return res.status(409).json({ error: 'הפוסט כבר פורסם' });
  res.json((await q('INSERT INTO posts(title,body,cat,media_id,author_id) VALUES($1,$2,$3,$4,$5) RETURNING id', [d.title, d.body, d.cat, d.mid, req.u.id])).rows[0]);
}));
app.put('/api/posts/:id', need, adm, A(async (req, res) => {
  const d = await postBody(req, res); if (!d) return;
  await q('UPDATE posts SET title=$1,body=$2,cat=$3,media_id=coalesce($4,media_id) WHERE id=$5', [d.title, d.body, d.cat, d.mid, +req.params.id]); res.json({ ok: 1 });
}));
app.delete('/api/posts/:id', need, adm, A(async (req, res) => { await q('DELETE FROM posts WHERE id=$1', [+req.params.id]); res.json({ ok: 1 }) }));
app.put('/api/posts/:id/react', need, live, A(async (req, res) => {
  const id = +req.params.id, e = req.body.emoji; const p = (await q('SELECT author_id,title FROM posts WHERE id=$1', [id])).rows[0]; if (!p) return res.sendStatus(404);
  if (!e) await q('DELETE FROM reactions WHERE post_id=$1 AND user_id=$2', [id, req.u.id]);
  else { if (!EMOJI.includes(e)) return res.sendStatus(400);
    const had = await q('SELECT 1 FROM reactions WHERE post_id=$1 AND user_id=$2', [id, req.u.id]);
    await q('INSERT INTO reactions VALUES($1,$2,$3) ON CONFLICT(post_id,user_id) DO UPDATE SET emoji=$3', [id, req.u.id, e]);
    if (!had.rowCount && p.author_id !== req.u.id) notify(p.author_id, `${req.u.name} הגיב/ה ${e} לפוסט "${p.title}"`) }
  res.json({ ok: 1 });
}));

// ---------- comments ----------
app.get('/api/posts/:id/comments', need, A(async (req, res) => res.json((await q('SELECT c.id,c.parent_id,c.body,c.created,u.id uid,u.name,u.av,(u.role=\'admin\') adm FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=$1 ORDER BY c.created', [+req.params.id])).rows)));
app.post('/api/comments', need, live, A(async (req, res) => {
  const body = clean(req.body.body, 500), pid = +req.body.post_id; let par = req.body.parent_id ? +req.body.parent_id : null;
  if (!body) return res.status(400).json({ error: 'תגובה ריקה' }); if (spam(body)) return res.status(400).json({ error: 'התגובה נחסמה על ידי מסנן הספאם' });
  const post = (await q('SELECT author_id,title FROM posts WHERE id=$1', [pid])).rows[0]; if (!post) return res.sendStatus(404);
  const dup = await q("SELECT 1 FROM comments WHERE user_id=$1 AND body=$2 AND created>now()-interval '30 seconds'", [req.u.id, body]); if (dup.rowCount) return res.status(409).json({ error: 'כבר שלחת את זה' });
  let toU = post.author_id, txt = `${req.u.name} הגיב/ה לפוסט "${post.title}"`;
  if (par) { const pc = (await q('SELECT user_id,parent_id,post_id FROM comments WHERE id=$1', [par])).rows[0]; if (!pc || pc.post_id !== pid) return res.sendStatus(400); par = pc.parent_id || par; toU = pc.user_id; txt = `${req.u.name} השיב/ה לתגובה שלך` }
  await q('INSERT INTO comments(post_id,parent_id,user_id,body) VALUES($1,$2,$3,$4)', [pid, par, req.u.id, body]);
  if (toU !== req.u.id) notify(toU, txt); res.json({ ok: 1 });
}));
app.delete('/api/comments/:id', need, A(async (req, res) => {
  const r = await q('DELETE FROM comments WHERE id=$1 AND ($2 OR user_id=$3)', [+req.params.id, req.u.role === 'admin', req.u.id]); res.status(r.rowCount ? 200 : 403).json({ ok: r.rowCount });
}));

// ---------- suggestions ----------
app.post('/api/suggestions', need, live, A(async (req, res) => {
  const d = await postBody(req, res); if (!d) return;
  const dup = await q("SELECT 1 FROM suggestions WHERE user_id=$1 AND title=$2 AND created>now()-interval '1 minute'", [req.u.id, d.title]); if (dup.rowCount) return res.status(409).json({ error: 'כבר שלחת את זה' });
  const n = (await q("SELECT count(*)::int n FROM suggestions WHERE user_id=$1 AND status='pending'", [req.u.id])).rows[0].n; if (n >= 5) return res.status(429).json({ error: 'יש לך כבר 5 הצעות שממתינות לאישור' });
  await q('INSERT INTO suggestions(title,body,cat,media_id,user_id) VALUES($1,$2,$3,$4,$5)', [d.title, d.body, d.cat, d.mid, req.u.id]); res.json({ ok: 1 });
}));
app.get('/api/suggestions/mine', need, A(async (req, res) => res.json((await q('SELECT id,title,cat,status,created FROM suggestions WHERE user_id=$1 ORDER BY created DESC', [req.u.id])).rows)));

// ---------- reports ----------
app.post('/api/reports', need, live, A(async (req, res) => {
  const type = req.body.type, tid = +req.body.target_id, reason = clean(req.body.reason, 40);
  if (!['post', 'comment', 'user'].includes(type)) return res.sendStatus(400);
  const dup = await q('SELECT 1 FROM reports WHERE type=$1 AND target_id=$2 AND user_id=$3 AND open', [type, tid, req.u.id]); if (dup.rowCount) return res.status(409).json({ error: 'כבר דיווחת' });
  await q('INSERT INTO reports(type,target_id,label,reason,user_id) VALUES($1,$2,$3,$4,$5)', [type, tid, clean(req.body.label, 80), reason, req.u.id]); res.json({ ok: 1 });
}));

// ---------- notifications ----------
app.get('/api/notifications', need, A(async (req, res) => res.json((await q('SELECT id,text,read,created FROM notifications WHERE user_id=$1 ORDER BY created DESC LIMIT 50', [req.u.id])).rows)));
app.post('/api/notifications/read', need, A(async (req, res) => { await q('UPDATE notifications SET read=true WHERE user_id=$1', [req.u.id]); res.json({ ok: 1 }) }));

// ---------- admin ----------
const ad = express.Router(); ad.use(need, adm); app.use('/api/admin', ad);
ad.get('/stats', A(async (req, res) => res.json((await q(`SELECT (SELECT count(*) FROM users)::int users,(SELECT count(*) FROM posts)::int posts,(SELECT count(*) FROM comments)::int comments,(SELECT count(*) FROM reactions)::int likes,(SELECT count(*) FROM suggestions WHERE status='pending')::int pending,(SELECT count(*) FROM reports WHERE open)::int reports`)).rows[0])));
ad.get('/suggestions', A(async (req, res) => res.json((await q("SELECT s.*,u.name FROM suggestions s JOIN users u ON u.id=s.user_id WHERE status='pending' ORDER BY s.created")).rows)));
ad.post('/suggestions/:id/:act', A(async (req, res) => {
  const s = (await q("SELECT * FROM suggestions WHERE id=$1 AND status='pending'", [+req.params.id])).rows[0]; if (!s) return res.sendStatus(404);
  if (req.params.act === 'approve') { await q('INSERT INTO posts(title,body,cat,media_id,author_id) VALUES($1,$2,$3,$4,$5)', [s.title, s.body, s.cat, s.media_id, s.user_id]); await q("UPDATE suggestions SET status='approved' WHERE id=$1", [s.id]); notify(s.user_id, `ההצעה שלך "${s.title}" אושרה ופורסמה 🎉`) }
  else { await q("UPDATE suggestions SET status='rejected' WHERE id=$1", [s.id]); notify(s.user_id, `ההצעה שלך "${s.title}" נדחתה`) }
  res.json({ ok: 1 });
}));
ad.get('/reports', A(async (req, res) => res.json((await q('SELECT r.*,u.name reporter FROM reports r JOIN users u ON u.id=r.user_id WHERE open ORDER BY r.created')).rows)));
ad.post('/reports/:id/:act', A(async (req, res) => {
  const r = (await q('SELECT * FROM reports WHERE id=$1', [+req.params.id])).rows[0]; if (!r) return res.sendStatus(404);
  if (req.params.act === 'remove') { if (r.type === 'post') await q('DELETE FROM posts WHERE id=$1', [r.target_id]); if (r.type === 'comment') await q('DELETE FROM comments WHERE id=$1', [r.target_id]) }
  if (req.params.act === 'ban' && r.type === 'user') await q("UPDATE users SET banned=true WHERE id=$1 AND role<>'admin'", [r.target_id]);
  await q('UPDATE reports SET open=false WHERE id=$1', [r.id]); res.json({ ok: 1 });
}));
ad.get('/users', A(async (req, res) => res.json((await q('SELECT id,name,av,role,banned,created FROM users ORDER BY created DESC LIMIT 200')).rows)));
ad.post('/users/:id/:act', A(async (req, res) => { await q("UPDATE users SET banned=$1 WHERE id=$2 AND role<>'admin'", [req.params.act === 'ban', +req.params.id]); res.json({ ok: 1 }) }));
ad.post('/notify', A(async (req, res) => { const t = clean(req.body.text, 200); if (!t) return res.sendStatus(400); await q("INSERT INTO notifications(user_id,text) SELECT id,$1 FROM users WHERE NOT banned", ['📢 ' + t]); res.json({ ok: 1 }) }));

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.use((req, res) => res.status(404).json({ error: 'לא נמצא' }));
app.use((e, req, res, next) => { console.error(e); res.status(500).json({ error: 'שגיאת שרת' }) });
q(SCHEMA).then(() => app.listen(E.PORT || 3000, () => console.log('SHAHAR GAMING on', BASE))).catch(e => { console.error('DB error', e); process.exit(1) });
