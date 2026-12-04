// TrustVault - zero-dependency secure document sharing. Node >=22.13 (built-in sqlite).
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path';
import crypto from 'node:crypto'; import { DatabaseSync } from 'node:sqlite';

const DATA = process.env.DATA_DIR || './data';
const PROD = process.env.NODE_ENV === 'production';
const MAX_UPLOAD = 10 * 1024 * 1024;
fs.mkdirSync(path.join(DATA, 'files'), { recursive: true });
const db = new DatabaseSync(path.join(DATA, 'trustvault.db'));
db.exec(`
PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user');
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS docs(id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), name TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, file TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS shares(doc_id TEXT NOT NULL REFERENCES docs(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id), level TEXT NOT NULL CHECK(level IN('view','download')), PRIMARY KEY(doc_id,user_id));
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor_id INTEGER, actor TEXT, action TEXT NOT NULL, doc_id TEXT, doc_owner_id INTEGER, detail TEXT, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit log is append-only'); END;
`);

// ---------- crypto helpers ----------
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const hashPw = p => { const s = crypto.randomBytes(16); return s.toString('hex') + ':' + crypto.scryptSync(p, s, 64).toString('hex'); };
const checkPw = (p, stored) => { const [s, h] = stored.split(':'); return crypto.timingSafeEqual(crypto.scryptSync(p, Buffer.from(s, 'hex'), 64), Buffer.from(h, 'hex')); };
const DUMMY = hashPw('x'); // equalises timing for unknown emails

// ---------- audit (hash-chained, append-only via DB triggers) ----------
const auditRow = r => JSON.stringify([r.ts, r.actor_id ?? '', r.actor ?? '', r.action, r.doc_id ?? '', r.doc_owner_id ?? '', r.detail ?? '']);
function log(actor, action, doc, detail = '') {
  const last = db.prepare('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').get();
  const prev = last ? last.hash : 'GENESIS';
  const r = { ts: new Date().toISOString(), actor_id: actor?.id ?? null, actor: actor?.email ?? null, action,
              doc_id: doc?.id ?? null, doc_owner_id: doc?.owner_id ?? null, detail };
  db.prepare('INSERT INTO audit(ts,actor_id,actor,action,doc_id,doc_owner_id,detail,prev,hash) VALUES(?,?,?,?,?,?,?,?,?)')
    .run(r.ts, r.actor_id, r.actor, r.action, r.doc_id, r.doc_owner_id, r.detail, prev, sha(prev + auditRow(r)));
}
function verifyChain() {
  let prev = 'GENESIS', n = 0;
  for (const r of db.prepare('SELECT * FROM audit ORDER BY seq').all()) {
    if (r.prev !== prev || r.hash !== sha(prev + auditRow(r))) return { ok: false, brokenAtSeq: r.seq };
    prev = r.hash; n++;
  }
  return { ok: true, entries: n, head: prev };
}
const tx = fn => { db.exec('BEGIN IMMEDIATE'); try { const v = fn(); db.exec('COMMIT'); return v; } catch (e) { db.exec('ROLLBACK'); throw e; } };

// ---------- bootstrap admin (env only; there is no way to self-register as admin) ----------
if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD && !db.prepare('SELECT 1 FROM users WHERE email=?').get(process.env.ADMIN_EMAIL.toLowerCase()))
  db.prepare("INSERT INTO users(email,pw,role) VALUES(?,?,'admin')").run(process.env.ADMIN_EMAIL.toLowerCase(), hashPw(process.env.ADMIN_PASSWORD));

// ---------- authorisation: THE single decision point ----------
const getDoc = id => (typeof id === 'string' && /^[0-9a-f]{32}$/.test(id)) ? db.prepare('SELECT * FROM docs WHERE id=?').get(id) : undefined;
function levelOf(u, d) { // 'owner' | 'download' | 'view' | null  -- reads DB on every call, so revoke is instant
  if (!d) return null; if (d.owner_id === u.id) return 'owner';
  return db.prepare('SELECT level FROM shares WHERE doc_id=? AND user_id=?').get(d.id, u.id)?.level ?? null;
}
const canManage = (u, d) => !!d && (d.owner_id === u.id || u.role === 'admin');

// ---------- http helpers ----------
class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const send = (res, status, obj) => { const b = JSON.stringify(obj); res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); res.end(b); };
const readBody = (req, max) => new Promise((ok, bad) => {
  const chunks = []; let n = 0;
  req.on('data', c => { n += c.length; if (n > max) { bad(new HttpError(413, 'too large')); req.destroy(); } else chunks.push(c); });
  req.on('end', () => ok(Buffer.concat(chunks))); req.on('error', bad);
});
const readJson = async req => { try { return JSON.parse((await readBody(req, 64 * 1024)).toString() || '{}'); } catch (e) { if (e instanceof HttpError) throw e; throw new HttpError(400, 'bad json'); } };
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split('=')).filter(p => p[0]).map(([k, ...v]) => [k, v.join('=')]));
function currentUser(req) {
  const t = cookies(req).tv; if (!t) return null;
  return db.prepare('SELECT u.id,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=? AND s.expires>?').get(sha(t), Date.now()) || null;
}
const loginAttempts = new Map();
function throttle(key) { const now = Date.now(); const a = (loginAttempts.get(key) || []).filter(t => now - t < 60000); if (a.length >= 10) throw new HttpError(429, 'too many attempts'); a.push(now); loginAttempts.set(key, a); }
const SAFE_INLINE = new Set(['application/pdf', 'image/png', 'image/jpeg', 'image/gif', 'text/plain']);
const pub = d => ({ id: d.id, name: d.name, size: d.size, mime: d.mime, created: d.created });

// ---------- request handler ----------
async function handle(req, res) {
  const url = new URL(req.url, 'http://x'); const p = url.pathname; const m = req.method;
  res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('Referrer-Policy', 'no-referrer'); res.setHeader('X-Frame-Options', 'DENY');
  if (m === 'GET' && (p === '/' || p === '/index.html')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'" });
    return res.end(fs.readFileSync(new URL('./public/index.html', import.meta.url)));
  }
  if (!p.startsWith('/api/')) throw new HttpError(404, 'not found');
  // CSRF defence in depth (cookie is also SameSite=Strict): state-changing calls need a custom header
  if (m !== 'GET' && req.headers['x-requested-with'] !== 'tv') throw new HttpError(403, 'missing X-Requested-With');

  if (m === 'POST' && p === '/api/register') {
    const { email, password } = await readJson(req); const e = String(email || '').trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e) || e.length > 200) throw new HttpError(400, 'invalid email');
    if (typeof password !== 'string' || password.length < 8 || password.length > 200) throw new HttpError(400, 'password must be 8-200 chars');
    try { db.prepare("INSERT INTO users(email,pw,role) VALUES(?,?,'user')").run(e, hashPw(password)); } catch { throw new HttpError(409, 'email already registered'); }
    return send(res, 201, { ok: true });
  }
  if (m === 'POST' && p === '/api/login') {
    const { email, password } = await readJson(req); const e = String(email || '').trim().toLowerCase();
    throttle(e + '|' + req.socket.remoteAddress);
    const u = db.prepare('SELECT * FROM users WHERE email=?').get(e);
    const ok = checkPw(String(password || ''), u ? u.pw : DUMMY) && !!u;
    if (!ok) throw new HttpError(401, 'invalid credentials');
    const token = crypto.randomBytes(32).toString('hex');
    tx(() => { db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(sha(token), u.id, Date.now() + 8 * 3600e3); log(u, 'login', null); });
    res.setHeader('Set-Cookie', `tv=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${PROD ? '; Secure' : ''}`);
    return send(res, 200, { id: u.id, email: u.email, role: u.role });
  }
  const user = currentUser(req);
  if (!user) throw new HttpError(401, 'login required');
  if (m === 'POST' && p === '/api/logout') { db.prepare('DELETE FROM sessions WHERE hash=?').run(sha(cookies(req).tv)); res.setHeader('Set-Cookie', 'tv=; Max-Age=0; Path=/'); return send(res, 200, { ok: true }); }
  if (m === 'GET' && p === '/api/me') return send(res, 200, user);

  if (m === 'GET' && p === '/api/docs') {
    const owned = db.prepare('SELECT * FROM docs WHERE owner_id=? ORDER BY created DESC').all(user.id).map(pub);
    const shared = db.prepare('SELECT d.*,s.level,o.email AS owner FROM shares s JOIN docs d ON d.id=s.doc_id JOIN users o ON o.id=d.owner_id WHERE s.user_id=? ORDER BY d.created DESC').all(user.id).map(d => ({ ...pub(d), level: d.level, owner: d.owner }));
    const all = user.role === 'admin' ? db.prepare('SELECT d.*,o.email AS owner FROM docs d JOIN users o ON o.id=d.owner_id').all().map(d => ({ ...pub(d), owner: d.owner })) : undefined;
    return send(res, 200, { owned, shared, all });
  }
  if (m === 'POST' && p === '/api/docs') {
    const raw = await readBody(req, MAX_UPLOAD); if (!raw.length) throw new HttpError(400, 'empty file');
    let name = ''; try { name = decodeURIComponent(req.headers['x-filename'] || ''); } catch {}
    name = path.basename(name.replace(/\\/g, '/')).replace(/[\u0000-\u001f"]/g, '').slice(0, 200) || 'untitled';
    const d = { id: crypto.randomBytes(16).toString('hex'), owner_id: user.id, name, mime: String(req.headers['content-type'] || 'application/octet-stream').split(';')[0].slice(0, 100), size: raw.length, file: crypto.randomBytes(16).toString('hex'), created: new Date().toISOString() };
    fs.writeFileSync(path.join(DATA, 'files', d.file), raw);
    tx(() => { db.prepare('INSERT INTO docs VALUES(?,?,?,?,?,?,?)').run(...Object.values(d)); log(user, 'upload', d, name); });
    return send(res, 201, pub(d));
  }

  const mm = p.match(/^\/api\/docs\/([^/]+)(?:\/(view|download|shares|audit)(?:\/([^/]+))?)?$/);
  if (mm) {
    const d = getDoc(mm[1]); const sub = mm[2]; const lvl = levelOf(user, d);
    const mayManage = canManage(user, d);
    // Uniform 404 when the caller has no relationship to the doc: never reveal existence.
    if (!lvl && !mayManage) throw new HttpError(404, 'not found');

    if (m === 'GET' && (sub === 'view' || sub === 'download')) {
      if (!lvl) throw new HttpError(404, 'not found');             // admin without a grant cannot read contents
      if (sub === 'download' && lvl === 'view') throw new HttpError(403, 'view-only access');
      const file = path.join(DATA, 'files', d.file);
      if (sub === 'view' && !SAFE_INLINE.has(d.mime)) throw new HttpError(415, 'inline preview not available for this type');
      tx(() => log(user, sub, d, `level=${lvl}`));                 // exactly one entry, written before bytes leave
      res.writeHead(200, { 'Content-Type': sub === 'view' ? d.mime : 'application/octet-stream', 'Content-Length': d.size, 'Cache-Control': 'no-store',
        'Content-Disposition': `${sub === 'view' ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(d.name)}`, 'Content-Security-Policy': "sandbox; default-src 'none'" });
      return fs.createReadStream(file).pipe(res);
    }
    if (!mayManage) throw new HttpError(403, 'owner only');        // G3/G4: everything below is owner/admin
    if (m === 'DELETE' && !sub) {
      tx(() => { log(user, 'delete', d, d.name); db.prepare('DELETE FROM docs WHERE id=?').run(d.id); });
      try { fs.unlinkSync(path.join(DATA, 'files', d.file)); } catch {}
      return send(res, 200, { ok: true });
    }
    if (m === 'GET' && sub === 'shares') return send(res, 200, db.prepare('SELECT u.id AS user_id,u.email,s.level FROM shares s JOIN users u ON u.id=s.user_id WHERE s.doc_id=?').all(d.id));
    if (m === 'POST' && sub === 'shares') {
      const { email, level } = await readJson(req);
      if (!['view', 'download'].includes(level)) throw new HttpError(400, 'level must be view or download');
      const t = db.prepare('SELECT id,email FROM users WHERE email=?').get(String(email || '').trim().toLowerCase());
      if (!t) throw new HttpError(404, 'no such user'); if (t.id === d.owner_id) throw new HttpError(400, 'owner already has full access');
      tx(() => { db.prepare('INSERT INTO shares VALUES(?,?,?) ON CONFLICT(doc_id,user_id) DO UPDATE SET level=excluded.level').run(d.id, t.id, level); log(user, 'share', d, `to=${t.email} level=${level}`); });
      return send(res, 200, { ok: true });
    }
    if (m === 'DELETE' && sub === 'shares' && mm[3]) {
      const uid = Number(mm[3]); const t = db.prepare('SELECT s.user_id,u.email FROM shares s JOIN users u ON u.id=s.user_id WHERE s.doc_id=? AND s.user_id=?').get(d.id, uid);
      if (!t) throw new HttpError(404, 'not shared with that user');
      tx(() => { db.prepare('DELETE FROM shares WHERE doc_id=? AND user_id=?').run(d.id, uid); log(user, 'revoke', d, `from=${t.email}`); });
      return send(res, 200, { ok: true });
    }
    if (m === 'GET' && sub === 'audit') return send(res, 200, db.prepare('SELECT seq,ts,actor,action,doc_id,detail,hash FROM audit WHERE doc_id=? ORDER BY seq').all(d.id));
  }
  if (m === 'GET' && p === '/api/audit') { // owner: entries about their documents. admin: everything.
    const rows = user.role === 'admin' ? db.prepare('SELECT seq,ts,actor,action,doc_id,detail,hash FROM audit ORDER BY seq DESC LIMIT 500').all()
      : db.prepare('SELECT seq,ts,actor,action,doc_id,detail,hash FROM audit WHERE doc_owner_id=? ORDER BY seq DESC LIMIT 500').all(user.id);
    return send(res, 200, rows);
  }
  if (m === 'GET' && p === '/api/audit/verify') { if (user.role !== 'admin') throw new HttpError(403, 'admin only'); return send(res, 200, verifyChain()); }
  throw new HttpError(404, 'not found');
}

const server = http.createServer((req, res) => handle(req, res).catch(e => {
  if (!(e instanceof HttpError)) console.error(e);
  if (!res.headersSent) send(res, e.status || 500, { error: e.status ? e.message : 'internal error' });
}));
export { server, verifyChain };
if (import.meta.url === `file://${process.argv[1]}`) server.listen(process.env.PORT || 3000, () => console.log('TrustVault on', process.env.PORT || 3000));
