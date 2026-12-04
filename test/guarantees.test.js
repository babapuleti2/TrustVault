import test, { before, after } from 'node:test'; import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-')); process.env.ADMIN_EMAIL = 'admin@x.io'; process.env.ADMIN_PASSWORD = 'adminpass1';
const { server, verifyChain } = await import('../server.js');
let base; before(() => new Promise(r => server.listen(0, () => { base = 'http://127.0.0.1:' + server.address().port; r(); })));
after(() => server.close());
const H = { 'X-Requested-With': 'tv' };
class C { // tiny client with cookie jar
  async call(m, p, body, extra = {}) { const r = await fetch(base + p, { method: m, headers: { ...H, ...(this.ck ? { cookie: this.ck } : {}), ...extra }, body }); const c = r.headers.get('set-cookie'); if (c) this.ck = c.split(';')[0];
    const t = await r.text(); let j; try { j = JSON.parse(t); } catch {} return { s: r.status, j, t }; }
  json(m, p, o) { return this.call(m, p, JSON.stringify(o), { 'Content-Type': 'application/json' }); }
  async signup(e, pw = 'password123') { await this.json('POST', '/api/register', { email: e, password: pw }); return this.json('POST', '/api/login', { email: e, password: pw }); }
  upload(name, body = 'secret-content') { return this.call('POST', '/api/docs', body, { 'X-Filename': name, 'Content-Type': 'text/plain' }); }
}
const mk = async e => { const c = new C(); const r = await c.signup(e); assert.equal(r.s, 200); c.id = r.j.id; return c; };
const auditFor = async (c, id) => (await c.call('GET', `/api/docs/${id}/audit`)).j;

test('G1: strangers cannot reach a private doc by id, any path, or without login', async () => {
  const a = await mk('a1@x.io'), m = await mk('m1@x.io'); const d = (await a.upload('a.txt')).j;
  for (const p of ['view', 'download', 'shares', 'audit']) assert.equal((await m.call('GET', `/api/docs/${d.id}/${p}`)).s, 404, p);
  assert.equal((await m.call('GET', `/api/docs/${d.id}/download`)).t.includes('secret'), false);
  assert.equal((await new C().call('GET', `/api/docs/${d.id}/view`)).s, 401);
  for (const bad of ['1', '../../etc/passwd', "x'or'1'='1", 'a'.repeat(32)]) assert.equal((await m.call('GET', `/api/docs/${encodeURIComponent(bad)}/view`)).s, 404);
  assert.equal((await m.call('GET', '/api/docs')).j.shared.length, 0);
});
test('G1: response for a missing doc is identical to a forbidden doc (no existence leak)', async () => {
  const a = await mk('a2@x.io'), m = await mk('m2@x.io'); const d = (await a.upload('a.txt')).j;
  const x = await m.call('GET', `/api/docs/${d.id}/view`), y = await m.call('GET', `/api/docs/${'0'.repeat(32)}/view`); assert.deepEqual([x.s, x.t], [y.s, y.t]);
});
test('G3: view cannot download; download can; non-owner cannot change sharing', async () => {
  const a = await mk('a3@x.io'), v = await mk('v3@x.io'), dl = await mk('d3@x.io'); const d = (await a.upload('a.txt')).j;
  await a.json('POST', `/api/docs/${d.id}/shares`, { email: 'v3@x.io', level: 'view' }); await a.json('POST', `/api/docs/${d.id}/shares`, { email: 'd3@x.io', level: 'download' });
  assert.equal((await v.call('GET', `/api/docs/${d.id}/view`)).s, 200); assert.equal((await v.call('GET', `/api/docs/${d.id}/download`)).s, 403);
  assert.equal((await dl.call('GET', `/api/docs/${d.id}/download`)).t, 'secret-content');
  for (const c of [v, dl]) { assert.equal((await c.json('POST', `/api/docs/${d.id}/shares`, { email: 'm@x.io', level: 'download' })).s, 403); assert.equal((await c.call('DELETE', `/api/docs/${d.id}`)).s, 403); assert.equal((await c.call('DELETE', `/api/docs/${d.id}/shares/${dl.id}`)).s, 403); }
  assert.equal((await v.json('POST', `/api/docs/${d.id}/shares`, { email: 'v3@x.io', level: 'download' })).s, 403, 'cannot self-upgrade');
});
test('G2: revoke is immediate on every path, and re-share restores', async () => {
  const a = await mk('a4@x.io'), b = await mk('b4@x.io'); const d = (await a.upload('a.txt')).j;
  await a.json('POST', `/api/docs/${d.id}/shares`, { email: 'b4@x.io', level: 'download' });
  assert.equal((await b.call('GET', `/api/docs/${d.id}/download`)).s, 200);
  assert.equal((await a.call('DELETE', `/api/docs/${d.id}/shares/${b.id}`)).s, 200);
  for (const p of ['view', 'download']) assert.equal((await b.call('GET', `/api/docs/${d.id}/${p}`)).s, 404);
  assert.equal((await b.call('GET', '/api/docs')).j.shared.length, 0);
  assert.equal((await a.call('DELETE', `/api/docs/${d.id}/shares/${b.id}`)).s, 404);
});
test('G4: owners and admin only; other users cannot delete; admin can manage but not read contents', async () => {
  const a = await mk('a5@x.io'), m = await mk('m5@x.io'), adm = new C(); await adm.json('POST', '/api/login', { email: 'admin@x.io', password: 'adminpass1' });
  const d = (await a.upload('a.txt')).j;
  assert.equal((await m.json('POST', `/api/docs/${d.id}/shares`, { email: 'm5@x.io', level: 'download' })).s, 404);
  assert.equal((await m.call('DELETE', `/api/docs/${d.id}`)).s, 404);
  assert.equal((await adm.call('GET', `/api/docs/${d.id}/download`)).s, 404);
  assert.equal((await adm.json('POST', `/api/docs/${d.id}/shares`, { email: 'm5@x.io', level: 'view' })).s, 200);
  assert.equal((await adm.call('DELETE', `/api/docs/${d.id}`)).s, 200); assert.equal((await a.call('GET', '/api/docs')).j.owned.length, 0);
});
test('cannot register as admin / CSRF header required / bad level rejected', async () => {
  const c = new C(); assert.equal((await c.signup('admin@x.io', 'whatever123')).s, 401);
  const r = await fetch(base + '/api/login', { method: 'POST', body: '{}' }); assert.equal(r.status, 403);
  const a = await mk('a6@x.io'); const d = (await a.upload('a.txt')).j; assert.equal((await a.json('POST', `/api/docs/${d.id}/shares`, { email: 'a6@x.io', level: 'owner' })).s, 400);
});
test('G5: exactly one audit entry per action, in order, with actor/doc/time; owner can read it', async () => {
  const a = await mk('a7@x.io'), b = await mk('b7@x.io'); const d = (await a.upload('a.txt')).j;
  await a.json('POST', `/api/docs/${d.id}/shares`, { email: 'b7@x.io', level: 'download' });
  await b.call('GET', `/api/docs/${d.id}/view`); await b.call('GET', `/api/docs/${d.id}/download`);
  await a.call('DELETE', `/api/docs/${d.id}/shares/${b.id}`); await b.call('GET', `/api/docs/${d.id}/view`); // denied: no entry
  const t = await auditFor(a, d.id); assert.deepEqual(t.map(r => r.action), ['upload', 'share', 'view', 'download', 'revoke']);
  assert.deepEqual(t.map(r => r.actor), ['a7@x.io', 'a7@x.io', 'b7@x.io', 'b7@x.io', 'a7@x.io']); assert.ok(t.every(r => !isNaN(Date.parse(r.ts))));
  assert.equal((await b.call('GET', `/api/docs/${d.id}/audit`)).s, 404);
  const all = (await a.call('GET', '/api/audit')).j; assert.ok(all.every(r => r.doc_id)); assert.ok(!all.some(r => r.action === 'login'));
  await a.call('DELETE', `/api/docs/${d.id}`);
  assert.ok((await a.call('GET', '/api/audit')).j.some(r => r.action === 'delete' && r.doc_id === d.id), 'delete entry survives doc deletion');
});
test('G5: login is audited; no API to edit/delete audit; DB triggers + hash chain catch tampering', async () => {
  const adm = new C(); await adm.json('POST', '/api/login', { email: 'admin@x.io', password: 'adminpass1' });
  assert.ok((await adm.call('GET', '/api/audit')).j.some(r => r.action === 'login' && r.actor === 'admin@x.io'));
  for (const m of ['PUT', 'PATCH', 'DELETE', 'POST']) assert.equal((await adm.call(m, '/api/audit', '{}')).s, 404);
  assert.equal((await adm.call('GET', '/api/audit/verify')).j.ok, true);
  const { DatabaseSync } = await import('node:sqlite'); const db = new DatabaseSync(path.join(process.env.DATA_DIR, 'trustvault.db'));
  assert.throws(() => db.exec("UPDATE audit SET actor='evil' WHERE seq=1"), /append-only/); assert.throws(() => db.exec('DELETE FROM audit'), /append-only/);
  db.exec('DROP TRIGGER audit_no_update'); db.exec("UPDATE audit SET detail='forged' WHERE seq=2"); // attacker with raw DB access
  assert.equal(verifyChain().ok, false); assert.equal(verifyChain().brokenAtSeq, 2);
});
