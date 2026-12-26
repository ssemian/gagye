// 가계부 서버 (Cloudflare Worker + D1)
// - /api/auth/*  : 이메일·비밀번호 로그인
// - /api/q       : 가계부 데이터 읽기/쓰기 (로그인한 본인 데이터만)
// - 그 외 요청은 정적 파일(index.html 등)로 전달

const ITER = 25000;                 // 비밀번호 해시 반복 횟수 (사용자별로 저장되므로 나중에 올려도 됨)
const SESSION_DAYS = 400;
const COLS = {
  gb_tx: ['id', 'd', 'h', 't', 'a', 'ex', 's', 'o', 'c', 'n', 'm', 'p', 'deleted', 'updated_at'],
  gb_meta: ['gen', 'a', 'g', 'c', 'st', 'updated_at'],
};
const JSONC = { gb_tx: ['ex'], gb_meta: ['a', 'g', 'c', 'st'] };
const CONFLICT = { gb_tx: 'user_id,id', gb_meta: 'user_id' };

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, hash TEXT NOT NULL, iter INTEGER NOT NULL, fails INTEGER NOT NULL DEFAULT 0, lock_until INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sessions (th TEXT PRIMARY KEY, user_id TEXT NOT NULL, exp INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id)`,
  `CREATE TABLE IF NOT EXISTS gb_meta (user_id TEXT PRIMARY KEY, gen INTEGER NOT NULL DEFAULT 1, a TEXT NOT NULL DEFAULT '[]', g TEXT NOT NULL DEFAULT '[]', c TEXT NOT NULL DEFAULT '[]', st TEXT NOT NULL DEFAULT '{}', updated_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS gb_tx (user_id TEXT NOT NULL, id INTEGER NOT NULL, d TEXT, h TEXT, t TEXT, a REAL, ex TEXT, s TEXT, o TEXT, c TEXT, n TEXT, m TEXT, p INTEGER, deleted INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL, PRIMARY KEY (user_id, id))`,
  `CREATE INDEX IF NOT EXISTS gb_tx_user_updated ON gb_tx (user_id, updated_at)`,
];
let ready = null;
const ensure = env => ready || (ready = env.DB.batch(SCHEMA.map(s => env.DB.prepare(s))).catch(e => { ready = null; throw e; }));

class HttpErr extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => new Uint8Array(s.match(/../g).map(h => parseInt(h, 16)));
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
async function sha256(s) { return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))); }
async function pbkdf2(pw, saltHex, iter) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations: iter }, key, 256));
}
function same(a, b) { a = String(a); b = String(b); let r = a.length ^ b.length; for (let i = 0; i < Math.max(a.length, b.length); i++) r |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0); return r === 0; }

async function newSession(env, userId) {
  const token = rnd(32);
  await env.DB.prepare('INSERT INTO sessions (th,user_id,exp) VALUES (?,?,?)').bind(await sha256(token), userId, Date.now() + SESSION_DAYS * 864e5).run();
  return token;
}
async function authUser(env, request) {
  const m = /^Bearer ([0-9a-f]{64})$/.exec(request.headers.get('authorization') || '');
  if (!m) return null;
  const th = await sha256(m[1]);
  const r = await env.DB.prepare('SELECT u.id,u.email,s.exp FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.th=?').bind(th).first();
  if (!r) return null;
  if (r.exp < Date.now()) { await env.DB.prepare('DELETE FROM sessions WHERE th=?').bind(th).run(); return null; }
  return { id: r.id, email: r.email, th };
}
const validEmail = e => typeof e === 'string' && e.length <= 200 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const validPw = p => typeof p === 'string' && p.length >= 6 && p.length <= 200;

async function auth(env, request, op, b) {
  const email = String(b.email || '').trim().toLowerCase();
  if (op === 'signup') {
    if (!validEmail(email)) throw new HttpErr(400, '이메일 형식이 맞지 않아요');
    if (!validPw(b.password)) throw new HttpErr(400, '비밀번호는 6자 이상이어야 해요');
    const cnt = (await env.DB.prepare('SELECT COUNT(*) n FROM users').first()).n;
    if (cnt > 0 && env.SIGNUP !== '1') throw new HttpErr(403, '이 가계부는 이미 사용 중이라 가입이 닫혀 있어요');
    if (await env.DB.prepare('SELECT 1 FROM users WHERE email=?').bind(email).first()) throw new HttpErr(409, '이미 가입된 이메일이에요');
    const id = crypto.randomUUID(), salt = rnd(16), hash = await pbkdf2(b.password, salt, ITER);
    await env.DB.prepare('INSERT INTO users (id,email,salt,hash,iter,created) VALUES (?,?,?,?,?,?)').bind(id, email, salt, hash, ITER, new Date().toISOString()).run();
    return json({ token: await newSession(env, id), user: { id, email } });
  }
  if (op === 'login') {
    const u = await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();
    if (u && u.lock_until > Date.now()) throw new HttpErr(429, '로그인에 여러 번 실패해서 잠시 잠겼어요. 15분 뒤에 다시 시도해 주세요');
    const ok = u && same(await pbkdf2(String(b.password || ''), u.salt, u.iter), u.hash);
    if (!ok) {
      if (u) { const f = u.fails + 1; await env.DB.prepare('UPDATE users SET fails=?, lock_until=? WHERE id=?').bind(f >= 10 ? 0 : f, f >= 10 ? Date.now() + 15 * 6e4 : 0, u.id).run(); }
      throw new HttpErr(400, '이메일 또는 비밀번호가 맞지 않아요');
    }
    if (u.fails) await env.DB.prepare('UPDATE users SET fails=0, lock_until=0 WHERE id=?').bind(u.id).run();
    return json({ token: await newSession(env, u.id), user: { id: u.id, email: u.email } });
  }
  if (op === 'reset') {
    // 메일 서버가 없으므로, Worker 변수 RESET_KEY 를 아는 사람만 비밀번호를 다시 정할 수 있어요
    if (!env.RESET_KEY || !same(b.key || '', env.RESET_KEY)) throw new HttpErr(403, '복구 키가 맞지 않거나 설정되지 않았어요');
    if (!validPw(b.password)) throw new HttpErr(400, '비밀번호는 6자 이상이어야 해요');
    const u = await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();
    if (!u) throw new HttpErr(404, '가입된 이메일이 아니에요');
    const salt = rnd(16), hash = await pbkdf2(b.password, salt, ITER);
    await env.DB.batch([
      env.DB.prepare('UPDATE users SET salt=?,hash=?,iter=?,fails=0,lock_until=0 WHERE id=?').bind(salt, hash, ITER, u.id),
      env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(u.id),
    ]);
    return json({ ok: 1 });
  }
  const me = await authUser(env, request);
  if (!me) throw new HttpErr(401, '로그인이 필요해요');
  if (op === 'me') return json({ user: { id: me.id, email: me.email } });
  if (op === 'logout') { await env.DB.prepare('DELETE FROM sessions WHERE th=?').bind(me.th).run(); return json({ ok: 1 }); }
  if (op === 'password') {
    if (!validPw(b.password)) throw new HttpErr(400, '비밀번호는 6자 이상이어야 해요');
    const salt = rnd(16), hash = await pbkdf2(b.password, salt, ITER);
    await env.DB.prepare('UPDATE users SET salt=?,hash=?,iter=? WHERE id=?').bind(salt, hash, ITER, me.id).run();
    return json({ ok: 1 });
  }
  throw new HttpErr(404, 'not found');
}

// ---- 데이터 쿼리 -------------------------------------------------------
const toDb = (table, col, v) => {
  if (v === undefined) v = null;
  if (typeof v === 'boolean') return v ? 1 : 0;
  if (JSONC[table].includes(col)) return v === null ? null : JSON.stringify(v);
  if (v !== null && typeof v === 'object') throw new HttpErr(400, 'bad value');
  return v;
};
const fromDb = (table, row) => {
  const o = { ...row };
  if ('deleted' in o) o.deleted = !!o.deleted;
  for (const c of JSONC[table]) if (c in o && typeof o[c] === 'string') { try { o[c] = JSON.parse(o[c]); } catch (e) { /* keep text */ } }
  return o;
};
function pickCols(table, spec) {
  const all = COLS[table];
  if (!spec || spec === '*') return all;
  const cs = String(spec).split(',').map(s => s.trim()).filter(Boolean);
  for (const c of cs) if (!all.includes(c)) throw new HttpErr(400, 'bad column ' + c);
  return cs;
}

async function query(env, uid, b) {
  const T = b.table, all = COLS[T];
  if (!all) throw new HttpErr(400, 'bad table');
  const now = new Date().toISOString();
  const filters = [];
  for (const [c, o, v] of b.f || []) {
    if (c === 'user_id') continue;
    if (!all.includes(c) || (o !== 'eq' && o !== 'gte')) throw new HttpErr(400, 'bad filter');
    filters.push([c, o, toDb(T, c, v)]);
  }
  const where = 'user_id=?' + filters.map(([c, o]) => ` AND ${c}${o === 'eq' ? '=' : '>='}?`).join('');
  const wb = [uid, ...filters.map(f => f[2])];
  const rowsOf = r => (r.results || []).map(x => fromDb(T, x));
  const done = (rows, single) => json({ data: single ? (rows[0] || null) : rows });

  if (b.op === 'select') {
    const cols = pickCols(T, b.cols);
    let sql = `SELECT ${cols.join(',')} FROM ${T} WHERE ${where}`;
    const ord = (b.o || []).map(([c, dir]) => { if (!all.includes(c)) throw new HttpErr(400, 'bad order'); return `${c} ${dir === 'desc' ? 'DESC' : 'ASC'}`; });
    if (ord.length) sql += ' ORDER BY ' + ord.join(',');
    let lim = Number.isInteger(b.limit) ? b.limit : -1, off = 0;
    if (Array.isArray(b.range)) { off = b.range[0] | 0; lim = (b.range[1] | 0) - off + 1; }
    if (b.single) lim = 1;
    if (lim >= 0 || off) sql += ` LIMIT ${lim < 0 ? -1 : lim} OFFSET ${off}`;
    return done(rowsOf(await env.DB.prepare(sql).bind(...wb).all()), b.single);
  }
  if (b.op === 'delete') {
    await env.DB.prepare(`DELETE FROM ${T} WHERE ${where}`).bind(...wb).run();
    return json({ data: null });
  }
  if (b.op === 'update') {
    const vals = b.values || {}, ks = Object.keys(vals).filter(k => all.includes(k) && k !== 'updated_at');
    const ret = b.ret ? pickCols(T, b.ret) : null;
    const sql = `UPDATE ${T} SET ${[...ks.map(k => k + '=?'), 'updated_at=?'].join(',')} WHERE ${where}` + (ret ? ` RETURNING ${ret.join(',')}` : '');
    const r = await env.DB.prepare(sql).bind(...ks.map(k => toDb(T, k, vals[k])), now, ...wb).all();
    return json({ data: ret ? rowsOf(r) : null });
  }
  if (b.op === 'upsert' || b.op === 'insert') {
    const rows = Array.isArray(b.rows) ? b.rows : [];
    if (rows.length > 600) throw new HttpErr(413, 'too many rows');
    const ret = b.ret ? pickCols(T, b.ret) : null;
    const stmts = rows.map(row => {
      const ks = Object.keys(row).filter(k => all.includes(k) && k !== 'updated_at');
      if (T === 'gb_tx' && !Number.isFinite(+row.id)) throw new HttpErr(400, 'id required');
      const cols = ['user_id', ...(T === 'gb_tx' && !ks.includes('id') ? ['id'] : []), ...ks, 'updated_at'];
      const sets = [...ks.filter(k => k !== 'id'), 'updated_at'].map(k => `${k}=excluded.${k}`);
      const sql = `INSERT INTO ${T} (${cols.join(',')}) VALUES (${cols.map(() => '?').join(',')}) ON CONFLICT(${CONFLICT[T]}) DO UPDATE SET ${sets.join(',')}` + (ret ? ` RETURNING ${ret.join(',')}` : '');
      return env.DB.prepare(sql).bind(uid, ...ks.map(k => toDb(T, k, row[k])), now);
    });
    const out = [];
    for (let i = 0; i < stmts.length; i += 100) {
      const res = await env.DB.batch(stmts.slice(i, i + 100));
      if (ret) res.forEach(r => out.push(...rowsOf(r)));
    }
    return json({ data: ret ? out : null });
  }
  throw new HttpErr(400, 'bad op');
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS ? env.ASSETS.fetch(request) : new Response('not found', { status: 404 });
    try {
      if (request.method !== 'POST') throw new HttpErr(405, 'POST only');
      if (!env.DB) throw new HttpErr(500, 'D1 데이터베이스(DB)가 연결되지 않았어요');
      const origin = request.headers.get('origin');
      if (origin && origin !== url.origin) throw new HttpErr(403, 'forbidden');
      await ensure(env);
      let b = {};
      try { b = await request.json(); } catch (e) { /* empty */ }
      const path = url.pathname.slice(5);
      if (path.startsWith('auth/')) return await auth(env, request, path.slice(5), b || {});
      if (path === 'q') {
        const me = await authUser(env, request);
        if (!me) throw new HttpErr(401, '로그인이 필요해요');
        return await query(env, me.id, b || {});
      }
      throw new HttpErr(404, 'not found');
    } catch (e) {
      if (e instanceof HttpErr) return json({ error: e.message }, e.status);
      return json({ error: '서버 오류: ' + (e && e.message || e) }, 500);
    }
  },
};
