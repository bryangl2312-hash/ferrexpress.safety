// API del sorteo de Amigo Secreto (función serverless de Vercel).
// Datos en Upstash Redis vía REST. El servidor nunca recibe contraseñas ni asignaciones en claro:
// - "auth" es una huella derivada de la contraseña en el teléfono (PBKDF2); aquí se guarda solo su hash scrypt.
// - La clave privada de cada persona llega cerrada con su contraseña ("locked").
// - Los resultados del sorteo llegan cerrados con la clave pública de cada persona ("sealed").
const crypto = require('crypto');

const R_URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const R_TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const P = process.env.SORTEO_PREFIX || 'amigo:';

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const fail = (s, m) => { throw new HttpError(s, m); };

async function redis(...cmd) {
  if (!R_URL || !R_TOKEN) fail(500, 'Falta conectar la base de datos en Vercel (Storage → Upstash Redis).');
  const r = await fetch(R_URL, { method: 'POST', headers: { Authorization: `Bearer ${R_TOKEN}`, 'Content-Type': 'application/json' }, body: JSON.stringify(cmd) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) fail(502, 'La base de datos no respondió. Intenta de nuevo.');
  return j.result;
}
const getJ = async k => { const v = await redis('GET', P + k); return v ? JSON.parse(v) : null; };
const setJ = (k, v) => redis('SET', P + k, JSON.stringify(v));
const delK = k => redis('DEL', P + k);
async function allUsers() {
  const flat = (await redis('HGETALL', P + 'users')) || [];
  const out = {};
  for (let i = 0; i < flat.length; i += 2) out[flat[i]] = JSON.parse(flat[i + 1]);
  return out;
}
const getUser = async key => { const v = await redis('HGET', P + 'users', key); return v ? JSON.parse(v) : null; };
const putUser = (key, u) => redis('HSET', P + 'users', key, JSON.stringify(u));

const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').trim().toLowerCase().replace(/\s+/g, ' ');
const cleanName = s => String(s || '').trim().replace(/\s+/g, ' ');
const B64 = /^[A-Za-z0-9_-]+$/;
function b64(v, min, max, what) { if (typeof v !== 'string' || !B64.test(v) || v.length < min || v.length > max) fail(400, `Dato inválido: ${what}`); return v; }
function wishesOf(w) {
  if (!Array.isArray(w)) fail(400, 'Opciones de regalo inválidas');
  return w.map(x => String(x || '').trim().slice(0, 150)).filter(Boolean).slice(0, 8);
}

function recOf(r) {
  if (!r || typeof r !== 'object') fail(400, 'Dato inválido: recuperación');
  return { salt: b64(r.salt, 10, 40, 'recSalt'), iv: b64(r.iv, 10, 20, 'recIv'), locked: b64(r.locked, 100, 200, 'recLocked'), auth: hashSecret(b64(r.auth, 40, 60, 'recAuth')) };
}
function hashSecret(secret, salt = crypto.randomBytes(16).toString('base64url')) {
  return { s: salt, h: crypto.scryptSync(String(secret), salt, 32).toString('base64url') };
}
function checkSecret(secret, rec) {
  if (!rec) return false;
  const a = crypto.scryptSync(String(secret || ''), rec.s, 32), b = Buffer.from(rec.h, 'base64url');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
async function limit(key, max = 10) {
  const n = await redis('INCR', P + 'rl:' + key);
  if (n === 1) await redis('EXPIRE', P + 'rl:' + key, 600);
  if (n > max) fail(429, 'Demasiados intentos. Espera 10 minutos.');
}

// Only wrong passwords count toward the lockout; successful calls never do.
const MAX_FAILS = 10;
async function guard(key) {
  const n = +(await redis('GET', P + 'fail:' + key)) || 0;
  if (n >= MAX_FAILS) fail(429, 'Demasiados intentos con contraseña incorrecta. Espera 10 minutos.');
}
async function bump(key) {
  const n = await redis('INCR', P + 'fail:' + key);
  if (n === 1) await redis('EXPIRE', P + 'fail:' + key, 600);
}
async function cfg() { return (await getJ('cfg')) || { budget: '', date: '', ex: [] }; }

/* ---------- Sessions ----------
   After a correct password the server issues a random session id in an HttpOnly cookie: page scripts
   (and anyone using "Inspeccionar") cannot read it, and nothing secret is kept in browser storage. */
const SESSION_TTL = 12 * 3600;
const COOKIE = { u: 'as_u', a: 'as_a' };
function readCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) { const i = part.indexOf('='); if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim(); }
  return out;
}
function setCookie(ctx, name, value, maxAge) {
  const c = `${name}=${value}; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
  const prev = ctx.res.getHeader('Set-Cookie');
  ctx.res.setHeader('Set-Cookie', prev ? [].concat(prev, c) : c);
}
async function startSession(ctx, kind, data) {
  const id = crypto.randomBytes(32).toString('base64url');
  await redis('SET', P + 'sess:' + id, JSON.stringify({ kind, ...data }), 'EX', SESSION_TTL);
  setCookie(ctx, COOKIE[kind], id, SESSION_TTL);
}
async function readSession(ctx, kind) {
  const id = readCookies(ctx.req)[COOKIE[kind]];
  if (!id || !B64.test(id) || id.length > 60) return null;
  const v = await redis('GET', P + 'sess:' + id);
  const s = v ? JSON.parse(v) : null;
  return s && s.kind === kind ? s : null;
}
async function endSession(ctx, kind) {
  const id = readCookies(ctx.req)[COOKIE[kind]];
  if (id && B64.test(id) && id.length <= 60) await redis('DEL', P + 'sess:' + id);
  setCookie(ctx, COOKIE[kind], '', 0);
}

// Password checks (only at login) and session checks (every other call).
async function checkUserPassword(b) {
  const key = norm(b.name);
  await guard('u:' + key);
  const u = await getUser(key);
  if (!u || !checkSecret(b.auth, u.auth)) { await bump('u:' + key); fail(401, 'Nombre o contraseña incorrectos.'); }
  return { key, u };
}
async function sessionUser(ctx) {
  const s = await readSession(ctx, 'u');
  const u = s && await getUser(s.key);
  // sv changes when the password is reset, which ends every older session of that person
  if (!u || (u.sv || 0) !== (s.sv || 0)) fail(401, 'Tu sesión terminó. Vuelve a entrar.');
  return { key: s.key, u };
}
async function checkAdminPassword(b) {
  await guard('admin');
  const a = await getJ('admin');
  if (!a) fail(409, 'Aún no hay organizador. Crea la clave de organizador.');
  if (!checkSecret(b.pass, a)) { await bump('admin'); fail(401, 'Clave de organizador incorrecta.'); }
}
async function sessionAdmin(ctx) {
  if (!(await readSession(ctx, 'a'))) fail(401, 'Entra con la clave de organizador.');
}
const publicCfg = (c, users, drawn) => ({ budget: c.budget || '', date: c.date || '', count: Object.keys(users).length, drawn: !!drawn });

const actions = {
  async info() {
    const [c, users, env, admin] = await Promise.all([cfg(), allUsers(), getJ('draw'), getJ('admin')]);
    return { ...publicCfg(c, users, env), hasAdmin: !!admin };
  },
  async register(b) {
    const name = cleanName(b.name), key = norm(name);
    if (name.length < 2 || name.length > 30) fail(400, 'El nombre debe tener entre 2 y 30 letras.');
    if (await getJ('draw')) fail(409, 'El sorteo ya se hizo: ya no se pueden crear usuarios. Habla con el organizador.');
    if (await getUser(key)) fail(409, 'Ya existe un usuario con ese nombre. Si eres tú, entra con tu contraseña.');
    await limit('reg', 60);
    const u = {
      name, auth: hashSecret(b64(b.auth, 40, 60, 'auth')),
      salt: b64(b.salt, 10, 40, 'salt'), pub: b64(b.pub, 80, 100, 'pub'),
      iv: b64(b.iv, 10, 20, 'iv'), locked: b64(b.locked, 100, 200, 'locked'),
      wishes: wishesOf(b.wishes), createdAt: Date.now()
    };
    if (b.rec) u.rec = recOf(b.rec);
    await putUser(key, u);
    return { ok: true };
  },
  // Recovery code: the phone locks the same private key a second time with a code only the person has.
  // The server keeps that locked copy plus a hash of a proof derived from the code; it never sees the code.
  async setRecovery(b, ctx) {
    const { key, u } = await sessionUser(ctx);
    u.rec = recOf(b.rec);
    await putUser(key, u);
    return { ok: true };
  },
  async recoverStart(b) {
    const key = norm(b.name);
    await guard('r:' + key);
    const u = await getUser(key);
    if (!u) fail(404, 'No encontré ese nombre. Revisa cómo lo escribiste.');
    if (!u.rec) fail(404, 'Este usuario todavía no tiene código de recuperación. Pide al organizador que te ayude.');
    return { name: u.name, salt: u.rec.salt, iv: u.rec.iv, locked: u.rec.locked };
  },
  async recover(b) {
    const key = norm(b.name);
    await guard('r:' + key);
    const u = await getUser(key);
    if (!u || !u.rec || !checkSecret(b.recAuth, u.rec.auth)) { await bump('r:' + key); fail(401, 'El código de recuperación no es correcto.'); }
    u.auth = hashSecret(b64(b.auth, 40, 60, 'auth'));
    u.salt = b64(b.salt, 10, 40, 'salt'); u.iv = b64(b.iv, 10, 20, 'iv'); u.locked = b64(b.locked, 100, 200, 'locked');
    u.updatedAt = u.updatedAt || Date.now();
    u.sv = (u.sv || 0) + 1;
    await putUser(key, u);
    await redis('DEL', P + 'fail:u:' + key);
    return { ok: true };
  },
  async prelogin(b) {
    const u = await getUser(norm(b.name));
    if (!u) fail(404, 'No encontré ese nombre. Revisa cómo lo escribiste o crea tu usuario.');
    return { salt: u.salt, name: u.name };
  },
  async login(b, ctx) {
    const { key, u } = await checkUserPassword(b);
    await startSession(ctx, 'u', { key, sv: u.sv || 0 });
    const [c, users, env] = await Promise.all([cfg(), allUsers(), getJ('draw')]);
    return { name: u.name, iv: u.iv, locked: u.locked, wishes: u.wishes, hasRecovery: !!u.rec, group: publicCfg(c, users, env) };
  },
  async logout(b, ctx) {
    await endSession(ctx, b.kind === 'a' ? 'a' : 'u');
    return { ok: true };
  },
  async saveWishes(b, ctx) {
    const { key, u } = await sessionUser(ctx);
    u.wishes = wishesOf(b.wishes); u.updatedAt = Date.now();
    await putUser(key, u);
    return { ok: true, wishes: u.wishes };
  },
  async myResult(b, ctx) {
    const { key } = await sessionUser(ctx);
    const env = await getJ('draw');
    if (!env) return { drawn: false };
    const sealed = env.items[key];
    if (!sealed) return { drawn: true, missing: true };
    // Todas las listas: el teléfono elige la que le toca, así el servidor no sabe a quién buscas.
    const users = await allUsers();
    const wishes = {}; for (const k in users) wishes[users[k].name] = { w: users[k].wishes, at: users[k].updatedAt || users[k].createdAt || null };
    return { drawn: true, ephPub: env.ephPub, sealed, wishes };
  },

  async adminSetup(b, ctx) {
    if (await getJ('admin')) fail(409, 'Ya existe una clave de organizador.');
    if (String(b.pass || '').length < 6) fail(400, 'La clave de organizador debe tener al menos 6 caracteres.');
    await setJ('admin', hashSecret(b.pass));
    await startSession(ctx, 'a', {});
    return { ok: true };
  },
  async adminLogin(b, ctx) {
    await checkAdminPassword(b);
    await startSession(ctx, 'a', {});
    return { ok: true };
  },
  async adminInfo(b, ctx) {
    await sessionAdmin(ctx);
    const [c, users, env] = await Promise.all([cfg(), allUsers(), getJ('draw')]);
    const people = Object.values(users).sort((x, y) => x.createdAt - y.createdAt).map(u => ({ name: u.name, nw: u.wishes.length }));
    return { budget: c.budget || '', date: c.date || '', ex: c.ex || [], people, drawn: !!env, drawnAt: env ? env.at : null };
  },
  async adminSave(b, ctx) {
    await sessionAdmin(ctx);
    const c = await cfg();
    c.budget = String(b.budget || '').slice(0, 30);
    c.date = /^\d{4}-\d{2}-\d{2}$/.test(b.date || '') ? b.date : '';
    if (Array.isArray(b.ex)) c.ex = b.ex.filter(p => Array.isArray(p) && p.length === 2).map(p => p.map(cleanName)).slice(0, 100);
    await setJ('cfg', c);
    return { ok: true };
  },
  async adminRemove(b, ctx) {
    await sessionAdmin(ctx);
    const key = norm(b.name);
    await redis('HDEL', P + 'users', key);
    const c = await cfg(); c.ex = (c.ex || []).filter(p => !p.some(n => norm(n) === key)); await setJ('cfg', c);
    if (await getJ('draw')) await delK('draw'); // el sorteo ya no es válido sin esa persona
    return { ok: true };
  },
  async adminDrawData(b, ctx) {
    await sessionAdmin(ctx);
    const [c, users] = await Promise.all([cfg(), allUsers()]);
    return { ex: c.ex || [], people: Object.entries(users).map(([key, u]) => ({ key, name: u.name, pub: u.pub })) };
  },
  async adminSaveDraw(b, ctx) {
    await sessionAdmin(ctx);
    const users = await allUsers(), keys = Object.keys(users);
    const items = b.items || {};
    if (keys.length < 3 || keys.length !== Object.keys(items).length || !keys.every(k => typeof items[k] === 'string')) fail(409, 'La lista de participantes cambió. Vuelve a hacer el sorteo.');
    for (const k of keys) b64(items[k], 40, 400, 'sobre');
    await setJ('draw', { ephPub: b64(b.ephPub, 80, 100, 'ephPub'), items, at: Date.now() });
    return { ok: true };
  },
  async adminUndraw(b, ctx) {
    await sessionAdmin(ctx);
    await delK('draw');
    return { ok: true };
  }
};

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  try {
    if (req.method !== 'POST') fail(405, 'Usa POST');
    if (!String(req.headers['content-type'] || '').startsWith('application/json')) fail(415, 'Formato no permitido');
    // Only this site may call the API (blocks other pages from acting with a visitor's cookies)
    const origin = req.headers.origin;
    if (origin) {
      const host = req.headers['x-forwarded-host'] || req.headers.host;
      let ok = false; try { ok = new URL(origin).host === host; } catch {}
      if (!ok) fail(403, 'Origen no permitido');
    }
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    if (!body || typeof body !== 'object' || Array.isArray(body)) fail(400, 'Petición inválida');
    const fn = Object.prototype.hasOwnProperty.call(actions, body.action) ? actions[body.action] : null;
    if (!fn) fail(400, 'Acción desconocida');
    res.status(200).json(await fn(body, { req, res }));
  } catch (e) {
    const status = e.status || 500;
    if (!e.status) console.error(e);
    res.status(status).json({ error: e.status ? e.message : 'Error del servidor. Intenta de nuevo.' });
  }
};
