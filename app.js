const $ = id => document.getElementById(id);
const subtle = crypto.subtle, enc = new TextEncoder(), dec = new TextDecoder();
const MAX_WISHES = 8, ITER = 150000;
const EC = { name: 'ECDH', namedCurve: 'P-256' };

/* ---------- helpers ---------- */
function toast(t) { const el = $('toast'); el.textContent = t; el.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => el.hidden = true, 2600); }
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const normPass = s => s.trim().toLowerCase();
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const cat = (...p) => { const o = new Uint8Array(p.reduce((a, x) => a + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
// "100" -> "100 soles"; anything with its own unit ("S/ 100", "100 soles") stays as typed.
const fmtBudget = b => /^\s*\d+([.,]\d{1,2})?\s*$/.test(b) ? `${b.trim()} soles` : b;
function fmtDate(d) { if (!d) return ''; const [y, m, dd] = d.split('-').map(Number); return new Date(y, m - 1, dd).toLocaleDateString('es-PE', { weekday: 'long', day: 'numeric', month: 'long' }); }
// Earlier versions kept passwords in sessionStorage; wipe anything left behind.
try { sessionStorage.removeItem('as-user'); sessionStorage.removeItem('as-admin'); } catch {}
async function api(action, data = {}) {
  const r = await fetch('/api/app', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action, ...data }) });
  const j = await r.json().catch(() => ({ error: 'No hay conexión con el servidor.' }));
  if (!r.ok || j.error) throw new Error(j.error || 'Error del servidor.');
  return j;
}
function busy(btn, on, label) { if (on) { btn.dataset.t = btn.textContent; btn.textContent = label; btn.disabled = true; } else { btn.textContent = btn.dataset.t || btn.textContent; btn.disabled = false; } }
function copyText(text, label) {
  try { navigator.clipboard.writeText(text).then(() => toast(label), () => toast('No se pudo copiar')); } catch { toast('No se pudo copiar'); }
}
const waLink = t => 'https://wa.me/?text=' + encodeURIComponent(t);
document.addEventListener('click', e => { const t = e.target.closest('[data-toggle]'); if (!t) return; const i = $(t.dataset.toggle); i.type = i.type === 'password' ? 'text' : 'password'; t.textContent = i.type === 'password' ? 'Ver' : 'Ocultar'; });
function renderLinks(li, text) {
  for (const part of String(text).split(/(https:\/\/\S+)/)) {
    if (/^https:\/\/\S+$/.test(part)) { const a = document.createElement('a'); a.href = part; a.target = '_blank'; a.rel = 'noopener'; a.textContent = part.length > 48 ? part.slice(0, 45) + '…' : part; li.appendChild(a); }
    else if (part) li.appendChild(document.createTextNode(part));
  }
}

/* ---------- crypto ----------
   Con la contraseña el teléfono deriva dos cosas: una huella para iniciar sesión (lo único que ve el servidor)
   y la llave que abre la clave privada. Los resultados del sorteo se cierran con la clave pública de cada persona. */
async function pbkdf(pass, salt, label) {
  const km = await subtle.importKey('raw', enc.encode(normPass(pass)), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: cat(salt, enc.encode(label)), iterations: ITER }, km, 256));
}
async function deriveCreds(pass, saltB64) {
  const salt = unb64u(saltB64);
  const [authBits, lockBits] = await Promise.all([pbkdf(pass, salt, 'auth'), pbkdf(pass, salt, 'lock')]);
  return { auth: b64u(authBits), lockKey: await subtle.importKey('raw', lockBits, 'AES-GCM', false, ['encrypt', 'decrypt']) };
}
async function newAccount(pass) {
  const salt = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const { auth, lockKey } = await deriveCreds(pass, salt);
  const kp = await subtle.generateKey(EC, true, ['deriveKey']);
  const jwk = await subtle.exportKey('jwk', kp.privateKey);
  const pub = b64u(await subtle.exportKey('raw', kp.publicKey));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const locked = await subtle.encrypt({ name: 'AES-GCM', iv }, lockKey, cat(unb64u(jwk.d), unb64u(jwk.x), unb64u(jwk.y)));
  return { salt, auth, pub, iv: b64u(iv), locked: b64u(locked), jwk };
}
async function unlockKey(lockKey, iv, locked) {
  const p = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: unb64u(iv) }, lockKey, unb64u(locked)));
  return { kty: 'EC', crv: 'P-256', d: b64u(p.slice(0, 32)), x: b64u(p.slice(32, 64)), y: b64u(p.slice(64, 96)), ext: true };
}
const privBytes = jwk => cat(unb64u(jwk.d), unb64u(jwk.x), unb64u(jwk.y));
/* Recovery code: 12 characters (~59 bits) from an alphabet without look-alikes. The phone locks the same
   private key with it; the server keeps only that locked copy and a hash of a proof derived from the code. */
const RC_ALPHA = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
function newCode() {
  let out = '';
  while (out.length < 12) for (const b of crypto.getRandomValues(new Uint8Array(16))) if (b < 248 && out.length < 12) out += RC_ALPHA[b % 31];
  return out.match(/.{4}/g).join('-');
}
const normCode = c => String(c).toUpperCase().replace(/[^A-Z0-9]/g, '');
async function recKeys(code, saltB64) {
  const salt = unb64u(saltB64), c = normCode(code);
  const [authBits, lockBits] = await Promise.all([pbkdf(c, salt, 'rec-auth'), pbkdf(c, salt, 'rec-lock')]);
  return { auth: b64u(authBits), lockKey: await subtle.importKey('raw', lockBits, 'AES-GCM', false, ['encrypt', 'decrypt']) };
}
async function makeRecovery(jwk) {
  const code = newCode(), salt = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const { auth, lockKey } = await recKeys(code, salt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const locked = await subtle.encrypt({ name: 'AES-GCM', iv }, lockKey, privBytes(jwk));
  return { code, rec: { salt, iv: b64u(iv), locked: b64u(locked), auth } };
}
async function ecdhAes(privKey, pubB64, usage) {
  const pub = await subtle.importKey('raw', unb64u(pubB64), EC, false, []);
  return subtle.deriveKey({ name: 'ECDH', public: pub }, privKey, { name: 'AES-GCM', length: 256 }, false, [usage]);
}

/* ---------- group facts ---------- */
let group = null;
function renderFacts() {
  const f = [];
  if (group) {
    if (group.budget) f.push(`Monto: ${fmtBudget(group.budget)}`);
    if (group.date) f.push(fmtDate(group.date));
    f.push(group.drawn ? 'Sorteo hecho' : `${group.count} ${group.count === 1 ? 'registrado' : 'registrados'}`);
  }
  $('facts').innerHTML = f.map(x => `<span class="fact">${esc(x)}</span>`).join('');
}

/* ---------- wish editors ---------- */
function wishEditor(box, addBtn, values) {
  box.innerHTML = '';
  const add = (v = '') => {
    if (box.children.length >= MAX_WISHES) return;
    const n = box.children.length + 1;
    const d = document.createElement('div'); d.className = 'wish';
    d.innerHTML = `<span class="num">${n}</span><input maxlength="150" aria-label="Opción de regalo ${n}" placeholder="${n === 1 ? 'Ej. Audífonos bluetooth' : n === 2 ? 'Ej. Un libro de cocina' : 'Otra idea o link'}"><button type="button" class="ghost sm" aria-label="Quitar opción">×</button>`;
    d.querySelector('input').value = v;
    d.querySelector('button').onclick = () => { d.remove(); [...box.children].forEach((c, i) => c.querySelector('.num').textContent = i + 1); addBtn.hidden = false; };
    box.appendChild(d); addBtn.hidden = box.children.length >= MAX_WISHES;
  };
  (values.length ? values : ['', '', '']).forEach(v => add(v));
  addBtn.onclick = () => { add(); box.lastElementChild.querySelector('input').focus(); };
  return () => [...box.querySelectorAll('input')].map(i => i.value.trim()).filter(Boolean);
}

/* ---------- routing ---------- */
function show(v) { for (const id of ['vHome', 'vMe', 'vAdmin']) $(id).hidden = id !== v; $('footLink').hidden = v === 'vAdmin'; }
async function route() {
  if (location.hash === '#admin') { show('vAdmin'); initAdmin(); return; }
  // Your private key lives only in memory, so after reloading the page you enter your password again.
  show('vHome');
}
window.addEventListener('hashchange', route);

/* ---------- home ---------- */
function tab(login) { $('tLogin').setAttribute('aria-selected', login); $('tReg').setAttribute('aria-selected', !login); $('fLogin').hidden = !login; $('fReg').hidden = login; $('fForgot').hidden = true; document.querySelector('#vHome .tabs').hidden = false; }
$('tLogin').onclick = () => tab(true);
$('tReg').onclick = () => tab(false);

$('fReg').addEventListener('submit', async e => {
  e.preventDefault();
  const err = m => { $('gErr').textContent = m; $('gErr').hidden = false; };
  $('gErr').hidden = true;
  const name = $('gName').value.trim().replace(/\s+/g, ' '), pass = $('gPass').value, wishes = [];
  if (name.length < 2) return err('Escribe tu nombre.');
  if (normPass(pass).length < 4) return err('La contraseña debe tener al menos 4 caracteres.');
  const btn = e.submitter || $('fReg').querySelector('[type=submit]'); busy(btn, true, 'Creando…');
  try {
    const a = await newAccount(pass);
    const r = await makeRecovery(a.jwk);
    await api('register', { name, auth: a.auth, salt: a.salt, pub: a.pub, iv: a.iv, locked: a.locked, wishes, rec: r.rec });
    await enterMe(name, pass);
    showRecovery(r.code);
    toast('¡Usuario creado!');
  } catch (x) { err(x.message); }
  busy(btn, false);
});
$('fLogin').addEventListener('submit', async e => {
  e.preventDefault();
  const err = m => { $('lErr').textContent = m; $('lErr').hidden = false; };
  $('lErr').hidden = true;
  const name = $('lName').value.trim(), pass = $('lPass').value;
  if (!name || !pass) return err('Escribe tu nombre y tu contraseña.');
  const btn = e.submitter || $('fLogin').querySelector('[type=submit]'); busy(btn, true, 'Entrando…');
  try { await enterMe(name, pass); } catch (x) { err(x.message); }
  busy(btn, false);
});

/* ---------- recovery ---------- */
let recCodeNow = '';
function showRecovery(code) {
  recCodeNow = code;
  $('recCode').textContent = code;
  $('recWa').href = waLink(`🔑 Mi código de recuperación del Amigo Secreto Toribianitos\nUsuario: ${me.name}\nCódigo: ${code}\nSi olvido mi contraseña: ${location.origin} → "Olvidé mi contraseña"`);
  $('recBox').hidden = false;
  $('recBox').scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
}
async function newRecovery() {
  const r = await makeRecovery(me.jwk);
  await api('setRecovery', { rec: r.rec });
  showRecovery(r.code);
}
$('recCopy').onclick = () => copyText(recCodeNow, 'Código copiado');
$('recDone').onclick = () => { $('recBox').hidden = true; recCodeNow = ''; $('recCode').textContent = ''; toast('¡Listo! Guárdalo bien'); };
let recNewArmed = false;
$('recNew').onclick = async () => {
  if (!recNewArmed) { recNewArmed = true; $('recNew').textContent = '¿Seguro? El código anterior dejará de servir. Toca de nuevo'; return; }
  recNewArmed = false; $('recNew').textContent = 'Generar un nuevo código de recuperación';
  try { await newRecovery(); } catch (x) { toast(x.message); }
};
function showForgot(on) { $('fForgot').hidden = !on; $('fLogin').hidden = on; $('fReg').hidden = true; document.querySelector('#vHome .tabs').hidden = on; $('fErr').hidden = true; if (on) $('fName').value = $('lName').value; }
$('goForgot').onclick = () => showForgot(true);
$('fBack').onclick = () => { showForgot(false); tab(true); };
$('fForgot').addEventListener('submit', async e => {
  e.preventDefault();
  const err = m => { $('fErr').textContent = m; $('fErr').hidden = false; };
  $('fErr').hidden = true;
  const name = $('fName').value.trim(), code = $('fCode').value, pass = $('fPass').value;
  if (!name) return err('Escribe tu nombre.');
  if (normCode(code).length !== 12) return err('El código tiene 12 letras y números, como ABCD-EFGH-JKLM.');
  if (normPass(pass).length < 4) return err('La nueva contraseña debe tener al menos 4 caracteres.');
  const btn = e.submitter || $('fForgot').querySelector('[type=submit]'); busy(btn, true, 'Recuperando…');
  try {
    const st = await api('recoverStart', { name });
    const rk = await recKeys(code, st.salt);
    let priv;
    try { priv = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: unb64u(st.iv) }, rk.lockKey, unb64u(st.locked))); }
    catch { throw new Error('El código de recuperación no es correcto. Revisa el mensaje que te guardaste en WhatsApp.'); }
    const salt = b64u(crypto.getRandomValues(new Uint8Array(16)));
    const { auth, lockKey } = await deriveCreds(pass, salt);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const locked = await subtle.encrypt({ name: 'AES-GCM', iv }, lockKey, priv);
    await api('recover', { name: st.name, recAuth: rk.auth, auth, salt, iv: b64u(iv), locked: b64u(locked) });
    $('fCode').value = ''; $('fPass').value = '';
    showForgot(false); tab(true);
    await enterMe(st.name, pass);
    toast('Contraseña cambiada. ¡Bienvenido de vuelta!');
  } catch (x) { err(x.message); }
  busy(btn, false);
});

/* ---------- my area ---------- */
let me = null, getMyWishes;
async function enterMe(name, pass, quiet) {
  const { salt, name: realName } = await api('prelogin', { name });
  const { auth, lockKey } = await deriveCreds(pass, salt);
  const u = await api('login', { name: realName, auth });
  const jwk = await unlockKey(lockKey, u.iv, u.locked);
  me = { name: u.name, jwk, priv: await subtle.importKey('jwk', jwk, EC, false, ['deriveKey']) };
  group = u.group; renderFacts();
  $('meHello').textContent = `Hola, ${u.name}`;
  getMyWishes = wishEditor($('mWishes'), $('mAdd'), u.wishes);
  $('mMsg').textContent = '';
  $('mFirst').hidden = u.wishes.length > 0;
  $('recBox').hidden = true;
  show('vMe');
  if (!u.hasRecovery) { try { await newRecovery(); } catch {} }
  await loadResult();
  if (!u.wishes.length) { $('mBox').scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); }
}
/* Result + live wish list. While the page is open the list refreshes every minute and whenever the
   person comes back to the tab. The phone always downloads every list and picks its own locally. */
let myTarget = null, lastWl = '', pollTimer = null;
const REFRESH_MS = 60000;
function stopPolling() { clearInterval(pollTimer); pollTimer = null; myTarget = null; lastWl = ''; }
async function loadResult() {
  const box = $('meResult');
  stopPolling();
  const r = await api('myResult');
  if (!r.drawn) { box.innerHTML = `<div class="waiting"><strong>El sorteo aún no se hace</strong>Cuando el organizador lo haga, entra de nuevo y aquí verás a quién le regalas.</div>`; return; }
  if (r.missing) { box.innerHTML = `<div class="waiting"><strong>No estás en este sorteo</strong>Te registraste después del sorteo. Habla con el organizador.</div>`; return; }
  const k = await ecdhAes(me.priv, r.ephPub, 'decrypt');
  const sealed = unb64u(r.sealed);
  const data = JSON.parse(dec.decode(await subtle.decrypt({ name: 'AES-GCM', iv: sealed.slice(0, 12) }, k, sealed.slice(12))));
  myTarget = data.r;
  box.innerHTML = `<div class="envelope"><div class="meta">Le regalas a</div><div class="to" id="rTo"></div><div class="meta" id="rMeta"></div></div>
    <div class="shot" id="rShot" role="note">
      <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><path d="M4 8h3l1.6-2.2h6.8L17 8h3v11H4z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><circle cx="12" cy="13.3" r="3.4" fill="none" stroke="currentColor" stroke-width="1.8"/></svg>
      <span><strong>Recordatorio:</strong> si quieres, toma una captura de pantalla para tener a la mano a quién le regalas.</span>
      <button type="button" class="ghost sm" id="rShotOk" aria-label="Cerrar recordatorio">×</button>
    </div>
    <section class="step green" style="margin-top:22px"><h2 id="rWlT"></h2>
      <ol class="wl" id="rWl"></ol><p class="empty" id="rWlE" hidden>Todavía no puso opciones de regalo. La lista se actualiza sola cuando las agregue.</p>
      <div class="actions"><button type="button" class="sm" id="rWlRefresh">Actualizar ahora</button><span class="hint" id="rWlAt"></span></div>
    </section>`;
  $('rTo').textContent = data.r;
  // Optional screenshot reminder: a small note, closed with × and remembered on this phone.
  const shotKey = 'as-shot:' + me.name + ':' + data.r;
  try { if (localStorage.getItem(shotKey)) $('rShot').hidden = true; } catch {}
  $('rShotOk').onclick = () => { try { localStorage.setItem(shotKey, '1'); } catch {} $('rShot').hidden = true; };
  $('rMeta').textContent = [group.budget && `Monto: ${fmtBudget(group.budget)}`, group.date && `Intercambio: ${fmtDate(group.date)}`].filter(Boolean).join(' · ');
  $('rWlT').textContent = `Opciones de regalo de ${data.r}`;
  $('rWlRefresh').onclick = () => refreshWishes(true);
  renderWishes(r.wishes[data.r]);
  pollTimer = setInterval(() => { if (document.visibilityState === 'visible') refreshWishes(false); }, REFRESH_MS);
}
function renderWishes(entry) {
  const list = (entry && entry.w) || [], key = JSON.stringify(list);
  const changed = lastWl && key !== lastWl;
  if (key !== lastWl) {
    const ol = $('rWl'); ol.innerHTML = '';
    for (const w of list) { const li = document.createElement('li'); renderLinks(li, w); ol.appendChild(li); }
    $('rWlE').hidden = list.length > 0;
    lastWl = key;
  }
  const at = entry && entry.at ? new Date(entry.at).toLocaleString('es-PE', { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' }).replace(/\.$/, '') : '';
  $('rWlAt').textContent = at ? `Última actualización: ${at}` : '';
  return changed;
}
async function refreshWishes(manual) {
  if (!me || !myTarget) return;
  try {
    const r = await api('myResult');
    if (!r.drawn || r.missing) { loadResult(); return; }
    const changed = renderWishes(r.wishes[myTarget]);
    if (changed) toast(`${myTarget} actualizó sus opciones de regalo`);
    else if (manual) toast('La lista está al día');
  } catch (x) { if (manual) toast(x.message); }
}
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') refreshWishes(false); });
$('mSave').addEventListener('click', async () => {
  busy($('mSave'), true, 'Guardando…');
  try { const r = await api('saveWishes', { wishes: getMyWishes() }); $('mFirst').hidden = r.wishes.length > 0; $('mMsg').textContent = 'Guardado.'; $('mMsg').className = 'ok'; }
  catch (x) { $('mMsg').textContent = x.message; $('mMsg').className = 'err'; }
  busy($('mSave'), false);
});
$('meOut').addEventListener('click', () => { stopPolling(); $('recBox').hidden = true; recCodeNow = ''; me = null; api('logout', { kind: 'u' }).catch(() => {}); $('lPass').value = ''; $('meResult').innerHTML = ''; show('vHome'); tab(true); });

/* ---------- organizer ---------- */
// The organizer session lives in an HttpOnly cookie set by the server; the page never stores the key.
let A = null;
async function initAdmin() {
  try { await loadAdmin(); return; } catch {}
  $('aPanel').hidden = true; $('aLogin').hidden = false; $('aErr').hidden = true;
  try {
    const info = await api('info'); group = info; renderFacts();
    $('aLoginTitle').textContent = info.hasAdmin ? 'Organizador' : 'Crea la clave de organizador';
    $('aLoginHint').textContent = info.hasAdmin ? 'Entra con la clave de organizador.' : 'Es la primera vez: elige una clave (mínimo 6 caracteres). Solo quien la tenga podrá hacer el sorteo.';
    $('aBtn').textContent = info.hasAdmin ? 'Entrar' : 'Crear clave';
    $('aBtn').dataset.setup = info.hasAdmin ? '' : '1';
  } catch (x) { $('aErr').textContent = x.message; $('aErr').hidden = false; }
}
$('fAdmin').addEventListener('submit', async e => {
  e.preventDefault(); $('aErr').hidden = true;
  const pass = $('aPass').value; busy($('aBtn'), true, '…');
  try {
    await api($('aBtn').dataset.setup ? 'adminSetup' : 'adminLogin', { pass });
    $('aPass').value = '';
    await loadAdmin();
  } catch (x) { $('aErr').textContent = x.message; $('aErr').hidden = false; }
  busy($('aBtn'), false);
});
async function loadAdmin() {
  A = await api('adminInfo');
  group = { budget: A.budget, date: A.date, count: A.people.length, drawn: A.drawn }; renderFacts();
  $('aLogin').hidden = true; $('aPanel').hidden = false;
  $('aBudget').value = A.budget; $('aDate').value = A.date;
  $('aInvWa').href = waLink(inviteMsg());
  $('aCount').textContent = `${A.people.length} ${A.people.length === 1 ? 'persona' : 'personas'}`;
  $('aPeople').innerHTML = A.people.length ? A.people.map(p => `<div class="person"><div><div class="who">${esc(p.name)}</div><div class="st">${p.nw} ${p.nw === 1 ? 'opción' : 'opciones'} de regalo</div></div><button type="button" class="ghost sm" data-rm="${esc(p.name)}">Quitar</button></div>`).join('') : '<p class="empty">Aún nadie se registra. Envía la invitación al grupo.</p>';
  const names = A.people.map(p => p.name), opts = names.map(n => `<option>${esc(n)}</option>`).join('');
  $('exA').innerHTML = opts; $('exB').innerHTML = opts; if (names[1]) $('exB').value = names[1];
  $('aEx').innerHTML = A.ex.length ? A.ex.map((x, i) => `<span class="chip">${esc(x[0])} ↔ ${esc(x[1])}<button type="button" data-rmex="${i}" aria-label="Quitar restricción">×</button></span>`).join('') : '<p class="empty">Sin restricciones.</p>';
  $('aDrawState').textContent = A.drawn
    ? `Sorteo hecho el ${new Date(A.drawnAt).toLocaleString('es-PE', { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' }).replace(/\.$/, '')}. Nadie más puede registrarse. Cada uno entra con su usuario para ver su resultado.`
    : A.people.length < 3 ? 'Se necesitan al menos 3 registrados para sortear.' : `Listo para sortear entre ${A.people.length} personas. Después del sorteo no se aceptan más registros.`;
  $('aDraw').hidden = A.drawn; $('aDraw').disabled = A.people.length < 3;
  $('aUndraw').hidden = !A.drawn; $('aResShare').hidden = !A.drawn;
  $('aResWa').href = waLink(`🎁 ¡Ya hicimos el sorteo del Amigo Secreto!\nEntra con tu usuario y contraseña para ver a quién le regalas y sus opciones de regalo:\n${location.origin}`);
}
const inviteMsg = () => `🎁 ¡Amigo Secreto Toribianitos!\nCrea tu usuario con tu nombre y una contraseña, y escribe tus opciones de regalo:\n${location.origin}` + (A.budget ? `\nMonto: ${fmtBudget(A.budget)}` : '') + (A.date ? `\nIntercambio: ${fmtDate(A.date)}` : '');
$('aInvCopy').onclick = () => copyText(inviteMsg(), 'Invitación copiada');
$('aRefresh').onclick = () => loadAdmin().then(() => toast('Lista actualizada')).catch(x => toast(x.message));
$('aSaveCfg').onclick = async () => { try { await api('adminSave', { budget: $('aBudget').value, date: $('aDate').value, ex: A.ex }); await loadAdmin(); toast('Guardado'); } catch (x) { toast(x.message); } };
$('aAddEx').onclick = async () => {
  const a = $('exA').value, b = $('exB').value;
  if (!a || !b || a === b) return toast('Elige dos personas distintas');
  if (A.ex.some(x => x.includes(a) && x.includes(b))) return toast('Esa restricción ya existe');
  try { await api('adminSave', { budget: A.budget, date: A.date, ex: [...A.ex, [a, b]] }); await loadAdmin(); } catch (x) { toast(x.message); }
};
$('aEx').onclick = async e => { const i = e.target.dataset.rmex; if (i == null) return; const ex = A.ex.filter((_, j) => j != i); try { await api('adminSave', { budget: A.budget, date: A.date, ex }); await loadAdmin(); } catch (x) { toast(x.message); } };
let pendingRemove = null;
$('aPeople').onclick = async e => {
  const n = e.target.dataset.rm; if (n == null) return;
  if (pendingRemove !== n) { pendingRemove = n; e.target.textContent = A.drawn ? '¿Seguro? Anula el sorteo' : '¿Seguro?'; return; }
  pendingRemove = null;
  try { await api('adminRemove', { name: n }); await loadAdmin(); toast(`${n} fue quitado`); } catch (x) { toast(x.message); }
};
let undrawArmed = false;
$('aUndraw').onclick = async () => {
  if (!undrawArmed) { undrawArmed = true; $('aUndraw').textContent = '¿Seguro? Toca de nuevo para anular'; return; }
  undrawArmed = false; $('aUndraw').textContent = 'Anular sorteo y reabrir registros';
  try { await api('adminUndraw'); await loadAdmin(); toast('Sorteo anulado'); } catch (x) { toast(x.message); }
};
$('aOut').onclick = async () => { try { await api('logout', { kind: 'a' }); } catch {} location.hash = ''; };

// Randomized backtracking: nobody gets themself or an excluded partner; each person is received once.
function draw(people, ex) {
  const blocked = new Set(ex.flatMap(([a, b]) => [a + '\u0000' + b, b + '\u0000' + a]));
  const ok = (g, r) => g !== r && !blocked.has(g + '\u0000' + r);
  const rnd = n => crypto.getRandomValues(new Uint32Array(1))[0] % n;
  const shuffle = arr => { const a = arr.slice(); for (let i = a.length - 1; i > 0; i--) { const j = rnd(i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  const givers = shuffle(people), used = new Set(), out = {};
  let steps = 0;
  (function go(k) {
    if (k === givers.length) return true;
    if (++steps > 200000) return false;
    const g = givers[k];
    for (const r of shuffle(people)) {
      if (used.has(r) || !ok(g, r)) continue;
      used.add(r); out[g] = r;
      if (go(k + 1)) return true;
      used.delete(r); delete out[g];
    }
    return false;
  })(0);
  return Object.keys(out).length === people.length ? out : null;
}
$('aDraw').onclick = async () => {
  $('aDrawErr').hidden = true; busy($('aDraw'), true, 'Sorteando…');
  try {
    const d = await api('adminDrawData');
    const names = d.people.map(p => p.name);
    let r = draw(names, d.ex);
    if (!r) throw new Error('No hay forma de sortear con estas restricciones. Quita alguna e inténtalo de nuevo.');
    // La asignación existe solo aquí: cada resultado se cierra con la clave pública de quien regala y se descarta.
    const eph = await subtle.generateKey(EC, true, ['deriveKey']);
    const items = {};
    for (const p of d.people) {
      const k = await ecdhAes(eph.privateKey, p.pub, 'encrypt');
      const iv = crypto.getRandomValues(new Uint8Array(12));
      items[p.key] = b64u(cat(iv, new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, k, enc.encode(JSON.stringify({ r: r[p.name] }))))));
    }
    r = null;
    await api('adminSaveDraw', { ephPub: b64u(await subtle.exportKey('raw', eph.publicKey)), items });
    await loadAdmin(); toast('¡Sorteo hecho a ciegas!');
  } catch (x) { $('aDrawErr').textContent = x.message; $('aDrawErr').hidden = false; }
  busy($('aDraw'), false);
};

/* ---------- decoration: garland, baubles, hills, snow ---------- */
(function decorate() {
  const NS = 'http://www.w3.org/2000/svg';
  // seeded random so the scene is the same on every load
  let seed = 7; const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const W = 1200, H = 150;

  // Garland: pine branches along the top edge, berry clusters, then strings with baubles and stars.
  let g = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMin slice"><defs>
    <radialGradient id="bRed" cx=".35" cy=".35" r=".75"><stop offset="0" stop-color="#FF8A98"/><stop offset=".45" stop-color="#E2334B"/><stop offset="1" stop-color="#9E1328"/></radialGradient>
    <radialGradient id="bCream" cx=".35" cy=".35" r=".75"><stop offset="0" stop-color="#FFFDF6"/><stop offset=".55" stop-color="#F7E6C6"/><stop offset="1" stop-color="#D9B98A"/></radialGradient>
    <linearGradient id="bGold" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#FBE3A6"/><stop offset=".5" stop-color="#E9B95C"/><stop offset="1" stop-color="#C48B35"/></linearGradient>
    <clipPath id="ballClip"><circle r="19"/></clipPath></defs>`;
  const star = (r) => { let p = []; for (let i = 0; i < 10; i++) { const a = -Math.PI / 2 + i * Math.PI / 5, rr = i % 2 ? r * .45 : r; p.push((Math.cos(a) * rr).toFixed(1) + ',' + (Math.sin(a) * rr).toFixed(1)); } return p.join(' '); };
  // hanging items first (behind the branches)
  const kinds = ['red', 'star', 'cream', 'stripe', 'star', 'red'];
  for (let i = 0, x = 50; x < W - 20; i++, x += 92 + rnd() * 40) {
    const len = 24 + rnd() * 70, kind = kinds[i % kinds.length], dur = (3.8 + rnd() * 2).toFixed(1), delay = (-rnd() * 4).toFixed(1);
    let item = '';
    if (kind === 'star') item = `<polygon points="${star(19)}" transform="translate(0,${len + 17})" fill="url(#bGold)" stroke="#B07A2A" stroke-width="1"/>`;
    else {
      const fill = kind === 'cream' ? 'url(#bCream)' : 'url(#bRed)';
      let deco = '';
      if (kind === 'cream') deco = [[-7, -4], [6, -8], [2, 6], [-6, 9], [9, 4]].map(([dx, dy]) => `<polygon points="${star(3.2)}" transform="translate(${dx},${dy})" fill="#E9B95C"/>`).join('');
      if (kind === 'stripe') deco = `<g clip-path="url(#ballClip)"><rect x="-20" y="-9" width="40" height="5" fill="#FFF3E0"/><rect x="-20" y="2" width="40" height="5" fill="#FFF3E0"/><rect x="-20" y="-3" width="40" height="3" fill="#E9B95C"/></g>`;
      item = `<g transform="translate(0,${len + 22})"><rect x="-5" y="-25" width="10" height="7" rx="2" fill="url(#bGold)"/><circle r="19" fill="${fill}"/>${deco}<ellipse cx="-7" cy="-8" rx="5" ry="3" fill="#fff" opacity=".55"/></g>`;
    }
    g += `<g transform="translate(${x.toFixed(0)},8)"><g class="swing" style="animation-duration:${dur}s;animation-delay:${delay}s"><line x1="0" y1="0" x2="0" y2="${len.toFixed(0)}" stroke="#E9B95C" stroke-width="1.3" opacity=".8"/>${item}</g></g>`;
  }
  // pine branches: a curved stem with needles
  for (let x = -40; x < W + 40; x += 120 + rnd() * 50) {
    const dir = rnd() > .5 ? 1 : -1, len = 150 + rnd() * 70, droop = 22 + rnd() * 20;
    let needles = '';
    for (let t = 0; t <= 1; t += .045) {
      const px = x + dir * len * t, py = droop * t * t + 4;
      const nl = 18 * (1 - t * .6);
      for (const side of [-1, 1]) {
        const ang = (side * 55 + dir * 25) * Math.PI / 180;
        const c = rnd() > .5 ? '#2F6B48' : '#4C8F62';
        needles += `<line x1="${px.toFixed(1)}" y1="${py.toFixed(1)}" x2="${(px + Math.sin(ang) * nl * dir).toFixed(1)}" y2="${(py + Math.cos(ang) * nl).toFixed(1)}" stroke="${c}" stroke-width="2.2" stroke-linecap="round"/>`;
      }
    }
    g += `<path d="M${x},4 Q${x + dir * len * .5},${droop * .3 + 4} ${x + dir * len},${droop + 4}" stroke="#5A3A22" stroke-width="2.5" fill="none"/>${needles}`;
    if (rnd() > .35) { // berries
      const bx = x + dir * len * (.25 + rnd() * .4), by = 14 + rnd() * 10;
      for (let k = 0; k < 6; k++) g += `<circle cx="${(bx + (rnd() - .5) * 26).toFixed(1)}" cy="${(by + (rnd() - .5) * 16).toFixed(1)}" r="${(3 + rnd() * 2).toFixed(1)}" fill="#D3203B"/>`;
    }
  }
  $('garland').innerHTML = g + '</svg>';

  // Hills: a pink back hill with far trees, a white front hill with white trees.
  const tree = (x, base, h, fill) => { const w = h * .55; return `<path d="M${x},${base - h} L${x + w * .32},${base - h * .62} L${x + w * .18},${base - h * .62} L${x + w * .5},${base - h * .25} L${x + w * .3},${base - h * .25} L${x + w * .5},${base - h * .05} L${x - w * .5},${base - h * .05} L${x - w * .3},${base - h * .25} L${x - w * .5},${base - h * .25} L${x - w * .18},${base - h * .62} L${x - w * .32},${base - h * .62} Z M${x - 2.5},${base - h * .06} h5 v${h * .1} h-5 Z" fill="${fill}"/>`; };
  let h = `<path d="M0,72 C200,40 380,92 600,64 C820,36 1000,84 1200,58 L1200,130 L0,130 Z" fill="#E8D3D5"/>`;
  for (let x = 20; x < W; x += 38 + rnd() * 60) h += tree(x, 74 + Math.sin(x / 140) * 10, 26 + rnd() * 26, '#CFAEB1');
  h += `<path d="M0,98 C160,74 330,112 560,92 C790,72 980,108 1200,86 L1200,130 L0,130 Z" fill="#FFFFFF"/>`;
  for (let x = 60; x < W; x += 110 + rnd() * 120) h += tree(x, 98 + Math.sin(x / 120) * 6, 40 + rnd() * 34, '#FFFFFF');
  $('hills').innerHTML = h;

  // Falling snow on a canvas over the hero.
  const cv = $('snow'), ctx = cv.getContext('2d'), still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let flakes = [], w = 0, hh = 0;
  function size() {
    const r = cv.getBoundingClientRect(), d = Math.min(window.devicePixelRatio || 1, 2);
    w = r.width; hh = r.height; cv.width = w * d; cv.height = hh * d; ctx.setTransform(d, 0, 0, d, 0, 0);
    const n = Math.round(Math.min(110, w * hh / 5200));
    flakes = Array.from({ length: n }, () => ({ x: Math.random() * w, y: Math.random() * hh, r: .8 + Math.random() * 2.4, v: .25 + Math.random() * .6, s: Math.random() * 6, star: Math.random() < .18 }));
  }
  function flake(f) {
    if (!f.star) { ctx.beginPath(); ctx.arc(f.x, f.y, f.r, 0, 7); ctx.fill(); return; }
    const L = f.r * 3; ctx.beginPath();
    for (let i = 0; i < 6; i++) { const a = i * Math.PI / 3 + f.s; ctx.moveTo(f.x, f.y); ctx.lineTo(f.x + Math.cos(a) * L, f.y + Math.sin(a) * L); }
    ctx.stroke();
  }
  function frame(t) {
    ctx.clearRect(0, 0, w, hh); ctx.fillStyle = 'rgba(255,255,255,.85)'; ctx.strokeStyle = 'rgba(255,255,255,.8)'; ctx.lineWidth = 1.1;
    for (const f of flakes) {
      if (!still) { f.y += f.v; f.x += Math.sin(t / 1600 + f.s) * .25; f.s += .002; if (f.y > hh + 6) { f.y = -6; f.x = Math.random() * w; } }
      flake(f);
    }
    if (!still) requestAnimationFrame(frame);
  }
  size(); addEventListener('resize', size); requestAnimationFrame(frame);
})();

/* ---------- start ---------- */
api('info').then(i => { if (!group) { group = i; renderFacts(); } }).catch(() => {});
route();
