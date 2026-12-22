const dec = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const txt = b => new TextDecoder().decode(b);
const SEC = { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'strict-origin-when-cross-origin', 'Strict-Transport-Security': 'max-age=31536000', 'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'", 'Cross-Origin-Opener-Policy': 'same-origin' };
const j = (d, s = 200) => Response.json(d, { status: s });

// التحقق من توقيع Cloudflare Access (يرجع null إذا سُمح)
const WHO = new WeakMap();
const PERMS = ['ev', 'jb', 'ap', 'or', 'ce', 'sb', 'ms', 'bio', 'st', 'nm'];
const lvl = (pm, k) => Number((pm || {})[k]) || 0;
let staffReady = false;
async function ensureStaff(db) {
  if (staffReady) return;
  await db.prepare('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)').run();
  await db.prepare('CREATE TABLE IF NOT EXISTS staff (email TEXT PRIMARY KEY, name TEXT DEFAULT \'\', perms TEXT DEFAULT \'{}\', active INTEGER DEFAULT 1, created TEXT DEFAULT \'\', last_seen TEXT DEFAULT \'\', n INTEGER DEFAULT 0)').run();
  await db.prepare('CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, email TEXT, owner INTEGER, method TEXT, area TEXT, target TEXT, detail TEXT)').run();
  staffReady = true;
}
// تحديد هوية الداخل: المالك (أول دخول بعد التفعيل) أو موظف مضاف ونشط
async function resolveWho(request, env) {
  const w = WHO.get(request);
  if (!w || !w.email) return null;
  const db = env.DB; await ensureStaff(db);
  let o = await db.prepare("SELECT v FROM settings WHERE k='owner'").first();
  if (!o) { await db.prepare("INSERT OR IGNORE INTO settings(k,v) VALUES('owner',?)").bind(w.email).run(); o = await db.prepare("SELECT v FROM settings WHERE k='owner'").first(); }
  if (o && o.v === w.email) { w.owner = true; return w; }
  const r = await db.prepare('SELECT name,perms,active FROM staff WHERE email=?').bind(w.email).first();
  if (!r || !Number(r.active)) return null;
  let perms = {}; try { perms = JSON.parse(r.perms || '{}'); } catch {}
  if (!perms.v) { const n = { v: 2, jball: perms.jball ? 1 : 0 }; for (const k of PERMS) if (perms[k]) n[k] = 2; if (perms.bk) n.bk = perms.bkw ? 2 : 1; perms = n; }
  w.owner = false; w.perms = perms; w.name = r.name || '';
  return w;
}
const SEGPERM = { events: 'ev', organizers: 'or', stats: 'st', links: 'bio', ui: 'bio', bio: 'bio', topics: 'bio', msgs: 'ms', certs: 'ce', jobs: 'jb', apps: 'ap', cv: 'ap', submissions: 'sb', nominations: 'nm' };
function allowed(w, seg, m) {
  if (w.owner) return true;
  const k = SEGPERM[seg]; if (!k) return false;
  const pm = w.perms || {}, need = m === 'GET' ? 1 : m === 'DELETE' ? 3 : 2;
  let l = lvl(pm, k);
  if (seg === 'apps' || seg === 'cv') l = Math.max(lvl(pm, 'ap'), lvl(pm, 'bk') >= 2 ? 2 : lvl(pm, 'bk'));
  if (l >= need) return true;
  if (m === 'GET' && lvl(pm, 'jb') >= 1 && (seg === 'organizers' || seg === 'afields')) return true;
  return false;
}
const CERTS = { at: 0, keys: [] };
async function auth(request, env) {
  const deny = new Response('Unauthorized', { status: 401 });
  const t = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!t || !env.TEAM_DOMAIN || !env.POLICY_AUD) return deny;
  try {
    const parts = t.split('.');
    if (parts.length !== 3 || t.length > 8000) return deny;
    const [h, p, s] = parts;
    const head = JSON.parse(txt(dec(h)));
    if (head.alg !== 'RS256') return deny;
    if (!CERTS.at || Date.now() - CERTS.at > 600000 || !CERTS.keys.some(k => k.kid === head.kid)) {
      const r = await fetch(`https://${env.TEAM_DOMAIN}/cdn-cgi/access/certs`);
      if (!r.ok) return deny;
      CERTS.keys = (await r.json()).keys || []; CERTS.at = Date.now();
    }
    const jwk = CERTS.keys.find(k => k.kid === head.kid);
    if (!jwk) return deny;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, dec(s), new TextEncoder().encode(h + '.' + p));
    const pl = JSON.parse(txt(dec(p)));
    if (!ok || ![].concat(pl.aud).includes(env.POLICY_AUD) || !(pl.exp * 1000 > Date.now()) || (pl.nbf && pl.nbf * 1000 > Date.now() + 60000) || pl.iss !== 'https://' + env.TEAM_DOMAIN) return deny;
    if (pl.email) WHO.set(request, { email: String(pl.email).toLowerCase() });
  } catch { return deny; }
  return null;
}

// إضافة أعمدة الوصف تلقائيًا للجدول القديم (مرة واحدة)
async function addCols(db, table, map) {
  const have = (await db.prepare(`PRAGMA table_info(${table})`).all()).results.map(c => c.name);
  for (const [c, d] of Object.entries(map)) {
    const [ty, df] = Array.isArray(d) ? d : ['TEXT', d];
    if (!have.includes(c)) { try { await db.prepare(`ALTER TABLE ${table} ADD COLUMN ${c} ${ty} DEFAULT '${df}'`).run(); } catch {} }
  }
}
let migrated = false, subMig = false;
async function migrate(db) {
  if (migrated) return;
  await addCols(db, 'events', { desc_ar: '', desc_en: '', delivery: 'live', show_ended: ['INTEGER', '0'], place: '', pinned: ['INTEGER', '0'], tfrom: '', tto: '', org_link: '' });
  // مرة واحدة: القيمة القديمة self كانت تعني «ذاتية مستمرة» فتتحول إلى cont
  await db.prepare('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)').run();
  if (!(await db.prepare("SELECT v FROM meta WHERE k='delivery_v2'").first())) {
    await db.prepare("UPDATE events SET delivery='cont' WHERE delivery='self'").run();
    try { await db.prepare("UPDATE submissions SET delivery='cont' WHERE delivery='self'").run(); } catch {}
    await db.prepare("INSERT INTO meta(k,v) VALUES('delivery_v2','1')").run();
  }
  migrated = true;
}

// ---------- شعارات الجهات (تُخزَّن مرة واحدة لكل اسم جهة) ----------
const ORG_SQL = "CREATE TABLE IF NOT EXISTS organizers (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE COLLATE NOCASE, logo TEXT, updated INTEGER DEFAULT 0)";
const LOGO = /^data:image\/(png|webp|jpeg);base64,[A-Za-z0-9+\/=]+$/;
const logoOk = l => typeof l === 'string' && l.length <= 200000 && LOGO.test(l);
const orgKey = n => String(n || '').split('|')[0].trim().slice(0, 200);
let orgReady = false;
async function ensureOrg(db) { if (orgReady) return; await db.prepare(ORG_SQL).run(); await addCols(db, 'organizers', { og: '', name_en: '', featured: ['INTEGER', 0] }); orgReady = true; }
const OGJ = /^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/, ogOk = l => typeof l === 'string' && l.length <= 250000 && OGJ.test(l);
async function saveLogo(db, fullName, logo, og) {
  const name = orgKey(fullName);
  if (!name || !logo) return;
  await ensureOrg(db);
  await db.prepare('INSERT INTO organizers(name,logo,og,updated) VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET logo=excluded.logo, og=excluded.og, updated=excluded.updated')
    .bind(name, logo, ogOk(og) ? og : '', Date.now()).run();
  const en = String(fullName || '').includes('|') ? String(fullName).split('|')[1].trim().slice(0, 200) : '';
  if (en) await db.prepare('UPDATE organizers SET name_en=? WHERE name=?').bind(en, name).run();
}
async function logoImg(env, id, og) {
  try {
    await ensureOrg(env.DB);
    const r = await env.DB.prepare('SELECT logo, og FROM organizers WHERE id=?').bind(id).first();
    const m = r && (og && ogOk(r.og) ? r.og.match(/^data:(image\/\w+);base64,(.*)$/) : logoOk(r.logo) && r.logo.match(/^data:(image\/\w+);base64,(.*)$/));
    if (!m) return new Response('Not found', { status: 404 });
    const bin = Uint8Array.from(atob(m[2]), c => c.charCodeAt(0));
    return new Response(bin, { headers: { 'Content-Type': m[1], 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' } });
  } catch { return new Response('Not found', { status: 404 }); }
}

async function publicEvents(env) {
  await ensureOrg(env.DB);
  await migrate(env.DB);
  const r = await env.DB.prepare("SELECT e.*, o.id oid, o.updated ou, (o.logo IS NOT NULL AND o.logo!='') hl FROM events e LEFT JOIN organizers o ON o.name=trim(CASE WHEN instr(e.org,'|')>0 THEN substr(e.org,1,instr(e.org,'|')-1) ELSE e.org END) WHERE e.published=1").all();
  const out = r.results.map(e => ({
    id: e.id, type: e.type, title: { ar: e.title_ar, en: e.title_en || e.title_ar },
    city: e.city, place: e.place || '', mode: e.mode, delivery: e.delivery || 'live', start: e.start_date || '', end: e.end_date || '',
    deadline: e.deadline, org: e.org, orgLink: e.org_link || '', tf: e.tfrom || '', tt: e.tto || '', link: e.link, closed: !!e.closed, keep: Number(e.show_ended) === 1, pin: Number(e.pinned) === 1,
    desc: { ar: e.desc_ar || '', en: e.desc_en || e.desc_ar || '' },
    logo: e.hl ? '/api/logo/' + e.oid + '?v=' + e.ou : ''
  }));
  return Response.json(out, { headers: { 'Cache-Control': 'public, max-age=60' } });
}

// ---------- الفعاليات (للأدمن) ----------
const cols = ['type','title_ar','title_en','desc_ar','desc_en','city','mode','delivery','start_date','end_date','deadline','org','link','closed','published','show_ended','place','pinned','tfrom','tto','org_link'];
const dOk = s => !s || (/^\d{4}-\d{2}-\d{2}$/.test(s) && +s.slice(0, 4) >= 2020 && +s.slice(0, 4) <= 2100);
const datesBad = (a, b, c) => !dOk(a) || !dOk(b) || !dOk(c) || (a && b && b < a);
const clean = b => cols.map(c => {
  if (c === 'delivery') return ['self', 'cont'].includes(b[c]) ? b[c] : 'live';
  if (c === 'closed' || c === 'published' || c === 'show_ended' || c === 'pinned') return b[c] ? 1 : 0;
  let v = String(b[c] ?? '').trim().slice(0, c.startsWith('desc_') ? 1500 : 300);
  if ((c === 'link' || c === 'org_link') && v && !/^https?:\/\//i.test(v)) v = '';
  if ((c === 'tfrom' || c === 'tto') && !TIME.test(v)) v = '';
  return v;
});
async function admin(request, env, id) {
  const m = request.method, db = env.DB;
  try {
    await migrate(db);
    if (m === 'GET') return j((await db.prepare('SELECT * FROM events ORDER BY start_date').all()).results);
    if (m === 'POST' || (m === 'PUT' && id)) {
      const b = await request.json();
      if (b.org_logo && !logoOk(b.org_logo)) return j({ error: 'logo' }, 400);
      if (datesBad(String(b.start_date || '').trim(), String(b.end_date || '').trim(), String(b.deadline || '').trim())) return j({ error: 'dates' }, 400);
      const v = clean(b);
      if (m === 'POST') await db.prepare(`INSERT INTO events(${cols}) VALUES(${cols.map(() => '?')})`).bind(...v).run();
      else await db.prepare(`UPDATE events SET ${cols.map(c => c + '=?')} WHERE id=?`).bind(...v, id).run();
      if (b.org_logo) await saveLogo(db, b.org, b.org_logo, b.org_og);
      return j({ ok: 1 }, m === 'POST' ? 201 : 200);
    }
    if (m === 'DELETE' && id) { await db.prepare('DELETE FROM events WHERE id=?').bind(id).run(); return j({ ok: 1 }); }
  } catch { return j({ error: 'server' }, 500); }
  return j({ error: 'bad request' }, 400);
}

// ---------- طلبات "أرسل فعاليتك" ----------
async function adminOrgs(request, env, id) {
  const db = env.DB, m = request.method, num = /^\d+$/.test(id || '');
  try {
    await ensureOrg(db);
    if (m === 'PUT' && num) {
      const b = await request.json().catch(() => ({}));
      if (b.og !== undefined) { if (!ogOk(b.og)) return j({ error: 'bad' }, 400); await db.prepare('UPDATE organizers SET og=? WHERE id=?').bind(b.og, id).run(); }
      if (b.featured !== undefined) {
        if (b.featured) {
          const cur = await db.prepare('SELECT featured f FROM organizers WHERE id=?').bind(id).first();
          if (cur && !Number(cur.f)) await db.prepare('UPDATE organizers SET featured=(SELECT COALESCE(MAX(featured),0)+1 FROM organizers) WHERE id=?').bind(id).run();
        } else await db.prepare('UPDATE organizers SET featured=0 WHERE id=?').bind(id).run();
      }
      return j({ ok: 1 });
    }
    if (m === 'DELETE' && num) { await db.prepare('DELETE FROM organizers WHERE id=?').bind(id).run(); return j({ ok: 1 }); }
    if (m === 'POST') {
      const b = await request.json().catch(() => ({})), full = String(b.name || '').trim().slice(0, 300), key = orgKey(full);
      if (!key) return j({ error: 'name' }, 400);
      if (b.org_logo && !logoOk(b.org_logo)) return j({ error: 'logo' }, 400);
      const en = full.includes('|') ? full.split('|')[1].trim().slice(0, 200) : '';
      if (b.org_logo) await saveLogo(db, full, b.org_logo, b.org_og);
      else await db.prepare('INSERT OR IGNORE INTO organizers(name,logo,updated) VALUES(?,?,?)').bind(key, '', Date.now()).run();
      if (en) await db.prepare('UPDATE organizers SET name_en=? WHERE name=?').bind(en, key).run();
      const o = await db.prepare('SELECT id FROM organizers WHERE name=?').bind(key).first();
      if (o && b.featured !== false) await db.prepare('UPDATE organizers SET featured=(SELECT COALESCE(MAX(featured),0)+1 FROM organizers) WHERE id=? AND COALESCE(featured,0)=0').bind(o.id).run();
      return j({ ok: 1 }, 201);
    }
    return j((await db.prepare("SELECT id,name,name_en,featured,updated,(logo IS NOT NULL AND logo!='') hl, (og IS NOT NULL AND og!='') ho FROM organizers ORDER BY name").all()).results);
  } catch { return j({ error: 'server' }, 500); }
}
async function publicOrgs(env) {
  try {
    await ensureOrg(env.DB);
    const r = (await env.DB.prepare("SELECT id,name,name_en,updated,(logo IS NOT NULL AND logo!='') hl FROM organizers WHERE featured>0 ORDER BY featured").all()).results;
    return new Response(JSON.stringify(r.map(o => ({ name: o.name, en: o.name_en || '', logo: o.hl ? '/api/logo/' + o.id + '?v=' + o.updated : '' }))), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
  } catch { return j([]); }
}

const SUB_SQL = "CREATE TABLE IF NOT EXISTS submissions (id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT, title_ar TEXT, title_en TEXT, city TEXT, mode TEXT, delivery TEXT DEFAULT 'live', start_date TEXT, end_date TEXT, deadline TEXT, org TEXT, link TEXT, contact TEXT, notes TEXT, ip_hash TEXT, status TEXT DEFAULT 'pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP)";
const TYPES = ['ev','bc','cr','ws','pg'], CITIES = ['r','j','d','k','m','o'], MODES = ['onsite','online'];
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const TIME = /^([01]\d|2[0-3]):[0-5]\d$/;

async function ensureSub(db) {
  await db.prepare(SUB_SQL).run();
  if (!subMig) { await addCols(db, 'submissions', { delivery: 'live', tfrom: '', tto: '', org_link: '', decided_at: '' }); subMig = true; }
}

async function submit(request, env) {
  if (Number(request.headers.get('content-length') || 0) > 10000) return j({ error: 'size' }, 413);
  let b; try { b = await request.json(); } catch { return j({ error: 'bad' }, 400); }
  if (b.website) return j({ ok: 1 });                        // فخ للروبوتات
  if (!b.consent) return j({ error: 'consent' }, 400);
  if (Date.now() - Number(b.t || 0) < 3000) return j({ error: 'fast' }, 429);
  const v = k => String(b[k] ?? '').trim().slice(0, 300);
  const dv = ['self', 'cont'].includes(v('delivery')) ? v('delivery') : 'live';
  if (!v('title_ar') || !v('org') || !v('contact') || (v('tfrom') && !TIME.test(v('tfrom'))) || (v('tto') && !TIME.test(v('tto'))) || (v('org_link') && !/^https?:\/\//i.test(v('org_link'))) || (dv === 'live' && !DATE.test(v('start_date')) && !DATE.test(v('deadline'))) || (dv === 'self' && !DATE.test(v('end_date'))) || (v('start_date') && !DATE.test(v('start_date'))) || (v('link') && !/^https?:\/\//i.test(v('link')))
    || !TYPES.includes(v('type')) || !CITIES.includes(v('city')) || !MODES.includes(v('mode'))
    || (v('end_date') && !DATE.test(v('end_date'))) || (v('deadline') && !DATE.test(v('deadline'))) || datesBad(v('start_date'), v('end_date'), v('deadline'))) return j({ error: 'invalid' }, 400);
  try {
    await ensureSub(env.DB);
    const ip = request.headers.get('CF-Connecting-IP') || '';
    const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ip + (env.POLICY_AUD || ''))))]
      .map(x => x.toString(16).padStart(2, '0')).join('').slice(0, 32);
    const recent = await env.DB.prepare("SELECT COUNT(*) c FROM submissions WHERE ip_hash=? AND created_at>datetime('now','-1 hour')").bind(h).first();
    if (recent.c >= 3) return j({ error: 'limit' }, 429);
    const pend = await env.DB.prepare("SELECT COUNT(*) c FROM submissions WHERE status='pending'").first();
    if (pend.c >= 300) return j({ error: 'busy' }, 503);
    await env.DB.prepare('INSERT INTO submissions(type,title_ar,title_en,city,mode,delivery,start_date,end_date,deadline,org,link,contact,notes,ip_hash,tfrom,tto,org_link) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .bind(v('type'), v('title_ar'), v('title_en'), v('city'), v('mode'), dv, dv === 'live' ? v('start_date') : '', dv === 'cont' ? '' : v('end_date'), dv === 'cont' ? '' : v('deadline'), v('org'), v('link'), v('contact'), String(b.notes ?? '').trim().slice(0, 600), h, v('tfrom'), v('tto'), v('org_link')).run();
    return j({ ok: 1 }, 201);
  } catch { return j({ error: 'server' }, 500); }
}


/* ---- تسجيل خصومات INE ---- */
let ineReady = false;
const ineTok = () => [...crypto.getRandomValues(new Uint8Array(12))].map(x => x.toString(16).padStart(2, '0')).join('');
async function ineCfg(db) { const o = {}; for (const r of (await db.prepare("SELECT k,v FROM ine_cfg").all()).results) o[r.k] = r.v; return { token: o.token || '', open: o.open !== '0' }; }
const INE_SEED = ['4 Months of Training + eJPT', '3 Months Professional + 1 Certification', '6 Months Professional + 1 Certification', '12 Months Professional + 1 Certification'];
async function ensureIne(db) {
  if (ineReady) return;
  await db.prepare("CREATE TABLE IF NOT EXISTS ine_offers (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, active INTEGER DEFAULT 1, sort INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS ine_regs (id INTEGER PRIMARY KEY AUTOINCREMENT, offer_id INTEGER, offer_title TEXT, name TEXT, email TEXT, status TEXT DEFAULT 'new', note TEXT DEFAULT '', ip_hash TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
  await db.prepare("CREATE UNIQUE INDEX IF NOT EXISTS ux_ine_reg ON ine_regs(email, offer_id)").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS ine_cfg (k TEXT PRIMARY KEY, v TEXT)").run();
  await db.prepare("INSERT OR IGNORE INTO ine_cfg(k,v) VALUES('open','1')").run();
  await db.prepare("INSERT OR IGNORE INTO ine_cfg(k,v) VALUES('token',?)").bind(ineTok()).run();
  const c = await db.prepare("SELECT COUNT(*) c FROM ine_offers").first();
  if (!c.c) for (let i = 0; i < INE_SEED.length; i++) await db.prepare("INSERT INTO ine_offers(title,sort) VALUES(?,?)").bind(INE_SEED[i], i + 1).run();
  ineReady = true;
}
async function ineOffers(env, request) {
  try {
    await ensureIne(env.DB);
    const cf = await ineCfg(env.DB), k = new URL(request.url).searchParams.get('k') || '';
    if (!cf.token || k !== cf.token) return j({ error: 'link' }, 403);
    if (!cf.open) return new Response('[]', { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
    return new Response(JSON.stringify((await env.DB.prepare("SELECT id,title FROM ine_offers WHERE active=1 ORDER BY sort,id").all()).results), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  } catch { return j({ error: 'server' }, 500); }
}
async function ineRegister(request, env) {
  if (Number(request.headers.get('content-length') || 0) > 3000) return j({ error: 'size' }, 413);
  let b; try { b = await request.json(); } catch { return j({ error: 'bad' }, 400); }
  if (b.website) return j({ ok: 1 });
  if (!b.consent) return j({ error: 'consent' }, 400);
  if (Date.now() - Number(b.t || 0) < 3000) return j({ error: 'fast' }, 429);
  const name = String(b.name ?? '').trim().slice(0, 80), email = String(b.email ?? '').trim().toLowerCase().slice(0, 120), email2 = String(b.email2 ?? '').trim().toLowerCase();
  if (name.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return j({ error: 'invalid' }, 400);
  if (email !== email2) return j({ error: 'mismatch' }, 400);
  try {
    const db = env.DB; await ensureIne(db);
    const cf = await ineCfg(db);
    if (!cf.token || String(b.k || '') !== cf.token) return j({ error: 'link' }, 403);
    if (!cf.open) return j({ error: 'closed' }, 403);
    const o = await db.prepare("SELECT id,title FROM ine_offers WHERE id=? AND active=1").bind(Number(b.offer) || 0).first();
    if (!o) return j({ error: 'offer' }, 400);
    const ip = request.headers.get('CF-Connecting-IP') || '';
    const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ip + (env.POLICY_AUD || ''))))].map(x => x.toString(16).padStart(2, '0')).join('').slice(0, 32);
    const r = await db.prepare("SELECT COUNT(*) c FROM ine_regs WHERE ip_hash=? AND created_at>datetime('now','-1 hour')").bind(h).first();
    if (r.c >= 5) return j({ error: 'limit' }, 429);
    await db.prepare("INSERT OR IGNORE INTO ine_regs(offer_id,offer_title,name,email,ip_hash) VALUES(?,?,?,?,?)").bind(o.id, o.title, name, email, h).run();
    return j({ ok: 1 }, 201);
  } catch { return j({ error: 'server' }, 500); }
}
async function adminIne(request, env, a, id) {
  const m = request.method, db = env.DB;
  try {
    await ensureIne(db);
    if (m === 'GET') {
      await ensureStats(db);
      const offers = (await db.prepare("SELECT o.id,o.title,o.active,o.sort,(SELECT COUNT(*) FROM ine_regs r WHERE r.offer_id=o.id) n FROM ine_offers o ORDER BY o.sort,o.id").all()).results;
      const regs = (await db.prepare("SELECT id,offer_id,offer_title,name,email,status,note,created_at FROM ine_regs ORDER BY id DESC LIMIT 2000").all()).results;
      const v = await db.prepare("SELECT COALESCE(SUM(n),0) n FROM stats WHERE kind='iv'").first();
      return j({ offers, regs, views: v.n || 0, cfg: await ineCfg(db) });
    }
    let b = {}; try { b = await request.json(); } catch {}
    if (m === 'PUT' && a === 'cfg') { await db.prepare("UPDATE ine_cfg SET v=? WHERE k='open'").bind(b.open ? '1' : '0').run(); return j({ ok: 1 }); }
    if (m === 'POST' && a === 'rotate') { await db.prepare("UPDATE ine_cfg SET v=? WHERE k='token'").bind(ineTok()).run(); return j({ ok: 1 }); }
    if (m === 'POST' && a === 'offers') {
      const t = String(b.title ?? '').trim().slice(0, 120); if (!t) return j({ error: 'invalid' }, 400);
      const mx = await db.prepare("SELECT COALESCE(MAX(sort),0) m FROM ine_offers").first();
      await db.prepare("INSERT INTO ine_offers(title,sort) VALUES(?,?)").bind(t, mx.m + 1).run(); return j({ ok: 1 });
    }
    if (m === 'PUT' && a === 'offers' && id) {
      if (b.title !== undefined) { const t = String(b.title).trim().slice(0, 120); if (!t) return j({ error: 'invalid' }, 400); await db.prepare("UPDATE ine_offers SET title=? WHERE id=?").bind(t, id).run(); }
      if (b.active !== undefined) await db.prepare("UPDATE ine_offers SET active=? WHERE id=?").bind(b.active ? 1 : 0, id).run();
      return j({ ok: 1 });
    }
    if (m === 'PUT' && a === 'regs' && id) {
      if (b.status !== undefined) { if (!['new', 'done'].includes(b.status)) return j({ error: 'invalid' }, 400); await db.prepare("UPDATE ine_regs SET status=? WHERE id=?").bind(b.status, id).run(); }
      if (b.note !== undefined) await db.prepare("UPDATE ine_regs SET note=? WHERE id=?").bind(String(b.note).slice(0, 300), id).run();
      return j({ ok: 1 });
    }
  } catch { return j({ error: 'server' }, 500); }
  return j({ error: 'bad request' }, 400);
}

async function adminSubs(request, env, parts) {
  const [id, act] = parts, m = request.method, db = env.DB;
  try {
    await ensureSub(db);
    await migrate(db);
    if (m === 'GET') return j((await db.prepare("SELECT id,type,title_ar,title_en,city,mode,delivery,start_date,end_date,deadline,org,link,contact,notes,created_at,tfrom,tto,org_link,status,decided_at FROM submissions ORDER BY id DESC LIMIT 600").all()).results);
    if (m === 'POST' && id && act === 'approve') {
      const s = await db.prepare("SELECT * FROM submissions WHERE id=? AND status IN ('pending','rejected')").bind(id).first();
      if (!s) return j({ error: 'not found' }, 404);
      await db.prepare('INSERT INTO events(type,title_ar,title_en,city,mode,delivery,start_date,end_date,deadline,org,link,closed,published,tfrom,tto,org_link) VALUES(?,?,?,?,?,?,?,?,?,?,?,0,1,?,?,?)')
        .bind(s.type, s.title_ar, s.title_en, s.city, s.mode, s.delivery || 'live', s.start_date, s.end_date, s.deadline, s.org || '', s.link, s.tfrom || '', s.tto || '', s.org_link || '').run();
      await db.prepare("UPDATE submissions SET status='approved',decided_at=datetime('now') WHERE id=?").bind(id).run();
      return j({ ok: 1 });
    }
    if (m === 'POST' && id && act === 'restore') { await db.prepare("UPDATE submissions SET status='pending',decided_at='' WHERE id=? AND status='rejected'").bind(id).run(); return j({ ok: 1 }); }
    if (m === 'DELETE' && id) { await db.prepare("UPDATE submissions SET status='rejected',decided_at=datetime('now') WHERE id=? AND status='pending'").bind(id).run(); return j({ ok: 1 }); }
  } catch { return j({ error: 'server' }, 500); }
  return j({ error: 'bad request' }, 400);
}

// صفحة رابط الفعالية /e/ID: نفس الموقع مع عنوان ومعاينة مشاركة خاصة بالفعالية
const attr = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
async function ogLogo(env, org, origin) {
  try {
    const n = String(org || '').split('|')[0].trim(); if (!n) return '';
    await ensureOrg(env.DB);
    const o = await env.DB.prepare("SELECT id,updated FROM organizers WHERE name=? AND logo IS NOT NULL AND logo!=''").bind(n).first();
    return o ? origin + '/api/logo/' + o.id + '?og=1&v=' + o.updated : '';
  } catch { return ''; }
}
const ogImg = (html, img) => img ? html.replace(/<meta property="og:image" content="[^"]*">/, () => `<meta property="og:image" content="${attr(img)}">`).replace(/<meta name="twitter:image" content="[^"]*">/, () => `<meta name="twitter:image" content="${attr(img)}">`) : html;
async function eventPage(request, env, id) {
  const url = new URL(request.url);
  let html = await (await env.ASSETS.fetch(new Request(url.origin + '/'))).text();
  try {
    await migrate(env.DB);
    const e = await env.DB.prepare('SELECT * FROM events WHERE id=? AND published=1').bind(id).first();
    if (e) {
      const title = attr(e.title_ar + (e.title_en ? ' | ' + e.title_en : '') + ' | سايبرز');
      const desc = attr((e.desc_ar || [e.org, e.start_date].filter(Boolean).join(' · ') || e.title_ar).slice(0, 160));
      const page = attr(url.origin + '/e/' + e.id);
      html = html.replace(/<title>.*?<\/title>/s, () => `<title>${title}</title>`)
        .replace(/<meta name="description" content="[^"]*">/, () => `<meta name="description" content="${desc}">`)
        .replace(/<meta property="og:title" content="[^"]*">/, () => `<meta property="og:title" content="${title}">`)
        .replace(/<meta property="og:description" content="[^"]*">/, () => `<meta property="og:description" content="${desc}">`)
        .replace(/<meta property="og:url" content="[^"]*">/, () => `<meta property="og:url" content="${page}">`)
        .replace(/<link rel="canonical" href="[^"]*">/, () => `<link rel="canonical" href="${page}">`);
      html = ogImg(html, await ogLogo(env, e.org, url.origin));
    }
  } catch {}
  return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=300', ...SEC } });
}

// صفحتا المسارات والشهادات: عنوان ووصف مستقلان للمعاينة
const VIEW_META = {
  '/certs': ['خريطة الشهادات المهنية | سايبرز', 'الشهادات المهنية في الأمن السيبراني مرتبة حسب المسار والمستوى'],
  '/paths': ['المسارات الوظيفية في الأمن السيبراني | سايبرز', 'المسارات الوظيفية والأدوار والمستويات وفق الإطار السعودي للقوى العاملة في الأمن السيبراني']
};
async function viewPage(request, env, p) {
  const url = new URL(request.url);
  let html = await (await env.ASSETS.fetch(new Request(url.origin + '/'))).text();
  const [title, desc] = VIEW_META[p].map(attr), page = attr(url.origin + p);
  html = html.replace(/<title>.*?<\/title>/s, () => `<title>${title}</title>`)
    .replace(/<meta name="description" content="[^"]*">/, () => `<meta name="description" content="${desc}">`)
    .replace(/<meta property="og:title" content="[^"]*">/, () => `<meta property="og:title" content="${title}">`)
    .replace(/<meta property="og:description" content="[^"]*">/, () => `<meta property="og:description" content="${desc}">`)
    .replace(/<meta property="og:url" content="[^"]*">/, () => `<meta property="og:url" content="${page}">`)
    .replace(/<link rel="canonical" href="[^"]*">/, () => `<link rel="canonical" href="${page}">`);
  return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=300', ...SEC } });
}

// ---------- الوظائف وطلبات التقديم ----------
const JOB_SQL = "CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, title_ar TEXT, title_en TEXT, org TEXT, city TEXT, mode TEXT, kind TEXT, desc_ar TEXT, desc_en TEXT, questions TEXT DEFAULT '[]', deadline TEXT DEFAULT '', closed INTEGER DEFAULT 0, published INTEGER DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP)";
const APP_SQL = "CREATE TABLE IF NOT EXISTS applications (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER, job_title TEXT, name TEXT, email TEXT, phone TEXT, linkedin TEXT, years REAL, answers TEXT DEFAULT '[]', cv_name TEXT, cv_type TEXT, cv_size INTEGER, status TEXT DEFAULT 'new', note TEXT DEFAULT '', ip_hash TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)";
const CV_SQL = "CREATE TABLE IF NOT EXISTS cv_chunks (app_id INTEGER, n INTEGER, data TEXT, PRIMARY KEY(app_id, n))";
const KINDS = ['full', 'part', 'intern', 'tte', 'contract'], JMODES = ['onsite', 'online'], ASTAT = ['new', 'good', 'maybe', 'no'];
const MAXCV = 4 * 1024 * 1024, CH = 450000;
let jobsReady = false;
async function ensureJobs(db) {
  if (jobsReady) return;
  for (const q of [JOB_SQL, APP_SQL, CV_SQL]) await db.prepare(q).run();
  for (const q of ['CREATE INDEX IF NOT EXISTS ix_app_job ON applications(job_id)', 'CREATE INDEX IF NOT EXISTS ix_app_created ON applications(created_at)', 'CREATE INDEX IF NOT EXISTS ix_app_status ON applications(status)']) { try { await db.prepare(q).run(); } catch {} }
  await ensureOrg(db);
  await addCols(db, 'jobs', { oby: '', exp: '', place: '', link: '', max_apps: ['INTEGER', 0], pinned: ['INTEGER', 0], rspec: '', ryears: ['REAL', 0], afcfg: '{}', rkw: '' });
  await addCols(db, 'applications', { extra: '{}', noms: '[]', cvpc: ['INTEGER', -1], cvm: '', cvloc: '' });
  jobsReady = true;
}

// ---------- خانات نموذج التقديم (تُدار من الأدمن: إضافة / إخفاء / إلزام) ----------
const SPEC_OPTS = [['grc', 'الحوكمة والمخاطر والالتزام (GRC)', 'Governance, Risk & Compliance (GRC)'], ['soc', 'مركز العمليات / الفريق الأزرق', 'SOC / Blue Team'], ['red', 'الفريق الأحمر واختبار الاختراق', 'Red Team / Pentesting'], ['cloud', 'أمن السحابة', 'Cloud Security'], ['ot', 'أمن أنظمة التحكم الصناعي (OT/ICS)', 'OT/ICS Security'], ['app', 'أمن التطبيقات', 'Application Security'], ['dfir', 'التحقيق الرقمي والاستجابة للحوادث', 'DFIR'], ['net', 'أمن الشبكات والبنية التحتية', 'Network & Infrastructure Security'], ['arch', 'هندسة واستشارات الأمن', 'Security Architecture & Consulting'], ['new', 'مبتدئ / طالب', 'Beginner / Student']].map(([id, ar, en]) => ({ id, ar, en, on: 1 }));
const AF_DEF = [
  { id: 'spec', ar: 'التخصص / المسار', en: 'Specialty / track', type: 'select', req: 1, on: 1, opts: SPEC_OPTS },
  { id: 'city', ar: 'المدينة', en: 'City', type: 'text', req: 0, on: 0, opts: [] },
  { id: 'avail', ar: 'الجاهزية للانضمام', en: 'Availability', type: 'select', req: 0, on: 0, opts: [{ id: 'now', ar: 'فورًا', en: 'Immediately', on: 1 }, { id: 'm1', ar: 'خلال شهر', en: 'Within a month', on: 1 }, { id: 'm3', ar: 'خلال 3 أشهر', en: 'Within 3 months', on: 1 }] },
];
const afClean = a => {
  const seen = new Set(), out = [];
  for (const f of (Array.isArray(a) ? a : []).slice(0, 12)) {
    const id = String(f.id || ''), ar = String(f.ar || '').trim().slice(0, 60), type = ['select', 'text', 'number'].includes(f.type) ? f.type : 'text';
    if (!/^[a-z0-9]{2,12}$/.test(id) || seen.has(id) || !ar) return null;
    seen.add(id);
    const os = new Set(), opts = [];
    if (type === 'select') for (const o of (Array.isArray(f.opts) ? f.opts : []).slice(0, 30)) {
      const oid = String(o.id || ''), oar = String(o.ar || '').trim().slice(0, 60);
      if (!/^[a-z0-9]{1,12}$/.test(oid) || os.has(oid) || !oar) return null;
      os.add(oid); opts.push({ id: oid, ar: oar, en: String(o.en || '').trim().slice(0, 60), on: o.on ? 1 : 0 });
    }
    out.push({ id, ar, en: String(f.en || '').trim().slice(0, 60), type, req: f.req ? 1 : 0, on: f.on ? 1 : 0, opts });
  }
  return out;
};
async function afList(db) {
  try {
    await db.prepare('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)').run();
    const r = await db.prepare("SELECT v FROM settings WHERE k='afields'").first();
    const c = r ? afClean(JSON.parse(r.v)) : null;
    return c && c.length ? c : AF_DEF.map(f => ({ ...f, opts: f.opts.map(o => ({ ...o })) }));
  } catch { return AF_DEF.map(f => ({ ...f, opts: f.opts.map(o => ({ ...o })) })); }
}
async function publicAf(env, jobId) {
  let cfg = '{}'; if (/^\d{1,10}$/.test(jobId || '')) { const r = await env.DB.prepare('SELECT afcfg FROM jobs WHERE id=?').bind(jobId).first(); if (r) cfg = r.afcfg; }
  const l = afEff(await afList(env.DB), cfg).filter(f => f.on).map(f => ({ id: f.id, ar: f.ar, en: f.en || f.ar, type: f.type, req: f.req, opts: f.opts.filter(o => o.on).map(o => ({ id: o.id, ar: o.ar, en: o.en || o.ar })) }));
  return new Response(JSON.stringify(l), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
}
async function adminAf(request, env) {
  try {
    if (request.method === 'PUT') {
      const c = afClean((await request.json()).fields);
      if (!c) return j({ error: 'invalid' }, 400);
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)').run();
      await env.DB.prepare("INSERT INTO settings(k,v) VALUES('afields',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify(c)).run();
      return j({ ok: 1 });
    }
    return j(await afList(env.DB));
  } catch { return j({ error: 'server' }, 500); }
}
const afcfgClean = c => {
  if (typeof c === 'string') { try { c = JSON.parse(c); } catch { c = {}; } }
  const out = {};
  if (c && typeof c === 'object') for (const [fid, v] of Object.entries(c).slice(0, 12)) {
    if (!/^[a-z0-9]{2,12}$/.test(fid) || !v || typeof v !== 'object') continue;
    const e = {};
    if (v.on === 0 || v.on === 1) e.on = v.on;
    if (v.opts && typeof v.opts === 'object') { const o = {}; for (const [k, x] of Object.entries(v.opts).slice(0, 30)) if (/^[a-z0-9]{1,12}$/.test(k) && (x === 0 || x === 1)) o[k] = x; if (Object.keys(o).length) e.opts = o; }
    if (Array.isArray(v.add)) { const sd = new Set(), ad = []; for (const x of v.add.slice(0, 20)) { const id = String(x.id || ''), ar = String(x.ar || '').trim().slice(0, 60); if (/^[a-z0-9]{1,12}$/.test(id) && !sd.has(id) && ar) { sd.add(id); ad.push({ id, ar, en: String(x.en || '').trim().slice(0, 60) }); } } if (ad.length) e.add = ad; }
    if (Object.keys(e).length) out[fid] = e;
  }
  return JSON.stringify(out);
};
const afEff = (fields, cfgStr) => {
  let c = {}; try { c = JSON.parse(cfgStr || '{}') || {}; } catch {}
  return fields.map(f => { const k = c[f.id] || {}; return { ...f, on: k.on === 0 || k.on === 1 ? k.on : f.on, opts: f.opts.map(o => ({ ...o, on: k.opts && (k.opts[o.id] === 0 || k.opts[o.id] === 1) ? k.opts[o.id] : o.on })).concat(f.type === 'select' ? (k.add || []).filter(a => !f.opts.some(o => o.id === a.id)).map(a => ({ id: a.id, ar: a.ar, en: a.en, on: k.opts && k.opts[a.id] === 0 ? 0 : 1 })) : []) }; });
};
const nomsClean = a => (Array.isArray(a) ? a : []).slice(0, 12).map(n => ({ org: String(n.org || '').trim().slice(0, 60), date: DATE.test(String(n.date || '')) ? String(n.date) : todayRiyadh(), note: String(n.note || '').trim().slice(0, 200), sid: Number(n.sid) > 0 ? Number(n.sid) : 0 })).filter(n => n.org);
const jq = s => { try { const a = JSON.parse(s || '[]'); return Array.isArray(a) ? a.map(String) : []; } catch { return []; } };
const b64 = u => { let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
const todayRiyadh = () => new Date(Date.now() + 3 * 3600e3).toISOString().slice(0, 10);

async function publicJobs(env) {
  await ensureJobs(env.DB);
  const r = await env.DB.prepare("SELECT j.*, (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) n, o.id oid, o.updated ou, (o.logo IS NOT NULL AND o.logo!='') hl FROM jobs j LEFT JOIN organizers o ON o.name=trim(CASE WHEN instr(j.org,'|')>0 THEN substr(j.org,1,instr(j.org,'|')-1) ELSE j.org END) WHERE j.published=1 AND (j.deadline IS NULL OR j.deadline='' OR j.deadline>=?) ORDER BY j.id DESC").bind(todayRiyadh()).all();
  return Response.json(r.results.map(e => ({
    id: e.id, title: { ar: e.title_ar, en: e.title_en || e.title_ar }, org: e.org, city: e.city, place: e.place || '', mode: e.mode === 'online' ? 'online' : e.mode === '' ? '' : 'onsite', kind: e.kind,
    deadline: e.deadline || '', closed: !!e.closed || (Number(e.max_apps) > 0 && e.n >= Number(e.max_apps)), exp: e.exp || '', created: e.created_at || '', ref: 'CYB-' + String(e.created_at || '').slice(0, 4) + '-' + String(e.id).padStart(3, '0'), desc: { ar: e.desc_ar || '', en: e.desc_en || e.desc_ar || '' }, q: jq(e.questions),
    logo: e.hl ? '/api/logo/' + e.oid + '?v=' + e.ou : '', link: /^https?:\/\//i.test(e.link || '') ? e.link : '', pin: Number(e.pinned) === 1
  })), { headers: { 'Cache-Control': 'no-store' } });
}

const normPhone = x => {
  let t = String(x || '').replace(/[\s\-().\u200e\u200f]/g, '').replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d));
  if (/^00\d/.test(t)) t = '+' + t.slice(2);
  if (/^05\d{8}$/.test(t)) return '+966' + t.slice(1);
  if (/^5\d{8}$/.test(t)) return '+966' + t;
  if (/^9665\d{8}$/.test(t)) return '+' + t;
  if (/^\+9665\d{8}$/.test(t)) return t;
  if (/^\+\d{8,15}$/.test(t) && !t.startsWith('+966')) return t;
  return '';
};
const normLi = x => {
  let t = String(x || '').trim();
  if (!t) return '';
  if (!/^https?:\/\//i.test(t)) { if (/^(www\.|[a-z]{2,3}\.)?linkedin\.com\//i.test(t)) t = 'https://' + t; else return null; }
  return /^https?:\/\/[^\s]{4,200}$/i.test(t) ? t : null;
};
async function apply(request, env) {
  if (Number(request.headers.get('content-length') || 0) > MAXCV + 200000) return j({ error: 'size' }, 413);
  let f; try { f = await request.formData(); } catch { return j({ error: 'bad' }, 400); }
  if (f.get('website')) return j({ ok: 1 });                       // فخ للروبوتات
  if (f.get('consent') !== '1') return j({ error: 'consent' }, 400);
  if (Date.now() - Number(f.get('t') || 0) < 4000) return j({ error: 'fast' }, 429);
  const v = (k, n = 200) => String(f.get(k) ?? '').trim().slice(0, n);
  const years = Number(v('years')), cv = f.get('cv');
  const extra = {};
  const jr = await env.DB.prepare('SELECT afcfg FROM jobs WHERE id=?').bind(v('job_id', 20)).first();
  for (const fl of afEff(await afList(env.DB), jr && jr.afcfg).filter(x => x.on)) {
    const val = v('x_' + fl.id, 100);
    if (!val) { if (fl.req) return j({ error: 'invalid' }, 400); continue; }
    if (fl.type === 'select' && !fl.opts.some(o => o.on && o.id === val)) return j({ error: 'invalid' }, 400);
    if (fl.type === 'number' && !(Number(val) >= 0 && Number(val) <= 100000)) return j({ error: 'invalid' }, 400);
    extra[fl.id] = val;
  }
  const nameN = v('name').replace(/[’ʼ`]/g, "'").replace(/\s+/g, ' '), phoneN = normPhone(v('phone')), liN = normLi(v('linkedin'));
  if (!/^[A-Za-z][A-Za-z\s.'-]{1,99}$/.test(nameN) || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v('email')) || !(years >= 0 && years <= 60) || v('years') === ''
    || !phoneN || liN === null
    || !cv || typeof cv === 'string') return j({ error: 'invalid' }, 400);
  if (!cv.size || cv.size > MAXCV) return j({ error: 'file' }, 400);
  const buf = new Uint8Array(await cv.arrayBuffer());
  const sig = a => a.every((x, i) => buf[i] === x);
  const ext = (String(cv.name).split('.').pop() || '').toLowerCase();
  const ct = ext === 'pdf' && sig([0x25, 0x50, 0x44, 0x46]) ? 'application/pdf'
    : ext === 'docx' && sig([0x50, 0x4b, 3, 4]) ? 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    : ext === 'doc' && sig([0xd0, 0xcf, 0x11, 0xe0]) ? 'application/msword' : '';
  if (!ct) return j({ error: 'file' }, 400);
  const db = env.DB;
  try {
    await ensureJobs(db);
    const job = await db.prepare('SELECT * FROM jobs WHERE id=? AND published=1').bind(v('job_id', 20)).first();
    if (!job) return j({ error: 'nojob' }, 404);
    if (job.link) return j({ error: 'external' }, 409);
    if (job.closed || (job.deadline && job.deadline < todayRiyadh())) return j({ error: 'closed' }, 409);
    if (Number(job.max_apps) > 0 && (await db.prepare('SELECT COUNT(*) c FROM applications WHERE job_id=?').bind(job.id).first()).c >= Number(job.max_apps)) return j({ error: 'closed' }, 409);
    const qs = jq(job.questions);
    let ans; try { ans = JSON.parse(v('answers', 500) || '[]'); } catch { ans = null; }
    if (!Array.isArray(ans) || ans.length !== qs.length || ans.some(a => a !== 'y' && a !== 'n')) return j({ error: 'invalid' }, 400);
    if (await db.prepare('SELECT id FROM applications WHERE job_id=? AND lower(email)=lower(?)').bind(job.id, v('email')).first()) return j({ error: 'dup' }, 409);
    const ip = request.headers.get('CF-Connecting-IP') || '';
    const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ip + (env.POLICY_AUD || ''))))].map(x => x.toString(16).padStart(2, '0')).join('').slice(0, 32);
    const recent = await db.prepare("SELECT COUNT(*) c FROM applications WHERE ip_hash=? AND created_at>datetime('now','-1 hour')").bind(h).first();
    if (recent.c >= 5) return j({ error: 'limit' }, 429);
    const cvName = String(cv.name).replace(/[\r\n]/g, ' ').slice(0, 120);
    const r = await db.prepare('INSERT INTO applications(job_id,job_title,name,email,phone,linkedin,years,answers,cv_name,cv_type,cv_size,ip_hash,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .bind(job.id, job.title_ar, nameN, v('email'), phoneN, liN, years, JSON.stringify(qs.map((q, i) => ({ q, a: ans[i] }))), cvName, ct, buf.length, h, JSON.stringify(extra)).run();
    const id = r.meta.last_row_id;
    try {
      for (let i = 0, n = 0; i < buf.length; i += CH, n++)
        await db.prepare('INSERT INTO cv_chunks(app_id,n,data) VALUES(?,?,?)').bind(id, n, b64(buf.subarray(i, i + CH))).run();
    } catch {
      await db.prepare('DELETE FROM cv_chunks WHERE app_id=?').bind(id).run();
      await db.prepare('DELETE FROM applications WHERE id=?').bind(id).run();
      return j({ error: 'server' }, 500);
    }
    return j({ ok: 1 }, 201);
  } catch { return j({ error: 'server' }, 500); }
}

// ---------- الوظائف (للأدمن) ----------
function jclean(b) {
  const s = (k, n = 300) => String(b[k] ?? '').trim().slice(0, n);
  const qs = (Array.isArray(b.questions) ? b.questions : []).map(x => String(x).trim().slice(0, 250)).filter(Boolean).slice(0, 10);
  return [s('title_ar'), s('title_en'), s('org'), b.city === '' ? '' : CITIES.concat('x').includes(b.city) ? b.city : 'r', b.mode === '' ? '' : JMODES.includes(b.mode) ? b.mode : 'onsite',
    b.kind === '' ? '' : KINDS.includes(b.kind) ? b.kind : 'full', s('desc_ar', 3000), s('desc_en', 3000), JSON.stringify(qs), DATE.test(s('deadline')) ? s('deadline') : '', b.closed ? 1 : 0, b.published ? 1 : 0, s('exp', 20), s('place', 150), /^https?:\/\//i.test(s('link')) ? s('link') : '', Math.min(100000, Math.max(0, parseInt(b.max_apps) || 0)), b.pinned ? 1 : 0, /^[a-z0-9]{2,12}$/.test(s('rspec')) ? s('rspec') : '', Math.min(60, Math.max(0, Number(b.ryears) || 0)), afcfgClean(b.afcfg), s('rkw', 500)];
}
const JC = 'title_ar,title_en,org,city,mode,kind,desc_ar,desc_en,questions,deadline,closed,published,exp,place,link,max_apps,pinned,rspec,ryears,afcfg,rkw'.split(',');
async function adminJobs(request, env, id) {
  const m = request.method, db = env.DB;
  try {
    await ensureJobs(db);
    const w = WHO.get(request) || {}, scoped = !w.owner && !(w.perms && w.perms.jball);
    if (scoped && id && (m === 'PUT' || m === 'DELETE')) { const o = await db.prepare('SELECT oby FROM jobs WHERE id=?').bind(id).first(); if (!o || o.oby !== w.email) return j({ error: 'forbidden' }, 403); }
    if (m === 'GET') return j((await (scoped ? db.prepare('SELECT j.*, (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) n FROM jobs j WHERE j.oby=? ORDER BY j.id DESC').bind(w.email) : db.prepare('SELECT j.*, (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) n FROM jobs j ORDER BY j.id DESC')).all()).results.map(r => ({ ...r, max_apps: Number(r.max_apps) || 0, questions: jq(r.questions) })));
    if (m === 'POST' || (m === 'PUT' && id)) {
      const b = await request.json();
      if (!String(b.title_ar || '').trim()) return j({ error: 'title' }, 400);
      if (!dOk(String(b.deadline || '').trim())) return j({ error: 'dates' }, 400);
      if (b.org_logo && !logoOk(b.org_logo)) return j({ error: 'logo' }, 400);
      const v = jclean(b);
      if (m === 'POST') { const r = await db.prepare(`INSERT INTO jobs(${JC}) VALUES(${JC.map(() => '?')})`).bind(...v).run(); const nid = r && r.meta && r.meta.last_row_id; if (nid) await db.prepare('UPDATE jobs SET oby=? WHERE id=?').bind(w.email || '', nid).run(); }
      else await db.prepare(`UPDATE jobs SET ${JC.map(c => c + '=?')} WHERE id=?`).bind(...v, id).run();
      if (b.org_logo) await saveLogo(db, b.org, b.org_logo, b.org_og);
      return j({ ok: 1 }, m === 'POST' ? 201 : 200);
    }
    if (m === 'DELETE' && id) { await db.prepare('DELETE FROM jobs WHERE id=?').bind(id).run(); return j({ ok: 1 }); }   // الطلبات والسير تبقى في البنك
  } catch { return j({ error: 'server' }, 500); }
  return j({ error: 'bad request' }, 400);
}

async function adminApps(request, env, id) {
  const m = request.method, db = env.DB;
  try {
    await ensureJobs(db);
    const w = WHO.get(request) || {}, pm = w.perms || {}, bk = lvl(pm, 'bk'), ap = lvl(pm, 'ap'), scoped = !w.owner && !pm.jball && bk < 1;
    if (!w.owner && m === 'POST' && id === 'bulk') return j({ error: 'forbidden' }, 403);
    if (!w.owner && m === 'PUT' && id && bk < 2 && ap < 2) return j({ error: 'forbidden' }, 403);
    if (!w.owner && m === 'PUT' && id && !pm.jball && bk < 2) { const o = await db.prepare('SELECT j.oby FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.id=?').bind(id).first(); if (!o || o.oby !== w.email) return j({ error: 'forbidden' }, 403); }
    if (m === 'GET') return j((await db.prepare('SELECT id,job_id,job_title,name,email,phone,linkedin,years,answers,cv_name,cv_size,status,note,created_at,extra,noms,cvpc,cvm,cvloc FROM applications' + (scoped ? ' WHERE job_id IN (SELECT id FROM jobs WHERE oby=?)' : '') + ' ORDER BY id DESC').bind(...(scoped ? [w.email] : [])).all()).results.map(r => ({ ...r, extra: (() => { try { return JSON.parse(r.extra || '{}'); } catch { return {}; } })(), noms: (() => { try { return JSON.parse(r.noms || '[]'); } catch { return []; } })(), answers: (() => { try { return JSON.parse(r.answers || '[]'); } catch { return []; } })() })));
    if (m === 'PUT' && id) {
      const b = await request.json();
      if (b.cvloc !== undefined && b.status === undefined && b.cvpc === undefined) {
        await db.prepare('UPDATE applications SET cvloc=? WHERE id=?').bind(String(b.cvloc || '').slice(0, 60), id).run();
        return j({ ok: 1 });
      }
      if (b.cvpc !== undefined && b.status === undefined) {
        const pc = Math.max(-2, Math.min(100, parseInt(b.cvpc) || 0));
        await db.prepare('UPDATE applications SET cvpc=?, cvm=? WHERE id=?').bind(pc, String(b.cvm || '').slice(0, 300), id).run();
        return j({ ok: 1 });
      }
      if (!ASTAT.includes(b.status)) return j({ error: 'bad' }, 400);
      await db.prepare('UPDATE applications SET status=?, note=? WHERE id=?').bind(b.status, String(b.note ?? '').slice(0, 500), id).run();
      if (Array.isArray(b.noms)) await db.prepare('UPDATE applications SET noms=? WHERE id=?').bind(JSON.stringify(nomsClean(b.noms)), id).run();
      return j({ ok: 1 });
    }
    if (m === 'POST' && id === 'bulk') {       // حذف مجموعة طلبات وسيرها
      const ids = ((await request.json()).ids || []).map(Number).filter(Number.isInteger).slice(0, 1000);
      for (let i = 0; i < ids.length; i += 50) {
        const part = ids.slice(i, i + 50), q = part.map(() => '?').join(',');
        await db.prepare(`DELETE FROM cv_chunks WHERE app_id IN (${q})`).bind(...part).run();
        await db.prepare(`DELETE FROM applications WHERE id IN (${q})`).bind(...part).run();
      }
      return j({ ok: 1, n: ids.length });
    }
    if (m === 'DELETE' && id) {
      await db.prepare('DELETE FROM cv_chunks WHERE app_id=?').bind(id).run();
      await db.prepare('DELETE FROM applications WHERE id=?').bind(id).run();
      return j({ ok: 1 });
    }
  } catch { return j({ error: 'server' }, 500); }
  return j({ error: 'bad request' }, 400);
}

let SHARES_OK = false;
async function ensureShares(db) {
  if (SHARES_OK) return;
  await db.prepare("CREATE TABLE IF NOT EXISTS shares (id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT, entity TEXT, notes TEXT DEFAULT '', show_contact INTEGER DEFAULT 0, status TEXT DEFAULT 'active', created_by TEXT, created_at TEXT, views INTEGER DEFAULT 0, last_view TEXT, dls INTEGER DEFAULT 0)").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS share_items (share_id INTEGER, app_id INTEGER, note TEXT DEFAULT '', pos INTEGER DEFAULT 0, PRIMARY KEY(share_id, app_id))").run();
  try { await db.prepare("ALTER TABLE shares ADD COLUMN assignee TEXT DEFAULT ''").run(); } catch {}
  try { await db.prepare("ALTER TABLE shares ADD COLUMN req TEXT DEFAULT ''").run(); } catch {}
  try { await db.prepare('ALTER TABLE shares ADD COLUMN ryears REAL DEFAULT 0').run(); } catch {}
  try { await db.prepare('ALTER TABLE shares ADD COLUMN seen_n INTEGER DEFAULT -1').run(); } catch {}
  try { await db.prepare('ALTER TABLE shares ADD COLUMN job_id INTEGER DEFAULT 0').run(); } catch {}
  try { await db.prepare('ALTER TABLE shares ADD COLUMN all_v2 INTEGER DEFAULT 1').run(); await db.prepare("UPDATE shares SET assignee='*'").run(); } catch {}
  SHARES_OK = true;
}
// الترشيحات: ينشئها المالك ويُسندها لعضو فريق؛ العضو يرى المسندة له فقط (إن كانت لديه صلاحية الترشيحات)
async function adminNoms(request, env, id, sub, sub2, who) {
  const db = env.DB, m = request.method;
  const D = (s, c) => new Response(JSON.stringify(c), { status: s, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  try {
    await ensureShares(db); await ensureJobs(db);
    const own = !!who.owner;
    const sv = async (sid, b) => {
      const items = Array.isArray(b.items) ? b.items.slice(0, 200) : [];
      await db.prepare('DELETE FROM share_items WHERE share_id=?').bind(sid).run();
      let i = 0;
      for (const it of items) {
        const aid = Number(it.app_id); if (!aid) continue;
        if (!(await db.prepare('SELECT id FROM applications WHERE id=?').bind(aid).first())) continue;
        await db.prepare('INSERT OR REPLACE INTO share_items(share_id,app_id,note,pos) VALUES(?,?,?,?)').bind(sid, aid, String(it.note || '').slice(0, 300), i++).run();
      }
    };
    const asg = v => { const L = (Array.isArray(v) ? v : String(v || '').split(',')).map(x => String(x).trim().toLowerCase()).filter(x => x === '*' || (/^[^\s@,]+@[^\s@,]+\.[^\s@,]+$/.test(x) && x.length <= 120)); return [...new Set(L)].slice(0, 20).join(','); };
    const mineQ = "(instr(','||s.assignee||',', ?)>0 OR instr(','||s.assignee||',', ',*,')>0)", mineB = e => ',' + e + ',', isMine = (sh, e) => { const a = ',' + (sh.assignee || '') + ','; return a.includes(',' + e + ',') || a.includes(',*,'); };
    const SEL = "s.id,s.entity,s.notes,s.req,s.ryears,s.show_contact,s.status,s.assignee,s.created_by,s.created_at,s.views,s.last_view,s.dls,(SELECT COUNT(*) FROM share_items i WHERE i.share_id=s.id) AS n";
    if (!id && m === 'GET') {
      try {
        await ensureJobs(db);
        const nj = (await db.prepare("SELECT id,title_ar,title_en FROM jobs WHERE published=1 AND (link IS NULL OR link='') AND id NOT IN (SELECT job_id FROM shares WHERE job_id>0)").all()).results;
        for (const jb of nj) { const t = String(jb.title_ar || jb.title_en || '').trim().slice(0, 120); if (t) await db.prepare("INSERT INTO shares(token,entity,notes,req,ryears,show_contact,status,created_by,created_at,assignee,job_id) VALUES('',?,'','',0,0,'active','auto',?,'*',?)").bind(t, new Date().toISOString(), jb.id).run(); }
      } catch {}
      const rows = own ? (await db.prepare(`SELECT ${SEL} FROM shares s ORDER BY s.id DESC`).all()).results
        : (await db.prepare(`SELECT ${SEL} FROM shares s WHERE ${mineQ} AND s.status='active' ORDER BY s.id DESC`).bind(mineB(who.email)).all()).results.map(r => { delete r.notes; delete r.created_by; return r; });
      return D(200, rows);
    }
    if (!id && m === 'POST') {
      if (!own) return D(403, { error: 'forbidden' });
      const b = await request.json().catch(() => ({}));
      const entity = String(b.entity || '').trim().slice(0, 120);
      if (!entity) return D(400, { error: 'invalid' });
      const r = await db.prepare('INSERT INTO shares(token,entity,notes,req,ryears,show_contact,status,created_by,created_at,assignee) VALUES(?,?,?,?,?,?,?,?,?,?)').bind('', entity, String(b.notes || '').slice(0, 2000), String(b.req || '').slice(0, 2000), Math.max(0, Math.min(60, Number(b.ryears) || 0)), b.show_contact ? 1 : 0, 'active', who.email, new Date().toISOString(), asg(b.assignee)).run();
      const sid = r.meta.last_row_id; await sv(sid, b);
      return D(200, { ok: 1, id: sid });
    }
    const sh = await db.prepare('SELECT * FROM shares WHERE id=?').bind(id).first();
    if (!sh || (!own && (!isMine(sh, who.email) || sh.status !== 'active'))) return D(404, { error: 'not_found' });
    if (m === 'GET' && sub === 'cv' && sub2) {
      if (!(await db.prepare('SELECT 1 AS x FROM share_items WHERE share_id=? AND app_id=?').bind(id, sub2).first())) return D(404, { error: 'not_found' });
      const r = await adminCv(env, sub2, new URL(request.url).searchParams.get('view'), null);
      if (r.status === 200 && !own) await db.prepare('UPDATE shares SET dls=dls+1 WHERE id=?').bind(id).run();
      return r;
    }
    if (m === 'GET') {
      const items = (await db.prepare('SELECT i.app_id,i.note,a.name,a.years,a.job_title,a.phone,a.email,a.linkedin FROM share_items i JOIN applications a ON a.id=i.app_id WHERE i.share_id=? ORDER BY i.pos').bind(id).all()).results;
      if (!own) {
        await db.prepare('UPDATE shares SET views=views+1, last_view=? WHERE id=?').bind(new Date().toISOString(), id).run();
        if (!SEEN_OK) { await db.prepare('CREATE TABLE IF NOT EXISTS seen_marks (email TEXT, kind TEXT, mid INTEGER DEFAULT 0, PRIMARY KEY(email,kind))').run(); SEEN_OK = true; }
        await db.prepare('INSERT INTO seen_marks(email,kind,mid) VALUES(?,?,?) ON CONFLICT(email,kind) DO UPDATE SET mid=excluded.mid').bind(who.email, 'nm' + id, items.length).run();
        const o = { id: sh.id, entity: sh.entity, req: sh.req, ryears: sh.ryears, show_contact: sh.show_contact, status: sh.status, created_at: sh.created_at };
        o.items = items.map(r => ({ app_id: r.app_id, name: r.name, years: r.years, note: r.note, job_title: r.job_title, ...(sh.show_contact ? { phone: r.phone, email: r.email, linkedin: r.linkedin } : {}) }));
        return D(200, o);
      }
      return D(200, { ...sh, items });
    }
    if (!own) return D(403, { error: 'forbidden' });
    if (m === 'POST' && (sub === 'add' || sub === 'remove')) {
      const b = await request.json().catch(() => ({})), aid = Number(b.app_id);
      if (!aid || !(await db.prepare('SELECT id FROM applications WHERE id=?').bind(aid).first())) return D(400, { error: 'invalid' });
      if (sub === 'remove') await db.prepare('DELETE FROM share_items WHERE share_id=? AND app_id=?').bind(id, aid).run();
      else {
        const mx = ((await db.prepare('SELECT COALESCE(MAX(pos),-1) m FROM share_items WHERE share_id=?').bind(id).first()) || {}).m;
        await db.prepare('INSERT OR REPLACE INTO share_items(share_id,app_id,note,pos) VALUES(?,?,?,?)').bind(id, aid, String(b.note || '').slice(0, 300), Number(mx) + 1).run();
      }
      return D(200, { ok: 1 });
    }
    if (m === 'PUT') {
      const b = await request.json().catch(() => ({}));
      const entity = String(b.entity ?? sh.entity).trim().slice(0, 120);
      if (!entity) return D(400, { error: 'invalid' });
      const st = b.status === 'archived' ? 'archived' : 'active';
      await db.prepare('UPDATE shares SET entity=?, notes=?, req=?, ryears=?, show_contact=?, status=?, assignee=? WHERE id=?').bind(entity, String(b.notes ?? sh.notes).slice(0, 2000), String(b.req ?? sh.req).slice(0, 2000), b.ryears === undefined ? sh.ryears : Math.max(0, Math.min(60, Number(b.ryears) || 0)), (b.show_contact ?? sh.show_contact) ? 1 : 0, st, b.assignee === undefined ? sh.assignee : asg(b.assignee), id).run();
      if (Array.isArray(b.items)) await sv(id, b);
      return D(200, { ok: 1 });
    }
    return D(405, { error: 'method' });
  } catch { return D(500, { error: 'server' }); }
}
// شارات الإشعارات (دائرة حمراء): عدّ ما يحتاج انتباه ولم يُفتح قسمه
let SEEN_OK = false;
async function adminBadges(request, env, who) {
  const db = env.DB, own = !!who.owner, pm = who.perms || {}, L = k => own ? 3 : lvl(pm, k), out = {};
  const D = c => new Response(JSON.stringify(c), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  try {
    if (!SEEN_OK) { await db.prepare('CREATE TABLE IF NOT EXISTS seen_marks (email TEXT, kind TEXT, mid INTEGER DEFAULT 0, PRIMARY KEY(email,kind))').run(); SEEN_OK = true; }
    await ensureJobs(db); await ensureShares(db); await ensureMsgs(db); await ensureSub(db);
    const mk = async k => ((await db.prepare('SELECT mid FROM seen_marks WHERE email=? AND kind=?').bind(who.email, k).first()) || {}).mid || 0;
    const jall = own || pm.jball || lvl(pm, 'bk') >= 1;
    const src = { ap: ['applications', "status='new'", jall ? '' : ' AND job_id IN (SELECT id FROM jobs WHERE oby=?)', L('ap') >= 1 || lvl(pm, 'bk') >= 1], ms: ['msgs', "status='new'", '', L('ms') >= 1], sb: ['submissions', "status='pending'", '', L('sb') >= 1] };
    if (request.method === 'POST') {
      const b = await request.json().catch(() => ({})), k = String(b.k || '');
      if (!src[k] || !src[k][3]) return D({ ok: 0 });
      const mx = ((await db.prepare('SELECT COALESCE(MAX(id),0) m FROM ' + src[k][0]).first()) || {}).m || 0;
      await db.prepare('INSERT INTO seen_marks(email,kind,mid) VALUES(?,?,?) ON CONFLICT(email,kind) DO UPDATE SET mid=excluded.mid').bind(who.email, k, mx).run();
      return D({ ok: 1 });
    }
    for (const k of Object.keys(src)) {
      const [t, w, ex, ok] = src[k]; if (!ok) continue;
      const bind = [await mk(k)]; if (ex) bind.push(who.email);
      out[k] = ((await db.prepare(`SELECT COUNT(*) c FROM ${t} WHERE id>? AND ${w}${ex}`).bind(...bind).first()) || {}).c || 0;
    }
    if (own) out.nm = 0; else if (L('nm') >= 1) out.nm = ((await db.prepare("SELECT COUNT(*) c FROM shares s WHERE (instr(','||s.assignee||',', ?)>0 OR instr(','||s.assignee||',', ',*,')>0) AND s.status='active' AND (SELECT COUNT(*) FROM share_items i WHERE i.share_id=s.id)>0 AND COALESCE((SELECT mid FROM seen_marks WHERE email=? AND kind='nm'||s.id),-1)<>(SELECT COUNT(*) FROM share_items i WHERE i.share_id=s.id)").bind(',' + who.email + ',', who.email).first()) || {}).c || 0;
  } catch {}
  return D(out);
}
// لوحة الرئيسية: كل قسم يُحسب فقط إن كانت للشخص صلاحيته
async function adminDash(env, who) {
  const db = env.DB, own = !!who.owner, pm = who.perms || {}, out = { sec: {} };
  const L = k => own ? 3 : lvl(pm, k), S = out.sec;
  const day = n => new Date(Date.now() + 3 * 3600e3 - n * 864e5).toISOString().slice(0, 10);
  const q = async (sql, ...b) => (await db.prepare(sql).bind(...b).all()).results;
  const one = async (sql, ...b) => (await db.prepare(sql).bind(...b).first()) || {};
  try { await ensureJobs(db); await ensureShares(db); await ensureMsgs(db); await ensureSub(db); await ensureStats(db); } catch {}
  const jall = own || (pm.jball) || lvl(pm, 'bk') >= 1;
  const jw = jall ? '' : ' AND oby=?', jb = jall ? [] : [who.email];
  try {
    if (L('jb') >= 1 || L('ap') >= 1) {
      const t = day(0);
      const js = await q(`SELECT id,title_ar,published,closed,deadline FROM jobs WHERE 1=1${jw}`, ...jb);
      const open = js.filter(x => x.published && !x.closed && !(x.deadline && x.deadline < t)).length;
      S.jobs = { total: js.length, open, hidden: js.filter(x => !x.published).length, list: (await q(`SELECT j.id,j.title_ar,j.title_en,j.published,j.closed,j.deadline,(SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) n FROM jobs j WHERE 1=1${jw.replace('oby', 'j.oby')} ORDER BY j.id DESC LIMIT 8`, ...jb)) };
      if (L('ap') >= 1 || lvl(pm, 'bk') >= 1 || own) {
        const aw = jall ? '' : ' WHERE job_id IN (SELECT id FROM jobs WHERE oby=?)';
        const st = await q(`SELECT status,COUNT(*) c FROM applications${aw} GROUP BY status`, ...jb);
        const by = {}; for (const r of st) by[r.status] = r.c;
        const aw2 = aw ? aw + ' AND' : ' WHERE';
        const tr = await q(`SELECT substr(created_at,1,10) d,COUNT(*) c FROM applications${aw2} substr(created_at,1,10)>=? GROUP BY d`, ...jb, day(13));
        const tm = Object.fromEntries(tr.map(r => [r.d, r.c]));
        const trend = []; for (let i = 13; i >= 0; i--) { const d = day(i); trend.push({ d, c: tm[d] || 0 }); }
        const pj = await q(`SELECT job_title t,COUNT(*) c,SUM(status='new') n FROM applications${aw} GROUP BY job_id ORDER BY c DESC LIMIT 6`, ...jb);
        const rec = await q(`SELECT id,name,job_title,years,status,created_at FROM applications${aw} ORDER BY id DESC LIMIT 6`, ...jb);
        S.apps = { total: Object.values(by).reduce((a, b) => a + b, 0), by, trend, perJob: pj, recent: rec };
      }
    }
    if (L('ev') >= 1) {
      const t = day(0), e = await one("SELECT COUNT(*) total, SUM(published=1) pub, SUM(published=1 AND COALESCE(NULLIF(end_date,''),start_date)>=?) up FROM events", t);
      S.events = { total: e.total || 0, pub: e.pub || 0, up: e.up || 0, list: await q("SELECT id,title_ar,title_en,start_date,org FROM events WHERE published=1 AND COALESCE(NULLIF(end_date,''),start_date)>=? ORDER BY start_date LIMIT 8", t) };
    }
    if (L('sb') >= 1) S.subs = { pending: (await one("SELECT COUNT(*) c FROM submissions WHERE status='pending'")).c || 0, list: await q("SELECT id,title_ar,org,created_at FROM submissions WHERE status='pending' ORDER BY id DESC LIMIT 6") };
    if (L('ms') >= 1) S.msgs = { new: (await one("SELECT COUNT(*) c FROM msgs WHERE status='new'")).c || 0, total: (await one('SELECT COUNT(*) c FROM msgs')).c || 0, list: (await q("SELECT id,name,topic,substr(message,1,90) m,created_at FROM msgs WHERE status='new' ORDER BY id DESC LIMIT 6")) };
    if (L('st') >= 1) {
      const r = await q("SELECT day,kind,SUM(n) n FROM stats WHERE kind IN ('v','u') AND day>=? GROUP BY day,kind", day(13)), mp = {};
      for (const x of r) (mp[x.day] = mp[x.day] || {})[x.kind] = x.n;
      const vis = []; for (let i = 13; i >= 0; i--) { const d = day(i); vis.push({ d, v: (mp[d] || {}).v || 0, u: (mp[d] || {}).u || 0 }); }
      S.visits = { series: vis };
    }
    if (own) {
      S.noms = { active: (await one("SELECT COUNT(*) c FROM shares WHERE status='active'")).c || 0, archived: (await one("SELECT COUNT(*) c FROM shares WHERE status='archived'")).c || 0, views: (await one('SELECT COALESCE(SUM(views),0) c FROM shares')).c || 0, dls: (await one('SELECT COALESCE(SUM(dls),0) c FROM shares')).c || 0, list: await q("SELECT s.id,s.entity,s.assignee,s.views,s.dls,(SELECT COUNT(*) FROM share_items i WHERE i.share_id=s.id) n FROM shares s WHERE s.status='active' ORDER BY s.id DESC LIMIT 6") };
      S.log = await q('SELECT at,email,owner,method,area,target FROM audit ORDER BY id DESC LIMIT 8');
      S.team = { total: (await one('SELECT COUNT(*) c FROM staff')).c || 0, active: (await one('SELECT COUNT(*) c FROM staff WHERE active=1')).c || 0 };
    } else if (L('nm') >= 1) {
      S.noms = { mine: await q("SELECT s.id,s.entity,s.created_at,(SELECT COUNT(*) FROM share_items i WHERE i.share_id=s.id) n FROM shares s WHERE (instr(','||s.assignee||',', ?)>0 OR instr(','||s.assignee||',', ',*,')>0) AND s.status='active' ORDER BY s.id DESC LIMIT 6", ',' + who.email + ',') };
    }
  } catch { out.partial = 1; }
  return new Response(JSON.stringify(out), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}
async function adminCv(env, id, view, who, embed) {
  try {
    await ensureJobs(env.DB);
    if (who && !who.owner && !(who.perms && (who.perms.jball || lvl(who.perms, 'bk') >= 1))) { const o = await env.DB.prepare('SELECT j.oby FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.id=?').bind(id).first(); if (!o || o.oby !== who.email) return new Response('Forbidden', { status: 403 }); }
    const a = await env.DB.prepare('SELECT name,cv_name,cv_type FROM applications WHERE id=?').bind(id).first();
    if (!a) return new Response('Not found', { status: 404 });
    const rows = (await env.DB.prepare('SELECT data FROM cv_chunks WHERE app_id=? ORDER BY n').bind(id).all()).results;
    const parts = rows.map(r => Uint8Array.from(atob(r.data), c => c.charCodeAt(0)));
    const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
    let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
    const ext = (a.cv_name.split('.').pop() || 'pdf').replace(/[^a-z]/gi, '');
    return new Response(out, { headers: { 'Content-Type': a.cv_type, 'Content-Disposition': (view && a.cv_type === 'application/pdf' ? 'inline' : 'attachment') + "; filename*=UTF-8''" + encodeURIComponent(a.name + ' CV.' + ext), 'X-Content-Type-Options': 'nosniff', ...(embed && view && a.cv_type === 'application/pdf' ? { 'Content-Security-Policy': "frame-ancestors 'self'", 'X-Frame-Options': 'SAMEORIGIN' } : { 'Content-Security-Policy': 'sandbox' }), 'Cache-Control': 'no-store' } });
  } catch { return new Response('Error', { status: 500 }); }
}

// صفحة رابط الوظيفة /j/ID
async function jobPage(request, env, id) {
  const url = new URL(request.url);
  let html = await (await env.ASSETS.fetch(new Request(url.origin + '/'))).text();
  try {
    await ensureJobs(env.DB);
    const e = await env.DB.prepare('SELECT * FROM jobs WHERE id=? AND published=1').bind(id).first();
    if (e) {
      const title = attr(e.title_ar + (e.title_en ? ' | ' + e.title_en : '') + ' | سايبرز');
      const desc = attr((e.desc_ar || e.org || e.title_ar).replace(/\s+/g, ' ').slice(0, 160));
      const page = attr(url.origin + '/j/' + e.id);
      html = html.replace(/<title>.*?<\/title>/s, () => `<title>${title}</title>`)
        .replace(/<meta name="description" content="[^"]*">/, () => `<meta name="description" content="${desc}">`)
        .replace(/<meta property="og:title" content="[^"]*">/, () => `<meta property="og:title" content="${title}">`)
        .replace(/<meta property="og:description" content="[^"]*">/, () => `<meta property="og:description" content="${desc}">`)
        .replace(/<meta property="og:url" content="[^"]*">/, () => `<meta property="og:url" content="${page}">`)
        .replace(/<link rel="canonical" href="[^"]*">/, () => `<link rel="canonical" href="${page}">`);
      html = ogImg(html, await ogLogo(env, e.org, url.origin));
    }
  } catch {}
  return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=300', ...SEC } });
}

// ---------- إحصائيات مجهولة (بدون كوكيز ولا بيانات شخصية) ----------
const STAT_SQL = ["CREATE TABLE IF NOT EXISTS stats (day TEXT, kind TEXT, key TEXT, n INTEGER DEFAULT 0, PRIMARY KEY(day, kind, key))", "CREATE TABLE IF NOT EXISTS seen (day TEXT, h TEXT, PRIMARY KEY(day, h))"];
let statsReady = false;
async function ensureStats(db) { if (statsReady) return; for (const q of STAT_SQL) await db.prepare(q).run(); statsReady = true; }
const SK = ['v', 'ev', 'reg', 'sh', 'jo', 'ja', 'jx', 's', 'cp', 'ct', 'cto', 'ctg', 'cpo', 'bv', 'bl', 'cm', 'ab', 'iv'];
const bump = (db, day, kind, key) => db.prepare('INSERT INTO stats(day,kind,key,n) VALUES(?,?,?,1) ON CONFLICT(day,kind,key) DO UPDATE SET n=n+1').bind(day, kind, key).run();
async function track(request, env) {
  const ok = () => new Response(null, { status: 204 });
  if (Number(request.headers.get('content-length') || 0) > 400) return ok();
  const ua = request.headers.get('user-agent') || '';
  if (/bot|crawl|spider|slurp|preview|headless|monitor/i.test(ua)) return ok();
  let b; try { b = await request.json(); } catch { return ok(); }
  const k = String(b.k || ''); let key = String(b.key ?? '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 60);
  if (!SK.includes(k)) return ok();
  if (['ev', 'reg', 'jo', 'ja', 'jx'].includes(k) && !/^\d{1,9}$/.test(key)) return ok();
  if (k === 'sh' && !/^[ej]:\d{1,9}$/.test(key)) return ok();
  if ((k === 'cto' || k === 'ctg') && !/^[A-Za-z0-9 .+\/\-]{1,40}$/.test(key)) return ok();
  if (k === 'bl' && !/^\d{1,9}$/.test(key)) return ok();
  if (k === 'cpo' && !/^[a-z]{2,8}$/.test(key)) return ok();
  if (k === 's') { key = key.toLowerCase(); if (key.length < 2) return ok(); }
  if (k === 'v' || k === 'iv' || k === 'cp' || k === 'ct' || k === 'bv' || k === 'cm') key = '';
  try {
    const db = env.DB, day = todayRiyadh();
    await ensureStats(db);
    if (['s', 'cto', 'ctg'].includes(k) && !(await db.prepare("SELECT 1 x FROM stats WHERE day=? AND kind=? AND key=?").bind(day, k, key).first())) {
      const c = await db.prepare("SELECT COUNT(*) c FROM stats WHERE day=? AND kind=?").bind(day, k).first();
      if (c.c >= 300) return ok();
    }
    await bump(db, day, k, key);
    if (k === 'v') {                                     // زائر فريد لليوم: قيمة مشفّرة تتغير يوميًا
      const ip = request.headers.get('CF-Connecting-IP') || '';
      const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ip + ua + day + (env.POLICY_AUD || ''))))].map(x => x.toString(16).padStart(2, '0')).join('').slice(0, 16);
      const r = await db.prepare('INSERT OR IGNORE INTO seen(day,h) VALUES(?,?)').bind(day, h).run();
      if (r.meta.changes === 1) await bump(db, day, 'u', '');
      if (Math.random() < 0.02) await db.prepare('DELETE FROM seen WHERE day<?').bind(new Date(Date.now() - 3 * 864e5).toISOString().slice(0, 10)).run();
    }
  } catch {}
  return ok();
}
async function adminStats(request, env) {
  const db = env.DB;
  try {
    await ensureStats(db); await ensureJobs(db); await migrate(db);
    const qs = new URL(request.url).searchParams, isD = s => /^\d{4}-\d{2}-\d{2}$/.test(s || '') && !isNaN(Date.parse(s));
    const now = Date.now() + 3 * 3600e3, today = new Date(now).toISOString().slice(0, 10);
    let to = isD(qs.get('to')) ? qs.get('to') : today, from = isD(qs.get('from')) ? qs.get('from') : '';
    if (to > today) to = today;
    if (!from) from = new Date(Date.parse(to) - (Math.min(365, Math.max(1, Number(qs.get('days')) || 30)) - 1) * 864e5).toISOString().slice(0, 10);
    if (from > to) [from, to] = [to, from];
    let days = Math.round((Date.parse(to) - Date.parse(from)) / 864e5) + 1;
    if (days > 366) { days = 366; from = new Date(Date.parse(to) - 365 * 864e5).toISOString().slice(0, 10); }
    const pTo = new Date(Date.parse(from) - 864e5).toISOString().slice(0, 10), pFrom = new Date(Date.parse(from) - days * 864e5).toISOString().slice(0, 10);
    const prev = {}; for (const r of (await db.prepare('SELECT kind, SUM(n) n FROM stats WHERE day>=? AND day<=? GROUP BY kind').bind(pFrom, pTo).all()).results) prev[r.kind] = r.n;
    const rows = (await db.prepare('SELECT day,kind,key,n FROM stats WHERE day>=? AND day<=?').bind(from, to).all()).results;
    const totals = {}, per = {}, tops = {};
    for (const r of rows) {
      totals[r.kind] = (totals[r.kind] || 0) + r.n;
      if (r.kind === 'v' || r.kind === 'u') (per[r.day] = per[r.day] || {})[r.kind] = r.n;
      else if (r.kind !== 'cp' && r.kind !== 'ct' && r.kind !== 'bv' && r.kind !== 'cm') ((tops[r.kind] = tops[r.kind] || {})[r.key] = (tops[r.kind][r.key] || 0) + r.n);
    }
    const series = [];
    for (let i = days - 1; i >= 0; i--) { const d = new Date(Date.parse(to) - i * 864e5).toISOString().slice(0, 10); series.push({ day: d, v: (per[d] || {}).v || 0, u: (per[d] || {}).u || 0 }); }
    const ev = Object.fromEntries((await db.prepare('SELECT id,title_ar FROM events').all()).results.map(r => [r.id, r.title_ar]));
    const jb = Object.fromEntries((await db.prepare('SELECT id,title_ar FROM jobs').all()).results.map(r => [r.id, r.title_ar]));
    const bt = Object.fromEntries((await db.prepare('SELECT id,title FROM bio').all().catch(() => ({ results: [] }))).results.map(r => [r.id, r.title]));
    const nm = (k, key) => k === 'bl' ? (bt[key] || '#' + key) : k === 's' || k === 'cto' || k === 'ctg' ? key : k === 'cpo' ? (PATH_AR[key] || key) : k === 'sh' ? ((key[0] === 'e' ? ev : jb)[key.slice(2)] || key) : (['jo', 'ja', 'jx'].includes(k) ? jb : ev)[key] || ('#' + key);
    const top = {};
    for (const k of Object.keys(tops)) top[k] = Object.entries(tops[k]).sort((a, b) => b[1] - a[1]).slice(0, 50).map(([key, n]) => ({ key, n, title: nm(k, key) }));
    const apps = (await db.prepare('SELECT COUNT(*) c FROM applications WHERE substr(created_at,1,10)>=? AND substr(created_at,1,10)<=?').bind(from, to).first()).c;
    const all = {}; for (const r of (await db.prepare("SELECT kind, SUM(n) n FROM stats WHERE kind IN ('v','u','cp','ct','bv','bl') GROUP BY kind").all()).results) all[r.kind] = r.n;
    const first = (await db.prepare("SELECT MIN(day) d FROM stats").first()) || {};
    let perAll = null;
    if (qs.get('per')) { perAll = {}; for (const r of (await db.prepare("SELECT kind,key,SUM(n) n FROM stats WHERE kind IN ('ev','reg','sh','jo','ja','jx') GROUP BY kind,key").all()).results) (perAll[r.kind] = perAll[r.kind] || {})[r.key] = r.n; }
    let msgsN = 0; try { await ensureMsgs(db); msgsN = (await db.prepare('SELECT COUNT(*) c FROM msgs WHERE substr(created_at,1,10)>=? AND substr(created_at,1,10)<=?').bind(from, to).first()).c; } catch {}
    return j({ days, from, to, series, totals, prev, top, apps, msgs: msgsN, all, per: perAll, since: first.d || '' });
  } catch { return j({ error: 'server' }, 500); }
}

// ---------- روابط المتابعة (واتساب، X، ...) ----------
const PL = ['whatsapp', 'x', 'telegram', 'linkedin', 'instagram', 'youtube', 'tiktok', 'snapchat', 'github'];
const PL_DEF = { x: 'https://x.com/Cybers_SA', telegram: 'https://t.me/Cybers_SA', linkedin: 'https://www.linkedin.com/company/cybers-sa' };
async function getLinks(db) {
  try {
    await db.prepare('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)').run();
    const r = await db.prepare("SELECT v FROM settings WHERE k='links'").first();
    if (!r) return { ...PL_DEF };
    const o = JSON.parse(r.v), out = {};
    for (const k of PL) if (typeof o[k] === 'string' && /^https:\/\//i.test(o[k]) && o[k].length <= 300) out[k] = o[k];
    return out;
  } catch { return { ...PL_DEF }; }
}
async function getUi(db) {
  try {
    await db.prepare('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)').run();
    const r = await db.prepare("SELECT v FROM settings WHERE k='addui'").first();
    const o = r ? JSON.parse(r.v) : {};
    return { tab: o.tab !== false, nav: o.nav !== false };
  } catch { return { tab: true, nav: true }; }
}
async function adminUi(request, env) {
  try {
    if (request.method === 'PUT') {
      const b = await request.json();
      await getUi(env.DB);
      await env.DB.prepare("INSERT INTO settings(k,v) VALUES('addui',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify({ tab: !!b.tab, nav: !!b.nav })).run();
      return j({ ok: 1 });
    }
    return j(await getUi(env.DB));
  } catch { return j({ error: 'server' }, 500); }
}
async function adminLog(request, env) {
  try {
    await ensureStaff(env.DB);
    const u = new URL(request.url), e = (u.searchParams.get('e') || '').toLowerCase(), a = u.searchParams.get('a') || '';
    const cond = [], bind = [];
    if (e) { cond.push('email=?'); bind.push(e); }
    if (a) { cond.push('area=?'); bind.push(a); }
    const r = await env.DB.prepare('SELECT id,at,email,owner,method,area,target,detail FROM audit' + (cond.length ? ' WHERE ' + cond.join(' AND ') : '') + ' ORDER BY id DESC LIMIT 300').bind(...bind).all();
    return j(r.results);
  } catch { return j({ error: 'server' }, 500); }
}
async function adminStaff(request, env, id) {
  const db = env.DB, m = request.method;
  try {
    await ensureStaff(db);
    if (m === 'GET') return j((await db.prepare('SELECT email,name,perms,active,created,last_seen,n FROM staff ORDER BY created DESC').all()).results.map(r => { let p = {}; try { p = JSON.parse(r.perms || '{}'); } catch {} return { ...r, perms: p, active: Number(r.active) }; }));
    if (m === 'POST') {
      const b = await request.json();
      const email = String(b.email || '').trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 120) return j({ error: 'email' }, 400);
      const bp = b.perms || {}, perms = { v: 2 };
      for (const k of PERMS) perms[k] = Math.max(0, Math.min(3, parseInt(bp[k]) || 0));
      perms.bk = Math.max(0, Math.min(2, parseInt(bp.bk) || 0));
      perms.jball = bp.jball ? 1 : 0;
      await db.prepare("INSERT INTO staff(email,name,perms,active,created) VALUES(?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET name=excluded.name, perms=excluded.perms").bind(email, String(b.name || '').slice(0, 60), JSON.stringify(perms), 1, new Date().toISOString()).run();
      return j({ ok: 1 });
    }
    if (m === 'PUT' && id) {
      const b = await request.json();
      await db.prepare('UPDATE staff SET active=? WHERE email=?').bind(b.active ? 1 : 0, decodeURIComponent(id).toLowerCase()).run();
      return j({ ok: 1 });
    }
  } catch { return j({ error: 'server' }, 500); }
  return j({ error: 'bad request' }, 400);
}
async function adminLinks(request, env) {
  try {
    if (request.method === 'PUT') {
      const b = await request.json(), out = {};
      for (const k of PL) { const v = String(b[k] ?? '').trim(); if (!v) continue; if (!/^https:\/\/[^\s]+$/i.test(v) || v.length > 300) return j({ error: 'link', key: k }, 400); out[k] = v; }
      await getLinks(env.DB);
      await env.DB.prepare("INSERT INTO settings(k,v) VALUES('links',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify(out)).run();
      return j({ ok: 1 });
    }
    return j(await getLinks(env.DB));
  } catch { return j({ error: 'server' }, 500); }
}

// ---------- رسائل التواصل (من الزوار) ----------
const MSG_SQL = "CREATE TABLE IF NOT EXISTS msgs (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, topic TEXT, channel TEXT, contact TEXT, message TEXT, status TEXT DEFAULT 'new', ip_hash TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)";
const MSG_CH = ['wa', 'tg', 'em'], MSG_ST = ['new', 'done', 'closed'];
const MSG_DEF = [{ id: 'inq', ar: 'استفسار', en: 'Inquiry', on: 1 }, { id: 'sug', ar: 'اقتراح', en: 'Suggestion', on: 1 }, { id: 'par', ar: 'شراكة أو رعاية', en: 'Partnership or sponsorship', on: 0 }, { id: 'rep', ar: 'بلاغ أو ملاحظة', en: 'Report or feedback', on: 1 }, { id: 'oth', ar: 'أخرى', en: 'Other', on: 1 }];
async function msgTopics(db) {
  try {
    await db.prepare('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)').run();
    const r = await db.prepare("SELECT v FROM settings WHERE k='msg_topics'").first(), saved = r ? JSON.parse(r.v) : [], out = [];
    for (const d of MSG_DEF) { const s = saved.find(x => x.id === d.id); out.push(s ? { id: d.id, ar: s.ar || d.ar, en: s.en || d.en, on: s.on ? 1 : 0 } : { ...d }); }
    for (const s of saved) if (!MSG_DEF.some(d => d.id === s.id) && /^[a-z0-9]{2,12}$/.test(s.id)) out.push({ id: s.id, ar: String(s.ar || '').slice(0, 40), en: String(s.en || '').slice(0, 40), on: s.on ? 1 : 0 });
    return out;
  } catch { return MSG_DEF.map(d => ({ ...d })); }
}
async function publicTopics(env) {
  return new Response(JSON.stringify((await msgTopics(env.DB)).filter(t => t.on).map(t => ({ id: t.id, ar: t.ar, en: t.en || t.ar }))), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
}
async function adminTopics(request, env) {
  try {
    if (request.method === 'PUT') {
      const b = await request.json(), a = Array.isArray(b.topics) ? b.topics.slice(0, 20) : [], seen = new Set(), out = [];
      for (const t of a) {
        const id = String(t.id || ''), ar = String(t.ar || '').trim().slice(0, 40), en = String(t.en || '').trim().slice(0, 40);
        if (!/^[a-z0-9]{2,12}$/.test(id) || seen.has(id) || !ar) return j({ error: 'invalid' }, 400);
        seen.add(id); out.push({ id, ar, en, on: t.on ? 1 : 0 });
      }
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)').run();
      await env.DB.prepare("INSERT INTO settings(k,v) VALUES('msg_topics',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify(out)).run();
      return j({ ok: 1 });
    }
    return j(await msgTopics(env.DB));
  } catch { return j({ error: 'server' }, 500); }
}

// ---------- البريد (ZeptoMail) ----------
const hx = t => String(t ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function mailHtml({ title, intro, rows, body, btn, foot }) {
  const tr = (rows || []).map(([k, v]) => `<tr><td style="padding:8px 12px;color:#6b7280;font-size:13px;white-space:nowrap;vertical-align:top;text-align:right;width:90px;border-bottom:1px solid #eef0f4">${hx(k)}</td><td style="padding:8px 12px;font-size:14px;color:#111827;text-align:right;border-bottom:1px solid #eef0f4">${v}</td></tr>`).join('');
  return `<!DOCTYPE html><html dir="rtl" lang="ar"><body style="margin:0;background:#f3f4f8;font-family:Tahoma,Arial,sans-serif;direction:rtl"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f3f4f8;padding:24px 12px"><tr><td align="center"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border-radius:14px;overflow:hidden;border:1px solid #e5e7eb">
<tr><td style="background:#1e1b6e;padding:18px 22px"><table role="presentation" width="100%"><tr><td style="color:#ffffff;font-size:18px;font-weight:bold;text-align:right">Cybers_SA</td><td style="text-align:left"><img src="https://cybers-sa.com/logo.jpg" width="38" height="38" alt="" style="border-radius:8px;display:inline-block"></td></tr></table></td></tr>
<tr><td style="padding:24px 22px 8px;text-align:right"><div style="font-size:18px;font-weight:bold;color:#111827;margin-bottom:8px">${hx(title)}</div>${intro ? `<div style="font-size:14px;color:#4b5563;line-height:1.8">${hx(intro)}</div>` : ''}</td></tr>
${tr ? `<tr><td style="padding:8px 22px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border:1px solid #eef0f4;border-radius:10px">${tr}</table></td></tr>` : ''}
${body ? `<tr><td style="padding:12px 22px;text-align:right"><div style="font-size:15px;color:#111827;line-height:1.9;white-space:pre-wrap">${hx(body)}</div></td></tr>` : ''}
${btn ? `<tr><td style="padding:12px 22px 20px;text-align:right"><a href="${hx(btn[1])}" style="display:inline-block;background:#1e1b6e;color:#ffffff;text-decoration:none;padding:11px 22px;border-radius:10px;font-size:14px;font-weight:bold">${hx(btn[0])}</a></td></tr>` : ''}
<tr><td style="background:#f9fafb;padding:14px 22px;border-top:1px solid #eef0f4;text-align:right;font-size:12px;color:#6b7280;line-height:1.8">${foot ? hx(foot) + '<br>' : ''}Cybers_SA · <a href="https://cybers-sa.com" style="color:#1e1b6e;text-decoration:none">cybers-sa.com</a></td></tr>
</table></td></tr></table></body></html>`;
}
async function sendMail(env, { to, toName, subject, html, text, replyTo }) {
  if (!env.ZEPTO_KEY) return false;
  const from = env.MAIL_FROM || 'info@cybers-sa.com', key = String(env.ZEPTO_KEY), host = env.ZEPTO_HOST || 'api.zeptomail.com';
  try {
    const r = await fetch('https://' + host + '/v1.1/email', { method: 'POST', signal: AbortSignal.timeout(8000), headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: /^zoho-enczapikey/i.test(key) ? key : 'Zoho-enczapikey ' + key }, body: JSON.stringify({ from: { address: from, name: env.MAIL_NAME || 'Cybers_SA' }, to: [{ email_address: { address: to, name: String(toName || '').slice(0, 60) } }], reply_to: [{ address: replyTo || from }], subject: String(subject).replace(/[\r\n]+/g, ' ').slice(0, 150), htmlbody: html, textbody: text || '' }) });
    return r.ok;
  } catch { return false; }
}
let msgReady = false;
async function ensureMsgs(db) { if (msgReady) return; await db.prepare(MSG_SQL).run(); msgReady = true; }
const contactOk = (ch, c) => ch === 'em' ? /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/.test(c) : ch === 'wa' ? /^\+?[0-9][0-9 \-]{6,18}$/.test(c) : /^@?[A-Za-z0-9_]{4,32}$/.test(c);
async function contactSubmit(request, env) {
  if (Number(request.headers.get('content-length') || 0) > 6000) return j({ error: 'size' }, 413);
  let b; try { b = await request.json(); } catch { return j({ error: 'bad' }, 400); }
  if (b.website) return j({ ok: 1 });
  if (!b.consent) return j({ error: 'consent' }, 400);
  if (Date.now() - Number(b.t || 0) < 3000) return j({ error: 'fast' }, 429);
  const v = (k, n = 300) => String(b[k] ?? '').trim().slice(0, n), name = v('name', 80), ch = v('channel'), c = v('contact', 120), msg = v('message', 1500);
  if (name.length < 2 || !(await msgTopics(env.DB)).some(t => t.on && t.id === v('topic')) || !MSG_CH.includes(ch) || !contactOk(ch, c) || msg.length < 10) return j({ error: 'invalid' }, 400);
  try {
    await ensureMsgs(env.DB);
    const ip = request.headers.get('CF-Connecting-IP') || '';
    const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('m' + ip + (env.POLICY_AUD || ''))))].map(x => x.toString(16).padStart(2, '0')).join('').slice(0, 32);
    if ((await env.DB.prepare("SELECT COUNT(*) c FROM msgs WHERE ip_hash=? AND created_at>datetime('now','-1 hour')").bind(h).first()).c >= 3) return j({ error: 'limit' }, 429);
    if ((await env.DB.prepare("SELECT COUNT(*) c FROM msgs WHERE status='new'").first()).c >= 500) return j({ error: 'busy' }, 503);
    const r = await env.DB.prepare('INSERT INTO msgs(name,topic,channel,contact,message,ip_hash) VALUES(?,?,?,?,?,?)').bind(name, v('topic'), ch, c, msg, h).run();
    const ref = 'MSG-' + String(r.meta.last_row_id).padStart(4, '0');
    if (env.ZEPTO_KEY) { const tp = ((await msgTopics(env.DB)).find(t => t.id === v('topic')) || {}).ar || v('topic'); await sendMail(env, { to: env.MAIL_NOTIFY || env.MAIL_FROM || 'info@cybers-sa.com', subject: 'استفسار جديد ' + ref + ' - ' + name, replyTo: ch === 'em' ? c : undefined, text: name + ' (' + c + ')\n' + tp + '\n\n' + msg, html: mailHtml({ title: 'استفسار جديد', intro: 'وصلك استفسار جديد عبر الموقع. للرد افتح لوحة الإدارة.', rows: [['رقم الطلب', ref], ['الاسم', hx(name)], ['الموضوع', hx(tp)], ['التواصل', '<span dir="ltr">' + hx(c) + '</span>']], body: msg, btn: ['فتح الاستفسارات', 'https://cybers-sa.com/admin.html'] }) }); }
    return j({ ok: 1, ref }, 201);
  } catch { return j({ error: 'server' }, 500); }
}
async function adminMsgs(request, env, id, seg2) {
  const m = request.method, db = env.DB;
  try {
    await ensureMsgs(db);
    await db.prepare('CREATE TABLE IF NOT EXISTS mail_log (id INTEGER PRIMARY KEY AUTOINCREMENT, msg_id INTEGER, by_email TEXT, to_email TEXT, subject TEXT, at TEXT)').run();
    if (m === 'GET' && id === 'cfg') return j({ ready: !!env.ZEPTO_KEY, from: env.MAIL_FROM || 'info@cybers-sa.com' });
    if (m === 'POST' && id && seg2 === 'reply') {
      if (!env.ZEPTO_KEY) return j({ error: 'mail_not_configured' }, 503);
      const row = await db.prepare('SELECT id,name,channel,contact FROM msgs WHERE id=?').bind(id).first();
      if (!row || row.channel !== 'em' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(row.contact || '')) return j({ error: 'no_email' }, 400);
      const b = await request.json().catch(() => ({})), subject = String(b.subject || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 150), body = String(b.body || '').trim().slice(0, 5000);
      if (!subject || body.length < 3) return j({ error: 'empty' }, 400);
      const today = new Date().toISOString().slice(0, 10);
      if (((await db.prepare("SELECT COUNT(*) c FROM mail_log WHERE substr(at,1,10)=?").bind(today).first()).c || 0) >= 50) return j({ error: 'daily_limit' }, 429);
      const okm = await sendMail(env, { to: row.contact, toName: row.name, subject, text: body, html: mailHtml({ title: 'رد على استفسارك', intro: 'مرحبًا ' + row.name + '،', body, rows: [['رقم الطلب', 'MSG-' + String(row.id).padStart(4, '0')]], foot: 'يمكنك الرد على هذه الرسالة مباشرة وسيصل ردك إلى فريق سايبرز.' }) });
      if (!okm) return j({ error: 'send_failed' }, 502);
      await db.prepare('INSERT INTO mail_log(msg_id,by_email,to_email,subject,at) VALUES(?,?,?,?,?)').bind(id, (WHO.get(request) || {}).email || '', row.contact, subject, new Date().toISOString()).run();
      await db.prepare("UPDATE msgs SET status='done' WHERE id=?").bind(id).run();
      return j({ ok: 1 });
    }
    if (m === 'GET') return j((await db.prepare('SELECT id,name,topic,channel,contact,message,status,created_at,(SELECT COUNT(*) FROM mail_log l WHERE l.msg_id=msgs.id) mr FROM msgs ORDER BY id DESC LIMIT 500').all()).results);
    if (m === 'PUT' && id) { const b = await request.json(); if (!MSG_ST.includes(b.status)) return j({ error: 'bad' }, 400); await db.prepare('UPDATE msgs SET status=? WHERE id=?').bind(b.status, id).run(); return j({ ok: 1 }); }
    if (m === 'DELETE' && id) { await db.prepare('DELETE FROM msgs WHERE id=?').bind(id).run(); return j({ ok: 1 }); }
  } catch { return j({ error: 'server' }, 500); }
  return j({ error: 'bad request' }, 400);
}

// ---------- صفحة الروابط /links (تُدار من الأدمن) ----------
const BIO_DEF = [['سايبرز | فرص وفعاليات', 'https://cybers-sa.com/'], ['حساب اكس', 'https://x.com/Cybers_SA'], ['قناة التيلجرام', 'https://t.me/Cybers_SA'], ['LinkedIn', 'https://www.linkedin.com/company/cybers-sa']];
let bioReady = false;
async function ensureBio(db) {
  if (bioReady) return;
  await db.prepare('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)').run();
  await db.prepare('CREATE TABLE IF NOT EXISTS bio (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, url TEXT, icon TEXT DEFAULT \'\', pos INTEGER DEFAULT 0, published INTEGER DEFAULT 1)').run();
  if (!(await db.prepare("SELECT 1 x FROM settings WHERE k='bio_seeded'").first())) {
    if (!(await db.prepare('SELECT 1 x FROM bio').first())) for (const [i, [t, u]] of BIO_DEF.entries()) await db.prepare('INSERT INTO bio(title,url,pos) VALUES(?,?,?)').bind(t, u, i + 1).run();
    await db.prepare("INSERT OR IGNORE INTO settings(k,v) VALUES('bio_seeded','1')").run();
  }
  bioReady = true;
}
const BIO_P = { name: 'cybers_sa', desc: 'سايبرز | الأمن السيبراني: فرص وفعاليات ومصادر مفيدة' };
async function bioProfile(db) {
  try { const r = await db.prepare("SELECT v FROM settings WHERE k='bio_profile'").first(); const o = r ? JSON.parse(r.v) : {}; return { name: String(o.name || BIO_P.name).slice(0, 40), desc: String(o.desc ?? BIO_P.desc).slice(0, 300) }; } catch { return { ...BIO_P }; }
}
async function publicBio(env) {
  try {
    await ensureBio(env.DB);
    const items = (await env.DB.prepare('SELECT id,title,url,icon FROM bio WHERE published=1 ORDER BY pos,id').all()).results.map(r => ({ id: r.id, t: r.title, u: r.url, i: r.icon || '' }));
    return new Response(JSON.stringify({ profile: await bioProfile(env.DB), items }), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
  } catch { return j({ error: 'server' }, 500); }
}
async function adminBio(request, env, id) {
  const m = request.method, db = env.DB;
  try {
    await ensureBio(db);
    if (m === 'GET') return j({ profile: await bioProfile(db), items: (await db.prepare('SELECT * FROM bio ORDER BY pos,id').all()).results });
    if (m === 'PUT' && id === 'profile') {
      const b = await request.json();
      await db.prepare("INSERT INTO settings(k,v) VALUES('bio_profile',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify({ name: String(b.name || '').trim().slice(0, 40) || BIO_P.name, desc: String(b.desc || '').trim().slice(0, 300) })).run();
      return j({ ok: 1 });
    }
    if (m === 'POST' && id === 'order') {
      const ids = (await request.json()).ids;
      if (!Array.isArray(ids) || ids.length > 200) return j({ error: 'bad' }, 400);
      for (const [i, x] of ids.entries()) await db.prepare('UPDATE bio SET pos=? WHERE id=?').bind(i + 1, Number(x) || 0).run();
      return j({ ok: 1 });
    }
    if (m === 'POST' || (m === 'PUT' && id)) {
      const b = await request.json(), t = String(b.title || '').trim().slice(0, 80), u = String(b.url || '').trim();
      if (!t) return j({ error: 'title' }, 400);
      if (!/^https:\/\/[^\s]{3,300}$/i.test(u)) return j({ error: 'url' }, 400);
      const ic = [...String(b.icon || '').trim()].slice(0, 2).join('');
      if (m === 'POST') { const p = (await db.prepare('SELECT COALESCE(MAX(pos),0)+1 p FROM bio').first()).p; await db.prepare('INSERT INTO bio(title,url,icon,pos,published) VALUES(?,?,?,?,?)').bind(t, u, ic, p, b.published === false ? 0 : 1).run(); return j({ ok: 1 }, 201); }
      await db.prepare('UPDATE bio SET title=?,url=?,icon=?,published=? WHERE id=?').bind(t, u, ic, b.published ? 1 : 0, id).run();
      return j({ ok: 1 });
    }
    if (m === 'DELETE' && id) { await db.prepare('DELETE FROM bio WHERE id=?').bind(id).run(); return j({ ok: 1 }); }
  } catch { return j({ error: 'server' }, 500); }
  return j({ error: 'bad request' }, 400);
}

// ---------- الشهادات المهنية (تُدار من الأدمن) ----------
const CERT_PATHS = ['soc', 'grc', 'pt', 'net', 'ir', 'dfir', 'iam', 'eng', 'cloud', 'ot', 'lead', 'more'];
const PATH_AR = { soc: 'مركز العمليات الأمنية (SOC)', grc: 'الحوكمة والمخاطر والامتثال (GRC)', pt: 'اختبار الاختراق', net: 'أمن الشبكات', ir: 'الاستجابة للحوادث', dfir: 'التحليل الجنائي الرقمي', iam: 'إدارة الهوية والوصول (IAM)', eng: 'هندسة الأمن', cloud: 'الأمن السحابي', ot: 'أمن نظم التحكم الصناعي (OT/ICS)', lead: 'القيادة والإدارة', more: 'أدوار متخصصة أخرى' };
let certsReady = false;
async function ensureCerts(db, env, origin) {
  if (certsReady) return;
  await db.prepare('CREATE TABLE IF NOT EXISTS certs (id INTEGER PRIMARY KEY AUTOINCREMENT, acr TEXT UNIQUE, name TEXT, issuer TEXT, level TEXT, paths TEXT, url TEXT, d_ar TEXT, d_en TEXT, pos INTEGER DEFAULT 0, published INTEGER DEFAULT 1)').run();
  await db.prepare('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)').run();
  if (!(await db.prepare("SELECT 1 x FROM settings WHERE k='certs_seeded'").first())) {
    try {
      const r = await env.ASSETS.fetch(new Request(origin + '/paths.json')), d = await r.json();
      let i = 0;
      for (const c of d.certs || []) await db.prepare('INSERT OR IGNORE INTO certs(acr,name,issuer,level,paths,url,d_ar,d_en,pos,published) VALUES(?,?,?,?,?,?,?,?,?,1)').bind(c.a, c.n, c.i, c.l, JSON.stringify(c.p), c.u, c.d || '', c.e || '', i++).run();
      if ((d.certs || []).length) await db.prepare("INSERT OR REPLACE INTO settings(k,v) VALUES('certs_seeded','1')").run();
    } catch {}
  }
  certsReady = true;
}
const certOut = r => ({ id: r.id, a: r.acr, n: r.name, i: r.issuer, l: r.level, p: (() => { try { return JSON.parse(r.paths); } catch { return []; } })(), u: r.url, d: r.d_ar || '', e: r.d_en || '', published: r.published });
async function publicCerts(request, env) {
  try {
    await ensureCerts(env.DB, env, new URL(request.url).origin);
    const rows = (await env.DB.prepare('SELECT * FROM certs WHERE published=1 ORDER BY pos, id').all()).results;
    return new Response(JSON.stringify(rows.map(certOut)), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
  } catch { return j({ error: 'server' }, 500); }
}
function cclean(b) {
  const s = (k, n) => String(b[k] ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').trim().slice(0, n);
  const paths = Array.isArray(b.paths) ? [...new Set(b.paths.map(String))].filter(x => x === '*' || CERT_PATHS.includes(x)) : [];
  const url = s('url', 300);
  if (!/^[A-Za-z0-9 .+\/\-]{1,40}$/.test(s('acr', 40)) || !s('name', 120) || !['b', 'i', 'a'].includes(b.level) || !paths.length || !/^https:\/\/[^\s]+$/i.test(url)) return null;
  return [s('acr', 40), s('name', 120), s('issuer', 60), b.level, JSON.stringify(paths), url, s('d_ar', 600), s('d_en', 600), b.published === false || b.published === 0 ? 0 : 1];
}
async function adminCerts(request, env, id) {
  const db = env.DB, m = request.method, num = /^\d+$/.test(id || '');
  try {
    await ensureCerts(db, env, new URL(request.url).origin);
    if (m === 'POST' || (m === 'PUT' && num)) {
      const v = cclean(await request.json().catch(() => ({})));
      if (!v) return j({ error: 'bad' }, 400);
      try {
        if (m === 'POST') await db.prepare('INSERT INTO certs(acr,name,issuer,level,paths,url,d_ar,d_en,published,pos) VALUES(?,?,?,?,?,?,?,?,?,(SELECT COALESCE(MAX(pos),0)+1 FROM certs))').bind(...v).run();
        else await db.prepare('UPDATE certs SET acr=?,name=?,issuer=?,level=?,paths=?,url=?,d_ar=?,d_en=?,published=? WHERE id=?').bind(...v, id).run();
      } catch { return j({ error: 'dup' }, 409); }
      return j({ ok: 1 }, m === 'POST' ? 201 : 200);
    }
    if (m === 'DELETE' && num) { await db.prepare('DELETE FROM certs WHERE id=?').bind(id).run(); return j({ ok: 1 }); }
    return j((await db.prepare('SELECT * FROM certs ORDER BY pos, id').all()).results.map(certOut));
  } catch { return j({ error: 'server' }, 500); }
}

export default {
  async fetch(request, env, ctx) {
    const p = new URL(request.url).pathname, m = request.method;
    if (m === 'GET' && /^\/api\/(events|jobs|orgs|certs|bio|topics|links|afields)$/.test(p) && ctx && typeof caches !== 'undefined') {
      const cache = caches.default, key = new Request(request.url, { method: 'GET' });
      const hit = await cache.match(key);
      if (hit) { const o = new Response(hit.body, hit); o.headers.set('Cache-Control', 'no-cache'); return o; }
      const res = await this.route(request, env, p, m);
      if (res.status === 200) { const out = new Response(res.body, res); out.headers.set('Cache-Control', 'public, max-age=30'); ctx.waitUntil(cache.put(key, out.clone())); const o2 = new Response(out.clone().body, out); o2.headers.set('Cache-Control', 'no-cache'); return o2; }
      return res;
    }
    if (m !== 'GET' && m !== 'HEAD' && p.startsWith('/api/admin/')) {
      const sf = request.headers.get('Sec-Fetch-Site'), og = request.headers.get('Origin'), me = new URL(request.url).origin;
      if ((sf && sf !== 'same-origin') || (og && og !== me)) return new Response('Forbidden', { status: 403 });
    }
    let det = '';
    if (m !== 'GET' && p.startsWith('/api/admin/') && Number(request.headers.get('content-length') || 0) < 200000) { try { const b = await request.clone().json(); det = String(b.title_ar || b.name || b.email || b.status || b.title || '').slice(0, 80); } catch {} }
    const res = await this.route(request, env, p, m);
    if (m !== 'GET' && p.startsWith('/api/admin/') && res.status < 400 && ctx) {
      const w = WHO.get(request), sg = p.split('/');
      if (w && w.email && new URL(request.url).searchParams.get('score') !== '1') ctx.waitUntil(env.DB.prepare('INSERT INTO audit(at,email,owner,method,area,target,detail) VALUES(?,?,?,?,?,?,?)').bind(new Date().toISOString(), w.email, w.owner ? 1 : 0, m, sg[3] || '', (sg[4] || '').slice(0, 60), det).run().catch(() => {}));
    }
    if (m !== 'GET' && p.startsWith('/api/admin/') && res.status < 400 && ctx && typeof caches !== 'undefined') {
      const o = new URL(request.url).origin;
      ctx.waitUntil(Promise.all(['events', 'jobs', 'orgs', 'certs', 'bio', 'topics', 'links', 'afields'].map(n => caches.default.delete(new Request(o + '/api/' + n, { method: 'GET' })))));
    }
    if (p.startsWith('/api/admin/')) { const o = new Response(res.body, res); o.headers.set('Cache-Control', 'no-store'); o.headers.set('X-Robots-Tag', 'noindex'); return o; }
    return res;
  },
  async route(request, env, p, m) {
    if (m === 'GET' && (p === '/paths' || p === '/certs')) return viewPage(request, env, p);
    if (p === '/api/events' && m === 'GET') return publicEvents(env);
    if (m === 'GET' && /^\/e\/\d+$/.test(p)) return eventPage(request, env, p.split('/')[2]);
    if (m === 'GET' && /^\/j\/\d+$/.test(p)) return jobPage(request, env, p.split('/')[2]);
    if (p === '/api/submit' && m === 'POST') return submit(request, env);
    if (p === '/api/contact' && m === 'POST') return contactSubmit(request, env);
    if (p === '/api/ine/offers' && m === 'GET') return ineOffers(env, request);
    if (p === '/api/ine/register' && m === 'POST') return ineRegister(request, env);
    if (p === '/api/topics' && m === 'GET') return publicTopics(env);
    if (p === '/api/afields' && m === 'GET') return publicAf(env, new URL(request.url).searchParams.get('job'));
    if (p === '/api/t' && m === 'POST') return track(request, env);
    if (p === '/api/orgs' && m === 'GET') return publicOrgs(env);
    if (p === '/api/certs' && m === 'GET') return publicCerts(request, env);
    if (p === '/api/bio' && m === 'GET') return publicBio(env);
    if (p === '/api/ui' && m === 'GET') return new Response(JSON.stringify(await getUi(env.DB)), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
    if (p === '/api/links' && m === 'GET') return new Response(JSON.stringify(await getLinks(env.DB)), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
    if (p === '/api/jobs' && m === 'GET') return publicJobs(env);
    if (p === '/api/apply' && m === 'POST') return apply(request, env);
    if (p.startsWith('/api/logo/') && m === 'GET') return logoImg(env, p.split('/')[3], new URL(request.url).searchParams.get('og') === '1');
    if (p.startsWith('/api/admin/')) {
      const deny = await auth(request, env);
      if (deny) return deny;
      const seg = p.split('/');
      const who = await resolveWho(request, env);
      if (!who) return new Response('Forbidden', { status: 403 });
      if (seg[3] === 'me') return j({ email: who.email, owner: !!who.owner, name: who.name || '', perms: who.perms || {}, team: /^[a-z0-9.-]+$/i.test(env.TEAM_DOMAIN || '') ? env.TEAM_DOMAIN : '' });
      if (seg[3] === 'log') return who.owner ? adminLog(request, env) : new Response('Forbidden', { status: 403 });
      if (seg[3] === 'dash') return adminDash(env, who);
      if (seg[3] === 'badges') return adminBadges(request, env, who);
      if (seg[3] === 'nominations') { if (!who.owner && lvl(who.perms || {}, 'nm') < 1) return new Response('Forbidden', { status: 403 }); return adminNoms(request, env, seg[4], seg[5], seg[6], who); }
      if (seg[3] === 'ine') return who.owner ? adminIne(request, env, seg[4], seg[5]) : new Response('Forbidden', { status: 403 });
      if (seg[3] === 'staff') return who.owner ? adminStaff(request, env, seg[4]) : new Response('Forbidden', { status: 403 });
      if (!who.owner && seg[3] === 'afields' && m !== 'GET') return new Response('Forbidden', { status: 403 });
      if (!who.owner && seg[3] === 'afields' && !(who.perms.jb || who.perms.ap)) return new Response('Forbidden', { status: 403 });
      if (!who.owner && seg[3] !== 'afields' && !allowed(who, seg[3], m)) return new Response('Forbidden', { status: 403 });
      if (!who.owner && m !== 'GET') { try { await env.DB.prepare('UPDATE staff SET n=n+1,last_seen=? WHERE email=?').bind(new Date().toISOString(), who.email).run(); } catch {} }
      if (seg[3] === 'events') return admin(request, env, seg[4]);
      if (seg[3] === 'organizers') return adminOrgs(request, env, seg[4]);
      if (seg[3] === 'stats') return adminStats(request, env);
      if (seg[3] === 'links') return adminLinks(request, env);
      if (seg[3] === 'ui') return adminUi(request, env);
      if (seg[3] === 'bio') return adminBio(request, env, seg[4]);
      if (seg[3] === 'msgs') return adminMsgs(request, env, seg[4], seg[5]);
      if (seg[3] === 'topics') return adminTopics(request, env);
      if (seg[3] === 'afields') return adminAf(request, env);
      if (seg[3] === 'certs') return adminCerts(request, env, seg[4]);
      if (seg[3] === 'jobs') return adminJobs(request, env, seg[4]);
      if (seg[3] === 'apps') return adminApps(request, env, seg[4]);
      if (seg[3] === 'cv' && seg[4]) return adminCv(env, seg[4], new URL(request.url).searchParams.get('view'), who, new URL(request.url).searchParams.get('embed') === '1');
      if (seg[3] === 'submissions') return adminSubs(request, env, seg.slice(4));
    }
    return env.ASSETS.fetch(request);
  }
};
