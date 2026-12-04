// API đăng nhập Google + đồng bộ tiến độ cho Hán Tự Mỗi Ngày.
// Chạy trên Cloudflare Pages Functions, dữ liệu lưu trong D1 (binding tên DB).
// Không cần secret: phiên đăng nhập là mã ngẫu nhiên, D1 chỉ lưu bản băm SHA-256 của mã.
//
// Biến môi trường (Pages > Settings > Variables):
//   GOOGLE_CLIENT_ID  OAuth Client ID loại "Web application" (không phải secret)
//   ADMIN_EMAIL       (tuỳ chọn) email admin, mặc định DEFAULT_ADMIN bên dưới
//
// Phân quyền: chỉ admin và các email admin đã thêm vào bảng allowed mới đăng nhập được.
// Gỡ email khỏi danh sách thì phiên của người đó hết hiệu lực ngay; tiến độ vẫn giữ trong D1.
//
// Các đường dẫn:
//   GET  /api/config        -> { clientId }
//   POST /api/login         <- JSON { credential } (popup) hoặc form credential + g_csrf_token (redirect)
//                              403 { error: 'not_allowed' } nếu email chưa được cấp quyền
//   POST /api/logout
//   GET  /api/me            -> { email, name, id, admin } | 401
//   GET  /api/progress      -> { data, updated } | 401
//   PUT  /api/progress      <- tiến độ (JSON có trường cards) -> { ok, updated } | 409 { data } nếu server mới hơn
//   GET  /api/admin/users   -> { admin, users: [{ email, added, lastLogin }] }      (chỉ admin)
//   POST /api/admin/users   <- { email } thêm quyền                                (chỉ admin)
//   POST /api/admin/remove  <- { email } gỡ quyền                                  (chỉ admin)

const DEFAULT_ADMIN = 'hathilam111@gmail.com';
const SESSION_DAYS = 180;
const MAX_BODY = 2_000_000; // 2MB, dư cho vài nghìn thẻ
const COOKIE = 'htmn_sid';
const NONCE_COOKIE = 'htmn_nonce';
const ISSUERS = ['accounts.google.com', 'https://accounts.google.com'];

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT, name TEXT, created INTEGER)`,
  `CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id)`,
  `CREATE TABLE IF NOT EXISTS progress (user_id TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS allowed (email TEXT PRIMARY KEY, added INTEGER NOT NULL)`,
];
let schemaReady = false;

export async function onRequest(ctx) {
  const { request, env } = ctx;
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api\/?/, '').replace(/\/$/, '');
  const m = request.method;
  try {
    if (path === 'config' && m === 'GET') {
      return json({ clientId: env.GOOGLE_CLIENT_ID || null });
    }
    if (!env.DB) return json({ error: 'Chưa gắn cơ sở dữ liệu D1 (binding DB).' }, 503);
    await ensureSchema(env.DB);

    if (path === 'login' && m === 'POST') return login(request, env, url);
    if (path === 'logout' && m === 'POST') return logout(request, env);

    const user = await currentUser(request, env);
    if (path === 'me' && m === 'GET') {
      return user ? json({ email: user.email, name: user.name, id: user.id, admin: user.admin }) : json({ error: 'Chưa đăng nhập' }, 401);
    }
    if (path.startsWith('admin/')) {
      if (!user) return json({ error: 'Chưa đăng nhập' }, 401);
      if (!user.admin) return json({ error: 'Chỉ admin mới dùng được' }, 403);
      if (path === 'admin/users' && m === 'GET') return listAllowed(env);
      if (path === 'admin/users' && m === 'POST') return addAllowed(request, env);
      if (path === 'admin/remove' && m === 'POST') return removeAllowed(request, env);
    }
    if (path === 'progress') {
      if (!user) return json({ error: 'Chưa đăng nhập' }, 401);
      if (m === 'GET') return getProgress(env, user);
      if (m === 'PUT') return putProgress(request, env, user);
    }
    return json({ error: 'Không tìm thấy' }, 404);
  } catch (e) {
    console.error(e);
    return json({ error: 'Lỗi máy chủ' }, 500);
  }
}

/* ---------- đăng nhập ---------- */

async function login(request, env, url) {
  if (!env.GOOGLE_CLIENT_ID) return json({ error: 'Chưa cấu hình GOOGLE_CLIENT_ID' }, 503);
  const type = request.headers.get('Content-Type') || '';
  let credential, isForm = false;
  if (type.includes('application/json')) {
    const body = await request.json().catch(() => ({}));
    credential = body.credential;
  } else if (type.includes('application/x-www-form-urlencoded')) {
    // Chế độ redirect: Google POST form từ accounts.google.com về đây.
    isForm = true;
    const form = await request.formData();
    credential = form.get('credential');
  } else {
    return json({ error: 'Sai định dạng' }, 415);
  }
  if (!credential || typeof credential !== 'string') {
    return isForm ? redirectTo('/#loginerr') : json({ error: 'Thiếu credential' }, 400);
  }

  const claims = await verifyGoogleIdToken(credential, env.GOOGLE_CLIENT_ID);
  if (!claims) {
    return isForm ? redirectTo('/#loginerr') : json({ error: 'Token Google không hợp lệ' }, 401);
  }
  // Chống login CSRF: trang app đặt cookie htmn_nonce (SameSite=None để đi kèm POST từ Google)
  // và truyền cùng nonce đó cho Google; token hợp lệ phải mang đúng nonce này.
  // (Cookie g_csrf_token của Google không được trình duyệt gửi kèm POST chéo site nên không dùng được.)
  const nonce = getCookie(request, NONCE_COOKIE);
  if (!nonce || !/^[0-9a-f]{32,64}$/.test(nonce) || claims.nonce !== nonce) {
    return isForm ? redirectTo('/#loginerr') : json({ error: 'Nonce không khớp' }, 400);
  }
  if (!claims.email || !(await isAllowed(env, claims.email))) {
    return isForm ? redirectTo('/#denied') : json({ error: 'not_allowed', email: claims.email || '' }, 403);
  }

  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO users (id, email, name, created) VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT(id) DO UPDATE SET email = excluded.email, name = excluded.name`
  ).bind(claims.sub, claims.email || '', claims.name || '', now).run();

  const token = randomHex(32);
  const expires = now + SESSION_DAYS * 864e5;
  await env.DB.batch([
    env.DB.prepare(`DELETE FROM sessions WHERE expires < ?1`).bind(now),
    env.DB.prepare(`INSERT INTO sessions (id, user_id, expires) VALUES (?1, ?2, ?3)`).bind(await sha256(token), claims.sub, expires),
  ]);

  const headers = new Headers();
  headers.append('Set-Cookie', `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`);
  headers.append('Set-Cookie', `${NONCE_COOKIE}=; Path=/api/login; Secure; SameSite=None; Max-Age=0`); // nonce dùng một lần
  headers.set('Cache-Control', 'no-store');
  if (isForm) {
    headers.set('Location', '/');
    return new Response(null, { status: 303, headers });
  }
  headers.set('Content-Type', 'application/json; charset=utf-8');
  return new Response(JSON.stringify({ email: claims.email, name: claims.name, id: claims.sub }), { status: 200, headers });
}

async function logout(request, env) {
  const token = getCookie(request, COOKIE);
  if (token) await env.DB.prepare(`DELETE FROM sessions WHERE id = ?1`).bind(await sha256(token)).run();
  return json({ ok: true }, 200, { 'Set-Cookie': `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0` });
}

async function currentUser(request, env) {
  const token = getCookie(request, COOKIE);
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  const row = await env.DB.prepare(
    `SELECT u.id, u.email, u.name, s.expires FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?1`
  ).bind(await sha256(token)).first();
  if (!row || row.expires < Date.now()) return null;
  // Kiểm tra quyền ở mỗi lượt gọi để admin gỡ quyền là có hiệu lực ngay.
  if (!(await isAllowed(env, row.email))) return null;
  row.admin = isAdminEmail(env, row.email);
  return row;
}

/* ---------- phân quyền ---------- */

function normEmail(e) {
  return String(e || '').trim().toLowerCase();
}

function adminEmail(env) {
  return normEmail(env.ADMIN_EMAIL || DEFAULT_ADMIN);
}

function isAdminEmail(env, email) {
  return normEmail(email) === adminEmail(env);
}

async function isAllowed(env, email) {
  const e = normEmail(email);
  if (!e) return false;
  if (e === adminEmail(env)) return true;
  return !!(await env.DB.prepare(`SELECT 1 FROM allowed WHERE email = ?1`).bind(e).first());
}

async function listAllowed(env) {
  const { results } = await env.DB.prepare(
    `SELECT a.email, a.added, (SELECT MIN(u.created) FROM users u WHERE lower(u.email) = a.email) AS joined
     FROM allowed a ORDER BY a.added DESC`
  ).all();
  return json({ admin: adminEmail(env), users: results || [] });
}

async function readEmail(request) {
  if (!(request.headers.get('Content-Type') || '').includes('application/json')) return null;
  const body = await request.json().catch(() => ({}));
  const e = normEmail(body.email);
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254 ? e : null;
}

async function addAllowed(request, env) {
  const e = await readEmail(request);
  if (!e) return json({ error: 'Email không hợp lệ' }, 400);
  if (e === adminEmail(env)) return json({ error: 'Đây là email admin, luôn có quyền' }, 400);
  await env.DB.prepare(`INSERT OR IGNORE INTO allowed (email, added) VALUES (?1, ?2)`).bind(e, Date.now()).run();
  return listAllowed(env);
}

async function removeAllowed(request, env) {
  const e = await readEmail(request);
  if (!e) return json({ error: 'Email không hợp lệ' }, 400);
  if (e === adminEmail(env)) return json({ error: 'Không thể gỡ quyền admin' }, 400);
  await env.DB.batch([
    env.DB.prepare(`DELETE FROM allowed WHERE email = ?1`).bind(e),
    env.DB.prepare(`DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE lower(email) = ?1)`).bind(e),
  ]);
  return listAllowed(env);
}

/* ---------- tiến độ ---------- */

async function getProgress(env, user) {
  const row = await env.DB.prepare(`SELECT data, updated FROM progress WHERE user_id = ?1`).bind(user.id).first();
  if (!row) return json({ data: null, updated: 0 });
  return json({ data: JSON.parse(row.data), updated: row.updated });
}

async function putProgress(request, env, user) {
  if (!(request.headers.get('Content-Type') || '').includes('application/json')) return json({ error: 'Sai định dạng' }, 415);
  const text = await request.text();
  if (text.length > MAX_BODY) return json({ error: 'Dữ liệu quá lớn' }, 413);
  let data;
  try { data = JSON.parse(text); } catch { return json({ error: 'JSON lỗi' }, 400); }
  if (!data || typeof data !== 'object' || typeof data.cards !== 'object') return json({ error: 'Không phải tiến độ của app' }, 400);
  const updated = Number(data.updated) || Date.now();

  // Chỉ ghi khi bản gửi lên không cũ hơn bản trên server, tránh máy cũ ghi đè máy mới.
  const res = await env.DB.prepare(
    `INSERT INTO progress (user_id, data, updated) VALUES (?1, ?2, ?3)
     ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated = excluded.updated
     WHERE excluded.updated >= progress.updated`
  ).bind(user.id, text, updated).run();

  if (res.meta && res.meta.changes === 0) {
    const row = await env.DB.prepare(`SELECT data, updated FROM progress WHERE user_id = ?1`).bind(user.id).first();
    return json({ error: 'Server có bản mới hơn', data: row ? JSON.parse(row.data) : null, updated: row ? row.updated : 0 }, 409);
  }
  return json({ ok: true, updated });
}

/* ---------- kiểm tra ID token của Google ---------- */

let jwksCache = { keys: null, exp: 0 };

async function googleKeys(force) {
  if (!force && jwksCache.keys && jwksCache.exp > Date.now()) return jwksCache.keys;
  const r = await fetch('https://www.googleapis.com/oauth2/v3/certs');
  if (!r.ok) throw new Error('Không tải được khoá Google');
  const { keys } = await r.json();
  const maxAge = Number(((r.headers.get('Cache-Control') || '').match(/max-age=(\d+)/) || [])[1]) || 3600;
  jwksCache = { keys, exp: Date.now() + maxAge * 1000 };
  return keys;
}

async function verifyGoogleIdToken(token, clientId) {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  let header, claims;
  try {
    header = JSON.parse(b64urlText(parts[0]));
    claims = JSON.parse(b64urlText(parts[1]));
  } catch { return null; }
  if (header.alg !== 'RS256' || !header.kid) return null;

  let jwk = (await googleKeys(false)).find(k => k.kid === header.kid);
  if (!jwk) jwk = (await googleKeys(true)).find(k => k.kid === header.kid); // khoá vừa xoay vòng
  if (!jwk) return null;

  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5', key, b64urlBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1])
  );
  if (!ok) return null;

  const now = Math.floor(Date.now() / 1000);
  if (!ISSUERS.includes(claims.iss)) return null;
  if (claims.aud !== clientId) return null;
  if (!claims.exp || claims.exp < now - 60) return null;
  if (!claims.sub) return null;
  if (claims.email && claims.email_verified === false) return null;
  return claims;
}

/* ---------- tiện ích ---------- */

async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch(SCHEMA.map(s => db.prepare(s)));
  schemaReady = true;
}

function json(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra },
  });
}

function redirectTo(location) {
  return new Response(null, { status: 303, headers: { Location: location } });
}

function getCookie(request, name) {
  const raw = request.headers.get('Cookie') || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return null;
}

function randomHex(n) {
  const b = crypto.getRandomValues(new Uint8Array(n));
  return [...b].map(x => x.toString(16).padStart(2, '0')).join('');
}

async function sha256(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map(x => x.toString(16).padStart(2, '0')).join('');
}

function b64urlBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}

function b64urlText(s) {
  return new TextDecoder().decode(b64urlBytes(s));
}
