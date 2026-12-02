/* Посредник дашборда (Cloudflare Worker): постоянный вход через Google и доход Mediavine.
   Секреты задаются в Cloudflare, в коде их нет:
     GOOGLE_SECRET  — Client secret того же OAuth-клиента
     SESSION_KEY    — длинная случайная строка; сменишь её — все устройства выйдут
     ALLOWED_EMAILS — почта Google, которой можно входить (несколько — через запятую)
     MV_TOKEN       — ключ Mediavine (mv_pat_…), необязательно: без него работает всё, кроме дохода */
const ORIGIN = 'https://alena-shilkina.github.io';
const APP = ORIGIN + '/ga4.github.io/ga4-dashboard-v4.html';
const CLIENT_ID = '37093972307-ee4j3g79hd861aqv62f0nni86crojs3q.apps.googleusercontent.com';
const SCOPE = 'openid email https://www.googleapis.com/auth/analytics.readonly';
const MV = 'https://publisher-api.mediavine.com';

const HEADERS = {
  'Access-Control-Allow-Origin': ORIGIN,
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization',
  'Access-Control-Max-Age': '86400',
  'Vary': 'Origin',
  'Cache-Control': 'no-store'
};
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { ...HEADERS, 'Content-Type': 'application/json' } });
const go = (url, cookie) => new Response(null, {
  status: 302, headers: { Location: url, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'Set-Cookie': cookie }
});
const cookie = (v, age) => `st=${v}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Lax`;

const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
async function aes(env) {
  const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(env.SESSION_KEY));
  return crypto.subtle.importKey('raw', h, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
/* Сессия — зашифрованный refresh token Google; расшифровать её может только посредник. */
async function seal(env, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const c = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aes(env), new TextEncoder().encode(JSON.stringify(data)));
  return b64(iv) + '.' + b64(c);
}
const emails = env => String(env.ALLOWED_EMAILS).toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
async function session(request, env) {
  const m = /^Bearer ([\w-]+)\.([\w-]+)$/.exec(request.headers.get('Authorization') || '');
  if (!m) return null;
  try {
    const p = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(m[1]) }, await aes(env), unb64(m[2]));
    const s = JSON.parse(new TextDecoder().decode(p));
    return emails(env).includes(s.email) ? s : null;
  } catch (e) { return null; }
}
const google = body => fetch('https://oauth2.googleapis.com/token', {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ client_id: CLIENT_ID, ...body }).toString()
});

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: HEADERS });
    if (request.method !== 'GET') return json({ error: 'method' }, 405);
    try {
      const miss = ['GOOGLE_SECRET', 'SESSION_KEY', 'ALLOWED_EMAILS'].filter(k => !env[k]);
      if (miss.length) return json({ error: 'В Cloudflare не задано: ' + miss.join(', ') }, 500);
      const u = new URL(request.url), redirect = u.origin + '/callback';

      /* ---- вход ---- */
      if (u.pathname === '/login') {
        const st = b64(crypto.getRandomValues(new Uint8Array(24)));
        return go('https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
          client_id: CLIENT_ID, redirect_uri: redirect, response_type: 'code', scope: SCOPE,
          access_type: 'offline', prompt: 'select_account consent', state: st
        }), cookie(st, 600));
      }
      if (u.pathname === '/callback') {
        const fail = t => go(APP + '#err=' + encodeURIComponent(t), cookie('', 0));
        const st = (/(?:^|;\s*)st=([\w-]+)/.exec(request.headers.get('Cookie') || '') || [])[1];
        if (!st || st !== u.searchParams.get('state')) return fail('Вход устарел, попробуй ещё раз');
        const code = u.searchParams.get('code');
        if (!code) return fail('Вход отменён');
        const r = await google({ client_secret: env.GOOGLE_SECRET, code, redirect_uri: redirect, grant_type: 'authorization_code' });
        if (!r.ok) return fail('Google не принял вход, проверь GOOGLE_SECRET');
        const t = await r.json();
        /* id_token получен напрямую от Google по HTTPS, поэтому подпись не перепроверяем */
        const id = JSON.parse(new TextDecoder().decode(unb64(t.id_token.split('.')[1])));
        const email = String(id.email || '').toLowerCase();
        if (id.aud !== CLIENT_ID || id.email_verified !== true || !emails(env).includes(email)) return fail('Этому аккаунту вход закрыт');
        if (!t.refresh_token) return fail('Google не дал постоянный вход, попробуй ещё раз');
        return go(APP + '#s=' + await seal(env, { email, rt: t.refresh_token }), cookie('', 0));
      }

      /* ---- всё остальное только со своей сессией ---- */
      const s = await session(request, env);
      if (!s) return json({ error: 'Нужно войти' }, 401);

      if (u.pathname === '/token') {
        const r = await google({ client_secret: env.GOOGLE_SECRET, refresh_token: s.rt, grant_type: 'refresh_token' });
        const t = await r.json();
        if (!r.ok) return t.error === 'invalid_grant' ? json({ error: 'Вход истёк' }, 401) : json({ error: 'Google временно недоступен' }, 502);
        return json({ access_token: t.access_token, expires_in: t.expires_in });
      }

      if (!env.MV_TOKEN) return json({ error: 'ключ Mediavine ещё не подключён' }, 503);
      let path;
      if (u.pathname === '/sites') path = '/v1/me';
      else if (u.pathname === '/earnings') {
        const id = u.searchParams.get('site_id') || '';
        const a = u.searchParams.get('start_date') || '', b = u.searchParams.get('end_date') || '';
        const date = /^\d{4}-\d{2}-\d{2}$/;
        if (!/^\d{1,10}$/.test(id) || !date.test(a) || !date.test(b)) return json({ error: 'Неверные параметры' }, 400);
        path = `/v1/site-reports/${id}/earnings?start_date=${a}&end_date=${b}`;
      } else return json({ error: 'not found' }, 404);

      const r = await fetch(MV + path, { headers: { Authorization: 'Bearer ' + env.MV_TOKEN } });
      if (!r.ok) return json({ error: r.status === 401 ? 'Mediavine не принял ключ' : 'Mediavine ответил ошибкой ' + r.status }, 502);
      const d = await r.json();
      return json(path === '/v1/me' ? { sites: d.sites } : d);
    } catch (e) {
      return json({ error: 'Посредник не смог получить данные' }, 502);
    }
  }
};
