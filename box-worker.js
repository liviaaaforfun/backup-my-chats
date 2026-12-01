// 對話備份閱讀器：存檔碼寄物箱（Cloudflare Worker）
// 伺服器只收到「已在使用者裝置上加密」的資料，看不到內容，也拿不到存檔碼。
// 每份資料 3 天後由 KV 自動刪除。

const ORIGINS = ['https://liviaaaforfun.github.io'];
const LOCAL = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/;
const TTL = 3 * 24 * 60 * 60;          // 3 天（秒）
const MAX = 10 * 1024 * 1024;          // 10 MB
const ID_RE = /^[0-9a-f]{32}$/;
const DEL_RE = /^[0-9a-f]{64}$/;

function corsHeaders(origin) {
  return {
    'Access-Control-Allow-Origin': origin,
    'Vary': 'Origin',
    'Access-Control-Allow-Methods': 'GET, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-Del',
    'Access-Control-Expose-Headers': 'X-Expires',
    'Access-Control-Max-Age': '86400',
  };
}

function json(body, status, origin, extra) {
  return new Response(JSON.stringify(body), {
    status,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, origin ? corsHeaders(origin) : {}, extra || {}),
  });
}

async function sha256hex(s) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const allowed = ORIGINS.includes(origin) || LOCAL.test(origin);
    if (!allowed) return json({ error: 'forbidden' }, 403);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin) });

    const url = new URL(req.url);
    const m = url.pathname.match(/^\/box\/([^/]+)$/);
    if (!m || !ID_RE.test(m[1])) return json({ error: 'not_found' }, 404, origin);
    const id = m[1];

    // 選用：如果有設定 Rate Limiting 綁定，就限制同一個 IP 的次數
    if (env.RL) {
      const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
      const { success } = await env.RL.limit({ key: ip + ':' + req.method });
      if (!success) return json({ error: 'too_many' }, 429, origin);
    }

    if (req.method === 'PUT') {
      const del = (req.headers.get('X-Del') || '').toLowerCase();
      if (!DEL_RE.test(del)) return json({ error: 'bad_request' }, 400, origin);
      const len = +(req.headers.get('Content-Length') || 0);
      if (len > MAX) return json({ error: 'too_large', max: MAX }, 413, origin);
      const buf = await req.arrayBuffer();
      if (!buf.byteLength) return json({ error: 'bad_request' }, 400, origin);
      if (buf.byteLength > MAX) return json({ error: 'too_large', max: MAX }, 413, origin);
      if (await env.BOX.get(id, 'stream')) return json({ error: 'exists' }, 409, origin);
      const exp = Date.now() + TTL * 1000;
      await env.BOX.put(id, buf, { expirationTtl: TTL, metadata: { del: await sha256hex(del), exp, size: buf.byteLength } });
      return json({ ok: true, expires: exp }, 201, origin);
    }

    if (req.method === 'GET') {
      const r = await env.BOX.getWithMetadata(id, 'arrayBuffer');
      if (!r || !r.value) return json({ error: 'not_found' }, 404, origin);
      return new Response(r.value, {
        status: 200,
        headers: Object.assign({ 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'X-Expires': String((r.metadata && r.metadata.exp) || '') }, corsHeaders(origin)),
      });
    }

    if (req.method === 'DELETE') {
      const del = (req.headers.get('X-Del') || '').toLowerCase();
      if (!DEL_RE.test(del)) return json({ error: 'bad_request' }, 400, origin);
      const r = await env.BOX.getWithMetadata(id, 'stream');
      if (!r || !r.value) return json({ ok: true, gone: true }, 200, origin);
      try { await r.value.cancel(); } catch (e) {}
      if (!r.metadata || r.metadata.del !== await sha256hex(del)) return json({ error: 'forbidden' }, 403, origin);
      await env.BOX.delete(id);
      return json({ ok: true }, 200, origin);
    }

    return json({ error: 'method' }, 405, origin);
  },
};
