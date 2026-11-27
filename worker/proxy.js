// VIKST CRO audit - fetch proxy (Cloudflare Worker, free plan).
// Browsers can't read other sites' HTML (CORS), so the audit page asks this worker
// to fetch a store's public pages. GET /?url=https://store.com/path
// Locked to the audit page's origin, public http(s) pages only, text only, 4 MB cap.

const ALLOWED_ORIGINS = ['https://viktormoller.github.io', 'https://settimith.github.io', 'null', 'http://localhost', 'http://127.0.0.1'];
const UA = 'VIKST-CRO-Audit/1.0 (public-page conversion audit)';
const MAX_BYTES = 4 * 1024 * 1024;

export default {
  async fetch(req) {
    const origin = req.headers.get('Origin') || '';
    const ok = ALLOWED_ORIGINS.some(o => origin === o || (o.startsWith('http://') && origin.startsWith(o + ':')));
    const cors = {
      'Access-Control-Allow-Origin': ok ? origin : ALLOWED_ORIGINS[0],
      'Access-Control-Expose-Headers': 'X-Status, X-Final-Url',
      'Vary': 'Origin',
    };
    if (req.method === 'OPTIONS') return new Response(null, { headers: { ...cors, 'Access-Control-Allow-Methods': 'GET' } });
    if (!ok) return new Response('Origin not allowed', { status: 403, headers: cors });
    if (req.method !== 'GET') return new Response('GET only', { status: 405, headers: cors });

    let target;
    try { target = new URL(new URL(req.url).searchParams.get('url')); } catch { return new Response('Bad url', { status: 400, headers: cors }); }
    const h = target.hostname;
    if (!/^https?:$/.test(target.protocol) || target.port || target.username
        || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal') || !h.includes('.')
        || /^(\d+\.){3}\d+$/.test(h) || h.includes(':')) {
      return new Response('Public store URLs only', { status: 400, headers: cors });
    }

    let res;
    try {
      res = await fetch(target.toString(), { redirect: 'follow', headers: { 'User-Agent': UA, 'Accept-Language': 'en', 'Accept': 'text/html,application/json;q=0.9,*/*;q=0.5' } });
    } catch (e) {
      return new Response(String(e), { status: 502, headers: { ...cors, 'X-Status': '0' } });
    }
    const type = res.headers.get('Content-Type') || '';
    if (type && !/text|json|xml/.test(type)) {
      return new Response('', { headers: { ...cors, 'X-Status': String(res.status), 'X-Final-Url': res.url } });
    }
    const buf = await res.arrayBuffer();
    const body = buf.byteLength > MAX_BYTES ? buf.slice(0, MAX_BYTES) : buf;
    return new Response(body, {
      headers: { ...cors, 'Content-Type': 'text/plain; charset=utf-8', 'X-Status': String(res.status), 'X-Final-Url': res.url, 'Cache-Control': 'no-store' },
    });
  },
};
