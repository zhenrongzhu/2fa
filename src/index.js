import { parseInput, totp } from '../public/totp.js';

const NO_STORE = {
  'cache-control': 'no-store',
  'x-robots-tag': 'noindex',
  'referrer-policy': 'no-referrer',
};

function secretFromUrl(url) {
  let raw = url.pathname.slice(1);
  if (raw.startsWith('api/')) raw = raw.slice(4);
  try {
    raw = decodeURIComponent(raw);
  } catch {}
  // 支持 /otpauth://totp/...?secret=... 这种整条链接塞进路径的写法
  if (/^otpauth/i.test(raw)) return raw.replace(/^(otpauth(?:-migration)?):\/+/i, '$1://') + url.search;
  return raw;
}

function wantsHtml(req) {
  const accept = req.headers.get('accept') || '';
  return accept.includes('text/html');
}

async function compute(input, url) {
  const accounts = parseInput(input);
  if (!accounts.length) throw new Error('请提供密钥');
  const q = url.searchParams;
  return Promise.all(
    accounts.map(async (a) => {
      const opts = {
        digits: parseInt(q.get('digits') || a.digits || 6, 10),
        period: parseInt(q.get('period') || a.period || 30, 10),
        algorithm: q.get('algorithm') || q.get('algo') || a.algorithm || 'SHA1',
      };
      const r = await totp(a.secret, opts);
      return { issuer: a.issuer, account: a.account, secret: a.secret, ...r };
    })
  );
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);

    if (url.pathname === '/favicon.ico') return new Response(null, { status: 204 });

    // JSON API：/api?secret=XXX 或 /api/XXX
    if (url.pathname === '/api' || url.pathname.startsWith('/api/')) {
      const input = url.searchParams.get('secret') || url.searchParams.get('uri') || secretFromUrl(url);
      try {
        const data = await compute(input, url);
        return Response.json(data.length === 1 ? data[0] : data, {
          headers: { ...NO_STORE, 'access-control-allow-origin': '*' },
        });
      } catch (e) {
        return Response.json({ error: e.message }, { status: 400, headers: NO_STORE });
      }
    }

    const input = secretFromUrl(url);

    // 浏览器访问 /密钥：返回主页面，由前端读取路径并在本地计算
    if (wantsHtml(req) && !url.searchParams.has('raw')) {
      const page = await env.ASSETS.fetch(new Request(new URL('/', url), req));
      return new Response(page.body, {
        status: 200,
        headers: { 'content-type': 'text/html; charset=utf-8', ...NO_STORE },
      });
    }

    // curl / 脚本访问：直接返回纯文本验证码
    try {
      const data = await compute(input, url);
      const text = data.map((d) => (data.length > 1 ? `${d.issuer || ''} ${d.account || ''}\t${d.code}` : d.code)).join('\n');
      return new Response(text + '\n', {
        headers: { 'content-type': 'text/plain; charset=utf-8', ...NO_STORE },
      });
    } catch (e) {
      return new Response('错误：' + e.message + '\n', {
        status: 400,
        headers: { 'content-type': 'text/plain; charset=utf-8', ...NO_STORE },
      });
    }
  },
};
