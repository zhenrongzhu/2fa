// TOTP (RFC 6238) / HOTP (RFC 4226) 实现，基于 Web Crypto，Worker 与浏览器通用。

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function cleanSecret(s) {
  return String(s || '')
    .replace(/[\s\-_]/g, '')
    .replace(/=+$/, '')
    .toUpperCase();
}

export function isBase32(s) {
  const c = cleanSecret(s);
  return c.length >= 8 && /^[A-Z2-7]+$/.test(c);
}

export function base32Decode(s) {
  const c = cleanSecret(s);
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of c) {
    const idx = B32.indexOf(ch);
    if (idx === -1) throw new Error('密钥包含非法字符：' + ch);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

const ALGOS = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export function normalizeAlgo(a) {
  const k = String(a || 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!ALGOS[k]) throw new Error('不支持的算法：' + a);
  return k;
}

export async function hotp(keyBytes, counter, { digits = 6, algorithm = 'SHA1' } = {}) {
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setUint32(0, Math.floor(counter / 2 ** 32));
  view.setUint32(4, counter >>> 0);
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: ALGOS[normalizeAlgo(algorithm)] },
    false,
    ['sign']
  );
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
  const off = h[h.length - 1] & 0x0f;
  const bin =
    ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export async function totp(secret, { digits = 6, period = 30, algorithm = 'SHA1', time = Date.now() } = {}) {
  const key = typeof secret === 'string' ? base32Decode(secret) : secret;
  if (!key.length) throw new Error('密钥为空');
  const counter = Math.floor(time / 1000 / period);
  const code = await hotp(key, counter, { digits, algorithm });
  const remaining = period - (Math.floor(time / 1000) % period);
  return { code, remaining, period, digits, algorithm: normalizeAlgo(algorithm) };
}

// 解析 otpauth://totp/Issuer:account?secret=...&issuer=...&digits=...&period=...&algorithm=...
export function parseOtpauth(uri) {
  const u = new URL(uri.trim());
  if (u.protocol !== 'otpauth:') throw new Error('不是 otpauth:// 链接');
  const type = u.hostname || u.host;
  const label = decodeURIComponent(u.pathname.replace(/^\/+/, ''));
  const p = u.searchParams;
  let issuer = p.get('issuer') || '';
  let account = label;
  if (label.includes(':')) {
    const [i, ...rest] = label.split(':');
    issuer = issuer || i.trim();
    account = rest.join(':').trim();
  }
  return {
    type,
    issuer,
    account,
    secret: cleanSecret(p.get('secret') || ''),
    digits: parseInt(p.get('digits') || '6', 10),
    period: parseInt(p.get('period') || '30', 10),
    algorithm: normalizeAlgo(p.get('algorithm') || 'SHA1'),
    counter: parseInt(p.get('counter') || '0', 10),
  };
}

// 解析 Google Authenticator 导出的 otpauth-migration://offline?data=...（protobuf）
export function parseMigration(uri) {
  const u = new URL(uri.trim());
  const data = u.searchParams.get('data');
  if (!data) throw new Error('迁移链接缺少 data 参数');
  const b64 = data.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  const payload = readMessage(bytes);
  const ALG = { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512', 4: 'MD5' };
  const DIG = { 0: 6, 1: 6, 2: 8 };
  const TYPE = { 0: 'totp', 1: 'hotp', 2: 'totp' };
  return (payload[1] || []).map((raw) => {
    const m = readMessage(raw);
    const dec = new TextDecoder();
    const name = m[2] ? dec.decode(m[2][0]) : '';
    let issuer = m[3] ? dec.decode(m[3][0]) : '';
    let account = name;
    if (name.includes(':')) {
      const [i, ...rest] = name.split(':');
      issuer = issuer || i.trim();
      account = rest.join(':').trim();
    }
    return {
      type: TYPE[m[6]?.[0] ?? 2],
      issuer,
      account,
      secret: base32Encode(m[1][0]),
      algorithm: ALG[m[4]?.[0] ?? 1] === 'MD5' ? 'SHA1' : ALG[m[4]?.[0] ?? 1],
      digits: DIG[m[5]?.[0] ?? 1],
      period: 30,
      counter: m[7]?.[0] ?? 0,
    };
  });
}

function readMessage(bytes) {
  const out = {};
  let i = 0;
  const varint = () => {
    let r = 0;
    let shift = 0;
    let b;
    do {
      b = bytes[i++];
      r += (b & 0x7f) * 2 ** shift;
      shift += 7;
    } while (b & 0x80);
    return r;
  };
  while (i < bytes.length) {
    const tag = varint();
    const field = Math.floor(tag / 8);
    const wire = tag & 7;
    let val;
    if (wire === 0) val = varint();
    else if (wire === 2) {
      const len = varint();
      val = bytes.slice(i, i + len);
      i += len;
    } else if (wire === 1) {
      i += 8;
      continue;
    } else if (wire === 5) {
      i += 4;
      continue;
    } else throw new Error('protobuf 解析失败');
    (out[field] ||= []).push(val);
  }
  return out;
}

// 把任意输入（密钥 / otpauth / 迁移链接）解析成账户列表
export function parseInput(input) {
  const s = String(input || '').trim();
  if (!s) return [];
  if (/^otpauth-migration:/i.test(s)) return parseMigration(s);
  if (/^otpauth:/i.test(s)) return [parseOtpauth(s)];
  if (!isBase32(s)) throw new Error('无法识别：请输入 Base32 密钥、otpauth:// 链接或迁移链接');
  return [{ type: 'totp', issuer: '', account: '', secret: cleanSecret(s), digits: 6, period: 30, algorithm: 'SHA1' }];
}
