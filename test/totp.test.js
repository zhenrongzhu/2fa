import assert from 'node:assert/strict';
import { totp, base32Encode, parseInput } from '../public/totp.js';

// RFC 6238 附录 B 测试向量
const enc = (s) => base32Encode(new TextEncoder().encode(s));
const k1 = enc('12345678901234567890');
const k256 = enc('12345678901234567890123456789012');
const k512 = enc('1234567890123456789012345678901234567890123456789012345678901234');
const cases = [
  [59, '94287082', '46119246', '90693936'],
  [1111111109, '07081804', '68084774', '25091201'],
  [1234567890, '89005924', '91819424', '93441116'],
  [20000000000, '65353130', '77737706', '47863826'],
];
for (const [t, s1, s256, s512] of cases) {
  const o = { digits: 8, time: t * 1000 };
  assert.equal((await totp(k1, { ...o, algorithm: 'SHA1' })).code, s1);
  assert.equal((await totp(k256, { ...o, algorithm: 'SHA256' })).code, s256);
  assert.equal((await totp(k512, { ...o, algorithm: 'SHA512' })).code, s512);
}

const [a] = parseInput('otpauth://totp/GitHub:me@x.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=8');
assert.equal(a.issuer, 'GitHub');
assert.equal(a.account, 'me@x.com');
assert.equal(a.digits, 8);
assert.equal(parseInput('jbsw y3dp ehpk 3pxp')[0].secret, 'JBSWY3DPEHPK3PXP');

// Google Authenticator 迁移链接（secret=Hello!\xde\xad\xbe\xef, name=test, issuer=Issuer）
const mig = parseInput('otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZSABKAEwAhABGAEgAA%3D%3D');
assert.equal(mig[0].secret, 'JBSWY3DPEHPK3PXP');
assert.equal(mig[0].issuer, 'Example');
assert.equal(mig[0].account, 'alice@google.com');
console.log('all tests passed');
