# 2FA

在线 2FA（TOTP）验证码工具，部署在 Cloudflare Workers：<https://2fa.molibobo.com>

## 用法

- **主页输入**：粘贴 Base32 密钥，立即得到 6 位验证码（带倒计时和下一个验证码）。
- **网址直达**：访问 `https://2fa.molibobo.com/你的密钥`，打开即显示验证码。
- **命令行**：`curl https://2fa.molibobo.com/你的密钥` 直接返回纯文本验证码。
- **JSON API**：`https://2fa.molibobo.com/api?secret=你的密钥`。
- **解析密钥**：支持 `otpauth://totp/...` 链接、Google 验证器导出的 `otpauth-migration://...` 链接（批量解出所有账户的明文密钥），以及二维码图片（上传 / 粘贴 / 拖入 / 摄像头扫码）。
- **高级参数**：`?digits=8&period=60&algorithm=SHA256`，或在页面 ⚙️ 中设置。

主页面的计算全部在浏览器本地完成，密钥不会上传。注意：把密钥放进网址时，它会出现在浏览器历史记录里，curl/API 方式会经过服务器（不记录、不缓存）。

## 开发

```bash
npm install
npm run dev      # 本地预览
npm test         # RFC 6238 测试向量
npm run deploy   # 手动部署到 Cloudflare（推送到 main 会自动部署）
```
