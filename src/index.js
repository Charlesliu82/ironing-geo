// 边缘鉴权（HTTP Basic Auth）—— 在 Cloudflare 边缘强制校验账号+密码后，才放行静态页面。
// 账号/密码不写在代码里，存为 Cloudflare 加密 Secret：USERNAME（可选，默认 admin）、PASSWORD（必填）。
const encoder = new TextEncoder();

function timingSafeEqual(a, b) {
  const ab = encoder.encode(a);
  const bb = encoder.encode(b);
  if (ab.byteLength !== bb.byteLength) return false;
  return crypto.subtle.timingSafeEqual(ab, bb);
}

const REALM = 'Ironing GEO - Private';

function unauthorized() {
  return new Response('需要登录 / Authentication required.', {
    status: 401,
    headers: {
      'WWW-Authenticate': `Basic realm="${REALM}", charset="UTF-8"`,
      'Cache-Control': 'no-store',
      'Content-Type': 'text/plain; charset=utf-8',
    },
  });
}

export default {
  async fetch(request, env) {
    const USER = env.USERNAME || 'admin';
    const PASS = env.PASSWORD;

    // 失败即关闭：未配置密码前，任何人都进不来（避免误开放）。
    if (!PASS) {
      return new Response('尚未设置密码：请在 Cloudflare 面板为该 Worker 添加加密 Secret「PASSWORD」后再访问。', {
        status: 503,
        headers: { 'Cache-Control': 'no-store', 'Content-Type': 'text/plain; charset=utf-8' },
      });
    }

    const header = request.headers.get('Authorization');
    if (!header || !header.startsWith('Basic ')) return unauthorized();

    let decoded;
    try {
      decoded = atob(header.slice(6));
    } catch (e) {
      return unauthorized();
    }

    const idx = decoded.indexOf(':');
    if (idx < 0) return unauthorized();
    const user = decoded.slice(0, idx);
    const pass = decoded.slice(idx + 1);

    const okUser = timingSafeEqual(USER, user);
    const okPass = timingSafeEqual(PASS, pass);
    if (!okUser || !okPass) return unauthorized();

    // 通过校验 → 返回静态资源（index.html 等）。
    const res = await env.ASSETS.fetch(request);
    const out = new Response(res.body, res);
    out.headers.set('Cache-Control', 'no-store');
    return out;
  },
};
