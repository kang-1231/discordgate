// server.js
const express = require('express');
const crypto = require('crypto');

const app = express();

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

const PORT = process.env.PORT || 3000;

// 从 Render 环境变量读取配置
const CLIENT_ID     = process.env.DISCORD_CLIENT_ID;
const CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET;
const CONTENT_KEY   = process.env.CONTENT_KEY;

// ALLOWED 环境变量必须是严格 JSON 数组，例如：
// [{"guildId":"123","roleId":"456"}]
let ALLOWED = [];
try {
  ALLOWED = JSON.parse(process.env.ALLOWED || '[]');
} catch (e) {
  console.error('ALLOWED 环境变量不是合法 JSON:', e.message);
}

// 自动适配：Render 会自动提供 RENDER_EXTERNAL_URL
const REDIRECT_URI = process.env.DISCORD_REDIRECT_URI
  || (process.env.RENDER_EXTERNAL_URL
      ? `${process.env.RENDER_EXTERNAL_URL}/callback`
      : `http://localhost:${PORT}/callback`);

if (!CLIENT_ID || !CLIENT_SECRET || !CONTENT_KEY) {
  console.error('缺少环境变量：DISCORD_CLIENT_ID / DISCORD_CLIENT_SECRET / CONTENT_KEY');
  process.exit(1);
}

const stateStore = new Map();

// 1. 发起 Discord 授权
app.get('/auth/discord', (req, res) => {
  const { state } = req.query;
  if (!state) return res.status(400).send('missing state');

  stateStore.set(state, {
    verified: false,
    token: null,
    contentKey: null,
    userId: null,
    createdAt: Date.now(),
  });

  const url = 'https://discord.com/api/oauth2/authorize?' + new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: 'identify guilds.members.read',
    state,
  });
  res.redirect(url);
});

// 2. Discord 回调
app.get('/callback', async (req, res) => {
  const { code, state } = req.query;
  const stored = stateStore.get(state);
  if (!stored) return res.status(400).send('Invalid state');

  try {
    const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        scope: 'identify guilds.members.read',
      }),
    });
    const tokenData = await tokenRes.json();
    if (tokenData.error) throw new Error(tokenData.error_description || 'token exchange failed');

    const headers = { Authorization: `Bearer ${tokenData.access_token}` };

    // 检查是否满足任意一组社区/身份组
    let passed = false;
    for (const item of ALLOWED) {
      const guildId = item.guildId;
      const roleId = item.roleId;
      if (!guildId || !roleId) continue;

      const memberRes = await fetch(
        `https://discord.com/api/v10/users/@me/guilds/${guildId}/member`,
        { headers }
      );
      if (memberRes.status !== 200) continue;
      const member = await memberRes.json();
      if (Array.isArray(member.roles) && member.roles.includes(roleId)) {
        passed = true;
        break;
      }
    }

    if (!passed) {
      return res.send(page('❌ 验证失败', '你的账号不满足任意一组社区/身份组要求。'));
    }

    // 拿 Discord 数字 ID，用于后续水印溯源
    const userRes = await fetch('https://discord.com/api/v10/users/@me', { headers });
    const user = await userRes.json();

    stored.verified = true;
    stored.token = crypto.randomBytes(24).toString('hex');
    stored.contentKey = CONTENT_KEY;
    stored.userId = user.id;

    res.send(page('✅ 验证通过', '请返回 SillyTavern，内容将自动加载。'));
  } catch (err) {
    res.status(500).send(page('⚠️ 验证出错', err.message));
  }
});

// 3. 脚本轮询结果
app.get('/poll', (req, res) => {
  const stored = stateStore.get(req.query.state);
  res.json({
    verified: !!stored?.verified,
    token: stored?.token || null,
    contentKey: stored?.verified ? stored.contentKey : null,
    userId: stored?.verified ? stored.userId : null,
  });
});

// 定期清理过期 state
setInterval(() => {
  const cutoff = Date.now() - 15 * 60 * 1000;
  for (const [key, value] of stateStore) {
    if (value.createdAt < cutoff) stateStore.delete(key);
  }
}, 60 * 1000);

function page(title, body) {
  return `<!doctype html><html><body style="font-family:sans-serif;text-align:center;padding:40px">
    <h1>${title}</h1><p>${body}</p></body></html>`;
}

app.listen(PORT, '0.0.0.0', () => console.log(`Auth backend running on port ${PORT}`));