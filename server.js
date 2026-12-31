// server.js
const express = require('express');
const crypto = require('crypto');
const app = express();

app.set('trust proxy', 1);
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.use(express.json({ limit: '32kb' }));

const PORT = process.env.PORT || 3000;
const CLIENT_ID     = process.env.DISCORD_CLIENT_ID;
const CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET;
const CONTENT_KEY   = process.env.CONTENT_KEY;

let ALLOWED = [];
try { ALLOWED = JSON.parse(process.env.ALLOWED || '[]'); }
catch (e) { console.error('ALLOWED 环境变量不是合法 JSON:', e.message); }

const REDIRECT_URI = process.env.DISCORD_REDIRECT_URI
  || (process.env.RENDER_EXTERNAL_URL
      ? `${process.env.RENDER_EXTERNAL_URL}/callback`
      : `http://localhost:${PORT}/callback`);

if (!CLIENT_ID || !CLIENT_SECRET || !CONTENT_KEY) {
  console.error('缺少环境变量：DISCORD_CLIENT_ID / DISCORD_CLIENT_SECRET / CONTENT_KEY');
  process.exit(1);
}

const KEY_FINGERPRINT = crypto.createHash('sha256').update(String(CONTENT_KEY)).digest('hex').slice(0, 16);

const stateStore = new Map();
const ipLastAuth = new Map();
const AUTH_COOLDOWN_MS = 3 * 60 * 1000;
const MAX_STATES = 2000;

app.get('/auth/discord', (req, res) => {
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  const now = Date.now();
  const last = ipLastAuth.get(ip) || 0;
  if (now - last < AUTH_COOLDOWN_MS) {
    const wait = Math.ceil((AUTH_COOLDOWN_MS - (now - last)) / 1000);
    return res.status(429).send(`Too many requests. Please wait ${wait}s.`);
  }
  ipLastAuth.set(ip, now);
  if (ipLastAuth.size > 5000) {
    const cutoff = now - AUTH_COOLDOWN_MS;
    for (const [k, v] of ipLastAuth) if (v < cutoff) ipLastAuth.delete(k);
  }

  const { state } = req.query;
  if (!state) return res.status(400).send('missing state');
  if (stateStore.size >= MAX_STATES) {
    const removeCount = Math.max(1, Math.floor(MAX_STATES * 0.2));
    for (const k of [...stateStore.keys()].slice(0, removeCount)) stateStore.delete(k);
  }

  stateStore.set(state, {
    verified: false, failed: false, message: '',
    token: null, contentKey: null, userId: null,
    refreshToken: null, expiresIn: null,
    verifiedAt: null, failedAt: null, createdAt: Date.now(),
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

    let userId = null;
    try {
      const userRes = await fetch('https://discord.com/api/v10/users/@me', { headers });
      const user = await userRes.json();
      if (user && user.id) userId = user.id;
    } catch (_) {}

    let passed = false;
    for (const item of ALLOWED) {
      const guildId = item.guildId || item.guild_id;
      const roleId = item.roleId || item.role_id;
      if (!guildId || !roleId) continue;
      const memberRes = await fetch(`https://discord.com/api/v10/users/@me/guilds/${guildId}/member`, { headers });
      if (memberRes.status !== 200) continue;
      const member = await memberRes.json();
      if (Array.isArray(member.roles) && member.roles.includes(roleId)) {
        passed = true;
        break;
      }
    }

    if (!passed) {
      stored.failed = true;
      stored.userId = userId;
      stored.failedAt = Date.now();
      stored.refreshToken = tokenData.refresh_token || null;
      stored.expiresIn = tokenData.expires_in || null;
      stored.message = '你的账号不在指定社区，或没有对应的身份组。';
      return res.send(page('❌ 验证失败', stored.message));
    }

    stored.verified = true;
    stored.failed = false;
    stored.message = '';
    stored.token = crypto.randomBytes(24).toString('hex');
    stored.contentKey = CONTENT_KEY;
    stored.userId = userId;
    stored.refreshToken = tokenData.refresh_token || null;
    stored.expiresIn = tokenData.expires_in || null;
    stored.verifiedAt = Date.now();
    res.send(page('✅ 验证通过', '请返回 SillyTavern，内容将自动加载。'));
  } catch (err) {
    stored.failed = true;
    stored.failedAt = Date.now();
    stored.message = err.message || '验证过程出错';
    res.status(500).send(page('⚠️ 验证出错', stored.message));
  }
});

app.get('/poll', (req, res) => {
  const stored = stateStore.get(req.query.state);
  res.json({
    verified: !!stored?.verified,
    failed: !!stored?.failed,
    message: stored?.message || '',
    token: stored?.token || null,
    contentKey: stored?.verified ? stored.contentKey : null,
    userId: stored?.userId || null,
    refreshToken: stored?.refreshToken || null,
    timestamp: stored?.verified ? stored.verifiedAt : (stored?.failed ? stored.failedAt : null),
    keyFingerprint: KEY_FINGERPRINT,
  });
});

app.post('/revalidate', async (req, res) => {
  const refreshToken = req.body?.refreshToken || req.body?.refresh_token;
  if (!refreshToken) {
    return res.json({ valid: false, reason: 'missing_refresh_token', message: '缺少 refresh_token', keyFingerprint: KEY_FINGERPRINT });
  }

  try {
    const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
      }),
    });
    const tokenData = await tokenRes.json();

    if (tokenData.error) {
      return res.json({
        valid: false,
        reason: 'refresh_token_invalid',
        message: tokenData.error_description || tokenData.error,
        keyFingerprint: KEY_FINGERPRINT,
      });
    }

    const newRefreshToken = tokenData.refresh_token || refreshToken;
    const headers = { Authorization: `Bearer ${tokenData.access_token}` };

    let userId = null;
    try {
      const userRes = await fetch('https://discord.com/api/v10/users/@me', { headers });
      const user = await userRes.json();
      if (user && user.id) userId = user.id;
    } catch (_) {}

    let passed = false;
    for (const item of ALLOWED) {
      const guildId = item.guildId || item.guild_id;
      const roleId = item.roleId || item.role_id;
      if (!guildId || !roleId) continue;
      const memberRes = await fetch(`https://discord.com/api/v10/users/@me/guilds/${guildId}/member`, { headers });
      if (memberRes.status !== 200) continue;
      const member = await memberRes.json();
      if (Array.isArray(member.roles) && member.roles.includes(roleId)) {
        passed = true;
        break;
      }
    }

    if (!passed) {
      return res.json({
        valid: false,
        reason: 'no_role',
        message: '你的账号不在指定社区，或没有对应的身份组。',
        userId,
        refreshToken: newRefreshToken,
        keyFingerprint: KEY_FINGERPRINT,
      });
    }

    return res.json({
      valid: true,
      reason: 'ok',
      userId,
      refreshToken: newRefreshToken,
      keyFingerprint: KEY_FINGERPRINT,
    });
  } catch (err) {
    return res.status(502).json({ valid: false, reason: 'network_error', message: err.message || 'revalidate failed' });
  }
});

app.get('/version', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json({ keyFingerprint: KEY_FINGERPRINT });
});

setInterval(() => {
  const cutoff = Date.now() - 60 * 60 * 1000;
  for (const [k, v] of stateStore) if (v.createdAt < cutoff) stateStore.delete(k);
}, 60 * 1000);

function page(title, body) {
  return `<!doctype html><html><body style="font-family:sans-serif;text-align:center;padding:40px"><h1>${title}</h1><p>${body}</p></body></html>`;
}

app.listen(PORT, '0.0.0.0', () => console.log(`Auth backend running on port ${PORT}`));