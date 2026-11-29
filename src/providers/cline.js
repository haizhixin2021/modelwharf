'use strict';
/**
 * Cline provider — Cline 是基于 workos 认证的 Agent 平台，提供少量免费模型（cline-free/*）
 * + Pass 订阅模型（cline-pass/*）+ 转发第三方模型（anthropic/*, openai/*, google/*, moonshotai/*…）。
 *
 * Upstream facts (as of 2026-11):
 *  - Chat (SSE): POST https://api.cline.bot/api/v1/chat/completions  — 标准 OpenAI 格式
 *  - Auth: Authorization: Bearer <workos:<jwt>>   (token 里自带 workos: 前缀，插件原样透传)
 *  - Token refresh: POST /api/v1/auth/refresh  body { refreshToken }
 *  - Plan usage: GET /api/v1/users/me/plan/usage-limits  → { data: { limits: [{type, percentUsed, resetsAt}] } }
 *  - Anonymous model catalog: GET /api/v1/ai/cline/recommended-models
 *      返回 { recommended: [...], free: [...], clinePass: [...] }  — 根级别，非 data.*
 *  - Account-scoped models: GET /api/v1/models  (需要 token)
 *  - Region blocking: 403 + body 含 region 关键词（不重试、不 refresh）
 *  - Device code 设备码 OAuth（完整实现）:
 *      authorize: POST https://api.workos.com/user_management/authorize/device
 *        Content-Type: application/x-www-form-urlencoded
 *        body: client_id=client_01K3A541FN8TA3EPPHTD2325AR   ← 固定 client_id
 *        返回: { device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval }
 *      poll: POST https://api.workos.com/user_management/authenticate
 *        body: grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=<code>&client_id=...
 *      成功: { access_token, refresh_token, token_type, expires_in }
 *      pending: 400 + { error: 'authorization_pending' | 'slow_down' }
 *
 * 参考：Ebony-Vinyl/dsh-our-free-model 中 cline product.js + adapter.js
 */
const { httpJson, httpRequest, config, logger } = require('../utils/http');
const { sseParse } = require('../utils/sse');

const HOST = 'https://api.cline.bot';
const WORKOS_BASE = 'https://api.workos.com';
const WORKOS_CLIENT_ID = 'client_01K3A541FN8TA3EPPHTD2325AR';

const PATHS = {
  chat: '/api/v1/chat/completions',
  models: '/api/v1/models',
  recommended: '/api/v1/ai/cline/recommended-models',
  refresh: '/api/v1/auth/refresh',
  planUsage: '/api/v1/users/me/plan/usage-limits',
  workosDeviceAuthorize: '/user_management/authorize/device',
  workosDeviceAuthenticate: '/user_management/authenticate',
};

const CLIENT_HEADERS = {
  'HTTP-Referer': 'https://cline.bot',
  'X-Title': 'Cline',
  'X-IS-MULTIROOT': 'false',
  'X-CLIENT-TYPE': 'cline-sdk',
};

// ---- 静态 fallback 表：唯一可靠的能力元数据（contextWindow / maxOutput / vision）----
const FALLBACK_MODELS = [
  // 免费档：cline-free/ 前缀 + nvidia/*-free
  { id: 'cline-free/nemotron-3.5-super-vl', name: 'Nemotron 3.5 Super VL', ctx: 1_048_576, maxOutput: 131_072, vision: true, free: true },
  { id: 'nvidia/nemotron-3.5-lightning-free', name: 'Nemotron 3.5 Lightning', ctx: 1_048_576, maxOutput: 131_072, vision: false, free: true },
  // Pass 档：无可靠 ctx 数据，只留 id（上游 recommended 接口会给 name）
  { id: 'cline-pass/deepseek-v4-pro', name: 'DeepSeek V4 Pro (Pass)', free: false },
  { id: 'cline-pass/glm-5.3', name: 'GLM 5.3 (Pass)', free: false },
  { id: 'cline-pass/kimi-k3', name: 'Kimi K3 (Pass)', free: false },
];

// region 阻断关键词（403 + 匹配 → 权限问题，不 refresh 不重试）
const REGION_MARKERS = ['not available in your region', 'access forbidden', 'region not supported', 'not available in your country'];

// quota/credit 关键词（用于 in-band 200 错误体，同样需要换账号）
const QUOTA_MARKERS = ['insufficient', 'quota', 'rate limit', 'too many requests', 'balance', 'credit', 'payment required', 'exceeded', '积分不足', '额度不足', '余额不足', '频率限制', '超出限制'];

const MAX_OUTPUT_TOKENS = 943_718;
const TOKEN_PREFIX = 'workos:';

// ---- helpers ----

/**
 * WorkOS authenticate 返回裸 JWT；Cline API 要求 `workos:` 前缀。
 * OAuth poll 写入 accessToken 时自动拼好前缀，手动粘贴也允许用户直接贴带前缀的完整串。
 */
function normalizeAccessToken(raw) {
  if (!raw) return '';
  const t = raw.trim();
  if (t.startsWith('Bearer ')) return t.slice(7).trim();
  if (t.startsWith(TOKEN_PREFIX)) return t;
  if (t.startsWith('eyJ')) return TOKEN_PREFIX + t;
  return t; // 原样透传（未知形态）
}

function isFreeModel(id, remoteFreeSet) {
  if (!id) return false;
  if (remoteFreeSet && remoteFreeSet.has(id)) return true;
  if (id.endsWith(':free')) return true;
  if (id.startsWith('cline-free/')) return true;
  if (FALLBACK_MODELS.some(m => m.id === id && m.free)) return true;
  return false;
}

function isRegionBlocked(status, body) {
  if (status !== 403) return false;
  const lower = String(body || '').toLowerCase();
  return REGION_MARKERS.some(m => lower.includes(m));
}

function isQuotaError(status, body) {
  if (status === 402 || status === 429) return true;
  const lower = String(body || '').toLowerCase();
  return QUOTA_MARKERS.some(m => lower.includes(m.toLowerCase()));
}

/** Map modelwharf 3-level reasoning to Cline reasoning_effort. */
function reasoningFor(level) {
  const map = { 1: 'low', 2: 'medium', 3: 'high' };
  return map[level] ?? 'high';
}

function chatHeaders(account) {
  const token = normalizeAccessToken(account.credentials.accessToken || account.credentials.token || '');
  return {
    'Content-Type': 'application/json',
    'Accept': 'text/event-stream',
    'Authorization': `Bearer ${token}`,
    ...CLIENT_HEADERS,
  };
}

function ensureTokenHeaders(account) {
  const token = normalizeAccessToken(account.credentials.accessToken || account.credentials.token || '');
  return {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
    'Authorization': `Bearer ${token}`,
    ...CLIENT_HEADERS,
  };
}

/** Refresh token if close to expiry. Persists back to DB on success. */
async function ensureToken(account) {
  const c = account.credentials;
  if (!c.refreshToken) return c.accessToken || c.token;
  const exp = c.expiresAt || 0;
  // refresh 5 minutes before expiry
  if (exp && Date.now() < exp - 5 * 60 * 1000) return c.accessToken || c.token;
  logger.info(`cline[${account.name}] refreshing token`);
  // 刷新端点需要驼峰 grantType + refreshToken（下划线 refresh_token 被拒绝）
  const r = await httpJson(`${HOST}${PATHS.refresh}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...CLIENT_HEADERS },
    body: { refreshToken: c.refreshToken, grantType: 'refresh_token' },
    timeoutMs: 15000,
  });
  if (r.status === 401 || r.status === 403) {
    throw Object.assign(new Error(`cline refresh ${r.status}: refresh_token 已过期，需重新登录`), { status: 401 });
  }
  if (r.status !== 200) {
    throw Object.assign(new Error(`cline refresh ${r.status}: ${JSON.stringify(r.json).slice(0, 200)}`), { status: r.status });
  }
  const inner = r.json?.data && typeof r.json.data === 'object' ? r.json.data : r.json;
  if (!inner?.accessToken) {
    throw Object.assign(new Error(`cline refresh 返回缺少 accessToken`), { status: 401 });
  }
  c.accessToken = normalizeAccessToken(inner.accessToken);
  if (inner.refreshToken) c.refreshToken = inner.refreshToken;
  // expiresAt 是毫秒级时间戳；expires_in 是秒数 refresh 不返回（access token 过期时间以 expiresAt 为准）
  c.expiresAt = inner.expiresAt ? Number(inner.expiresAt) : (inner.expires_in ? Date.now() + Number(inner.expires_in) * 1000 : null);
  // persist back
  const { db } = require('../store');
  db.prepare('UPDATE accounts SET credentials=? WHERE id=?').run(JSON.stringify(c), account.id);
  logger.info(`cline[${account.name}] token refreshed`);
  return c.accessToken;
}

// ---- exports ----

module.exports = {
  id: 'cline',
  label: 'Cline',
  homepage: 'https://cline.bot',
  accessMode: 'reverse',
  credFields: [
    { name: 'accessToken', label: 'Access Token (Bearer workos:<jwt>)', required: true, secret: true, placeholder: 'workos:eyJ...' },
    { name: 'refreshToken', label: 'Refresh Token（可选，自动续期）', secret: true },
  ],
  docs: 'Cline 的认证走 workos，token 形如 workos:<JWT>。获取方式：登录 app.cline.bot → 浏览器 DevTools → Application → Local Storage 或抓 network 请求头里的 Authorization。Cline 不公开 OAuth 设备码流程（device 端点返回 401），暂用手动粘贴。免费模型前缀 cline-free/* 和 nvidia/*-free。',

  async listModels(account) {
    const results = [];
    const added = new Set();

    // 1. Anonymous recommended endpoint — no token needed
    let freeIds = [];
    try {
      const r = await httpJson(`${HOST}${PATHS.recommended}`, {
        headers: { Accept: 'application/json', ...CLIENT_HEADERS },
        timeoutMs: 15000,
      });
      if (r.status === 200 && r.json) {
        freeIds = (r.json.free || []).map(x => typeof x === 'string' ? x : x.id).filter(Boolean);
      }
    } catch (e) {
      logger.warn(`cline anonymous models failed: ${e.message}`);
    }
    const freeSet = new Set(freeIds);

    // 2. Static fallback table — 只保留免费档（cline-free/*、nvidia/*-free）
    //    hasRemote 时还要与远端 freeIds 对齐，避免把已下架的 fallback 暴露出来
    const hasRemote = freeIds.length > 0;
    for (const m of FALLBACK_MODELS) {
      if (!m.free) continue;
      if (hasRemote && !freeSet.has(m.id)) continue;
      if (added.has(m.id)) continue;
      added.add(m.id);
      results.push({
        upstream: m.id,
        name: m.name || m.id,
        free: true,
        multiplier: 0,
        ctx: m.ctx || null,
        maxOutput: m.maxOutput || null,
        tags: ['free', m.vision ? 'vision' : null, m.ctx ? `${Math.round(m.ctx / 1000)}k` : null].filter(Boolean),
      });
    }

    // 3. Remote free ids not in fallback
    for (const id of freeIds) {
      if (added.has(id)) continue;
      added.add(id);
      results.push({ upstream: id, name: id, free: true, multiplier: 0, tags: ['free'] });
    }

    // 4. Account-scoped listing (needs token) — 只取免费模型做交集
    if (account?.credentials?.accessToken || account?.credentials?.token) {
      try {
        await ensureToken(account);
        const r = await httpJson(`${HOST}${PATHS.models}`, {
          headers: ensureTokenHeaders(account),
          timeoutMs: 15000,
        });
        if (r.status === 200) {
          const ids = (r.json?.data || r.json?.models || r.json || [])
            .map(x => typeof x === 'string' ? x : x.id).filter(Boolean);
          const keep = new Set([...freeIds, ...FALLBACK_MODELS.filter(m => m.free).map(m => m.id)]);
          for (const id of ids) {
            if (!keep.has(id)) continue;
            if (added.has(id)) continue;
            added.add(id);
            results.push({ upstream: id, name: id, free: true, multiplier: 0, tags: ['free'] });
          }
        }
      } catch (e) {
        logger.warn(`cline account models failed: ${e.message}`);
      }
    }

    if (!results.length) {
      // complete fallback — 仅免费档
      return ['cline-free/nemotron-3.5-super-vl', 'nvidia/nemotron-3.5-lightning-free']
        .map(id => ({ upstream: id, free: true, multiplier: 0 }));
    }
    return results;
  },

  async listOnlineModels(account) {
    const models = (await this.listModels(account)).filter(m => !m.static);
    if (!models.length) throw new Error('上游未返回可用模型（账号可能失效）');
    return {
      models: models.map(m => ({
        upstream: m.upstream,
        // 不指定 publicName → upsertCatalogRow 统一加 cline- 前缀
        free: !!m.free,
        multiplier: m.multiplier,
        tags: m.tags || [],
        ctx: m.ctx,
        maxOutput: m.maxOutput,
        online: true,
      })),
      replace: true,
      source: 'recommended-models',
    };
  },

  async checkAccount(account) {
    const c = account.credentials;
    if (!c.accessToken && !c.token) {
      return { ok: false, status: 'invalid', message: '缺少 access token' };
    }
    await ensureToken(account);
    // Verify by hitting plan usage endpoint
    const r = await httpJson(`${HOST}${PATHS.planUsage}`, {
      headers: ensureTokenHeaders(account),
      timeoutMs: 15000,
    });
    if (r.status === 401 || r.status === 403) {
      if (isRegionBlocked(r.status, r.text)) {
        return { ok: false, status: 'cooling', message: 'Cline 在当前区域不可用' };
      }
      return { ok: false, status: 'invalid', message: `auth ${r.status}` };
    }
    if (r.status !== 200) {
      return { ok: false, status: 'cooling', message: `plan/usage ${r.status}` };
    }
    const limits = r.json?.data?.limits || r.json?.limits || [];
    const summary = limits.map(l => {
      const pct = l.percentUsed != null ? Math.round(l.percentUsed) + '%' : '';
      const reset = l.resetsAt ? (l.resetsAt.length > 10 ? l.resetsAt.slice(0, 10) : l.resetsAt) : '';
      return `${l.type || '?'}: ${pct}${reset ? ' 重置 ' + reset : ''}`;
    }).join(' · ') || '已验证';

    return {
      ok: true,
      message: summary,
      extra: { limits },
    };
  },

  async *chat({ account, upstreamModel, messages, tools, params, signal, onUsage }) {
    await ensureToken(account);
    // Build body — standard OpenAI chat.completions shape
    const body = {
      model: upstreamModel,
      stream: true,
      messages: messages.map(m => {
        // canonical parts → OpenAI content array
        if (Array.isArray(m.parts)) {
          const content = m.parts.map(p => {
            if (p.type === 'image_url' || p.type === 'image') {
              return { type: 'image_url', image_url: p.url || p.image_url };
            }
            return { type: 'text', text: p.text || '' };
          });
          return { role: m.role, content };
        }
        if (Array.isArray(m.content)) {
          // already array of blocks
          return { role: m.role, content: m.content };
        }
        if (m.tool_calls?.length) {
          return {
            role: m.role,
            content: m.text || '',
            tool_calls: m.tool_calls.map(tc => ({
              index: tc.index ?? 0,
              id: tc.id,
              type: 'function',
              function: { name: tc.function?.name, arguments: tc.function?.arguments || '' },
            })),
          };
        }
        if (m.role === 'tool') {
          return { role: 'tool', content: m.text || '', tool_call_id: m.tool_call_id };
        }
        return { role: m.role, content: m.text || '' };
      }),
    };
    // optional params
    if (tools?.length) body.tools = tools;
    if (params?.tool_choice) body.tool_choice = params.tool_choice;
    if (params?.temperature != null) body.temperature = params.temperature;
    if (params?.top_p != null) body.top_p = params.top_p;
    if (params?.max_tokens != null) body.max_tokens = Math.min(params.max_tokens, MAX_OUTPUT_TOKENS);
    if (params?.stop) body.stop = params.stop;
    if (params?.seed != null) body.seed = params.seed;
    // reasoning_effort: Cline 原生支持，走模型名后缀映射（reasoningFor 1/2/3 → low/medium/high）
    const reasoningEffort = params?.reasoning != null ? reasoningFor(params.reasoning) : undefined;
    if (reasoningEffort) body.reasoning_effort = reasoningEffort;

    const resp = await httpRequest(`${HOST}${PATHS.chat}`, {
      method: 'POST',
      headers: chatHeaders(account),
      body,
      signal,
      timeoutMs: config.requestTimeoutMs,
    });
    if (resp.statusCode >= 400) {
      const text = await resp.body.text().catch(() => '');
      if (resp.statusCode === 401 || resp.statusCode === 403) {
        if (isRegionBlocked(resp.statusCode, text)) {
          // 区域阻断 ≠ token 失效，强制 cooling（否则会被 accounts 层 403 分支判成 invalid 永久下线）
          throw Object.assign(new Error(`Cline 区域阻断: ${text.slice(0, 200)}`), { status: 403, accountStatus: 'cooling' });
        }
        throw Object.assign(new Error(`cline chat auth ${resp.statusCode}: ${text.slice(0, 300)}`), { status: 401 });
      }
      if (isQuotaError(resp.statusCode, text)) {
        throw Object.assign(new Error(`cline chat quota ${resp.statusCode}: ${text.slice(0, 200)}`), { status: resp.statusCode });
      }
      throw Object.assign(new Error(`cline chat ${resp.statusCode}: ${text.slice(0, 300)}`), { status: resp.statusCode });
    }

    let inputTokens = 0, outputTokens = 0;
    let usageEmitted = false;
    let sawFinish = false;

    for await (const { event, data } of sseParse(resp.body)) {
      if (event) continue;
      if (data === '[DONE]') { sawFinish = true; break; }
      let ev; try { ev = JSON.parse(data); } catch { continue; }

      // upstream in-band error
      if (ev.error) {
        const msg = typeof ev.error === 'string' ? ev.error : (ev.error.message || JSON.stringify(ev.error));
        if (isQuotaError(200, msg)) {
          throw Object.assign(new Error(`cline chat in-band quota: ${msg.slice(0, 200)}`), { status: 402 });
        }
        throw Object.assign(new Error(`cline chat in-band error: ${msg.slice(0, 200)}`), { status: 502 });
      }

      const choice = ev.choices?.[0];
      if (!choice) {
        // usage-only frame
        if (ev.usage) {
          inputTokens = ev.usage.prompt_tokens || inputTokens;
          outputTokens = ev.usage.completion_tokens || outputTokens;
          onUsage?.({ input_tokens: inputTokens, output_tokens: outputTokens });
        }
        continue;
      }
      const d = choice.delta || {};
      const out = { choices: [{ index: choice.index ?? 0, delta: {} }] };
      if (d.content != null) out.choices[0].delta.content = d.content;
      if (d.reasoning_content != null) out.choices[0].delta.reasoning_content = d.reasoning_content;
      if (d.tool_calls?.length) out.choices[0].delta.tool_calls = d.tool_calls;
      if (choice.finish_reason) { out.choices[0].finish_reason = choice.finish_reason; sawFinish = true; }

      if (ev.usage) {
        inputTokens = ev.usage.prompt_tokens || inputTokens;
        outputTokens = ev.usage.completion_tokens || outputTokens;
        onUsage?.({ input_tokens: inputTokens, output_tokens: outputTokens });
        if (!usageEmitted) {
          usageEmitted = true;
          yield JSON.stringify({ usage: { prompt_tokens: inputTokens, completion_tokens: outputTokens } });
        }
      }
      yield JSON.stringify(out);
    }

    if (!usageEmitted && (inputTokens || outputTokens)) {
      onUsage?.({ input_tokens: inputTokens, output_tokens: outputTokens });
      yield JSON.stringify({ usage: { prompt_tokens: inputTokens, completion_tokens: outputTokens } });
    }
    if (!sawFinish) {
      yield JSON.stringify({ choices: [{ delta: {}, finish_reason: 'stop' }] });
    }
  },

  // ---- OAuth 2.0 Device Authorization Grant ----
  // WorkOS host，form-urlencoded（非 JSON），固定 client_id

  oauthPrefix: 'cline',

  async startOAuth() {
    const { httpJson } = require('../utils/http');
    const r = await httpJson(`${WORKOS_BASE}${PATHS.workosDeviceAuthorize}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: `client_id=${encodeURIComponent(WORKOS_CLIENT_ID)}`,
      timeoutMs: 15000,
    });
    if (r.status !== 200 || !r.json?.device_code) {
      const detail = r.json?.error_description || r.json?.error || '';
      throw new Error(`创建设备码会话失败 HTTP ${r.status}${detail ? ': ' + detail : ''}`);
    }
    // state = device_code；poll 直接拿来当 device_code 用
    return {
      state: r.json.device_code,
      authUrl: r.json.verification_uri_complete || r.json.verification_uri,
      hint: '在浏览器完成 Cline 账号登录授权（5 分钟内有效），本页会自动检测…',
    };
  },

  async pollOAuth(state) {
    const { httpJson } = require('../utils/http');
    const r = await httpJson(`${WORKOS_BASE}${PATHS.workosDeviceAuthenticate}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: [
        `grant_type=${encodeURIComponent('urn:ietf:params:oauth:grant-type:device_code')}`,
        `device_code=${encodeURIComponent(String(state || ''))}`,
        `client_id=${encodeURIComponent(WORKOS_CLIENT_ID)}`,
      ].join('&'),
      timeoutMs: 15000,
    });

    // Pending: 还没完成授权 或 限速
    if (r.status === 400) {
      const code = r.json?.error || '';
      if (code === 'authorization_pending' || code === 'slow_down') return { pending: true };
      // expired_token / access_denied / 其他 device flow 错误 → 继续让面板超时，别永久挂起
      return { pending: true };
    }
    if (r.status !== 200) return { pending: true }; // transient network hiccup

    const accessToken = r.json?.access_token;
    const refreshToken = r.json?.refresh_token;
    if (!accessToken) return { pending: true }; // 响应畸形，继续等

    const credentials = {
      accessToken: normalizeAccessToken(accessToken),
      refreshToken: refreshToken || null,
      expiresAt: r.json?.expires_in ? Date.now() + Number(r.json.expires_in) * 1000 : null,
    };

    // Fetch identity from Cline's own endpoint (workOS token may not carry profile directly)
    let identity = {};
    try {
      const { decodeJwtClaims } = require('../utils/jwt');
      const claims = decodeJwtClaims(accessToken) || {};
      identity = {
        uid: claims.sub || null,
        nickname: claims.nickname || claims.name || claims.preferred_username || null,
        email: claims.email || null,
      };
    } catch {}

    return { pending: false, credentials, identity };
  },
};
