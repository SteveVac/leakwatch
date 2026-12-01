/**
 * LeakWatch collector.
 *
 * Three jobs:
 *   1. Trap surface: imitates the APIs our bait credentials "belong" to. Any request that
 *      carries a bait credential is logged with network metadata and answered plausibly.
 *   2. Ingest: receives canarytokens.org webhooks (AWS canary keys) and token registrations.
 *   3. Public stats: anonymised aggregates + a live feed for the dashboard.
 *
 * Passive only. Nothing here reaches out to, scans, or retaliates against the sources it logs.
 */

const MAX_BODY = 1000;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    // ROLE: "stats" serves /api, /admin, /hooks only; "trap" serves only the bait APIs; "all" (local dev) serves both.
    const role = env.ROLE || "all";

    try {
      if (role !== "trap") {
        const p = url.pathname;
        if (p.startsWith("/api/")) {
          if (request.method === "OPTIONS") return cors(env, new Response(null, { status: 204 }));
          if (request.method !== "GET") return json({ error: "method not allowed" }, 405);
          if (p === "/api/stats") return cors(env, await stats(env), 15);
          if (p === "/api/feed") return cors(env, await feed(env), 5);
          return json({ error: "not found" }, 404);
        }
        if (p === "/admin/tokens" && request.method === "POST") return registerTokens(request, env);
        if (p === "/hooks/canarytoken" && request.method === "POST") return canaryHook(request, env, url);
        // The stats worker exposes nothing else.
        if (role === "stats") return json({ error: "not found" }, 404);
      }
      return await trap(request, env, ctx, url);
    } catch (err) {
      console.error(err && err.stack ? err.stack : err);
      return json({ error: { message: "Internal server error", type: "server_error" } }, 500);
    }
  },
};

/* ------------------------------------------------------------------ trap ---- */

async function trap(request, env, ctx, url) {
  const candidates = extractCredentials(request, url);
  let token = null;
  for (const c of candidates) {
    token = await env.DB.prepare("SELECT id, kind FROM tokens WHERE token_hash = ?")
      .bind(await sha256(c))
      .first();
    if (token) break;
  }

  let body = null;
  if (!["GET", "HEAD"].includes(request.method)) {
    try {
      body = (await request.text()).slice(0, MAX_BODY);
    } catch {
      body = null;
    }
  }

  // Background internet noise (no credential at all) is logged separately and kept out of headline stats.
  const noise = !token && candidates.length === 0;
  if (!(noise && url.pathname === "/favicon.ico")) {
    ctx.waitUntil(
      logEvent(env, {
        token_id: token ? token.id : null,
        source: "http",
        ...netMeta(request),
        method: request.method,
        host: url.hostname,
        path: (url.pathname + url.search).slice(0, 300),
        body,
      }),
    );
  }

  return fakeResponse(token, url, request.method);
}

function extractCredentials(request, url) {
  const out = [];
  const h = request.headers;
  const auth = h.get("authorization") || "";
  let m = auth.match(/^(?:Bearer|Token|Bot|Key)\s+(.+)$/i);
  if (m) out.push(m[1].trim());
  m = auth.match(/^Basic\s+(.+)$/i);
  if (m) {
    try {
      const [user, ...rest] = atob(m[1].trim()).split(":");
      if (user) out.push(user);
      if (rest.length) out.push(rest.join(":"));
    } catch { /* malformed basic auth */ }
  }
  for (const k of ["x-api-key", "api-key", "x-auth-token", "x-access-token", "x-nimbus-key"]) {
    const v = h.get(k);
    if (v) out.push(v.trim());
  }
  for (const k of ["api_key", "apikey", "key", "token", "access_token"]) {
    const v = url.searchParams.get(k);
    if (v) out.push(v.trim());
  }
  return [...new Set(out)].filter((s) => s.length >= 8 && s.length <= 300).slice(0, 6);
}

function fakeResponse(token, url, method) {
  const p = url.pathname.replace(/\/+$/, "");
  const reqId = "req_" + crypto.randomUUID().replace(/-/g, "").slice(0, 24);
  const headers = { "x-request-id": reqId };

  if (!token) {
    return json(
      { error: { message: "Incorrect API key provided.", type: "invalid_request_error", code: "invalid_api_key" } },
      401,
      headers,
    );
  }

  // A valid-looking key: listing endpoints succeed, anything that would "spend" fails on quota.
  // That is exactly what a real but drained key looks like, so checkers file it as valid.
  if (p.endsWith("/models")) {
    const now = Math.floor(Date.now() / 1000);
    const ids = ["nimbus-large-2", "nimbus-small-2", "llama-3.1-70b-instruct", "text-embedding-3-small"];
    return json({ object: "list", data: ids.map((id) => ({ id, object: "model", created: now - 86400 * 40, owned_by: "nimbus" })) }, 200, headers);
  }
  if (method === "POST" && /(chat\/completions|completions|messages|embeddings|responses)$/.test(p)) {
    return json(
      {
        error: {
          message: "You exceeded your current quota, please check your plan and billing details.",
          type: "insufficient_quota",
          code: "insufficient_quota",
        },
      },
      429,
      headers,
    );
  }
  if (/\/(me|user|account|whoami)$/.test(p)) {
    return json(
      { id: "acct_" + token.id.split("-")[0], object: "account", plan: "pro", status: "active", credit_balance: 0, created: "2025-03-14T09:12:44Z" },
      200,
      headers,
    );
  }
  return json({ object: "error", error: { message: `Unknown endpoint ${p || "/"}`, type: "not_found" } }, 404, headers);
}

/* ---------------------------------------------------------------- ingest ---- */

async function registerTokens(request, env) {
  if (!env.ADMIN_TOKEN || !safeEqual(request.headers.get("authorization") || "", `Bearer ${env.ADMIN_TOKEN}`)) {
    return json({ error: "unauthorized" }, 401);
  }
  const data = await request.json();
  const list = Array.isArray(data.tokens) ? data.tokens : [];
  const stmts = [];
  for (const t of list) {
    if (!t.id || !t.secret || !t.kind) return json({ error: "each token needs id, secret, kind" }, 400);
    stmts.push(
      env.DB.prepare(
        `INSERT INTO tokens (id, token_hash, kind, placement, strategy, repo, leaked_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           token_hash = excluded.token_hash, kind = excluded.kind, placement = excluded.placement,
           strategy = excluded.strategy, repo = excluded.repo, leaked_at = excluded.leaked_at`,
      ).bind(t.id, await sha256(t.secret), t.kind, t.placement || null, t.strategy || null, t.repo || null, t.leaked_at || null, Date.now()),
    );
  }
  if (stmts.length) await env.DB.batch(stmts);
  return json({ ok: true, registered: stmts.length });
}

// canarytokens.org "webhook" alert. The token's memo must equal our token id.
async function canaryHook(request, env, url) {
  if (!env.CANARY_WEBHOOK_SECRET || !safeEqual(url.searchParams.get("secret") || "", env.CANARY_WEBHOOK_SECRET)) {
    return json({ error: "unauthorized" }, 401);
  }
  const a = await request.json().catch(() => ({}));
  const memo = String(a.memo || "").trim();
  const tok = memo ? await env.DB.prepare("SELECT id FROM tokens WHERE id = ?").bind(memo).first() : null;
  const extra = a.additional_data || {};
  await logEvent(env, {
    token_id: tok ? tok.id : null,
    source: "canarytoken",
    ip: a.src_ip || null,
    country: null,
    asn: null,
    as_org: null,
    ua: String(extra.useragent || extra.eventName || extra.aws_key_log_data?.eventName || a.channel || "").slice(0, 300) || null,
    method: null,
    host: "canarytokens",
    path: String(extra.eventName || a.channel || "alert").slice(0, 300),
    body: JSON.stringify(extra).slice(0, MAX_BODY),
    ts: Date.parse(a.time) || Date.now(),
  });
  return json({ ok: true });
}

/* ----------------------------------------------------------------- stats ---- */

async function stats(env) {
  const weekAgo = Date.now() - 7 * 86400 * 1000;
  const q = (sql, ...b) => env.DB.prepare(sql).bind(...b);
  const [tot, toks, countries, asns, uas, timeline, scans, paths] = await env.DB.batch([
    q(`SELECT COUNT(*) AS attempts, COUNT(DISTINCT ip) AS sources, COUNT(DISTINCT country) AS countries,
              COUNT(DISTINCT asn) AS networks FROM events WHERE token_id IS NOT NULL`),
    q(`SELECT t.id, t.kind, t.placement, t.strategy, t.leaked_at,
              MIN(CASE WHEN e.ts >= t.leaked_at THEN e.ts END) AS first_use,
              COUNT(e.id) AS hits, COUNT(DISTINCT e.ip) AS sources
         FROM tokens t LEFT JOIN events e ON e.token_id = t.id
        GROUP BY t.id ORDER BY t.leaked_at DESC`),
    q(`SELECT COALESCE(country, '??') AS country, COUNT(*) AS n FROM events
        WHERE token_id IS NOT NULL GROUP BY 1 ORDER BY n DESC LIMIT 12`),
    q(`SELECT asn, MAX(as_org) AS as_org, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM events
        WHERE token_id IS NOT NULL AND asn IS NOT NULL GROUP BY asn ORDER BY n DESC LIMIT 10`),
    q(`SELECT ua, COUNT(*) AS n FROM events WHERE token_id IS NOT NULL AND ua IS NOT NULL
        GROUP BY ua ORDER BY n DESC LIMIT 8`),
    q(`SELECT (ts / 3600000) * 3600000 AS bucket, COUNT(*) AS n FROM events
        WHERE token_id IS NOT NULL AND ts > ? GROUP BY bucket ORDER BY bucket`, weekAgo),
    q(`SELECT COUNT(*) AS n FROM events WHERE token_id IS NULL`),
    q(`SELECT method, path, COUNT(*) AS n FROM events WHERE token_id IS NOT NULL AND source = 'http'
        GROUP BY method, path ORDER BY n DESC LIMIT 8`),
  ]);

  const tokens = toks.results.map((t) => ({
    id: t.id,
    kind: t.kind,
    placement: t.placement,
    strategy: t.strategy,
    leaked_at: t.leaked_at,
    first_use: t.first_use,
    ttfu_ms: t.first_use && t.leaked_at ? t.first_use - t.leaked_at : null,
    hits: t.hits,
    sources: t.sources,
  }));
  const ttfus = tokens.map((t) => t.ttfu_ms).filter((v) => v != null).sort((a, b) => a - b);
  const byKind = {};
  for (const t of tokens) {
    const k = (byKind[t.kind] ||= { deployed: 0, compromised: 0, ttfus: [] });
    k.deployed++;
    if (t.ttfu_ms != null) { k.compromised++; k.ttfus.push(t.ttfu_ms); }
  }
  for (const k of Object.values(byKind)) { k.median_ttfu_ms = median(k.ttfus.sort((a, b) => a - b)); delete k.ttfus; }

  return {
    generated_at: Date.now(),
    totals: {
      ...tot.results[0],
      tokens_deployed: tokens.filter((t) => t.leaked_at).length,
      tokens_compromised: ttfus.length,
      median_ttfu_ms: median(ttfus),
      fastest_ttfu_ms: ttfus.length ? ttfus[0] : null,
      background_scans: scans.results[0].n,
    },
    by_kind: byKind,
    tokens,
    countries: countries.results,
    networks: asns.results,
    user_agents: uas.results.map((r) => ({ ua: r.ua.slice(0, 120), n: r.n })),
    paths: paths.results.map((r) => ({ method: r.method, path: r.path.split("?")[0], n: r.n })),
    timeline: timeline.results,
  };
}

async function feed(env) {
  const { results } = await env.DB.prepare(
    `SELECT e.ts, e.source, e.ip, e.country, e.as_org, e.ua, e.method, e.path, t.kind
       FROM events e JOIN tokens t ON t.id = e.token_id
      ORDER BY e.ts DESC LIMIT 30`,
  ).all();
  return {
    generated_at: Date.now(),
    events: results.map((r) => ({
      ts: r.ts,
      source: r.source,
      ip: maskIp(r.ip),
      country: r.country,
      network: r.as_org,
      ua: r.ua ? r.ua.slice(0, 80) : null,
      request: r.method ? `${r.method} ${(r.path || "").split("?")[0]}` : r.path,
      kind: r.kind,
    })),
  };
}

/* --------------------------------------------------------------- helpers ---- */

async function logEvent(env, e) {
  await env.DB.prepare(
    `INSERT INTO events (ts, token_id, source, ip, country, asn, as_org, ua, method, host, path, body)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(e.ts || Date.now(), e.token_id, e.source, e.ip, e.country, e.asn, e.as_org, e.ua, e.method, e.host, e.path, e.body)
    .run();
}

function netMeta(request) {
  const cf = request.cf || {};
  return {
    ip: request.headers.get("cf-connecting-ip") || null,
    country: cf.country || null,
    asn: cf.asn || null,
    as_org: cf.asOrganization || null,
    ua: (request.headers.get("user-agent") || "").slice(0, 300) || null,
  };
}

function maskIp(ip) {
  if (!ip) return null;
  if (ip.includes(".")) return ip.split(".").slice(0, 2).join(".") + ".x.x";
  return ip.split(":").slice(0, 2).join(":") + ":…";
}

function median(sorted) {
  if (!sorted.length) return null;
  const m = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[m] : Math.round((sorted[m - 1] + sorted[m]) / 2);
}

async function sha256(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function json(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  });
}

function cors(env, resOrObj, maxAge = 0) {
  const res = resOrObj instanceof Response ? resOrObj : json(resOrObj);
  const h = new Headers(res.headers);
  h.set("access-control-allow-origin", env.ALLOWED_ORIGIN || "*");
  h.set("access-control-allow-methods", "GET, OPTIONS");
  if (maxAge) h.set("cache-control", `public, max-age=${maxAge}`);
  return new Response(res.body, { status: res.status, headers: h });
}
