// ScamGuard MN — Server-Side Secure Proxy (Netlify Function)
// Keeps the n8n webhook URL secret in Netlify Environment Variables (N8N_WEBHOOK_URL)

const rateBucket = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_REQ_PER_MIN = 20;

exports.handler = async (event) => {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  };

  if (event.httpMethod !== "POST") {
    return { statusCode: 405, headers, body: JSON.stringify({ error: "Method Not Allowed" }) };
  }

  const ip = event.headers["x-nf-client-connection-ip"] || event.headers["x-forwarded-for"] || "unknown";
  const now = Date.now();
  const entry = rateBucket.get(ip) || { count: 0, resetAt: now + WINDOW_MS };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + WINDOW_MS;
  }
  entry.count += 1;
  rateBucket.set(ip, entry);
  if (entry.count > MAX_REQ_PER_MIN) {
    return { statusCode: 429, headers, body: JSON.stringify({ error: "Too many requests. Please wait a minute." }) };
  }

  const webhookUrl = process.env.N8N_WEBHOOK_URL;
  if (!webhookUrl) {
    return { statusCode: 503, headers, body: JSON.stringify({ error: "AI backend not configured", fallback: true }) };
  }

  let payload = {};
  try {
    payload = JSON.parse(event.body || "{}");
  } catch (_) {
    return { statusCode: 400, headers, body: JSON.stringify({ error: "Invalid JSON" }) };
  }

  const text = String(payload.text || "").trim();
  if (!text || text.length > 2500) {
    return { statusCode: 400, headers, body: JSON.stringify({ error: "Text must be 1–2500 characters." }) };
  }

  try {
    const resp = await fetch(webhookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text,
        source: String(payload.source || "ScamGuard_PWA").slice(0, 64),
        moderation_status: payload.moderation_status || (payload.report ? "PENDING_MODERATION" : undefined),
        report: payload.report || undefined
      })
    });
    const bodyText = await resp.text();
    return { statusCode: resp.status, headers, body: bodyText };
  } catch (err) {
    return { statusCode: 502, headers, body: JSON.stringify({ error: "Upstream AI error" }) };
  }
};
