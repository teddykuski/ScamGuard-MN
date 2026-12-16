// ScamGuard MN — Server-Side Secure Proxy (Vercel Serverless Function)
// Keeps the n8n webhook URL secret in Vercel Environment Variables (N8N_WEBHOOK_URL)

const rateBucket = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_REQ_PER_MIN = 20;

module.exports = async (req, res) => {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method Not Allowed" });
  }

  const forwarded = req.headers["x-forwarded-for"];
  const ip = (Array.isArray(forwarded) ? forwarded[0] : (forwarded || "")).split(",")[0].trim() || req.headers["x-real-ip"] || "unknown";
  const now = Date.now();
  const entry = rateBucket.get(ip) || { count: 0, resetAt: now + WINDOW_MS };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + WINDOW_MS;
  }
  entry.count += 1;
  rateBucket.set(ip, entry);
  if (entry.count > MAX_REQ_PER_MIN) {
    return res.status(429).json({ error: "Too many requests. Please wait a minute." });
  }

  const webhookUrl = process.env.N8N_WEBHOOK_URL;
  if (!webhookUrl) {
    return res.status(503).json({ error: "AI backend not configured", fallback: true });
  }

  let payload = {};
  try {
    if (typeof req.body === "string") {
      payload = JSON.parse(req.body || "{}");
    } else if (req.body && typeof req.body === "object") {
      payload = req.body;
    }
  } catch (_) {
    return res.status(400).json({ error: "Invalid JSON" });
  }

  const text = String(payload.text || "").trim();
  if (!text || text.length > 2500) {
    return res.status(400).json({ error: "Text must be 1–2500 characters." });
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
    res.status(resp.status).send(bodyText);
  } catch (err) {
    return res.status(502).json({ error: "Upstream AI error" });
  }
};
