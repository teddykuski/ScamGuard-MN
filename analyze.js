// ScamGuard MN — Server-Side Secure Proxy (Vercel Serverless Function)
// 1. Keeps N8N_WEBHOOK_URL secret in Vercel Environment Variables
// 2. Performs live phishing lookup against Mongolia's MNCERT/CC database (phish.mncert.org)
// 3. Enforces per-IP rate limiting (20 req/min) & 2500-char cap

const rateBucket = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_REQ_PER_MIN = 20;

const SAFE_DOMAINS = new Set([
  "e-mongolia.mn", "police.gov.mn", "mncert.org", "phish.mncert.org", "mongolbank.mn",
  "khanbank.com", "golomtbank.com", "tdbm.mn", "statebank.mn", "xacbank.mn",
  "zalilan.113.mn", "ikon.mn", "gogo.mn", "news.mn", "montsame.mn", "unegui.mn",
  "google.com", "facebook.com", "fb.com", "instagram.com", "youtube.com", "t.me",
  "scamguard-mn.vercel.app", "github.com", "black-list.mn"
]);

function extractCandidateDomains(text) {
  const rx = /(?:https?:\/\/)?(?:www\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:mn|com|net|org|icu|pro|me|online|xyz|top|buzz|site|shop|click|vip|app|info|cc|io|co|club|live|link|pw|tk|ml|ga|cf|gq|work|store))/gi;
  const found = new Set();
  let m;
  while ((m = rx.exec(text)) !== null) {
    const dom = m[1].toLowerCase().replace(/^www\./, "");
    if (!SAFE_DOMAINS.has(dom) && dom.length >= 4 && !dom.endsWith(".gov.mn")) {
      found.add(dom);
    }
    if (found.size >= 3) break;
  }
  return [...found];
}

async function checkMncertDomain(domain) {
  const url = `https://phish.mncert.org/d/${encodeURIComponent(domain)}?lang=mn`;
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 2800);
  try {
    const resp = await fetch(url, {
      method: "GET",
      headers: { "User-Agent": "ScamGuard-MN/1.0 (Civic Anti-Phishing Checker)" },
      signal: ctrl.signal
    });
    clearTimeout(t);
    if (!resp.ok) return null;
    const html = await resp.text();
    const isPhish = /(?:фишинг|phishing|black-list\.mn|хуурамч\s+нэвтрэх|99%\s*phishing)/i.test(html);
    if (isPhish) {
      return { domain, verified: true, url };
    }
    return null;
  } catch (_) {
    clearTimeout(t);
    return null;
  }
}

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

  // Run MNCERT/CC live check in parallel with n8n/Gemini AI
  const domains = extractCandidateDomains(text);
  const mncertPromise = domains.length > 0
    ? Promise.all(domains.map(checkMncertDomain)).then(arr => arr.filter(Boolean))
    : Promise.resolve([]);

  const webhookUrl = process.env.N8N_WEBHOOK_URL;
  const n8nPromise = webhookUrl
    ? fetch(webhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text,
          source: String(payload.source || "ScamGuard_PWA").slice(0, 64),
          moderation_status: payload.moderation_status || (payload.report ? "PENDING_MODERATION" : undefined),
          report: payload.report || undefined
        })
      }).then(async r => ({ ok: r.ok, status: r.status, text: await r.text() }))
        .catch(() => ({ ok: false, status: 502, text: "" }))
    : Promise.resolve({ ok: false, status: 503, text: "" });

  const [mncertMatches, n8nRes] = await Promise.all([mncertPromise, n8nPromise]);

  let out = {};
  if (n8nRes.ok && n8nRes.text) {
    try { out = JSON.parse(n8nRes.text); } catch (_) { out = { ai_analysis: n8nRes.text }; }
  }

  if (mncertMatches.length > 0) {
    out.mncert_matches = mncertMatches;
    out.risk_score = Math.max(Number(out.risk_score || 0), 99);
    out.scam_category_mn = out.scam_category_mn || "5. Фишинг, хуурамч сугалаа ба Линк луйвар (MNCERT/CC)";
    if (!out.ai_analysis) {
      out.ai_analysis = `Анхаар! ${mncertMatches.map(m => m.domain).join(", ")} хаяг нь Монголын MNCERT/CC-ийн албан ёсны фишинг санд бүртгэгдсэн хуурамч сайт байна. Ямар ч нууц үг, банкны мэдээлэл бүү оруулаарай!`;
    }
    return res.status(200).json(out);
  }

  if (n8nRes.ok) {
    out.mncert_checked = domains.length;
    return res.status(200).json(out);
  }

  return res.status(n8nRes.status || 503).json({
    error: webhookUrl ? "Upstream AI error" : "AI backend not configured",
    fallback: true,
    mncert_checked: domains.length,
    mncert_matches: []
  });
};
