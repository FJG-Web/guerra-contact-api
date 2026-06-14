import nodemailer from "nodemailer";

/*
 * Hardening changes vs. the original:
 *  1) Origin is now ENFORCED (403) — not just used for CORS headers.
 *  3) Raw body is capped (413) so a huge payload can't accumulate in memory.
 *  4) `venture` is allowlisted against the known dropdown options (and CRLF-safe).
 *  +) Optional Cloudflare Turnstile: DORMANT unless TURNSTILE_SECRET is set,
 *     so deploying this as-is keeps current behavior unchanged.
 *
 * Env vars (set in Vercel → Project → Settings → Environment Variables):
 *   PROTON_SMTP_USER   (required)  your Proton SMTP login / send+receive address
 *   PROTON_SMTP_PASS   (required)  Proton SMTP token (NOT your account password)
 *   TURNSTILE_SECRET   (optional)  enables server-side Turnstile verification when present
 */

const ALLOWED_ORIGINS = [
  "https://guerramanagementgroup.com",
  "https://www.guerramanagementgroup.com",
];

// Must match the <option value="..."> entries in the contact form's `venture` <select>.
const ALLOWED_VENTURES = new Set([
  "Web Development",
  "Web Security",
  "Real Estate",
  "General Inquiry",
  "Partnership",
]);

const MAX_BODY_BYTES = 100_000; // 100 KB hard cap on the request body

// In-memory rate limit (resets per cold start; a soft speed bump, not a hard limiter)
const rateLimitMap = new Map();
const RATE_LIMIT_MAX = 5;             // 5 submissions
const RATE_LIMIT_WINDOW_MS = 60_000;  // per minute, per IP

// Disable Vercel's default body parser so we can read the raw body ourselves
export const config = {
  api: {
    bodyParser: false,
  },
};

// Read the raw body, aborting early if it exceeds MAX_BODY_BYTES
async function readRawBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let aborted = false;
    req.on("data", (chunk) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        const err = new Error("Payload too large");
        err.statusCode = 413;
        req.destroy();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => { if (!aborted) resolve(Buffer.concat(chunks)); });
    req.on("error", reject);
  });
}

function parseUrlEncoded(str) {
  const params = new URLSearchParams(str);
  const obj = {};
  for (const [k, v] of params.entries()) obj[k] = v;
  return obj;
}

function parseMultipart(buf, boundary) {
  const obj = {};
  const text = buf.toString("utf8");
  const parts = text.split(`--${boundary}`);
  for (const part of parts) {
    const nameMatch = part.match(/name="([^"]+)"/);
    if (!nameMatch) continue;
    const name = nameMatch[1];
    const splitIdx = part.indexOf("\r\n\r\n");
    if (splitIdx === -1) continue;
    let value = part.slice(splitIdx + 4);
    value = value.replace(/\r\n--\s*$/, "").replace(/\r\n$/, "");
    obj[name] = value;
  }
  return obj;
}

// Verify a Cloudflare Turnstile token. If TURNSTILE_SECRET is unset, this is a no-op (passes).
async function verifyTurnstile(token, ip) {
  const secret = process.env.TURNSTILE_SECRET;
  if (!secret) return true;            // dormant — not configured yet
  if (!token) return false;
  try {
    const body = new URLSearchParams({ secret, response: token });
    if (ip && ip !== "unknown") body.append("remoteip", ip);
    const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
    const j = await r.json();
    return j.success === true;
  } catch (e) {
    console.error("Turnstile verify error:", e);
    return false;                      // fail closed on verifier errors
  }
}

export default async function handler(req, res) {
  const origin = req.headers.origin || "";
  const allowed = ALLOWED_ORIGINS.includes(origin);

  // CORS headers (never reflect an untrusted origin)
  res.setHeader("Access-Control-Allow-Origin", allowed ? origin : ALLOWED_ORIGINS[0]);
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Vary", "Origin");

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  // (1) Enforce origin — CORS alone doesn't stop non-browser or simple-request POSTs
  if (!allowed) {
    return res.status(403).json({ error: "Forbidden." });
  }

  // Fast-path reject obviously oversized bodies before reading
  const declaredLen = Number(req.headers["content-length"] || 0);
  if (declaredLen && declaredLen > MAX_BODY_BYTES) {
    return res.status(413).json({ error: "Submission too large." });
  }

  // Rate limit by IP. Prefer Vercel's platform-set x-real-ip (not client-spoofable);
  // fall back to the leftmost x-forwarded-for only if x-real-ip is absent.
  const ip = (
    req.headers["x-real-ip"] ||
    (req.headers["x-forwarded-for"] || "").toString().split(",")[0]
  )
    .toString()
    .trim() || "unknown";
  const now = Date.now();
  const entry = rateLimitMap.get(ip) || { count: 0, reset: now + RATE_LIMIT_WINDOW_MS };
  if (now > entry.reset) {
    entry.count = 0;
    entry.reset = now + RATE_LIMIT_WINDOW_MS;
  }
  entry.count += 1;
  rateLimitMap.set(ip, entry);
  if (entry.count > RATE_LIMIT_MAX) {
    return res.status(429).json({ error: "Too many submissions. Please try again in a minute." });
  }

  // Parse body based on content-type (with size cap)
  let data = {};
  try {
    const ct = (req.headers["content-type"] || "").toLowerCase();
    const raw = await readRawBody(req, MAX_BODY_BYTES);

    if (ct.includes("application/json")) {
      data = JSON.parse(raw.toString("utf8") || "{}");
    } else if (ct.includes("application/x-www-form-urlencoded")) {
      data = parseUrlEncoded(raw.toString("utf8"));
    } else if (ct.includes("multipart/form-data")) {
      const boundaryMatch = ct.match(/boundary=(.+)$/);
      if (boundaryMatch) data = parseMultipart(raw, boundaryMatch[1].trim());
    } else {
      try { data = JSON.parse(raw.toString("utf8") || "{}"); } catch { data = {}; }
    }
  } catch (e) {
    if (e && e.statusCode === 413) {
      return res.status(413).json({ error: "Submission too large." });
    }
    console.error("Body parse error:", e);
    return res.status(400).json({ error: "Could not parse submission." });
  }

  const name     = String(data.name    || "").trim();
  const email    = String(data.email   || "").trim();
  const company  = String(data.company || "").trim();
  const venture  = String(data.venture || "").trim();
  const message  = String(data.message || "").trim();
  const honeypot = String(data._gotcha || "").trim();
  const tsToken  = String(data["cf-turnstile-response"] || data.turnstileToken || "").trim();

  // Honeypot — silently succeed for bots
  if (honeypot) {
    return res.status(200).json({ ok: true });
  }

  // Validation
  if (!name || !email || !venture || !message) {
    return res.status(400).json({ error: "Please fill in all required fields." });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: "Please enter a valid email address." });
  }
  if (name.length > 200 || email.length > 200 || company.length > 200 ||
      venture.length > 100 || message.length > 5000) {
    return res.status(400).json({ error: "Submission too long." });
  }
  // (4) venture must be one of the known options
  if (!ALLOWED_VENTURES.has(venture)) {
    return res.status(400).json({ error: "Invalid selection." });
  }

  // (+) Optional Turnstile check (no-op unless TURNSTILE_SECRET is set)
  const tsOk = await verifyTurnstile(tsToken, ip);
  if (!tsOk) {
    return res.status(403).json({ error: "Spam check failed. Please try again." });
  }

  // Prevent header injection in the fields that flow into email headers
  const safeName  = name.replace(/[\r\n]/g, " ");
  const safeEmail = email.replace(/[\r\n]/g, "");

  try {
    const transporter = nodemailer.createTransport({
      host: "smtp.protonmail.ch",
      port: 587,
      secure: false,
      requireTLS: true,
      auth: {
        user: process.env.PROTON_SMTP_USER,
        pass: process.env.PROTON_SMTP_PASS,
      },
    });

    const textBody =
`New contact form submission via guerramanagementgroup.com

────────────────────────────────────
Name:     ${name}
Email:    ${email}
Company:  ${company || "—"}
Venture:  ${venture}
────────────────────────────────────

Message:
${message}

────────────────────────────────────
Reply directly to this email to respond to ${safeName}.
`;

    await transporter.sendMail({
      // Object address form: nodemailer encodes the display name safely
      // (prevents quote-breakout / header manipulation via the name field).
      from: { name: "Guerra Site", address: process.env.PROTON_SMTP_USER },
      to: process.env.PROTON_SMTP_USER,
      replyTo: { name: safeName, address: safeEmail },
      subject: `New ${venture} inquiry — ${safeName}`,
      text: textBody,
    });

    return res.status(200).json({ ok: true });
  } catch (err) {
    console.error("Mail send failed:", err);
    return res.status(500).json({
      error: "Could not send your message. Please email support@guerramanagementgroup.com directly.",
    });
  }
}
