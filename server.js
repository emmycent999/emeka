require("dotenv").config();
const express = require("express");
const path = require("path");
const crypto = require("crypto");
const fs = require("fs");
const rateLimit = require("express-rate-limit");

const app = express();
app.set("trust proxy", 1); // honour X-Forwarded-For when behind nginx/Cloudflare

const PORT = process.env.PORT || 3000;
const SECRET_KEY = process.env.PAYSTACK_SECRET_KEY;
const PUBLIC_KEY = process.env.PAYSTACK_PUBLIC_KEY || "";
const EXPECTED_AMOUNT_KOBO = 70000 * 100; // ₦70,000 in kobo
const LEDGER_FILE = path.join(__dirname, "paid-references.json");

if (!SECRET_KEY) {
  console.error("Missing PAYSTACK_SECRET_KEY in environment. Create a .env file (see .env.example).");
  process.exit(1);
}
if (!PUBLIC_KEY) {
  console.warn("WARNING: PAYSTACK_PUBLIC_KEY is not set in .env — the Pay button will not open checkout.");
}

// Load the page once and inject the public key so it never has to be edited by hand.
const INDEX_HTML = fs
  .readFileSync(path.join(__dirname, "index.html"), "utf8")
  .replace(/__PAYSTACK_PUBLIC_KEY__/g, PUBLIC_KEY);

/* ----------------------------------------------------------------------------
 * Persistent ledger of successful payments, keyed by reference.
 * Survives restarts. For heavy production load swap this for a real database.
 * -------------------------------------------------------------------------- */
let ledger = {};
try {
  if (fs.existsSync(LEDGER_FILE)) {
    ledger = JSON.parse(fs.readFileSync(LEDGER_FILE, "utf8")) || {};
  }
} catch (err) {
  console.error("Could not read ledger file, starting empty:", err.message);
  ledger = {};
}

// Serialise writes so concurrent requests can't corrupt the file.
let writeChain = Promise.resolve();
function persistLedger() {
  writeChain = writeChain
    .then(() => fs.promises.writeFile(LEDGER_FILE, JSON.stringify(ledger, null, 2)))
    .catch((err) => console.error("Failed to persist ledger:", err.message));
  return writeChain;
}

function recordPaid(reference, record) {
  if (!ledger[reference]) {
    ledger[reference] = Object.assign({ recorded_at: new Date().toISOString() }, record);
    persistLedger();
  }
  return ledger[reference];
}

/* ----------------------------------------------------------------------------
 * Webhook — MUST be registered with the raw body parser BEFORE express.json(),
 * because signature verification needs the exact bytes Paystack sent.
 * -------------------------------------------------------------------------- */
app.post("/paystack/webhook", express.raw({ type: "*/*", limit: "1mb" }), (req, res) => {
  const signature = req.headers["x-paystack-signature"];
  const rawBody = req.body; // Buffer

  if (!signature || !Buffer.isBuffer(rawBody)) {
    return res.sendStatus(400);
  }

  const expected = crypto.createHmac("sha512", SECRET_KEY).update(rawBody).digest("hex");

  // Constant-time comparison to avoid timing leaks.
  const sigBuf = Buffer.from(signature, "utf8");
  const expBuf = Buffer.from(expected, "utf8");
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    console.warn("Webhook signature mismatch — ignoring.");
    return res.sendStatus(401);
  }

  let event;
  try {
    event = JSON.parse(rawBody.toString("utf8"));
  } catch (_e) {
    return res.sendStatus(400);
  }

  // Acknowledge immediately; Paystack retries on non-2xx.
  res.sendStatus(200);

  if (event && event.event === "charge.success" && event.data) {
    const d = event.data;
    const legit =
      d.status === "success" &&
      d.currency === "NGN" &&
      Number(d.amount) === EXPECTED_AMOUNT_KOBO;
    if (legit && d.reference) {
      recordPaid(d.reference, {
        source: "webhook",
        amount: d.amount,
        currency: d.currency,
        email: d.customer && d.customer.email,
        paid_at: d.paid_at,
        metadata: d.metadata || null
      });
      console.log("Webhook recorded payment", d.reference);
    } else {
      console.warn("Webhook charge.success ignored (amount/currency/status mismatch)", {
        reference: d.reference, status: d.status, amount: d.amount, currency: d.currency
      });
    }
  }
});

/* ----------------------------------------------------------------------------
 * JSON + static middleware for the rest of the app.
 * -------------------------------------------------------------------------- */
app.use(express.json({ limit: "10kb" }));

const verifyLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20, // 20 verify attempts per IP per minute
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, reason: "rate_limited" }
});

/* ----------------------------------------------------------------------------
 * /verify — authoritative server-side confirmation with Paystack.
 * -------------------------------------------------------------------------- */
app.post("/verify", verifyLimiter, async (req, res) => {
  const raw = (req.body && req.body.reference) || "";
  const reference = String(raw).trim();

  if (!reference) {
    return res.status(400).json({ ok: false, reason: "missing_reference" });
  }
  if (!/^[A-Za-z0-9_-]{6,80}$/.test(reference)) {
    return res.status(400).json({ ok: false, reason: "invalid_reference_format" });
  }

  // Already confirmed (by an earlier verify or by the webhook) — idempotent.
  if (ledger[reference]) {
    return res.json({ ok: true, reference, alreadyRecorded: true });
  }

  try {
    const url = "https://api.paystack.co/transaction/verify/" + encodeURIComponent(reference);
    const response = await fetch(url, {
      method: "GET",
      headers: {
        Authorization: "Bearer " + SECRET_KEY,
        Accept: "application/json"
      }
    });

    if (!response.ok) {
      const text = await response.text().catch(() => "");
      console.warn("Paystack verify HTTP error", response.status, text);
      return res.status(502).json({ ok: false, reason: "paystack_http_error", status: response.status });
    }

    const body = await response.json();
    const data = body && body.data;

    if (!data) {
      return res.status(502).json({ ok: false, reason: "paystack_empty_response" });
    }

    const paid =
      data.status === "success" &&
      data.currency === "NGN" &&
      Number(data.amount) === EXPECTED_AMOUNT_KOBO;

    if (!paid) {
      console.warn("Verify failed", {
        reference, status: data.status, amount: data.amount, currency: data.currency
      });
      return res.status(402).json({
        ok: false,
        reason: "not_paid_or_wrong_amount",
        status: data.status,
        amount: data.amount,
        currency: data.currency
      });
    }

    recordPaid(reference, {
      source: "verify",
      amount: data.amount,
      currency: data.currency,
      email: data.customer && data.customer.email,
      paid_at: data.paid_at,
      metadata: data.metadata || null
    });

    console.log("Verified payment", {
      reference, amount: data.amount, email: data.customer && data.customer.email
    });

    return res.json({
      ok: true,
      reference,
      amount: data.amount,
      currency: data.currency,
      paid_at: data.paid_at,
      customer_email: data.customer && data.customer.email,
      metadata: data.metadata || null
    });
  } catch (err) {
    console.error("Verify error", err);
    return res.status(500).json({ ok: false, reason: "server_error" });
  }
});

app.get("/healthz", (_req, res) => res.json({ ok: true, recorded: Object.keys(ledger).length }));

app.get("/", (_req, res) => {
  res.type("html").send(INDEX_HTML);
});

app.listen(PORT, () => {
  console.log("Lab fee server listening on http://localhost:" + PORT);
  console.log("Loaded " + Object.keys(ledger).length + " recorded payment(s).");
});

/* ----------------------------------------------------------------------------
 * Keep-alive: ping our own public URL every 10 minutes so Render's free tier
 * doesn't spin the service down. Render sets RENDER_EXTERNAL_URL automatically;
 * set SELF_URL manually on other hosts. Does nothing in local dev.
 * -------------------------------------------------------------------------- */
const SELF_URL = (process.env.RENDER_EXTERNAL_URL || process.env.SELF_URL || "").replace(/\/+$/, "");
if (SELF_URL) {
  const PING_MS = 10 * 60 * 1000;
  setInterval(() => {
    fetch(SELF_URL + "/healthz")
      .then((r) => console.log("Keep-alive ping:", r.status))
      .catch((e) => console.warn("Keep-alive ping failed:", e.message));
  }, PING_MS);
  console.log("Keep-alive enabled, pinging " + SELF_URL + "/healthz every 10 minutes.");
}
