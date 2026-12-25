// Casal Aventura - servidor Pix (DominiPay), blindado
// Zero dependencias: `node server.js` (Node 18+)
// Env: DOMINIPAY_TOKEN (obrigatoria), PORT, PUBLIC_URL, ACCESS_LINK
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const TOKEN = process.env.DOMINIPAY_TOKEN || "";
const PORT = process.env.PORT || 3000;
const PUBLIC_URL = (process.env.PUBLIC_URL || "").replace(/\/$/, "");
const ACCESS_LINK = process.env.ACCESS_LINK || "";
const PANEL_KEY = process.env.PANEL_KEY || "";
const API = "https://public-api-prod.dominipay.com.br";
// segredo p/ assinar pedidos: derivado do token, nunca sai do servidor
const SECRET = crypto.createHash("sha256").update("ca-order:" + TOKEN).digest();

const PLANS = {
  mensal:     { name: "Mensal",     amount: 24.90 },
  trimestral: { name: "Trimestral", amount: 42.33 },
  vip:        { name: "VIP",        amount: 59.76 },
};
const orders = new Map(); // id -> {plan, amount, email, status, createdAt}

// ---- rate limit por IP ----
const hits = new Map();
function rateLimited(ip, bucket, max, windowMs) {
  const now = Date.now(), key = bucket + ":" + ip;
  const arr = (hits.get(key) || []).filter((t) => now - t < windowMs);
  arr.push(now); hits.set(key, arr);
  if (hits.size > 5000) hits.clear();
  return arr.length > max;
}
function clientIp(req) {
  return String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
}

// ---- token do pedido (HMAC): so quem criou a cobranca consulta/libera ----
function orderToken(id) {
  return crypto.createHmac("sha256", SECRET).update(String(id)).digest("base64url");
}
function validOrderToken(id, t) {
  if (!t || typeof t !== "string") return false;
  const a = Buffer.from(orderToken(id)), b = Buffer.from(t);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function dominipay(method, pathname, body) {
  const res = await fetch(API + pathname, {
    method,
    headers: { "Authorization": `Bearer ${TOKEN}`, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000),
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

const HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
};
function sendJson(res, code, obj) {
  res.writeHead(code, { ...HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve) => {
    let raw = "", done = false;
    req.on("data", (c) => { raw += c; if (raw.length > 8192 && !done) { done = true; req.destroy(); resolve({}); } });
    req.on("end", () => { if (!done) { try { resolve(JSON.parse(raw || "{}")); } catch { resolve({}); } } });
    req.on("error", () => { if (!done) resolve({}); });
  });
}

const PAID = ["paid", "approved", "completed", "confirmed", "settled"];
const isPaid = (s) => PAID.includes(String(s || "").toLowerCase());
const ID_OK = /^[A-Za-z0-9_-]{8,80}$/;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const ip = clientIp(req);
  try {
    if (url.pathname === "/api/plans" && req.method === "GET") return sendJson(res, 200, PLANS);

    if (url.pathname === "/api/checkout") {
      if (req.method !== "POST") return sendJson(res, 405, { error: "Metodo nao permitido" });
      if (rateLimited(ip, "checkout", 10, 10 * 60 * 1000)) return sendJson(res, 429, { error: "Muitas tentativas. Aguarde alguns minutos." });
      if (!TOKEN) return sendJson(res, 500, { error: "Pagamento indisponivel no momento" });
      const { plan, email, adult } = await readBody(req);
      const p = PLANS[plan];
      if (!p) return sendJson(res, 400, { error: "Plano invalido" });
      if (!email || String(email).length > 120 || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return sendJson(res, 400, { error: "E-mail invalido" });
      if (adult !== true) return sendJson(res, 400, { error: "Confirme que voce tem 18 anos ou mais" });

      const payload = { amount: p.amount };
      if (PUBLIC_URL) payload.webhookUrl = `${PUBLIC_URL}/api/webhook`;
      const { status, data } = await dominipay("POST", "/api-public/payments", payload);
      const id = data.id || data.paymentId || data._id;
      if (status >= 400 || !id) return sendJson(res, 502, { error: "Nao foi possivel gerar o Pix. Tente de novo." });
      orders.set(String(id), { plan, amount: p.amount, email, status: "pending", createdAt: Date.now() });
      return sendJson(res, 200, {
        paymentId: id, orderToken: orderToken(id), plan: p.name, amount: p.amount,
        qrCodeUrl: data.qrCodeUrl || null, qrCopyPaste: data.qrCopyPaste || null, status: "pending",
      });
    }

    if (url.pathname.startsWith("/api/status/")) {
      if (req.method !== "GET") return sendJson(res, 405, { error: "Metodo nao permitido" });
      if (rateLimited(ip, "status", 90, 60 * 1000)) return sendJson(res, 429, { error: "Muitas consultas" });
      const id = decodeURIComponent(url.pathname.slice("/api/status/".length));
      // sem o token do pedido, ninguem consulta nem libera acesso
      if (!ID_OK.test(id) || !validOrderToken(id, url.searchParams.get("t"))) return sendJson(res, 403, { error: "Acesso negado" });
      const { status, data } = await dominipay("GET", `/api-public/payments/${encodeURIComponent(id)}`);
      if (status >= 400) return sendJson(res, 502, { error: "Nao foi possivel consultar" });
      const order = orders.get(id);
      // libera so se: pago na DominiPay E valor confere com um plano
      const paidAmount = Number(data.amount ?? data.value ?? (order && order.amount));
      const amountOk = Object.values(PLANS).some((p) => Math.abs(p.amount - paidAmount) < 0.01);
      const paid = isPaid(data.status) && amountOk;
      if (order) order.status = data.status;
      return sendJson(res, 200, { paymentId: id, status: data.status, paid, accessLink: paid ? ACCESS_LINK : null });
    }


    if (url.pathname === "/api/painel") {
      if (req.method !== "GET") return sendJson(res, 405, { error: "Metodo nao permitido" });
      if (rateLimited(ip, "painel", 30, 60 * 1000)) return sendJson(res, 429, { error: "Muitas consultas" });
      const key = req.headers["x-panel-key"] || url.searchParams.get("k") || "";
      if (!PANEL_KEY || key !== PANEL_KEY) return sendJson(res, 403, { error: "Acesso negado" });
      const [{ status, data }, bal] = await Promise.all([
        dominipay("GET", "/api-public/payments?page=1&limit=30"),
        dominipay("GET", "/api-public/balance"),
      ]);
      if (status >= 400) return sendJson(res, 502, { error: "Nao foi possivel consultar" });
      const items = Array.isArray(data) ? data : (data.items || data.payments || data.data || []);
      const clean = items.map((i) => ({
        amount: Number(i.amount ?? i.value ?? 0),
        status: String(i.status || ""),
        payer: (i.payer && (i.payer.name || i.payer)) || i.payerName || null,
        createdAt: i.createdAt || i.created_at || null,
      }));
      const paid = clean.filter((i) => isPaid(i.status));
      return sendJson(res, 200, {
        updatedAt: new Date().toISOString(),
        totalPaid: paid.reduce((a, i) => a + i.amount, 0),
        paidCount: paid.length,
        pendingCount: clean.filter((i) => String(i.status).toLowerCase() === "pending").length,
        balance: bal.status < 400 && bal.data ? Number(bal.data.availableBalance ?? bal.data.postedBalance ?? 0) : null,
        items: clean,
      });
    }

    if (url.pathname === "/api/webhook" && req.method === "POST") {
      // webhook nao e confiado: so registra; a liberacao sempre confere na DominiPay
      const body = await readBody(req);
      const id = body.id || body.paymentId || (body.data && body.data.id);
      if (id && orders.has(String(id))) console.log("[webhook] aviso recebido para pedido conhecido");
      return sendJson(res, 200, { ok: true });
    }

    if (url.pathname === "/painel-icon.png") {
      res.writeHead(200, { ...HEADERS, "Content-Type": "image/png", "Cache-Control": "public, max-age=86400" });
      return res.end(fs.readFileSync(path.join(__dirname, "public", "painel-icon.png")));
    }
    if (url.pathname === "/health") return sendJson(res, 200, { ok: true });

    if (url.pathname !== "/" && url.pathname !== "/checkout.html" && url.pathname !== "/links.html" && url.pathname !== "/links" && url.pathname !== "/painel" && url.pathname !== "/painel.html") return sendJson(res, 404, { error: "Nao encontrado" });
    const page = url.pathname === "/checkout.html" ? "checkout.html" : (url.pathname.startsWith("/painel") ? "painel.html" : (url.pathname.startsWith("/links") ? "links.html" : "index.html"));
    res.writeHead(200, { ...HEADERS, "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" });
    return res.end(fs.readFileSync(path.join(__dirname, "public", page)));
  } catch (err) {
    console.error("[erro]", err.message);
    if (!res.headersSent) return sendJson(res, 500, { error: "Erro interno" });
  }
});
server.headersTimeout = 10000;
server.requestTimeout = 30000;
server.listen(PORT, () => console.log(`Casal Aventura Pix server na porta ${PORT}`));
