// Vivi Hotwife - servidor Pix (DominiPay)
// Zero dependencias: roda com `node server.js` (Node 18+).
// Variaveis de ambiente:
//   DOMINIPAY_TOKEN  (obrigatoria) token da loja gerado no painel DominiPay
//   PORT             (opcional) porta, padrao 3000
//   PUBLIC_URL       (opcional) URL publica, ex https://vivihotwife.com.br (para webhook)
//   ACCESS_LINK      (opcional) link liberado apos pagamento (ex canal VIP Telegram)
const http = require("http");
const fs = require("fs");
const path = require("path");

const TOKEN = process.env.DOMINIPAY_TOKEN || "";
const PORT = process.env.PORT || 3000;
const PUBLIC_URL = (process.env.PUBLIC_URL || "").replace(/\/$/, "");
const ACCESS_LINK = process.env.ACCESS_LINK || "";
const API = "https://public-api-prod.dominipay.com.br";

const PLANS = {
  mensal:     { name: "Mensal",     amount: 24.90 },
  trimestral: { name: "Trimestral", amount: 42.33 },
  vip:        { name: "VIP",        amount: 59.76 },
};

// pedidos em memoria (id -> {plan, email, status, createdAt})
const orders = new Map();

async function dominipay(method, pathname, body) {
  const res = await fetch(API + pathname, {
    method,
    headers: { "Authorization": `Bearer ${TOKEN}`, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

function sendJson(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(obj));
}

function readBody(req) {
  return new Promise((resolve) => {
    let raw = "";
    req.on("data", (c) => { raw += c; if (raw.length > 1e6) req.destroy(); });
    req.on("end", () => { try { resolve(JSON.parse(raw || "{}")); } catch { resolve({}); } });
  });
}

const PAID = ["paid", "approved", "completed", "confirmed", "settled"];
function isPaid(status) { return PAID.includes(String(status || "").toLowerCase()); }

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname === "/api/plans") return sendJson(res, 200, PLANS);

    if (url.pathname === "/api/checkout" && req.method === "POST") {
      if (!TOKEN) return sendJson(res, 500, { error: "DOMINIPAY_TOKEN nao configurado no servidor" });
      const { plan, email, adult } = await readBody(req);
      const p = PLANS[plan];
      if (!p) return sendJson(res, 400, { error: "Plano invalido" });
      if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return sendJson(res, 400, { error: "E-mail invalido" });
      if (!adult) return sendJson(res, 400, { error: "Confirme que voce tem 18 anos ou mais" });

      const payload = { amount: p.amount };
      if (PUBLIC_URL) payload.webhookUrl = `${PUBLIC_URL}/api/webhook`;
      const { status, data } = await dominipay("POST", "/api-public/payments", payload);
      if (status >= 400) return sendJson(res, 502, { error: "DominiPay recusou a cobranca", detail: data });

      const id = data.id || data.paymentId || data._id;
      orders.set(id, { plan, email, status: data.status || "pending", createdAt: Date.now() });
      return sendJson(res, 200, {
        paymentId: id, plan: p.name, amount: p.amount,
        qrCodeUrl: data.qrCodeUrl || null,
        qrCopyPaste: data.qrCopyPaste || null,
        status: data.status || "pending",
      });
    }

    if (url.pathname.startsWith("/api/status/")) {
      const id = decodeURIComponent(url.pathname.slice("/api/status/".length));
      const { status, data } = await dominipay("GET", `/api-public/payments/${encodeURIComponent(id)}`);
      if (status >= 400) return sendJson(res, 502, { error: "Nao foi possivel consultar", detail: data });
      const paid = isPaid(data.status);
      const order = orders.get(id);
      if (order) order.status = data.status;
      return sendJson(res, 200, { paymentId: id, status: data.status, paid, accessLink: paid ? ACCESS_LINK : null });
    }

    if (url.pathname === "/api/webhook" && req.method === "POST") {
      const body = await readBody(req);
      const id = body.id || body.paymentId || (body.data && body.data.id);
      const st = body.status || (body.data && body.data.status);
      if (id && orders.has(id)) orders.get(id).status = st;
      console.log("[webhook]", JSON.stringify(body).slice(0, 500));
      return sendJson(res, 200, { ok: true });
    }

    if (url.pathname === "/health") return sendJson(res, 200, { ok: true, tokenConfigured: Boolean(TOKEN) });

    // introducao (/) e checkout (/checkout.html)
    const page = url.pathname === "/checkout.html" ? "checkout.html" : "index.html";
    const file = path.join(__dirname, "public", page);
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(fs.readFileSync(file));
  } catch (err) {
    console.error(err);
    return sendJson(res, 500, { error: "Erro interno" });
  }
});

server.listen(PORT, () => console.log(`Vivi Hotwife Pix server na porta ${PORT}`));
