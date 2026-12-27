// Casal Aventura - servidor Pix (DominiPay), blindado
// Zero dependencias: `node server.js` (Node 18+)
// Env: DOMINIPAY_TOKEN (obrigatoria), PORT, PUBLIC_URL, ACCESS_LINK
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { execFile } = require("child_process");

const TOKEN = process.env.DOMINIPAY_TOKEN || "";
const PORT = process.env.PORT || 3000;
const PUBLIC_URL = (process.env.PUBLIC_URL || "").replace(/\/$/, "");
const ACCESS_LINK = process.env.ACCESS_LINK || "";
const PANEL_KEY = process.env.PANEL_KEY || "";
const API = "https://public-api-prod.dominipay.com.br";
// segredo p/ assinar pedidos: derivado do token, nunca sai do servidor
const SECRET = crypto.createHash("sha256").update("ca-order:" + TOKEN).digest();

const PLANS = {
  mensal:     { name: "Mensal",     amount: 24.90, days: 30 },
  trimestral: { name: "Trimestral", amount: 42.33, days: 90 },
  vip:        { name: "VIP",        amount: 59.76, days: 90 },
};
// ---- area de membros: contas + midias em DATA_DIR (volume persistente em producao) ----
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const MEDIA_DIR = path.join(DATA_DIR, "media");
const USERS_FILE = path.join(DATA_DIR, "users.json");
try { fs.mkdirSync(MEDIA_DIR, { recursive: true }); } catch {}
function loadDb() {
  try { const d = JSON.parse(fs.readFileSync(USERS_FILE, "utf8")); return { users: d.users || {}, usedPayments: d.usedPayments || [] }; }
  catch { return { users: {}, usedPayments: [] }; }
}
function saveDb(db) {
  const tmp = USERS_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, USERS_FILE);
}
const SESSION_SECRET = (TOKEN || PANEL_KEY)
  ? crypto.createHash("sha256").update("vh-session:" + TOKEN + ":" + PANEL_KEY).digest()
  : crypto.randomBytes(32);
function signSession(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  return body + "." + sig;
}
function readSession(req) {
  const m = String(req.headers.cookie || "").match(/(?:^|;\s*)vh_session=([^;]+)/);
  if (!m) return null;
  const [body, sig] = m[1].split(".");
  if (!body || !sig) return null;
  const expect = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  const a = Buffer.from(expect), b = Buffer.from(sig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString());
    if (!p.exp || p.exp < Date.now()) return null;
    if (p.role === "admin") return p;
    const u = loadDb().users[p.sub];
    if (!u || !u.expiresAt || u.expiresAt < Date.now()) return null; // vencido nao entra
    return { ...p, expiresAt: u.expiresAt };
  } catch { return null; }
}
function sessionCookie(res, payload) {
  const maxAge = Math.max(60, Math.floor((payload.exp - Date.now()) / 1000));
  res.setHeader("Set-Cookie", `vh_session=${signSession(payload)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`);
}
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  return salt + ":" + crypto.scryptSync(String(pw), salt, 64).toString("hex");
}
function verifyPassword(pw, stored) {
  const [salt, hash] = String(stored || "").split(":");
  if (!salt || !hash) return false;
  const a = Buffer.from(crypto.scryptSync(String(pw), salt, 64).toString("hex")), b = Buffer.from(hash);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const MEDIA_TYPES = { ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp", ".gif": "image/gif", ".mp4": "video/mp4", ".webm": "video/webm", ".mov": "video/quicktime" };
function listMedia() {
  try { return fs.readdirSync(MEDIA_DIR).filter((f) => MEDIA_TYPES[path.extname(f).toLowerCase()]).sort(); }
  catch { return []; }
}

// ---- protecao anti-vazamento: codigo unico + marca d'agua por usuario ----
// A marca e gerada na ENTREGA da imagem (ffmpeg drawtext repetido); o arquivo
// original em MEDIA_DIR nunca e alterado. Sem ffmpeg, cai para um SVG com a
// foto embutida + textos da marca (a marca aparece na tela/print do mesmo jeito).
// Print de tela NAO da para impedir 100% no navegador/celular: a marca com
// nome + codigo e o que identifica quem vazou.
const WM_CACHE_DIR = path.join(DATA_DIR, "wm-cache");
try { fs.mkdirSync(WM_CACHE_DIR, { recursive: true }); } catch {}
const ADMIN_CODE = "VH-ADMIN";
function newMemberCode(db) {
  const abc = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  for (let t = 0; t < 50; t++) {
    let c = "VH-";
    for (let i = 0; i < 6; i++) c += abc[crypto.randomInt(abc.length)];
    if (!Object.values(db.users).some((u) => u && u.code === c)) return c;
  }
  return "VH-" + crypto.randomBytes(4).toString("hex").toUpperCase();
}
function ensureCode(db, mail) {
  const u = db.users[mail];
  if (u && !u.code) { u.code = newMemberCode(db); saveDb(db); }
  return u ? u.code : null;
}
function watermarkIdentity(sess) {
  if (sess.role === "admin") return { label: "Cesar (admin)", code: ADMIN_CODE };
  const db = loadDb();
  return { label: sess.sub, code: ensureCode(db, sess.sub) || "VH-SEM-CODIGO" };
}
function wmText(label, code) {
  // so caracteres seguros p/ drawtext/SVG
  const clean = (v) => String(v || "").replace(/[^A-Za-z0-9@._+\- ()]/g, "").slice(0, 60);
  return clean(label) + " - " + clean(code);
}
const WM_FONTS = [process.env.WM_FONT,
  "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf",
  "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
  "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"].filter(Boolean);
function wmFont() { return WM_FONTS.find((f) => { try { return fs.existsSync(f); } catch { return false; } }) || null; }
function imageSize(file, ext) {
  try {
    const b = fs.readFileSync(file);
    if (ext === ".png" && b.length > 24) return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
    if ((ext === ".jpg" || ext === ".jpeg") && b[0] === 0xff && b[1] === 0xd8) {
      let i = 2;
      while (i + 9 < b.length) {
        if (b[i] !== 0xff) { i++; continue; }
        const marker = b[i + 1], len = b.readUInt16BE(i + 2);
        if ([0xc0,0xc1,0xc2].includes(marker)) return { h: b.readUInt16BE(i + 5), w: b.readUInt16BE(i + 7) };
        i += 2 + len;
      }
    }
  } catch {}
  return { w: 900, h: 1200 };
}
function watermarkedImage(file, name, label, code) {
  // devolve Promise<{buf, type}> com a marca aplicada; cache por usuario+arquivo
  const ext = path.extname(name).toLowerCase();
  const st = fs.statSync(file);
  const key = crypto.createHash("sha256")
    .update([code, name, st.size, Math.floor(st.mtimeMs)].join("|")).digest("hex");
  const cached = path.join(WM_CACHE_DIR, key + ".jpg");
  if (fs.existsSync(cached)) return Promise.resolve({ buf: fs.readFileSync(cached), type: "image/jpeg" });
  const text = wmText(label, code);
  const { w, h } = imageSize(file, ext);
  const font = wmFont();
  const esc = text.replace(/\\/g, "\\\\").replace(/:/g, "\\:").replace(/'/g, "\\'");
  const fsPx = Math.max(16, Math.round(w / 26));
  const draws = [];
  for (let row = 0; row < 7; row++) {
    const y = Math.round((h / 7) * row + h / 18);
    const x = row % 2 ? Math.round(w * 0.08) : Math.round(w * 0.30);
    draws.push(`drawtext=${font ? `fontfile=${font}:` : ""}text='${esc}':fontsize=${fsPx}:fontcolor=white@0.38:shadowcolor=black@0.55:shadowx=2:shadowy=2:x=${x}:y=${y}`);
  }
  const tmp = cached + ".tmp.jpg";
  return new Promise((resolve) => {
    execFile("ffmpeg", ["-y", "-v", "error", "-i", file, "-vf", draws.join(","), "-frames:v", "1", "-q:v", "3", tmp],
      { timeout: 20000 }, (err) => {
        if (!err && fs.existsSync(tmp)) {
          try { fs.renameSync(tmp, cached); } catch {}
          const out = fs.existsSync(cached) ? cached : tmp;
          return resolve({ buf: fs.readFileSync(out), type: "image/jpeg" });
        }
        // fallback SVG: foto embutida + marca repetida (original nao sai puro)
        try { fs.unlinkSync(tmp); } catch {}
        const mime = MEDIA_TYPES[ext] || "image/jpeg";
        const b64 = fs.readFileSync(file).toString("base64");
        const t = text.replace(/&/g, "&amp;").replace(/</g, "&lt;");
        let texts = "";
        for (let row = 0; row < 7; row++) {
          const y = Math.round((h / 7) * row + h / 14);
          const x = row % 2 ? Math.round(w * 0.06) : Math.round(w * 0.28);
          texts += `<text x="${x}" y="${y}" font-family="sans-serif" font-weight="700" font-size="${fsPx}" fill="rgba(255,255,255,0.42)" stroke="rgba(0,0,0,0.45)" stroke-width="1">${t}</text>`;
        }
        const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><image width="${w}" height="${h}" href="data:${mime};base64,${b64}"/>${texts}</svg>`;
        resolve({ buf: Buffer.from(svg), type: "image/svg+xml" });
      });
  });
}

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
      let { status, data } = await dominipay("POST", "/api-public/payments", payload);
      if (status >= 400 && payload.webhookUrl) { console.error("dominipay com webhook falhou", status, JSON.stringify(data).slice(0,300)); delete payload.webhookUrl; ({ status, data } = await dominipay("POST", "/api-public/payments", payload)); }
      if (status >= 400) console.error("dominipay falhou", status, JSON.stringify(data).slice(0,300));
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


    // ---- area de membros ----
    if (url.pathname === "/api/login" && req.method === "POST") {
      if (rateLimited(ip, "login", 20, 10 * 60 * 1000)) return sendJson(res, 429, { error: "Muitas tentativas. Aguarde alguns minutos." });
      const { login, password } = await readBody(req);
      const id = String(login || "").trim().toLowerCase();
      // admin: mesma senha do painel (PANEL_KEY), sem outra senha para guardar
      if ((id === "admin" || id === "cesar") && PANEL_KEY && typeof password === "string" &&
          password.length === PANEL_KEY.length &&
          crypto.timingSafeEqual(Buffer.from(password), Buffer.from(PANEL_KEY))) {
        sessionCookie(res, { sub: "admin", role: "admin", exp: Date.now() + 30 * 864e5 });
        return sendJson(res, 200, { ok: true, role: "admin" });
      }
      const u = loadDb().users[id];
      if (!u || !verifyPassword(password || "", u.passwordHash)) return sendJson(res, 401, { error: "Login ou senha invalidos" });
      if (!u.expiresAt || u.expiresAt < Date.now()) return sendJson(res, 403, { error: "Assinatura vencida", expired: true });
      sessionCookie(res, { sub: id, role: "member", exp: Math.min(u.expiresAt, Date.now() + 30 * 864e5) });
      return sendJson(res, 200, { ok: true, role: "member", expiresAt: u.expiresAt });
    }
    if (url.pathname === "/api/logout" && req.method === "POST") {
      res.setHeader("Set-Cookie", "vh_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
      return sendJson(res, 200, { ok: true });
    }
    if (url.pathname === "/api/me" && req.method === "GET") {
      const sess = readSession(req);
      if (!sess) return sendJson(res, 401, { error: "Sem acesso" });
      const ident = watermarkIdentity(sess);
      return sendJson(res, 200, { login: sess.sub, role: sess.role, expiresAt: sess.expiresAt || null, code: ident.code, watermark: wmText(ident.label, ident.code) });
    }
    if (url.pathname === "/api/register" && req.method === "POST") {
      // cria o acesso SO depois do Pix confirmado na DominiPay
      if (rateLimited(ip, "register", 20, 10 * 60 * 1000)) return sendJson(res, 429, { error: "Muitas tentativas. Aguarde alguns minutos." });
      const { paymentId, orderToken: ot, email, password } = await readBody(req);
      const id = String(paymentId || "");
      if (!ID_OK.test(id) || !validOrderToken(id, ot)) return sendJson(res, 403, { error: "Acesso negado" });
      if (!password || String(password).length < 6) return sendJson(res, 400, { error: "Crie uma senha com pelo menos 6 caracteres" });
      const order = orders.get(id);
      const mail = String((order && order.email) || email || "").trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(mail)) return sendJson(res, 400, { error: "E-mail invalido" });
      const db = loadDb();
      if (db.usedPayments.includes(id)) return sendJson(res, 409, { error: "Esse pagamento ja criou um acesso. Faca login." });
      const { status, data } = await dominipay("GET", `/api-public/payments/${encodeURIComponent(id)}`);
      if (status >= 400) return sendJson(res, 502, { error: "Nao foi possivel consultar o pagamento" });
      const paidAmount = Number(data.amount ?? data.value ?? (order && order.amount));
      const planEntry = Object.entries(PLANS).find(([, p]) => Math.abs(p.amount - paidAmount) < 0.01);
      if (!isPaid(data.status) || !planEntry) return sendJson(res, 403, { error: "Pagamento ainda nao confirmado" });
      const days = planEntry[1].days;
      const prev = db.users[mail];
      const base = prev && prev.expiresAt > Date.now() ? prev.expiresAt : Date.now();
      db.users[mail] = { passwordHash: hashPassword(password), plan: planEntry[0], expiresAt: base + days * 864e5, createdAt: (prev && prev.createdAt) || Date.now(), code: (prev && prev.code) || newMemberCode(db) };
      db.usedPayments.push(id);
      saveDb(db);
      sessionCookie(res, { sub: mail, role: "member", exp: Math.min(db.users[mail].expiresAt, Date.now() + 30 * 864e5) });
      return sendJson(res, 200, { ok: true, login: mail, expiresAt: db.users[mail].expiresAt, code: db.users[mail].code });
    }
    if (url.pathname === "/api/media" && req.method === "GET") {
      const sess = readSession(req);
      if (!sess) return sendJson(res, 401, { error: "Sem acesso" });
      const ident = watermarkIdentity(sess);
      return sendJson(res, 200, { files: listMedia(), code: ident.code, watermark: wmText(ident.label, ident.code) });
    }
    if (url.pathname.startsWith("/media/") && req.method === "GET") {
      const sess = readSession(req);
      if (!sess) return sendJson(res, 401, { error: "Sem acesso" });
      const name = path.basename(decodeURIComponent(url.pathname.slice("/media/".length)));
      const ext = path.extname(name).toLowerCase();
      const type = MEDIA_TYPES[ext];
      const file = path.join(MEDIA_DIR, name);
      if (!type || !fs.existsSync(file)) return sendJson(res, 404, { error: "Nao encontrado" });
      const noDl = { ...HEADERS, "Cache-Control": "private, no-store", "Content-Disposition": "inline" };
      if ([".jpg", ".jpeg", ".png", ".webp"].includes(ext)) {
        // foto so sai com a marca d'agua de quem esta logado (nome + codigo)
        const ident = watermarkIdentity(sess);
        const out = await watermarkedImage(file, name, ident.label, ident.code);
        res.writeHead(200, { ...noDl, "Content-Type": out.type });
        return res.end(out.buf);
      }
      // video/gif: sessao obrigatoria; marca vai como overlay na pagina
      res.writeHead(200, { ...noDl, "Content-Type": type });
      return res.end(fs.readFileSync(file));
    }
    if (url.pathname === "/api/admin/upload" && req.method === "POST") {
      const sess = readSession(req);
      if (!sess || sess.role !== "admin") return sendJson(res, 403, { error: "Acesso negado" });
      const ext = path.extname(String(req.headers["x-filename"] || "")).toLowerCase();
      if (!MEDIA_TYPES[ext]) return sendJson(res, 400, { error: "Formato nao aceito (foto ou video)" });
      const chunks = []; let size = 0;
      for await (const c of req) { size += c.length; if (size > 50 * 1024 * 1024) return sendJson(res, 413, { error: "Arquivo muito grande (max 50 MB)" }); chunks.push(c); }
      if (!size) return sendJson(res, 400, { error: "Arquivo vazio" });
      const name = Date.now().toString(36) + "-" + crypto.randomBytes(4).toString("hex") + ext;
      fs.writeFileSync(path.join(MEDIA_DIR, name), Buffer.concat(chunks));
      return sendJson(res, 200, { ok: true, file: name });
    }
    if (url.pathname.startsWith("/api/admin/media/") && req.method === "DELETE") {
      const sess = readSession(req);
      if (!sess || sess.role !== "admin") return sendJson(res, 403, { error: "Acesso negado" });
      const name = path.basename(decodeURIComponent(url.pathname.slice("/api/admin/media/".length)));
      try { fs.unlinkSync(path.join(MEDIA_DIR, name)); } catch { return sendJson(res, 404, { error: "Nao encontrado" }); }
      return sendJson(res, 200, { ok: true });
    }
    if (url.pathname === "/acessar" && req.method === "GET") {
      if (readSession(req)) { res.writeHead(302, { Location: "/fotos" }); return res.end(); }
      res.writeHead(200, { ...HEADERS, "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" });
      return res.end(fs.readFileSync(path.join(__dirname, "public", "acessar.html")));
    }
    if ((url.pathname === "/fotos" || url.pathname === "/membros") && req.method === "GET") {
      // sem login valido (ou vencido): cai na tela de assinatura
      if (!readSession(req)) { res.writeHead(302, { Location: "/checkout.html" }); return res.end(); }
      res.writeHead(200, { ...HEADERS, "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" });
      return res.end(fs.readFileSync(path.join(__dirname, "public", "membros.html")));
    }

    if (url.pathname === "/painel-icon.png") {
      res.writeHead(200, { ...HEADERS, "Content-Type": "image/png", "Cache-Control": "public, max-age=86400" });
      return res.end(fs.readFileSync(path.join(__dirname, "public", "painel-icon.png")));
    }
    if (url.pathname === "/health") return sendJson(res, 200, { ok: true });

    // Portinha de saude pro sentinela: diz so se o token DominiPay esta valendo,
    // sem mostrar token, saldo nem nenhum dado. Resultado em cache por 55s.
    if (url.pathname === "/api/saude-pix" && req.method === "GET") {
      const agora = Date.now();
      if (!global.__saudePix || agora - global.__saudePix.at > 55000) {
        let ok = false;
        try {
          if (TOKEN) { const r = await dominipay("GET", "/api-public/balance"); ok = r.status >= 200 && r.status < 300; }
        } catch { ok = false; }
        global.__saudePix = { at: agora, ok };
      }
      return sendJson(res, global.__saudePix.ok ? 200 : 502, { ok: global.__saudePix.ok });
    }

    if (url.pathname !== "/" && url.pathname !== "/pagamento" && url.pathname !== "/pix" && url.pathname !== "/checkout" && url.pathname !== "/checkout.html" && url.pathname !== "/links.html" && url.pathname !== "/links" && url.pathname !== "/painel" && url.pathname !== "/painel.html") return sendJson(res, 404, { error: "Nao encontrado" });
    const host = String(req.headers.host || "").toLowerCase();
    const isRootDomain = host === "vivianehotwife.com.br" || host === "www.vivianehotwife.com.br";
    const page = url.pathname === "/checkout.html" ? "checkout.html" : ((url.pathname === "/pix" || url.pathname === "/checkout") ? "pix.html" : (url.pathname.startsWith("/painel") ? "painel.html" : (url.pathname.startsWith("/links") ? "links.html" : (url.pathname === "/pagamento" ? "checkout.html" : (isRootDomain ? "links.html" : "index.html")))));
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
