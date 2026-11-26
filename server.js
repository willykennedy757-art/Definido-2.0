require("dotenv").config();
const express = require("express");
const http = require("http");
const path = require("path");
const fs = require("fs");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const rateLimit = require("express-rate-limit");
const { WebSocketServer } = require("ws");

const app = express();
const server = http.createServer(app);
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("Configure JWT_SECRET com pelo menos 32 caracteres.");
  process.exit(1);
}
const dbPath = path.resolve(process.env.DATABASE_PATH || "./data/mirafriends.sqlite");
fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const db = new Database(dbPath);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL UNIQUE,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 display_name TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user',
 status TEXT NOT NULL DEFAULT 'active',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS posts (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 body TEXT NOT NULL,
 visibility TEXT NOT NULL DEFAULT 'public',
 status TEXT NOT NULL DEFAULT 'visible',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 reporter_id INTEGER REFERENCES users(id),
 target_type TEXT NOT NULL,
 target_id INTEGER NOT NULL,
 reason TEXT NOT NULL,
 details TEXT DEFAULT '',
 status TEXT NOT NULL DEFAULT 'pending',
 decision TEXT DEFAULT '',
 reviewed_by INTEGER REFERENCES users(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 reviewed_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 admin_id INTEGER REFERENCES users(id),
 action TEXT NOT NULL,
 target_type TEXT,
 target_id INTEGER,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_posts_created ON posts(created_at);
CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status);
`);

const origins = (process.env.CORS_ORIGINS || "").split(",").map(x => x.trim()).filter(Boolean);
app.use(helmet());
app.use(cors({ origin(origin, cb) {
  if (!origin || origins.length === 0 || origins.includes(origin)) return cb(null, true);
  return cb(new Error("Origem não permitida pelo CORS."));
}}));
app.use(express.json({ limit: "1mb" }));
app.use("/api", rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: true, legacyHeaders: false }));

function tokenFor(user) {
  return jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, { expiresIn: "12h" });
}
function auth(req, res, next) {
  const raw = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  try {
    const payload = jwt.verify(raw, JWT_SECRET);
    const user = db.prepare("SELECT id, username, email, display_name, role, status FROM users WHERE id=?").get(payload.sub);
    if (!user || user.status !== "active") return res.status(401).json({ error: "Conta indisponível." });
    req.user = user; next();
  } catch { return res.status(401).json({ error: "Autenticação necessária." }); }
}
function admin(req, res, next) {
  if (!["owner", "admin", "moderator", "analyst"].includes(req.user.role)) return res.status(403).json({ error: "Acesso administrativo negado." });
  next();
}
function audit(userId, action, type = null, id = null) {
  db.prepare("INSERT INTO audit_logs(admin_id,action,target_type,target_id) VALUES(?,?,?,?)").run(userId, action, type, id);
}
function safeUser(u) {
  const { password_hash, ...rest } = u; return rest;
}

app.get("/api/health", (_req, res) => res.json({ ok: true, service: "Mirafriends Shared Server", version: "1.0.0", time: new Date().toISOString() }));

app.post("/api/auth/register", async (req, res) => {
  const { username, email, password, displayName } = req.body || {};
  if (!/^[a-zA-Z0-9_]{3,24}$/.test(username || "") || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email || "") || typeof password !== "string" || password.length < 10 || password.length > 128) {
    return res.status(400).json({ error: "Informe usuário válido, e-mail válido e senha com 10 a 128 caracteres." });
  }
  try {
    const hash = await bcrypt.hash(password, 12);
    const info = db.prepare("INSERT INTO users(username,email,password_hash,display_name) VALUES(?,?,?,?)")
      .run(username.toLowerCase(), email.toLowerCase(), hash, String(displayName || username).slice(0,60));
    const user = db.prepare("SELECT id,username,email,display_name,role,status FROM users WHERE id=?").get(info.lastInsertRowid);
    res.status(201).json({ user, token: tokenFor(user) });
  } catch { res.status(409).json({ error: "Nome de usuário ou e-mail já cadastrado." }); }
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  const user = db.prepare("SELECT * FROM users WHERE email=?").get(String(email || "").toLowerCase());
  if (!user || user.status !== "active" || !(await bcrypt.compare(String(password || ""), user.password_hash))) return res.status(401).json({ error: "E-mail ou senha incorretos." });
  res.json({ user: safeUser(user), token: tokenFor(user) });
});
app.get("/api/me", auth, (req, res) => res.json({ user: req.user }));

app.get("/api/posts", (req, res) => {
  const rows = db.prepare(`SELECT p.id,p.body,p.visibility,p.created_at,u.username,u.display_name
    FROM posts p JOIN users u ON u.id=p.user_id
    WHERE p.status='visible' AND p.visibility='public' AND u.status='active'
    ORDER BY p.id DESC LIMIT 100`).all();
  res.json({ posts: rows });
});
app.post("/api/posts", auth, (req, res) => {
  const body = String(req.body?.body || "").trim();
  const visibility = ["public", "friends", "private"].includes(req.body?.visibility) ? req.body.visibility : "public";
  if (!body || body.length > 5000) return res.status(400).json({ error: "Publicação deve ter entre 1 e 5000 caracteres." });
  const result = db.prepare("INSERT INTO posts(user_id,body,visibility) VALUES(?,?,?)").run(req.user.id, body, visibility);
  res.status(201).json({ id: result.lastInsertRowid, status: "created" });
});
app.post("/api/reports", auth, (req, res) => {
  const { targetType, targetId, reason, details = "" } = req.body || {};
  if (!["post", "comment", "profile", "message"].includes(targetType) || !Number.isInteger(Number(targetId)) || !String(reason || "").trim()) return res.status(400).json({ error: "Dados da denúncia inválidos." });
  const result = db.prepare("INSERT INTO reports(reporter_id,target_type,target_id,reason,details) VALUES(?,?,?,?,?)")
    .run(req.user.id, targetType, Number(targetId), String(reason).slice(0,100), String(details).slice(0,1000));
  res.status(201).json({ id: result.lastInsertRowid, status: "pending" });
});

// Painel Mira DM: somente dados necessários à moderação; não existe endpoint de leitura livre de DMs.
app.get("/api/admin/overview", auth, admin, (req, res) => {
  res.json({
    users: db.prepare("SELECT COUNT(*) n FROM users").get().n,
    activeUsers: db.prepare("SELECT COUNT(*) n FROM users WHERE status='active'").get().n,
    posts: db.prepare("SELECT COUNT(*) n FROM posts").get().n,
    pendingReports: db.prepare("SELECT COUNT(*) n FROM reports WHERE status='pending'").get().n
  });
});
app.get("/api/admin/reports", auth, admin, (req, res) => {
  const status = ["pending", "resolved", "rejected"].includes(req.query.status) ? req.query.status : "pending";
  const rows = db.prepare(`SELECT r.*, u.username AS reporter_username
    FROM reports r LEFT JOIN users u ON u.id=r.reporter_id
    WHERE r.status=? ORDER BY r.id DESC LIMIT 200`).all(status);
  res.json({ reports: rows });
});
app.post("/api/admin/reports/:id/decision", auth, admin, (req, res) => {
  const id = Number(req.params.id);
  const { decision, status } = req.body || {};
  if (!Number.isInteger(id) || !["resolved", "rejected"].includes(status) || typeof decision !== "string" || !decision.trim()) return res.status(400).json({ error: "Decisão inválida." });
  const result = db.prepare("UPDATE reports SET status=?,decision=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'")
    .run(status, decision.slice(0,1000), req.user.id, id);
  if (!result.changes) return res.status(404).json({ error: "Denúncia não encontrada ou já analisada." });
  audit(req.user.id, "report_decision", "report", id);
  res.json({ ok: true });
});
app.get("/api/admin/users", auth, admin, (req, res) => {
  res.json({ users: db.prepare("SELECT id,username,email,display_name,role,status,created_at FROM users ORDER BY id DESC LIMIT 200").all() });
});
app.post("/api/admin/users/:id/status", auth, admin, (req, res) => {
  const id = Number(req.params.id), status = req.body?.status;
  if (!Number.isInteger(id) || !["active", "suspended"].includes(status)) return res.status(400).json({ error: "Status inválido." });
  db.prepare("UPDATE users SET status=? WHERE id=?").run(status, id);
  audit(req.user.id, "user_status_" + status, "user", id);
  res.json({ ok: true });
});
app.get("/api/admin/audit", auth, admin, (_req, res) => {
  res.json({ logs: db.prepare("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200").all() });
});

// Cria o primeiro proprietário a partir das variáveis de ambiente, se ainda não existir.
(async () => {
  const email = process.env.ADMIN_EMAIL;
  const password = process.env.ADMIN_PASSWORD;
  if (email && password && password.length >= 14 && !db.prepare("SELECT id FROM users WHERE email=?").get(email.toLowerCase())) {
    const hash = await bcrypt.hash(password, 12);
    db.prepare("INSERT INTO users(username,email,password_hash,display_name,role) VALUES(?,?,?,?,?)")
      .run("owner", email.toLowerCase(), hash, "Proprietário", "owner");
    console.log("Conta inicial de proprietário criada.");
  } else if (email && password && password.length < 14) {
    console.warn("ADMIN_PASSWORD precisa ter pelo menos 14 caracteres; conta inicial não criada.");
  }
})().catch(err => { console.error("Falha ao criar administrador inicial:", err); process.exit(1); });

// Canal WebSocket de sinalização P2P. Não armazena conteúdo de chamadas.
const wss = new WebSocketServer({ noServer: true });
server.on("upgrade", (request, socket, head) => {
  if (request.url !== "/signal") return socket.destroy();
  wss.handleUpgrade(request, socket, head, ws => wss.emit("connection", ws, request));
});
wss.on("connection", ws => {
  ws.on("message", raw => {
    if (raw.length > 64 * 1024) return ws.close(1009, "Mensagem muito grande");
    let data;
    try { data = JSON.parse(raw.toString()); } catch { return; }
    // Sinalização deve conter apenas eventos de conexão; não retransmitir payloads arbitrários.
    if (!["join", "offer", "answer", "ice", "leave"].includes(data.type)) return;
    const outgoing = JSON.stringify({ type: data.type, room: String(data.room || "").slice(0,80), payload: data.payload ?? null });
    wss.clients.forEach(client => { if (client !== ws && client.readyState === 1) client.send(outgoing); });
  });
});

app.use((err, _req, res, _next) => {
  console.error(err.message);
  res.status(400).json({ error: "Requisição inválida." });
});
server.listen(PORT, () => console.log(`MiraFriends Shared Server rodando na porta ${PORT}`));
