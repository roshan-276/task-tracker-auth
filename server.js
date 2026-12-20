const express = require("express");
const path = require("path");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");

const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === "production";
const JWT_SECRET = process.env.JWT_SECRET || (IS_PROD ? null : "dev-only-secret-change-me");
if (!JWT_SECRET) {
  console.error("JWT_SECRET must be set when NODE_ENV=production");
  process.exit(1);
}

// ---- Database -----------------------------------------------------------
const db = new Database(process.env.DB_FILE || path.join(__dirname, "app.db"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK (length(email) BETWEEN 3 AND 254),
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS tasks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title      TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 100),
    notes      TEXT NOT NULL DEFAULT '' CHECK (length(notes) <= 500),
    status     TEXT NOT NULL DEFAULT 'todo'   CHECK (status IN ('todo','doing','done')),
    priority   TEXT NOT NULL DEFAULT 'medium' CHECK (priority IN ('low','medium','high')),
    due_date   TEXT CHECK (due_date IS NULL OR due_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE INDEX IF NOT EXISTS idx_tasks_user ON tasks(user_id, status);
`);

const userByEmail = db.prepare("SELECT * FROM users WHERE email = ?");
const userById = db.prepare("SELECT id, email FROM users WHERE id = ?");
const insertUser = db.prepare("INSERT INTO users (email, password_hash) VALUES (?, ?)");

// Every task query includes user_id, so a user can never touch someone else's rows.
const listAll = db.prepare(
  "SELECT * FROM tasks WHERE user_id = ? ORDER BY status = 'done', due_date IS NULL, due_date, id"
);
const getOne = db.prepare("SELECT * FROM tasks WHERE id = ? AND user_id = ?");
const insertTask = db.prepare(
  "INSERT INTO tasks (user_id, title, notes, status, priority, due_date) VALUES (@user_id, @title, @notes, @status, @priority, @due_date)"
);
const updateTask = db.prepare(
  "UPDATE tasks SET title=@title, notes=@notes, status=@status, priority=@priority, due_date=@due_date WHERE id=@id AND user_id=@user_id"
);
const deleteTask = db.prepare("DELETE FROM tasks WHERE id = ? AND user_id = ?");

// ---- Validation ---------------------------------------------------------
const STATUSES = ["todo", "doing", "done"];
const PRIORITIES = ["low", "medium", "high"];

function parseId(value) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : null;
}

function isRealDate(s) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(s + "T00:00:00Z");
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

function validateTask(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "Request body must be a JSON object" };
  const title = typeof body.title === "string" ? body.title.trim() : "";
  if (!title || title.length > 100) return { error: "title is required (1 to 100 characters)" };
  const notes = body.notes === undefined || body.notes === null ? "" : body.notes;
  if (typeof notes !== "string" || notes.length > 500) return { error: "notes must be text of 500 characters or fewer" };
  const status = body.status === undefined ? "todo" : body.status;
  if (!STATUSES.includes(status)) return { error: "status must be one of: " + STATUSES.join(", ") };
  const priority = body.priority === undefined ? "medium" : body.priority;
  if (!PRIORITIES.includes(priority)) return { error: "priority must be one of: " + PRIORITIES.join(", ") };
  const due_date = body.due_date === undefined || body.due_date === "" ? null : body.due_date;
  if (due_date !== null && (typeof due_date !== "string" || !isRealDate(due_date))) {
    return { error: "due_date must be a real date in YYYY-MM-DD format" };
  }
  return { value: { title, notes: notes.trim(), status, priority, due_date } };
}

function readCredentials(body) {
  const email = body && typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = body && typeof body.password === "string" ? body.password : "";
  return { email, password };
}

function validateNewAccount({ email, password }) {
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return "Enter a valid email address";
  if (password.length < 8) return "Password must be at least 8 characters";
  if (Buffer.byteLength(password) > 72) return "Password must be 72 bytes or fewer";
  return null;
}

// ---- Auth helpers -------------------------------------------------------
const DUMMY_HASH = bcrypt.hashSync("not-a-real-password", 10); // keeps login timing similar when the email is unknown

function setSession(res, userId) {
  const token = jwt.sign({ sub: userId }, JWT_SECRET, { expiresIn: "7d" });
  res.cookie("token", token, {
    httpOnly: true,       // JavaScript on the page cannot read it
    sameSite: "lax",
    secure: IS_PROD,      // HTTPS only when deployed
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}

function requireAuth(req, res, next) {
  try {
    const payload = jwt.verify(req.cookies.token || "", JWT_SECRET);
    const user = userById.get(payload.sub);
    if (!user) throw new Error("no user");
    req.user = user;
    next();
  } catch (e) {
    res.status(401).json({ error: "Please sign in" });
  }
}

// ---- App ----------------------------------------------------------------
const app = express();
if (IS_PROD) app.set("trust proxy", 1); // behind the host's HTTPS proxy
app.use(express.json());
app.use(cookieParser());

app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many attempts. Try again in 15 minutes." },
});

app.post("/api/auth/register", authLimiter, async (req, res, next) => {
  try {
    const creds = readCredentials(req.body);
    const problem = validateNewAccount(creds);
    if (problem) return res.status(400).json({ error: problem });
    if (userByEmail.get(creds.email)) return res.status(409).json({ error: "An account with this email already exists" });
    const hash = await bcrypt.hash(creds.password, 10);
    const info = insertUser.run(creds.email, hash);
    setSession(res, info.lastInsertRowid);
    res.status(201).json({ id: info.lastInsertRowid, email: creds.email });
  } catch (err) {
    if (err.code === "SQLITE_CONSTRAINT_UNIQUE") return res.status(409).json({ error: "An account with this email already exists" });
    next(err);
  }
});

app.post("/api/auth/login", authLimiter, async (req, res, next) => {
  try {
    const { email, password } = readCredentials(req.body);
    if (!email || !password || password.length > 200) return res.status(400).json({ error: "Enter your email and password" });
    const user = userByEmail.get(email);
    const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);
    if (!user || !ok) return res.status(401).json({ error: "Invalid email or password" });
    setSession(res, user.id);
    res.json({ id: user.id, email: user.email });
  } catch (err) { next(err); }
});

app.post("/api/auth/logout", (req, res) => {
  res.clearCookie("token", { httpOnly: true, sameSite: "lax", secure: IS_PROD });
  res.status(204).send();
});

app.get("/api/auth/me", requireAuth, (req, res) => res.json(req.user));

// ---- Tasks (all require sign-in; all scoped to req.user.id) -------------
app.get("/api/tasks", requireAuth, (req, res) => res.json(listAll.all(req.user.id)));

app.post("/api/tasks", requireAuth, (req, res) => {
  const { error, value } = validateTask(req.body);
  if (error) return res.status(400).json({ error });
  const info = insertTask.run({ ...value, user_id: req.user.id });
  res.status(201).json(getOne.get(info.lastInsertRowid, req.user.id));
});

app.put("/api/tasks/:id", requireAuth, (req, res) => {
  const id = parseId(req.params.id);
  if (!id || !getOne.get(id, req.user.id)) return res.status(404).json({ error: "Task not found" });
  const { error, value } = validateTask(req.body);
  if (error) return res.status(400).json({ error });
  updateTask.run({ ...value, id, user_id: req.user.id });
  res.json(getOne.get(id, req.user.id));
});

app.delete("/api/tasks/:id", requireAuth, (req, res) => {
  const id = parseId(req.params.id);
  // Someone else's task gets the same 404 as a missing one
  if (!id || deleteTask.run(id, req.user.id).changes === 0) return res.status(404).json({ error: "Task not found" });
  res.status(204).send();
});

app.use((req, res) => res.status(404).json({ error: "Route not found" }));

app.use((err, req, res, next) => {
  if (err.type === "entity.parse.failed") return res.status(400).json({ error: "Invalid JSON in request body" });
  console.error(err);
  res.status(500).json({ error: "Something went wrong" });
});

app.listen(PORT, () => console.log(`Running at http://localhost:${PORT}`));
