// server.js (CommonJS - no "type": "module" needed)

const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const { Pool } = require("pg");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

dotenv.config();

const app = express();

// ---------- Middlewares ----------
app.use(cors());
app.use(express.json());

// ---------- Env ----------
const PORT = process.env.PORT || 3001;
const DATABASE_URL = process.env.DATABASE_URL || process.env.DATABASE_URL?.trim();
const JWT_SECRET = process.env.JWT_SECRET;

// Render/Neon uses DATABASE_URL
if (!DATABASE_URL) {
  console.error("❌ DATABASE_URL missing. Add it in .env (local) or Render Environment Variables.");
  process.exit(1);
}
if (!JWT_SECRET) {
  console.error("❌ JWT_SECRET missing. Add it in .env (local) or Render Environment Variables.");
  process.exit(1);
}

// ---------- DB ----------
const pool = new Pool({
  connectionString: DATABASE_URL,
  // Neon requires SSL. Locally it usually ignores/works too.
  ssl: DATABASE_URL.includes("neon.tech")
    ? { rejectUnauthorized: false }
    : undefined,
});

// Create tables if not exists (simple)
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      status TEXT NOT NULL DEFAULT 'active',
      created_at TIMESTAMP NOT NULL DEFAULT NOW(),
      last_login_at TIMESTAMP NULL
    );
  `);
}

// ---------- Helpers ----------
function signToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Missing token" });

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Invalid token" });
  }
}

// ---------- Routes ----------
app.get("/", (req, res) => res.send("Backend running"));
app.get("/health", (req, res) => res.json({ ok: true }));

app.post("/register", async (req, res) => {
  try {
    const { name, email, password } = req.body || {};

    if (!name || !email || !password) {
      return res.status(400).json({ error: "name, email, password required" });
    }
    if (String(password).length < 6) {
      return res.status(400).json({ error: "Password must be at least 6 characters" });
    }

    const existing = await pool.query("SELECT id FROM users WHERE email=$1", [email]);
    if (existing.rowCount > 0) {
      return res.status(409).json({ error: "Email already registered" });
    }

    const password_hash = await bcrypt.hash(password, 10);

    const r = await pool.query(
      `INSERT INTO users (name, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, name, email, role, status, created_at`,
      [name, email, password_hash]
    );

    const user = r.rows[0];
    return res.status(201).json({ token: signToken(user), user });
  } catch (err) {
    console.error("REGISTER ERROR:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ error: "email, password required" });
    }

    const r = await pool.query(
      `SELECT id, name, email, role, status, password_hash
       FROM users
       WHERE email=$1`,
      [email]
    );

    const user = r.rows[0];
    if (!user) return res.status(401).json({ error: "Invalid credentials" });
    if (user.status !== "active") return res.status(403).json({ error: "Blocked" });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: "Invalid credentials" });

    await pool.query("UPDATE users SET last_login_at = NOW() WHERE id=$1", [user.id]);

    // remove password_hash before sending
    delete user.password_hash;

    return res.json({ token: signToken(user), user });
  } catch (err) {
    console.error("LOGIN ERROR:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

// Protected example: returns current user from token
app.get("/me", auth, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT id, name, email, role, status, created_at, last_login_at
       FROM users WHERE id=$1`,
      [req.user.id]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: "User not found" });
    res.json({ user: r.rows[0] });
  } catch (err) {
    console.error("ME ERROR:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

// ---------- Start ----------
initDb()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`✅ Server started on ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("DB INIT FAILED:", err);
    process.exit(1);
  });


({
  connectionString: process.env.DATABASE_URL,
});