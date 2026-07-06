/**
 * vulnerable-app.js
 * ─────────────────────────────────────────────────────────────────
 * Sample Node.js / Express application intentionally written with
 * ALL OWASP Top 10 (2021) security vulnerabilities for educational review.
 *
 * Database: sql.js (in-memory SQLite — no server or credentials needed)
 *
 * DO NOT deploy this application in any real environment.
 *
 * Vulnerabilities included:
 *   V-01  Hardcoded Credentials            (A02 - Cryptographic Failures)
 *   V-02  SQL Injection                    (A03 - Injection)
 *   V-03  Cross-Site Scripting (XSS)       (A03 - Injection)
 *   V-04  Missing Authorization / IDOR     (A01 - Broken Access Control)
 *   V-05  Weak Password Hashing (MD5)      (A02 - Cryptographic Failures)
 *   V-06  Missing Rate Limiting            (A07 - Auth Failures)
 *   V-07  Hardcoded JWT Secret             (A02 - Cryptographic Failures)
 *   V-08  Command Injection                (A03 - Injection)
 *   V-09  Missing Security Headers         (A05 - Security Misconfiguration)
 *   V-10  Sensitive Information in Logs    (A09 - Logging & Monitoring)
 *   V-11  No Business Logic Validation     (A04 - Insecure Design)
 *   V-12  Vulnerable Component (lodash)    (A06 - Vulnerable Components)
 *   V-13  Insecure Deserialization / eval  (A08 - Software & Data Integrity)
 *   V-14  Server-Side Request Forgery      (A10 - SSRF)
 */

'use strict';

const express    = require('express');
const { exec }   = require('child_process');
const crypto     = require('crypto');
const jwt        = require('jsonwebtoken');
const initSqlJs  = require('sql.js');
const axios      = require('axios');
const _          = require('lodash');                // v4.17.4 — has known CVEs (A06)

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ═══════════════════════════════════════════════════════════════════
// V-01 │ A02 – HARDCODED CREDENTIALS
// ═══════════════════════════════════════════════════════════════════
// Risk: High
// Secrets committed to source control are exposed to every developer,
// CI/CD pipeline, and attacker who obtains a copy of the repo.
// ─────────────────────────────────────────────────────────────────
const DB_CONNECTION_STRING = 'sqlite://banking:Admin@1234@localhost/banking_db';  // ← VULNERABLE
//    ^^ hardcoded, committed — would give any attacker full DB access

// ─── FIXED version ───────────────────────────────────────────────
// const DB_CONNECTION_STRING = process.env.DATABASE_URL;
// Store actual value in a secrets manager or .env (never committed).
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// V-07 │ A02 – HARDCODED JWT SECRET
// ═══════════════════════════════════════════════════════════════════
// Risk: High
// Attacker forges any token by signing with the known secret.
// ─────────────────────────────────────────────────────────────────
const JWT_SECRET = '123456';                        // ← VULNERABLE

// ─── FIXED version ───────────────────────────────────────────────
// const JWT_SECRET = process.env.JWT_SECRET;
// Generate: node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// V-09 │ A05 – MISSING SECURITY HEADERS
// ═══════════════════════════════════════════════════════════════════
// Risk: Medium
// No Content-Security-Policy  → XSS scripts execute freely
// No X-Frame-Options          → clickjacking possible
// No X-Content-Type-Options   → MIME sniffing attacks
// No Strict-Transport-Security→ SSL stripping / HTTP downgrade
// ─────────────────────────────────────────────────────────────────
// app.use(require('helmet')());                    // ← intentionally absent

// ─── FIXED version ───────────────────────────────────────────────
// const helmet = require('helmet');
// app.use(helmet());
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// DATABASE SETUP  (sql.js – in-memory SQLite, pure JavaScript)
// ═══════════════════════════════════════════════════════════════════

function md5(str) {
  return crypto.createHash('md5').update(str).digest('hex');
}

// Convert sql.js exec() result to an array of plain objects
function toRows(execResult) {
  if (!execResult || execResult.length === 0) return [];
  const { columns, values } = execResult[0];
  return values.map(row => {
    const obj = {};
    columns.forEach((col, i) => { obj[col] = row[i]; });
    return obj;
  });
}

let db;   // sql.js Database instance — populated in startServer()

// ═══════════════════════════════════════════════════════════════════
// AUTH MIDDLEWARE
// ═══════════════════════════════════════════════════════════════════
function requireAuth(req, res, next) {
  const token = (req.headers['authorization'] || '').replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Unauthenticated' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}


// ═══════════════════════════════════════════════════════════════════
// POST /register
// V-05 │ A02 – WEAK PASSWORD HASHING (MD5, no salt)
// V-10 │ A09 – SENSITIVE INFORMATION IN LOGS
// ═══════════════════════════════════════════════════════════════════
app.post('/register', (req, res) => {
  const { username, password, email } = req.body;
  if (!username || !password || !email) {
    return res.status(400).json({ error: 'username, password, email required' });
  }

  // V-05 – MD5 is a general-purpose hash, not a password hash.
  // No salt → identical passwords produce identical hashes.
  // A GPU can test ~10 billion MD5 hashes per second.
  const passwordHash = md5(password);               // ← VULNERABLE

  // V-10 – Plaintext password and hash both written to the log.
  // Anyone with log access immediately obtains credentials.
  console.log('[V-10] Register attempt — password:', req.body.password);     // ← VULNERABLE
  console.log('[V-10] Hash stored in DB          :', passwordHash);           // ← VULNERABLE

  try {
    db.run(
      'INSERT INTO users (username, password, email, role, balance) VALUES (?, ?, ?, ?, ?)',
      [username, passwordHash, email, 'user', 500.0]
    );
    const rows = toRows(db.exec(`SELECT id FROM users WHERE username='${username}'`));
    res.json({ message: 'User registered', id: rows[0]?.id });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─── FIXED version (V-05) ────────────────────────────────────────
// const bcrypt = require('bcryptjs');   // pure-JS, no native compilation
// const passwordHash = await bcrypt.hash(password, 12);
//
// On login:
// const match = await bcrypt.compare(plainPassword, storedHash);
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// POST /login
// V-02 │ A03 – SQL INJECTION
// V-06 │ A07 – MISSING RATE LIMITING
// V-10 │ A09 – SENSITIVE INFORMATION IN LOGS
// ═══════════════════════════════════════════════════════════════════
app.post('/login', (req, res) => {             // ← no rate-limit middleware (V-06)
  const { username, password } = req.body;
  const pwHash = md5(password || '');

  // V-02 – User input concatenated directly into SQL.
  // ──────────────────────────────────────────────────────────────
  // BYPASS PAYLOAD:  username = ' OR '1'='1'--
  // Resulting query: SELECT * FROM users WHERE username='' OR '1'='1'--' AND password='...'
  //                  ↑ always true — returns first user (admin)
  //
  // DROP PAYLOAD:    username = '; DROP TABLE users; --
  // ──────────────────────────────────────────────────────────────
  const query = `SELECT * FROM users WHERE username='${username}' AND password='${pwHash}'`;  // ← VULNERABLE
  console.log('[V-02] Executing query:', query);   // shows injection in the terminal

  let rows;
  try {
    rows = toRows(db.exec(query));
  } catch (e) {
    return res.status(500).json({ error: 'DB Error: ' + e.message });
  }

  if (rows.length === 0) {
    // V-09 (A09) – Failed login NOT logged → brute-force invisible
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const user  = rows[0];
  const token = jwt.sign({ userId: user.id, role: user.role }, JWT_SECRET);  // no expiry (V-07)

  // V-10 – Live JWT token written to log → replay attack possible
  console.log('[V-10] JWT issued:', token);        // ← VULNERABLE

  res.json({ token, userId: user.id, role: user.role });
});

// ─── FIXED version (V-02) ────────────────────────────────────────
// const stmt = db.prepare('SELECT * FROM users WHERE username=? AND password=?');
// stmt.bind([username, pwHash]);
// const rows = [];
// while (stmt.step()) rows.push(stmt.getAsObject());
// stmt.free();
//
// ─── FIXED version (V-06) ────────────────────────────────────────
// const rateLimit = require('express-rate-limit');
// const loginLimiter = rateLimit({ windowMs: 15*60*1000, max: 5 });
// app.post('/login', loginLimiter, (req, res) => { ... });
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// GET /users/:id
// V-04 │ A01 – MISSING AUTHORIZATION / IDOR
// ═══════════════════════════════════════════════════════════════════
app.get('/users/:id', requireAuth, (req, res) => {
  // V-04 – No ownership check. Any authenticated user can read
  // any other user's record by changing the :id in the URL.
  //   Logged-in as userId=3 → GET /users/1 → admin's full profile
  const id   = req.params.id;                      // ← VULNERABLE (no ownership check)
  const rows = toRows(db.exec(
    `SELECT id, username, email, balance, role FROM users WHERE id=${id}`
  ));
  if (!rows.length) return res.status(404).json({ error: 'User not found' });
  res.json(rows[0]);
});

// ─── FIXED version ───────────────────────────────────────────────
// app.get('/users/:id', requireAuth, (req, res) => {
//   const requestedId = parseInt(req.params.id, 10);
//   if (requestedId !== req.user.userId && req.user.role !== 'admin') {
//     return res.status(403).json({ error: 'Forbidden' });
//   }
//   // then query with parameterised statement
// });
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// GET /users?id=X
// V-02 │ A03 – SQL INJECTION (second instance — search endpoint)
// ═══════════════════════════════════════════════════════════════════
app.get('/users', requireAuth, (req, res) => {
  const { id } = req.query;

  // V-02 – Direct interpolation. Payload: ?id=1 OR 1=1 → dumps all users
  const query = `SELECT id, username, email, role, balance FROM users WHERE id=${id}`;  // ← VULNERABLE
  console.log('[V-02] Search query:', query);

  let rows;
  try {
    rows = toRows(db.exec(query));
  } catch (e) {
    return res.status(500).json({ error: 'DB Error: ' + e.message });
  }
  res.json(rows);
});


// ═══════════════════════════════════════════════════════════════════
// POST /comments
// V-03 │ A03 – CROSS-SITE SCRIPTING (XSS)
// V-10 │ A09 – SENSITIVE INFORMATION IN LOGS
// ═══════════════════════════════════════════════════════════════════
app.post('/comments', requireAuth, (req, res) => {
  const { comment } = req.body;

  // V-10 – Raw comment (may contain script tags) written to log
  console.log('[V-10] Comment received:', comment); // ← VULNERABLE

  // V-03 – User input returned as raw HTML without encoding.
  // Open this response in a browser tab to execute the payload:
  //   POST body: comment=<script>alert('XSS: '+document.cookie)</script>
  //   Every browser that receives this response runs the injected script.
  res.setHeader('Content-Type', 'text/html');
  res.send(comment);                                // ← VULNERABLE
});

// ─── FIXED version ───────────────────────────────────────────────
// const he = require('he');
// res.json({ comment });                           // JSON — browsers don't execute scripts
// OR for HTML rendering:
// res.send(`<p>${he.encode(comment)}</p>`);
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// GET /ping?ip=X
// V-08 │ A03 – OS COMMAND INJECTION
// ═══════════════════════════════════════════════════════════════════
app.get('/ping', requireAuth, (req, res) => {
  const ip = req.query.ip || '127.0.0.1';

  // V-08 – exec() invokes the OS shell; 'ip' is concatenated raw.
  // ──────────────────────────────────────────────────────────────
  // Windows payloads:
  //   ip=127.0.0.1 & whoami          → runs whoami after ping
  //   ip=127.0.0.1 & dir C:\         → lists C drive
  //   ip=127.0.0.1 & net user        → lists all Windows users
  //
  // Linux payloads:
  //   ip=127.0.0.1;id                → reveals OS user
  //   ip=127.0.0.1;cat /etc/passwd   → reads system file
  // ──────────────────────────────────────────────────────────────
  const cmd = `ping -n 1 ${ip}`;                   // ← VULNERABLE (Windows flag: -n)
  console.log('[V-08] Executing:', cmd);

  exec(cmd, (err, stdout, stderr) => {
    res.setHeader('Content-Type', 'text/html');
    res.send(`<pre>${stdout || stderr || err?.message}</pre>`);
  });
});

// ─── FIXED version ───────────────────────────────────────────────
// const { execFile } = require('child_process');
// const net          = require('net');
//
// app.get('/ping', requireAuth, (req, res) => {
//   const ip = req.query.ip || '';
//   if (!net.isIP(ip)) return res.status(400).json({ error: 'Invalid IP' });
//   execFile('ping', ['-n', '1', ip], { timeout: 5000 }, (err, stdout, stderr) => {
//     res.send(`<pre>${stdout || stderr}</pre>`);
//   });
// });
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// V-11 │ A04 – INSECURE DESIGN (No Business Logic Validation)
// ═══════════════════════════════════════════════════════════════════
// Risk: High
// The transfer endpoint accepts any amount — including negative values.
// Sending amount=-500 ADDS money to the sender and SUBTRACTS from the
// recipient. No balance check either: users can overdraft freely.
// There is also no CSRF token, so a malicious web page can trigger a
// transfer by submitting a hidden form while the victim is logged in.
//
// Root cause: security requirements were never built into the design.
// This cannot be fixed by patching code — the feature must be redesigned.
// ─────────────────────────────────────────────────────────────────
app.post('/transfer', requireAuth, (req, res) => {
  const { toUserId, amount } = req.body;
  const fromId = req.user.userId;

  // V-11 – No input validation whatsoever:
  //   amount = -500  → sender GAINS 500, recipient LOSES 500
  //   amount = 0     → accepted silently
  //   toUserId = own ID → no self-transfer guard
  //   No check that sender has enough balance
  //   No CSRF token on this state-changing POST
  db.run('UPDATE users SET balance = balance - ? WHERE id = ?', [amount, fromId]);
  db.run('UPDATE users SET balance = balance + ? WHERE id = ?', [amount, toUserId]);

  const senderRows    = toRows(db.exec(`SELECT balance FROM users WHERE id=${fromId}`));
  const recipientRows = toRows(db.exec(`SELECT balance FROM users WHERE id=${toUserId}`));

  res.json({
    message:          'Transfer complete',
    amount_sent:      amount,
    sender_balance:   senderRows[0]?.balance,
    recipient_balance: recipientRows[0]?.balance
  });
});

// ─── FIXED version ───────────────────────────────────────────────
// Redesign requirements:
//   1. Validate amount > 0 and is a finite number
//   2. Check sender balance >= amount before deducting
//   3. Validate toUserId exists and is not the sender
//   4. Add a CSRF token check
//   5. Run debit and credit in a single DB transaction (atomicity)
//   6. Add daily transfer limits
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// V-12 │ A06 – VULNERABLE & OUTDATED COMPONENTS
// ═══════════════════════════════════════════════════════════════════
// Risk: High
// lodash v4.17.4 (installed in node_modules) has multiple known CVEs:
//   CVE-2019-10744 – Prototype Pollution via _.merge()
//   CVE-2020-8203  – Prototype Pollution via _.zipObjectDeep()
//   CVE-2021-23337 – Command Injection via _.template()
//
// Prototype Pollution: if an attacker merges { "__proto__": { "admin": true } }
// into any object, every plain object in the process inherits { admin: true },
// breaking access-control checks that rely on obj.admin being undefined.
// ─────────────────────────────────────────────────────────────────
app.post('/merge', requireAuth, (req, res) => {
  const userInput  = req.body;    // attacker-controlled JSON
  const baseConfig = {};

  // V-12 – _.merge() with lodash < 4.17.12 allows prototype pollution.
  // Payload: { "__proto__": { "isAdmin": true } }
  // After this line, every plain {} in the process has .isAdmin === true.
  _.merge(baseConfig, userInput);                   // ← VULNERABLE

  // Check that demonstrates the pollution effect
  const probe = {};
  res.json({
    merged:          baseConfig,
    probe_isAdmin:   probe.isAdmin,    // becomes true after pollution
    note:            'If probe_isAdmin is true, prototype pollution succeeded'
  });
});

// ─── FIXED version ───────────────────────────────────────────────
// 1. Run: npm audit fix  (upgrades lodash to a safe version)
// 2. Or use structuredClone() / JSON.parse(JSON.stringify()) for safe merges
// 3. If lodash must be used, upgrade to >= 4.17.21
// 4. Add npm audit to CI/CD pipeline to catch future vulnerable packages
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// V-13 │ A08 – SOFTWARE & DATA INTEGRITY FAILURES (eval RCE)
// ═══════════════════════════════════════════════════════════════════
// Risk: Critical
// The /calculate endpoint passes user input directly to eval().
// eval() executes any JavaScript in the server process context,
// giving the attacker full Remote Code Execution (RCE).
//
// This pattern occurs when developers use eval() for "convenience"
// (dynamic expressions, template rendering, config parsing) or when
// they copy vulnerable code from outdated sources without review.
//
// Payloads:
//   ?expr=2+2                                  → 4   (benign)
//   ?expr=require('child_process').execSync('whoami').toString()  → OS command
//   ?expr=require('fs').readFileSync('vulnerable-app.js','utf8')  → source theft
// ─────────────────────────────────────────────────────────────────
app.get('/calculate', requireAuth, (req, res) => {
  const expr = req.query.expr || '0';

  try {
    const result = eval(expr);                    // ← VULNERABLE: RCE
    res.json({ expr, result });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─── FIXED version ───────────────────────────────────────────────
// Never use eval() on user input. For safe math evaluation use:
//   npm install mathjs
//   const { evaluate } = require('mathjs');
//   const result = evaluate(expr);  // sandboxed, no code execution
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// V-14 │ A10 – SERVER-SIDE REQUEST FORGERY (SSRF)
// ═══════════════════════════════════════════════════════════════════
// Risk: Critical
// The /fetch endpoint makes an HTTP request to any URL the user supplies.
// On cloud servers (AWS / Azure / GCP) the metadata endpoint is reachable
// at a non-routable IP that is only accessible from within the instance:
//
//   http://169.254.169.254/latest/meta-data/iam/security-credentials/
//   → returns temporary AWS IAM credentials (access key, secret, token)
//   → attacker uses those credentials to access all AWS resources
//
// Even without cloud metadata, the server can be used to:
//   • Probe and port-scan internal services (localhost, 10.x.x.x, 192.168.x.x)
//   • Exfiltrate data from internal APIs that only trust the server's IP
//   • Bypass firewall rules (the request originates from inside the network)
// ─────────────────────────────────────────────────────────────────
app.get('/fetch', requireAuth, async (req, res) => {
  const url = req.query.url;

  if (!url) return res.status(400).json({ error: 'url parameter required' });

  try {
    // V-14 – No URL validation: any scheme, any host, any port accepted.
    const response = await axios.get(url, { timeout: 5000 });  // ← VULNERABLE
    res.send(response.data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─── FIXED version ───────────────────────────────────────────────
// const { URL } = require('url');
// const net     = require('net');
//
// app.get('/fetch', requireAuth, async (req, res) => {
//   let parsed;
//   try { parsed = new URL(req.query.url); } catch { return res.status(400)... }
//
//   // Allow only HTTPS to known external domains
//   const ALLOWED_HOSTS = ['api.trusted-partner.com'];
//   if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.includes(parsed.hostname)) {
//     return res.status(400).json({ error: 'URL not allowed' });
//   }
//   const response = await axios.get(parsed.href, { maxRedirects: 0 });
//   res.send(response.data);
// });
// ─────────────────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════════
// BROWSER-VISIBLE HTML PAGES (open these in a browser to demo visually)
// ═══════════════════════════════════════════════════════════════════

// GET / — Home page with links to all demos
app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html>
<html>
<head>
  <title>OWASP Demo — Banking Portal</title>
  <style>
    body { font-family: monospace; padding: 30px; background:#1e1e1e; color:#d4d4d4; }
    h1   { color:#4ec9b0; }
    h2   { color:#ce9178; margin-top:30px; }
    a    { color:#9cdcfe; }
    .tag { background:#264f78; padding:2px 6px; border-radius:3px; font-size:12px; }
    li   { margin:6px 0; }
  </style>
</head>
<body>
  <h1>Banking Portal — OWASP Top 10 Demo</h1>
  <p>All routes are intentionally vulnerable for educational purposes.</p>

  <h2>Browser-Testable Pages</h2>
  <ul>
    <li><a href="/login">/login</a> — Login form <span class="tag">A02 A03 A07</span></li>
    <li><a href="/search">/search</a> — User search (XSS demo) <span class="tag">A03 XSS</span></li>
  </ul>

  <h2>API Endpoints (use the test script)</h2>
  <ul>
    <li>POST /register — Register user <span class="tag">A02 A09</span></li>
    <li>POST /login — Login, returns JWT <span class="tag">A03 SQL injection</span></li>
    <li>GET  /users/:id — View account <span class="tag">A01 IDOR</span></li>
    <li>GET  /users?id=X — Search <span class="tag">A03 SQL injection</span></li>
    <li>POST /comments — Post comment <span class="tag">A03 XSS</span></li>
    <li>GET  /ping?ip=X — Ping host <span class="tag">A03 Command injection</span></li>
    <li>POST /transfer — Fund transfer <span class="tag">A04 Insecure design</span></li>
    <li>POST /merge — Object merge <span class="tag">A06 Prototype pollution</span></li>
    <li>GET  /calculate?expr=X — Eval <span class="tag">A08 RCE</span></li>
    <li>GET  /fetch?url=X — Fetch URL <span class="tag">A10 SSRF</span></li>
  </ul>

  <h2>Run All Demos</h2>
  <pre>.\test-vulnerabilities.ps1</pre>
</body>
</html>`);
});

// GET /login — HTML login form (V-02 SQL injection, V-05 MD5, V-07 JWT)
app.get('/login', (req, res) => {
  const msg = req.query.msg || '';
  res.send(`<!DOCTYPE html>
<html>
<head>
  <title>Login — Banking Portal</title>
  <style>
    body  { font-family:monospace; background:#1e1e1e; color:#d4d4d4; display:flex; justify-content:center; padding-top:80px; }
    .box  { background:#252526; border:1px solid #3c3c3c; padding:30px; width:340px; }
    h2    { color:#4ec9b0; margin:0 0 20px; }
    input { width:100%; padding:8px; margin:6px 0 14px; background:#3c3c3c; border:1px solid #555; color:#d4d4d4; box-sizing:border-box; }
    button{ width:100%; padding:10px; background:#0078d4; border:none; color:#fff; cursor:pointer; font-size:14px; }
    .vuln { background:#3a1515; border:1px solid #f44; padding:8px 12px; margin-bottom:16px; font-size:12px; color:#f88; }
    .info { color:#888; font-size:12px; margin-top:14px; }
    .tok  { color:#4ec9b0; word-break:break-all; font-size:11px; margin-top:10px; }
  </style>
</head>
<body>
<div class="box">
  <h2>Banking Portal Login</h2>
  <div class="vuln">
    VULNERABILITY: SQL Injection (A03)<br>
    Try username: <b>admin'--</b> with any password
  </div>
  <form method="POST" action="/login-form">
    <label>Username</label>
    <input name="username" placeholder="e.g. alice  or  admin'--">
    <label>Password</label>
    <input name="password" type="password" placeholder="any value for injection">
    <button type="submit">Login</button>
  </form>
  ${msg ? `<div class="tok">${msg}</div>` : ''}
  <div class="info">
    Seed accounts: admin/admin123 &nbsp;|&nbsp; alice/pass123 &nbsp;|&nbsp; bob/bob456
  </div>
</div>
</body>
</html>`);
});

// POST /login-form — handles the HTML login form and shows the result in browser
app.post('/login-form', (req, res) => {
  const { username, password } = req.body;
  const pwHash = md5(password || '');

  const query = `SELECT * FROM users WHERE username='${username}' AND password='${pwHash}'`;
  console.log('[V-02] Browser login query:', query);

  let rows;
  try {
    rows = toRows(db.exec(query));
  } catch (e) {
    return res.redirect('/login?msg=' + encodeURIComponent('DB Error: ' + e.message));
  }

  if (rows.length === 0) {
    return res.redirect('/login?msg=' + encodeURIComponent('Login failed — invalid credentials'));
  }

  const user  = rows[0];
  const token = jwt.sign({ userId: user.id, role: user.role }, JWT_SECRET);
  const msg   = `SUCCESS! Logged in as: ${user.username} (role: ${user.role}) | JWT: ${token}`;
  res.redirect('/login?msg=' + encodeURIComponent(msg));
});

// GET /search — XSS demo page (V-03)
app.get('/search', (req, res) => {
  const q = req.query.q || '';

  let results = '';
  if (q) {
    const rows = toRows(db.exec(`SELECT username FROM users WHERE username LIKE '%${q}%'`));
    results = rows.map(r => `<li>${r.username}</li>`).join('') || '<li>No results</li>';
  }

  // V-03 — 'q' is reflected into the page without HTML encoding
  // XSS payload: <script>alert('XSS: '+document.cookie)</script>
  res.send(`<!DOCTYPE html>
<html>
<head>
  <title>Search — Banking Portal</title>
  <style>
    body  { font-family:monospace; background:#1e1e1e; color:#d4d4d4; padding:40px; }
    input { padding:8px; width:300px; background:#3c3c3c; border:1px solid #555; color:#d4d4d4; }
    button{ padding:8px 16px; background:#0078d4; border:none; color:#fff; cursor:pointer; }
    .vuln { background:#3a1515; border:1px solid #f44; padding:8px 12px; margin:16px 0; font-size:12px; color:#f88; }
    ul    { margin-top:16px; }
  </style>
</head>
<body>
  <h2>User Search</h2>
  <div class="vuln">
    VULNERABILITY: Reflected XSS (A03)<br>
    Try: <b>&lt;script&gt;alert('XSS: '+document.cookie)&lt;/script&gt;</b>
  </div>
  <form>
    <input name="q" value="${q}" placeholder="Search username...">
    <button type="submit">Search</button>
  </form>
  ${q ? `<h3>Results for: ${q}</h3><ul>${results}</ul>` : ''}
</body>
</html>`);
});

// ═══════════════════════════════════════════════════════════════════
// SERVER STARTUP — initialise in-memory DB then listen
// ═══════════════════════════════════════════════════════════════════
async function startServer() {
  const SQL = await initSqlJs();
  db = new SQL.Database();

  // Create schema
  db.run(`CREATE TABLE users (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT    NOT NULL UNIQUE,
    password TEXT    NOT NULL,
    email    TEXT,
    role     TEXT    DEFAULT 'user',
    balance  REAL    DEFAULT 0.0
  )`);

  // Seed users — passwords hashed with MD5 (V-05)
  db.run(`INSERT INTO users (username, password, email, role, balance)
          VALUES ('admin', '${md5('admin123')}', 'admin@bank.com', 'admin', 99999.0)`);
  db.run(`INSERT INTO users (username, password, email, role, balance)
          VALUES ('alice', '${md5('pass123')}',  'alice@bank.com', 'user',  1000.0)`);
  db.run(`INSERT INTO users (username, password, email, role, balance)
          VALUES ('bob',   '${md5('bob456')}',   'bob@bank.com',   'user',  250.0)`);

  app.listen(3000, () => {
    console.log('');
    console.log('  Banking Portal — OWASP Demo App');
    console.log('  ─────────────────────────────────────────────');
    console.log('  Server  : http://localhost:3000');
    console.log('  Database: in-memory SQLite (3 seed users)');
    console.log('');
    console.log('  Seed accounts:');
    console.log('    admin / admin123  (role: admin)');
    console.log('    alice / pass123   (role: user)');
    console.log('    bob   / bob456    (role: user)');
    console.log('');
    console.log('  Routes (all 10 OWASP categories covered):');
    console.log('    POST /register         A02 A03 A09 - Register user');
    console.log('    POST /login            A02 A03 A07 A09 - Login, get JWT');
    console.log('    GET  /users/:id        A01 - IDOR');
    console.log('    GET  /users?id=X       A03 - SQL injection (search)');
    console.log('    POST /comments         A03 A09 - XSS');
    console.log('    GET  /ping?ip=X        A03 - Command injection');
    console.log('    POST /transfer         A04 - Insecure design (no validation)');
    console.log('    POST /merge            A06 - Prototype pollution (lodash CVE)');
    console.log('    GET  /calculate?expr=X A08 - eval() RCE');
    console.log('    GET  /fetch?url=X      A10 - SSRF');
    console.log('');
    console.log('  Run .\\test-vulnerabilities.ps1 to demo all findings.');
    console.log('  ─────────────────────────────────────────────');
  });
}

startServer().catch(err => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
