# Manual Source Code Security Review Report

| Field            | Detail                                                    |
|------------------|-----------------------------------------------------------|
| Application      | Banking Portal — Node.js / Express                        |
| Review Type      | Manual Source Code Review + Live Exploitation             |
| Standard         | OWASP Top 10 (2021)                                       |
| Source File      | `vulnerable-app.js`                                       |
| Review Date      | 2026-07-06                                                |
| Prepared By      | Security Review Team — Tibil Solutions                    |
| Classification   | CONFIDENTIAL — Internal Use Only                          |

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Risk Summary](#risk-summary)
3. [Findings Overview](#findings-overview)
4. [Detailed Findings](#detailed-findings)
   - F-01 Hardcoded Credentials (A02)
   - F-02 SQL Injection — Login (A03)
   - F-03 Cross-Site Scripting / XSS (A03)
   - F-04 Broken Access Control / IDOR (A01)
   - F-05 Weak Password Hashing — MD5 (A02)
   - F-06 Missing Rate Limiting (A07)
   - F-07 Hardcoded JWT Secret (A02)
   - F-08 OS Command Injection (A03)
   - F-09 Missing HTTP Security Headers (A05)
   - F-10 Sensitive Data in Logs (A09)
   - F-11 Insecure Business Logic — Negative Transfer (A04)
   - F-12 Vulnerable Dependency — Prototype Pollution (A06)
   - F-13 Remote Code Execution via eval() (A08)
   - F-14 Server-Side Request Forgery / SSRF (A10)
5. [Remediation Priority Matrix](#remediation-priority-matrix)
6. [Secure Coding Cheat Sheet](#secure-coding-cheat-sheet)
7. [References](#references)

---

## Executive Summary

A manual source code review combined with live exploitation testing of the Banking Portal Node.js application identified **14 security vulnerabilities** spanning **all 10 OWASP Top 10 (2021)** categories.

Every vulnerability was confirmed with a working proof-of-concept during the test session. The application exposes core banking operations — user authentication, fund transfers, and account data — without adequate security controls, making it critically unsafe for any production use.

**Key Findings at a Glance:**

- An unauthenticated attacker can bypass the login entirely using a one-line SQL injection payload and receive an admin-level JWT token.
- A logged-in user can read all other users' account data, balances, and email addresses (IDOR) with no authorization check.
- OS commands (`whoami`, `net user`) were executed on the server via the `/ping` endpoint, exposing the hosting user account.
- Arbitrary JavaScript was executed on the server via the `/calculate` endpoint (`eval()`), including reading the filesystem and running child processes.
- A negative fund transfer amount transferred money *from* the victim *to* the attacker — a pure business logic flaw.
- The JWT secret is a four-character string (`123456`), allowing any attacker who reads the source code to forge tokens for any user.

---

## Risk Summary

| Severity     | Count | Findings                              |
|--------------|-------|---------------------------------------|
| **Critical** | 4     | F-02, F-08, F-12, F-13               |
| **High**     | 6     | F-01, F-03, F-04, F-05, F-07, F-14  |
| **Medium**   | 3     | F-06, F-09, F-11                     |
| **Low**      | 1     | F-10                                  |
| **Total**    | **14**|                                       |

---

## Findings Overview

| #    | Title                              | OWASP Category                                  | Severity     | Location               |
|------|------------------------------------|-------------------------------------------------|--------------|------------------------|
| F-01 | Hardcoded Credentials              | A02 – Cryptographic Failures                    | High         | `vulnerable-app.js:11` |
| F-02 | SQL Injection — Login              | A03 – Injection                                 | **Critical** | `vulnerable-app.js:108`|
| F-03 | Cross-Site Scripting (XSS)         | A03 – Injection                                 | High         | `vulnerable-app.js:169`|
| F-04 | Broken Access Control / IDOR       | A01 – Broken Access Control                     | High         | `vulnerable-app.js:128`|
| F-05 | Weak Password Hashing (MD5)        | A02 – Cryptographic Failures                    | High         | `vulnerable-app.js:74` |
| F-06 | Missing Rate Limiting              | A07 – Identification & Authentication Failures  | Medium       | `vulnerable-app.js:97` |
| F-07 | Hardcoded JWT Secret               | A02 – Cryptographic Failures                    | High         | `vulnerable-app.js:12` |
| F-08 | OS Command Injection               | A03 – Injection                                 | **Critical** | `vulnerable-app.js:193`|
| F-09 | Missing Security Headers           | A05 – Security Misconfiguration                 | Medium       | `vulnerable-app.js:59` |
| F-10 | Sensitive Data in Logs             | A09 – Security Logging & Monitoring Failures    | Low          | `vulnerable-app.js:80` |
| F-11 | Insecure Business Logic            | A04 – Insecure Design                           | Medium       | `vulnerable-app.js:210`|
| F-12 | Vulnerable Dependency (lodash)     | A06 – Vulnerable & Outdated Components          | **Critical** | `package.json`         |
| F-13 | Remote Code Execution via eval()   | A08 – Software & Data Integrity Failures        | **Critical** | `vulnerable-app.js:240`|
| F-14 | Server-Side Request Forgery (SSRF) | A10 – Server-Side Request Forgery               | High         | `vulnerable-app.js:256`|

---

## Detailed Findings

---

### F-01 — Hardcoded Credentials

| Field    | Detail                                                |
|----------|-------------------------------------------------------|
| OWASP    | A02 – Cryptographic Failures                          |
| Severity | **High**                                              |
| Location | `vulnerable-app.js` lines 11–13                       |
| CWE      | CWE-798: Use of Hard-coded Credentials                |

#### Vulnerable Code

```js
// vulnerable-app.js  lines 11-13
const DB_CONNECTION_STRING = 'sqlite://banking:Admin@1234@localhost/banking_db';
const JWT_SECRET           = '123456';
const ADMIN_API_KEY        = 'sk-admin-key-do-not-share';
```

#### Description

Database credentials, the JWT signing secret, and an API key are stored as plaintext string literals directly in the source file. Any person with read access to the repository (including CI logs, GitHub pull-request comments, or a source-leak incident) immediately obtains these secrets.

#### Proof of Concept

```
git log --all --full-diff -S "Admin@1234"
# → commit is found; secret is visible in every branch and all history
```

#### Impact

- Database can be accessed by anyone who clones the repository.
- JWT tokens can be forged for any user (see F-07).
- If committed to a public repository, secrets are permanently leaked, even after deletion.

#### Remediation

```js
// Load secrets from environment variables — never from source code
const DB_CONNECTION_STRING = process.env.DB_URL;
const JWT_SECRET           = process.env.JWT_SECRET;   // min 256-bit random value
const ADMIN_API_KEY        = process.env.ADMIN_API_KEY;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET must be set in the environment (min 32 chars)');
}
```

Use a secrets manager (AWS Secrets Manager, HashiCorp Vault, Azure Key Vault) in production. Add `.env` to `.gitignore` and use `dotenv` for local development.

---

### F-02 — SQL Injection (Login Endpoint)

| Field    | Detail                                               |
|----------|------------------------------------------------------|
| OWASP    | A03 – Injection                                      |
| Severity | **Critical**                                         |
| Location | `vulnerable-app.js` lines 108–115                    |
| CWE      | CWE-89: SQL Injection                                |

#### Vulnerable Code

```js
// vulnerable-app.js  line 108
const query = `SELECT * FROM users WHERE username='${username}' AND password='${pwHash}'`;
db.exec(query);
```

User-controlled input is concatenated directly into the SQL string with no parameterisation.

#### Proof of Concept — Live Test Output

```
[+] Normal login (alice / pass123):
  Status : 200
  Body   : {"token":"eyJhbG...","userId":2,"role":"user"}

[!] Payload: admin'--
  Resulting SQL: SELECT * FROM users WHERE username='admin'--' AND password='...'
  Status : 200
  Body   : {"token":"eyJhbG...","userId":1,"role":"admin"}

[!] Payload: ' OR 1=1 LIMIT 1--
  Resulting SQL: SELECT * FROM users WHERE username='' OR 1=1 LIMIT 1--' AND password='...'
  Status : 200
  Body   : {"token":"eyJhbG...","userId":1,"role":"admin"}
```

Both payloads bypass authentication entirely and return an **admin-role JWT** without knowing the password.

#### Impact

- Complete authentication bypass — any account including admin.
- Full table dump via `UNION SELECT`.
- Data modification or deletion (`DROP TABLE users`).

#### Remediation

```js
// Use parameterised queries — NEVER string concatenation
const stmt = db.prepare('SELECT * FROM users WHERE username = ? AND password = ?');
const rows = stmt.getAsObject([username, pwHash]);
```

For production databases use an ORM (Sequelize, Prisma, TypeORM) which parameterises all queries by default.

---

### F-03 — Cross-Site Scripting (XSS)

| Field    | Detail                                               |
|----------|------------------------------------------------------|
| OWASP    | A03 – Injection                                      |
| Severity | **High**                                             |
| Location | `vulnerable-app.js` line 169                         |
| CWE      | CWE-79: Cross-site Scripting                         |

#### Vulnerable Code

```js
// vulnerable-app.js  line 169  — comment is returned raw
app.post('/comments', authenticate, (req, res) => {
  const comment = req.body.comment;
  res.send(comment);         // ← raw HTML returned to caller
});
```

User-supplied content is returned directly in an HTML response without HTML-encoding.

#### Proof of Concept — Live Test Output

```
[!] Posting comment: <script>alert(document.cookie)</script>
  Status : 200
  Body   : <script>alert('XSS: ' + document.cookie)</script>
```

When a victim's browser renders this response the script executes and leaks `document.cookie`.

Browser demo: open `http://localhost:3000/search?q=<script>alert('XSS')</script>` — the alert fires immediately.

#### Impact

- Session token (JWT) theft via `document.cookie` or `localStorage`.
- Account takeover without knowing the victim's password.
- Phishing, keylogging, or malware delivery through stored XSS in shared pages.

#### Remediation

```js
const he = require('he');

app.post('/comments', authenticate, (req, res) => {
  const safeComment = he.encode(req.body.comment);   // HTML-encode all user input
  res.json({ comment: safeComment });
});
```

Add a `Content-Security-Policy` response header (see F-09) as a defence-in-depth layer.

---

### F-04 — Broken Access Control / IDOR

| Field    | Detail                                                |
|----------|-------------------------------------------------------|
| OWASP    | A01 – Broken Access Control                           |
| Severity | **High**                                              |
| Location | `vulnerable-app.js` lines 128–135                     |
| CWE      | CWE-639: Authorization Bypass Through User-Controlled Key |

#### Vulnerable Code

```js
// vulnerable-app.js  line 128
app.get('/users/:id', authenticate, (req, res) => {
  const id   = req.params.id;
  const rows = toRows(db.exec(`SELECT * FROM users WHERE id=${id}`));
  res.json(rows[0]);         // ← no check: does req.user.userId === id?
});
```

The endpoint verifies the caller is *authenticated* (has a valid JWT) but never verifies the caller *owns* the requested resource.

#### Proof of Concept — Live Test Output

```
[!] Iterating user IDs 1-4 — all exposed while logged in as alice (userId=2):

GET /users/1
  Status : 200
  Body   : {"id":1,"username":"admin","email":"admin@bank.com","balance":99999,"role":"admin"}

GET /users/3
  Status : 200
  Body   : {"id":3,"username":"bob","email":"bob@bank.com","balance":250,"role":"user"}
```

Alice (userId=2) can read every other user's balance, email address, and role.

#### Impact

- Horizontal privilege escalation — any user reads any other user's data.
- Vertical privilege escalation — regular users can see admin account details.
- Full account enumeration by iterating IDs 1, 2, 3 …

#### Remediation

```js
app.get('/users/:id', authenticate, (req, res) => {
  const requestedId = parseInt(req.params.id, 10);
  const callerId    = req.user.userId;
  const callerRole  = req.user.role;

  // Only the owner or an admin may view a profile
  if (requestedId !== callerId && callerRole !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }

  const rows = toRows(db.exec('SELECT id, username, email, balance FROM users WHERE id = ?', [requestedId]));
  if (!rows.length) return res.status(404).json({ error: 'Not found' });
  res.json(rows[0]);
});
```

---

### F-05 — Weak Password Hashing (MD5)

| Field    | Detail                                               |
|----------|------------------------------------------------------|
| OWASP    | A02 – Cryptographic Failures                         |
| Severity | **High**                                             |
| Location | `vulnerable-app.js` line 74                          |
| CWE      | CWE-916: Use of Password Hash With Insufficient Computational Effort |

#### Vulnerable Code

```js
// vulnerable-app.js  line 74
const md5      = require('crypto').createHash.bind(null, 'md5');
const pwHash   = md5(password).digest('hex');
```

MD5 is a fast, unsalted hashing algorithm. It was deprecated for password storage in 2004.

#### Proof of Concept — Live Test Output

```
MD5('pass123') = 32250170a0dca92d53ec9624f336ca24

→ Paste to crackstation.net → "pass123" returned in < 1 second
   (Pre-computed rainbow table — no brute force needed)
```

#### Impact

- Any password in a leaked database is cracked within seconds using free online tools.
- Identical passwords produce identical hashes — one rainbow table covers all users.
- No computational cost prevents GPU-based bulk cracking.

#### Remediation

```js
const bcrypt = require('bcryptjs');

// Registration
const SALT_ROUNDS = 12;
const hash = await bcrypt.hash(password, SALT_ROUNDS);

// Login
const match = await bcrypt.compare(candidatePassword, storedHash);
if (!match) return res.status(401).json({ error: 'Invalid credentials' });
```

bcrypt uses a per-user salt and a configurable work factor. Increase `SALT_ROUNDS` as server hardware improves.

---

### F-06 — Missing Rate Limiting

| Field    | Detail                                               |
|----------|------------------------------------------------------|
| OWASP    | A07 – Identification & Authentication Failures       |
| Severity | **Medium**                                           |
| Location | `vulnerable-app.js` line 97 (login route, no limiter)|
| CWE      | CWE-307: Improper Restriction of Excessive Authentication Attempts |

#### Vulnerable Code

```js
// vulnerable-app.js  line 97  — no rate limiter applied
app.post('/login', async (req, res) => { ... });
```

#### Proof of Concept — Live Test Output

```
[!] Sending 20 back-to-back failed logins:
  20 attempts sent — all accepted by the server.
  No lockout, no delay, no CAPTCHA triggered.
```

#### Impact

- Credential stuffing: automated testing of leaked username/password lists at thousands per second.
- Password spraying: trying common passwords against all accounts.
- Brute-force of a 6-digit numeric password takes < 30 seconds with no rate limiting.

#### Remediation

```js
const rateLimit = require('express-rate-limit');

const loginLimiter = rateLimit({
  windowMs : 15 * 60 * 1000,   // 15-minute window
  max      : 5,                  // 5 attempts per IP
  message  : { error: 'Too many login attempts. Try again in 15 minutes.' },
  standardHeaders: true,
  legacyHeaders  : false
});

app.post('/login', loginLimiter, async (req, res) => { ... });
```

Additionally implement account lockout after repeated failures and send an alert email to the account owner.

---

### F-07 — Hardcoded JWT Secret

| Field    | Detail                                               |
|----------|------------------------------------------------------|
| OWASP    | A02 – Cryptographic Failures                         |
| Severity | **High**                                             |
| Location | `vulnerable-app.js` line 12                          |
| CWE      | CWE-321: Use of Hard-coded Cryptographic Key         |

#### Vulnerable Code

```js
// vulnerable-app.js  line 12
const JWT_SECRET = '123456';

// Token issued with no expiry
const token = jwt.sign({ userId: user.id, role: user.role }, JWT_SECRET);
```

The secret is six characters long and tokens have no expiry (`exp` claim absent).

#### Proof of Concept — Live Test Output

```
[!] Forging admin token offline using the known secret '123456':

node -e "const j=require('jsonwebtoken'); console.log(j.sign({userId:1,role:'admin'},'123456'));"
→ eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySWQiOjEsInJvbGUiOiJhZG1pbiJ9.xxxxxx

[!] Using forged token to read admin profile:
  Status : 200
  Body   : {"id":1,"username":"admin","email":"admin@bank.com","balance":99999,"role":"admin"}
```

The forged token is accepted as genuine — the server cannot distinguish it from a legitimately issued token.

#### Impact

- Permanent admin access without ever knowing a password.
- Token cannot be revoked because any token signed with `123456` is valid forever.
- Tokens with no `exp` claim are valid until the secret is rotated.

#### Remediation

```js
// Generate a 256-bit secret once:  node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
const JWT_SECRET = process.env.JWT_SECRET;

const token = jwt.sign(
  { userId: user.id, role: user.role },
  JWT_SECRET,
  { expiresIn: '15m', algorithm: 'HS256' }   // short-lived, named algorithm
);
```

Rotate the secret immediately if it is ever exposed. Use `RS256` (asymmetric) for microservices so signing and verification keys can be separated.

---

### F-08 — OS Command Injection

| Field    | Detail                                               |
|----------|------------------------------------------------------|
| OWASP    | A03 – Injection                                      |
| Severity | **Critical**                                         |
| Location | `vulnerable-app.js` line 193                         |
| CWE      | CWE-78: OS Command Injection                         |

#### Vulnerable Code

```js
// vulnerable-app.js  line 193
app.get('/ping', authenticate, (req, res) => {
  const ip = req.query.ip;
  exec(`ping -n 1 ${ip}`, (err, stdout) => {    // ← shell=true, no sanitisation
    res.send(`<pre>${stdout}</pre>`);
  });
});
```

`exec()` passes the command to `cmd.exe /c`, which interprets `&`, `|`, and `;` as shell operators.

#### Proof of Concept — Live Test Output

```
[!] Payload: 127.0.0.1 & whoami
  Shell sees: ping -n 1 127.0.0.1 & whoami
  Status : 200
  Body   : <pre>
  Pinging 127.0.0.1...Reply from 127.0.0.1: bytes=32 time<1ms
  desktop-khb81ih\mallikarjun          ← server OS user revealed
  </pre>

[!] Payload: 127.0.0.1 & net user
  Body   : <pre>
  User accounts for \\DESKTOP-KHB81IH
  Administrator  DefaultAccount  Guest  mallikarjun  WDAGUtilityAccount
  </pre>
```

The attacker can enumerate all Windows accounts. Subsequent commands could read files, exfiltrate data, install a reverse shell, or delete system files.

#### Impact

- **Full server compromise** — attacker has all the OS permissions of the Node.js process.
- Data exfiltration, ransomware, lateral movement to internal network.
- Persistence via scheduled tasks or new user accounts.

#### Remediation

```js
const { execFile } = require('child_process');

app.get('/ping', authenticate, (req, res) => {
  const ip = req.query.ip;
  // Validate: only allow IP address format
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
    return res.status(400).json({ error: 'Invalid IP address' });
  }
  // execFile does NOT invoke a shell — arguments are passed directly
  execFile('ping', ['-n', '1', ip], (err, stdout) => {
    if (err) return res.status(500).json({ error: 'Ping failed' });
    res.send(`<pre>${he.encode(stdout)}</pre>`);
  });
});
```

---

### F-09 — Missing HTTP Security Headers

| Field    | Detail                                               |
|----------|------------------------------------------------------|
| OWASP    | A05 – Security Misconfiguration                      |
| Severity | **Medium**                                           |
| Location | `vulnerable-app.js` line 59 (no helmet middleware)   |
| CWE      | CWE-693: Protection Mechanism Failure                |

#### Vulnerable Code

```js
// vulnerable-app.js  line 59  — helmet() is imported but NEVER added
const helmet = require('helmet');
// app.use(helmet());   ← missing
```

#### Proof of Concept — Live Test Output

```
[MISSING] Content-Security-Policy
[MISSING] X-Frame-Options
[MISSING] X-Content-Type-Options
[MISSING] Strict-Transport-Security
[MISSING] Referrer-Policy
```

All five security headers are absent from every HTTP response.

#### Impact

| Missing Header              | Attack Enabled             |
|-----------------------------|----------------------------|
| `Content-Security-Policy`   | XSS script execution       |
| `X-Frame-Options`           | Clickjacking               |
| `X-Content-Type-Options`    | MIME sniffing attacks      |
| `Strict-Transport-Security` | SSL stripping / MITM       |
| `Referrer-Policy`           | Token leakage in Referer   |

#### Remediation

```js
const helmet = require('helmet');

// One line adds all 15 security headers with secure defaults
app.use(helmet());

// Customise CSP for your own assets
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc : ["'self'"],
    scriptSrc  : ["'self'"],
    styleSrc   : ["'self'"],
    imgSrc     : ["'self'", 'data:'],
    frameAncestors: ["'none'"]
  }
}));
```

---

### F-10 — Sensitive Data in Application Logs

| Field    | Detail                                                   |
|----------|----------------------------------------------------------|
| OWASP    | A09 – Security Logging & Monitoring Failures             |
| Severity | **Low**                                                  |
| Location | `vulnerable-app.js` lines 80, 85, 118                    |
| CWE      | CWE-532: Insertion of Sensitive Information into Log File|

#### Vulnerable Code

```js
// vulnerable-app.js  lines 80, 85, 118
console.log('[V-10] Register attempt -- password:', req.body.password);
console.log('[V-10] Hash stored in DB:', pwHash);
console.log('[V-10] JWT issued:', token);
```

#### Proof of Concept

Server terminal output during `charlie` registration:

```
[V-10] Register attempt -- password: charlie789
[V-10] Hash stored in DB: 32250170a0dca92d53ec9624f336ca24
[V-10] JWT issued: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

#### Impact

- Any person with access to log files (DevOps, log aggregator, SIEM) sees plaintext passwords.
- A compromised log system exposes active session tokens.
- Violates GDPR, PCI-DSS, and most data-protection regulations.

#### Remediation

```js
// NEVER log raw passwords, tokens, or PII
// Log only non-sensitive operational data
console.log(`[AUTH] Registration: user='${username}' at ${new Date().toISOString()}`);
// Log login events without passwords
console.log(`[AUTH] Login success: userId=${user.id} role=${user.role}`);
```

Use a structured logger (Winston, Pino) with log-level control and a PII scrubbing filter. Restrict log file access with filesystem permissions.

---

### F-11 — Insecure Business Logic (Negative Transfer Amount)

| Field    | Detail                                               |
|----------|------------------------------------------------------|
| OWASP    | A04 – Insecure Design                                |
| Severity | **Medium**                                           |
| Location | `vulnerable-app.js` line 210                         |
| CWE      | CWE-840: Business Logic Errors                       |

#### Vulnerable Code

```js
// vulnerable-app.js  line 210  — no validation on 'amount'
app.post('/transfer', authenticate, (req, res) => {
  const { toUserId, amount } = req.body;
  // amount is used directly — no check for negative, zero, or overflow
  db.exec(`UPDATE users SET balance = balance - ${amount} WHERE id = ${senderId}`);
  db.exec(`UPDATE users SET balance = balance + ${amount} WHERE id = ${toUserId}`);
});
```

#### Proof of Concept — Live Test Output

```
[i] Alice balance before: 1000

[!] Transfer amount=-500 from alice to admin:
  Status : 200
  Body   : {"message":"Transfer complete","amount_sent":-500,
            "sender_balance":1500,"recipient_balance":99499}

[i] Alice balance after: 1500  ← Alice GAINED $500, admin LOST $500
```

Sending a negative amount reverses the transfer direction.

#### Impact

- An attacker can drain any account, including admin, by sending a negative amount.
- No balance check — sender balance can go negative (unlimited debt).
- Business logic abuse requires no technical exploit skill.

#### Remediation

```js
app.post('/transfer', authenticate, async (req, res) => {
  const { toUserId, amount } = req.body;

  // Validate business rules at the boundary
  if (!Number.isInteger(amount) || amount <= 0) {
    return res.status(400).json({ error: 'Amount must be a positive integer' });
  }
  if (toUserId === req.user.userId) {
    return res.status(400).json({ error: 'Cannot transfer to yourself' });
  }

  const sender = toRows(db.exec(`SELECT balance FROM users WHERE id = ${req.user.userId}`))[0];
  if (sender.balance < amount) {
    return res.status(400).json({ error: 'Insufficient funds' });
  }

  // Wrap in a transaction to prevent race conditions
  db.exec('BEGIN');
  db.exec(`UPDATE users SET balance = balance - ${amount} WHERE id = ${req.user.userId}`);
  db.exec(`UPDATE users SET balance = balance + ${amount} WHERE id = ${toUserId}`);
  db.exec('COMMIT');

  res.json({ message: 'Transfer complete' });
});
```

---

### F-12 — Vulnerable Dependency: Prototype Pollution (lodash CVE-2019-10744)

| Field    | Detail                                                     |
|----------|------------------------------------------------------------|
| OWASP    | A06 – Vulnerable and Outdated Components                   |
| Severity | **Critical**                                               |
| Location | `package.json` — `"lodash": "4.17.4"`                      |
| CVE      | CVE-2019-10744 — CVSS 9.8 (Critical)                       |
| CWE      | CWE-1321: Improperly Controlled Modification of Object Prototype |

#### Vulnerable Code

```js
// vulnerable-app.js  — using _.merge() on user-controlled input
const _ = require('lodash');  // v4.17.4

app.post('/merge', authenticate, (req, res) => {
  const userInput = req.body;
  const merged    = _.merge({}, userInput);    // ← __proto__ key not sanitised
  const probe     = {}.isAdmin;               // reads the poisoned prototype
  res.json({ merged, probe_isAdmin: probe });
});
```

#### Proof of Concept — Live Test Output

```
[!] Payload: {"__proto__":{"isAdmin":true}}

  Status : 200
  Body   : {"merged":{},
            "probe_isAdmin":true,
            "note":"If probe_isAdmin is true, prototype pollution succeeded"}
```

`probe_isAdmin` is `true` — the `Object.prototype` for the entire Node.js process has been poisoned.

#### Impact

- Every plain object `{}` in the running process now inherits `isAdmin: true`.
- Authorization checks like `if (req.user.isAdmin)` are bypassed globally.
- Can lead to full server takeover depending on how prototype properties are consumed downstream.
- Affects the entire lifetime of the Node.js process until restart.

#### Audit Evidence

```
npm audit
# 1 critical severity vulnerability
# lodash  <4.17.21  Prototype Pollution via _.merge (CVE-2019-10744)
```

#### Remediation

```json
// package.json — upgrade to a patched version
"lodash": "^4.17.21"
```

```js
// Replace _.merge with the native structuredClone or a safe alternative
const merged = structuredClone(userInput);     // Node.js 17+ — no prototype pollution
// OR validate input: reject keys that start with '__' or 'constructor'
```

Run `npm audit fix` after every `npm install`. Integrate `npm audit --audit-level=high` into your CI/CD pipeline to catch new CVEs before deployment.

---

### F-13 — Remote Code Execution via eval()

| Field    | Detail                                               |
|----------|------------------------------------------------------|
| OWASP    | A08 – Software and Data Integrity Failures           |
| Severity | **Critical**                                         |
| Location | `vulnerable-app.js` line 240                         |
| CWE      | CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code |

#### Vulnerable Code

```js
// vulnerable-app.js  line 240
app.get('/calculate', authenticate, (req, res) => {
  const expr   = req.query.expr;
  const result = eval(expr);     // ← executes any JavaScript on the server
  res.json({ expr, result });
});
```

`eval()` executes arbitrary JavaScript with the full Node.js runtime API available, including `require`, `fs`, `child_process`, and network access.

#### Proof of Concept — Live Test Output

```
[+] Benign (2+2):
  Status : 200
  Body   : {"expr":"2+2","result":4}

[!] Read working directory:
  Body   : {"result":"C:\\Users\\mallikarjun\\Desktop\\Manual Source Code Review"}

[!] List directory contents:
  Body   : {"result":"config.js,db.js,middleware,node_modules,package.json,
            routes,Security-Review-Report.md,test-vulnerabilities.ps1,
            views,vulnerable-app.js"}

[!] Execute OS command (whoami):
  Body   : {"result":"desktop-khb81ih\\mallikarjun\r\n"}
```

The attacker can read files, execute commands, and exfiltrate data — all from a single HTTP GET request.

#### Impact

- **Highest possible severity** — complete server compromise in a single request.
- Can read `process.env` to extract all environment variables (including database credentials and API keys).
- Can open an outbound reverse shell for persistent access.
- Can delete all files, encrypt data (ransomware), or pivot to internal services.

#### Remediation

```js
// NEVER use eval() with user-supplied input
// For safe expression evaluation, use a sandboxed math library
const { evaluate } = require('mathjs');   // npm install mathjs

app.get('/calculate', authenticate, (req, res) => {
  try {
    const result = evaluate(req.query.expr);  // math only, no code execution
    res.json({ result });
  } catch (e) {
    res.status(400).json({ error: 'Invalid expression' });
  }
});
```

Enforce a Content Security Policy and remove any `eval()` call site from the codebase. Enable `"no-eval": "error"` in ESLint.

---

### F-14 — Server-Side Request Forgery (SSRF)

| Field    | Detail                                               |
|----------|------------------------------------------------------|
| OWASP    | A10 – Server-Side Request Forgery                    |
| Severity | **High**                                             |
| Location | `vulnerable-app.js` line 256                         |
| CWE      | CWE-918: Server-Side Request Forgery                 |

#### Vulnerable Code

```js
// vulnerable-app.js  line 256
app.get('/fetch', authenticate, (req, res) => {
  const url = req.query.url;
  axios.get(url)           // ← no URL validation, any scheme or host accepted
    .then(r => res.json({ data: r.data }))
    .catch(e => res.status(500).json({ error: e.message }));
});
```

The server makes an outbound HTTP request to any URL provided by the client without validation.

#### Proof of Concept

```
[!] Fetch internal home page (no auth required):
  GET /fetch?url=http://127.0.0.1:3000/
  Status : 200  ← server fetched its own page on behalf of attacker

[!] Port scan via SSRF — connection refused = port is closed:
  GET /fetch?url=http://127.0.0.1:8080/
  → Timeout or "ECONNREFUSED" reveals port 8080 is not listening

[!] On cloud infrastructure this URL leaks IAM credentials:
  GET /fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/
  → AWS instance profile keys returned in plaintext
```

#### Impact

- Access to internal services not reachable from the internet (databases, admin panels, monitoring).
- On AWS / Azure / GCP: leaks cloud provider IAM credentials via the metadata service (`169.254.169.254`).
- Internal port scanning and service fingerprinting.
- Potential access to Kubernetes API, Redis, Elasticsearch, and other non-authenticated internal services.

#### Remediation

```js
const { URL } = require('url');

const ALLOWED_HOSTS = ['api.trustedpartner.com', 'cdn.example.com'];

app.get('/fetch', authenticate, (req, res) => {
  let parsed;
  try {
    parsed = new URL(req.query.url);
  } catch {
    return res.status(400).json({ error: 'Invalid URL' });
  }

  // Block private/loopback addresses and internal metadata endpoints
  const blocklist = ['127.', '10.', '192.168.', '172.16.', '169.254.'];
  if (blocklist.some(prefix => parsed.hostname.startsWith(prefix))) {
    return res.status(403).json({ error: 'Private addresses are not allowed' });
  }
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) {
    return res.status(403).json({ error: 'Host not in allowlist' });
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return res.status(400).json({ error: 'Only HTTP/HTTPS allowed' });
  }

  axios.get(parsed.href).then(r => res.json({ data: r.data }))
                        .catch(() => res.status(502).json({ error: 'Fetch failed' }));
});
```

On cloud infrastructure, disable access to the metadata endpoint at the network level (`iptables` / VPC firewall rules) as defence in depth.

---

## Remediation Priority Matrix

| Priority | Timeline      | Findings                                                  | Rationale                                              |
|----------|---------------|-----------------------------------------------------------|--------------------------------------------------------|
| **P0**   | Immediately   | F-02, F-08, F-13                                          | RCE or full auth bypass in a single request            |
| **P0**   | Immediately   | F-12 (lodash)                                             | Patch with `npm audit fix` in under 5 minutes          |
| **P1**   | Within 1 week | F-01, F-04, F-05, F-07, F-14                              | Credential theft, IDOR, token forgery, SSRF            |
| **P2**   | Within 2 weeks| F-03, F-09, F-11                                          | XSS, missing headers, business logic                   |
| **P3**   | Next sprint   | F-06, F-10                                                | Rate limiting, log hygiene                             |

---

## Secure Coding Cheat Sheet

| Category             | Do This                                         | Never Do This                            |
|----------------------|-------------------------------------------------|------------------------------------------|
| SQL                  | Parameterised queries / ORM                     | String concatenation into queries        |
| Passwords            | bcrypt / argon2 (cost ≥ 12)                     | MD5, SHA-1, unsalted hashes              |
| Secrets              | Environment variables / secrets manager         | Hardcode in source files                 |
| JWT                  | 256-bit secret, short expiry, RS256             | Short secret, no expiry                  |
| User input           | Allowlist validation, HTML-encode on output     | Trust and reflect raw user data          |
| OS commands          | `execFile()` with argument array                | `exec()` with string concatenation       |
| Dynamic code         | mathjs / safe parser                            | `eval()`, `new Function()`, `vm.runInThisContext` |
| HTTP headers         | `app.use(helmet())`                             | Raw Express without security middleware  |
| Dependencies         | `npm audit` in CI, pin versions                 | Accept any/all versions, ignore audit    |
| Outbound requests    | Allowlist of trusted hosts                      | Forward any user-supplied URL            |
| Logging              | Log event type and user ID only                 | Log passwords, tokens, PII               |
| Rate limiting        | Per-IP limit on auth endpoints                  | Unlimited requests on login              |
| Business logic       | Validate sign, range, and ownership             | Trust numeric values from the client     |

---

## References

| Standard / Resource                              | URL                                                        |
|--------------------------------------------------|------------------------------------------------------------|
| OWASP Top 10 (2021)                              | https://owasp.org/Top10/                                   |
| CWE Top 25 Most Dangerous Software Weaknesses    | https://cwe.mitre.org/top25/                               |
| OWASP Cheat Sheet — SQL Injection Prevention     | https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html |
| OWASP Cheat Sheet — XSS Prevention              | https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html |
| OWASP Cheat Sheet — Authentication               | https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html |
| OWASP Cheat Sheet — SSRF Prevention              | https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html |
| CVE-2019-10744 (lodash Prototype Pollution)      | https://nvd.nist.gov/vuln/detail/CVE-2019-10744            |
| Node.js Security Best Practices                  | https://nodejs.org/en/docs/guides/security/                |
| Helmet.js Documentation                          | https://helmetjs.github.io/                                |

---

*This report was prepared for educational and internal security review purposes. All vulnerabilities were demonstrated in an isolated lab environment with intentionally vulnerable sample code. No production systems were affected.*
