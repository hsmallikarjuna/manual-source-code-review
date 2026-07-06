/**
 * routes/auth.js – Login, logout, registration, password reset.
 */

const express  = require('express');
const router   = express.Router();
const crypto   = require('crypto');
const jwt      = require('jsonwebtoken');
const db       = require('../db');
const config   = require('../config');

// ── Registration ──────────────────────────────────────────────────
router.post('/register', (req, res) => {
  const { username, password, email } = req.body;

  // VULNERABILITY [A02] – Password stored as unsalted MD5 hash.
  // MD5 is cryptographically broken and rainbow-table vulnerable.
  const passwordHash = crypto.createHash('md5').update(password).digest('hex');

  // VULNERABILITY [A03] – SQL Injection via string concatenation.
  // An attacker can set username = "admin'--" to bypass checks.
  const query = `INSERT INTO users (username, password, email)
                 VALUES ('${username}', '${passwordHash}', '${email}')`;

  db.query(query, (err, result) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: 'User registered', id: result.insertId });
  });
});

// ── Login ─────────────────────────────────────────────────────────
router.post('/login', (req, res) => {
  const { username, password } = req.body;

  // VULNERABILITY [A03] – SQL Injection.
  // Input: username = "' OR '1'='1'--" bypasses authentication entirely.
  const pwHash = crypto.createHash('md5').update(password).digest('hex');
  const query  = `SELECT * FROM users
                  WHERE username='${username}' AND password='${pwHash}'`;

  db.query(query, (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });

    if (rows.length === 0) {
      // VULNERABILITY [A09] – Failed login not logged.
      // Brute-force attacks will go completely undetected.
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const user = rows[0];

    // VULNERABILITY [A07] – JWT token has no expiry claim (no 'exp').
    // Stolen tokens remain valid forever.
    const token = jwt.sign(
      { userId: user.id, role: user.role },
      config.jwtSecret
      // Missing: { expiresIn: '1h' }
    );

    // VULNERABILITY [A07] – Session fixation not prevented.
    // Session ID is not regenerated after login.
    req.session.userId   = user.id;
    req.session.username = user.username;
    req.session.role     = user.role;

    res.json({ token, message: 'Login successful' });
  });
});

// ── Logout ────────────────────────────────────────────────────────
router.post('/logout', (req, res) => {
  // VULNERABILITY [A07] – JWT token not invalidated server-side on logout.
  // Client deletes it locally, but a stolen copy remains usable indefinitely.
  req.session.destroy();
  res.json({ message: 'Logged out' });
});

// ── Password Reset ────────────────────────────────────────────────
router.post('/forgot-password', (req, res) => {
  const { email } = req.body;

  db.query('SELECT id, username FROM users WHERE email = ?', [email], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });

    if (rows.length === 0) {
      // VULNERABILITY [A07] – User enumeration: different response for unknown email.
      return res.status(404).json({ error: 'Email not found' });
    }

    const user = rows[0];

    // VULNERABILITY [A07] – Predictable reset token (MD5 of username).
    // An attacker who knows the username can compute the token without
    // receiving the email.
    const token     = crypto.createHash('md5').update(user.username).digest('hex');
    const resetLink = `http://bank.internal/auth/reset-password?token=${token}`;

    // Token stored with no expiry in DB (not shown here for brevity)
    // No rate-limiting on this endpoint — enumerable via brute force

    res.json({ resetLink }); // In production this would be emailed; shown here for clarity
  });
});

router.post('/reset-password', (req, res) => {
  const { token, newPassword } = req.body;

  // VULNERABILITY [A07] – No token expiry, no single-use invalidation,
  // no password-complexity policy.
  db.query('SELECT * FROM users', (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });

    const matched = rows.find(u =>
      crypto.createHash('md5').update(u.username).digest('hex') === token
    );

    if (!matched) return res.status(400).json({ error: 'Invalid token' });

    // Store new password as MD5 again — no policy (A07 + A02)
    const newHash = crypto.createHash('md5').update(newPassword).digest('hex');
    db.query('UPDATE users SET password=? WHERE id=?', [newHash, matched.id], (e) => {
      if (e) return res.status(500).json({ error: e.message });
      res.json({ message: 'Password reset successfully' });
    });
  });
});

module.exports = router;
