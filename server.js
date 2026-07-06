/**
 * server.js – Entry point for the Banking Portal Express application.
 * This file bootstraps middleware, routes, and the HTTP server.
 */

const express        = require('express');
const session        = require('express-session');
const path           = require('path');
const config         = require('./config');
const authRoutes     = require('./routes/auth');
const userRoutes     = require('./routes/users');
const adminRoutes    = require('./routes/admin');
const apiRoutes      = require('./routes/api');

const app = express();

// ── Body parsing ─────────────────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ── View engine ──────────────────────────────────────────────────
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// ── Static files ─────────────────────────────────────────────────
// VULNERABILITY [A05] – No cache-control headers; static dir may expose
// sensitive files (.env, config backups) if mis-configured.
app.use(express.static(path.join(__dirname, 'public')));

// ── Session middleware ────────────────────────────────────────────
// VULNERABILITY [A05 / A07] – Insecure session configuration
// (httpOnly:false, secure:false, no expiry) — see config.js
app.use(session(config.session));

// ── Security headers ─────────────────────────────────────────────
// VULNERABILITY [A05] – No security headers set at all:
//   • No Content-Security-Policy  → enables XSS
//   • No X-Frame-Options          → enables clickjacking
//   • No X-Content-Type-Options   → MIME sniffing
//   • No Strict-Transport-Security→ downgrades to HTTP
//   • No Referrer-Policy
// helmet() would fix all of these in one line but is absent.

// ── CORS – wildcard (A05) ────────────────────────────────────────
// Allows any origin to make credentialed cross-origin requests.
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin',      '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Methods',     '*');
  res.setHeader('Access-Control-Allow-Headers',     '*');
  next();
});

// ── Routes ────────────────────────────────────────────────────────
app.use('/auth',  authRoutes);
app.use('/user',  userRoutes);
app.use('/admin', adminRoutes);
app.use('/api',   apiRoutes);

// ── Debug / diagnostic routes (A05) ─────────────────────────────
// VULNERABILITY [A05] – Exposes environment variables and config with no auth.
app.get('/debug/env', (req, res) => {
  res.json(process.env);
});

app.get('/debug/config', (req, res) => {
  // Returns DB credentials, API keys, JWT secret, etc.
  res.json(config);
});

// ── Global error handler ─────────────────────────────────────────
// VULNERABILITY [A05] – Full stack traces returned to the client in production.
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({
    error:   err.message,
    stack:   err.stack,    // Reveals internal paths, library versions
    details: err
  });
});

// ── Start server ─────────────────────────────────────────────────
app.listen(config.port, config.host, () => {
  console.log(`Server running on http://${config.host}:${config.port}`);
  if (config.debug) {
    console.log('[DEBUG MODE ENABLED]');
  }
});

module.exports = app;
