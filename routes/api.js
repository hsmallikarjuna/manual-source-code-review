/**
 * routes/api.js – REST API with JWT auth, file upload, deserialization.
 */

const express      = require('express');
const router       = express.Router();
const jwt          = require('jsonwebtoken');
const multer       = require('multer');
const path         = require('path');
const serialize    = require('node-serialize');
const db           = require('../db');
const config       = require('../config');

// ── File upload – no type/size restrictions (A05) ────────────────
// VULNERABILITY [A05] – No file type validation; no file size limit.
// Attacker can upload a .js shell script and execute it if the upload
// dir is served as static content (or via /ping command injection).
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, 'uploads/'),
  filename:    (req, file, cb) => cb(null, file.originalname) // Unsanitised filename
});
const upload = multer({ storage });  // No fileFilter, no limits

// ── JWT verification ─────────────────────────────────────────────
function verifyToken(req, res, next) {
  const token = req.headers['authorization']?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No token' });

  try {
    // VULNERABILITY [A07 / A08] – Algorithm confusion attack.
    // algorithms option is not specified; some versions of jsonwebtoken
    // accept algorithm "none", allowing unsigned (forged) tokens.
    const decoded = jwt.verify(token, config.jwtSecret);
    req.user = decoded;
    next();
  } catch (e) {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// ── Get user profile ──────────────────────────────────────────────
// VULNERABILITY [A01] – IDOR; any token holder can read any user profile.
router.get('/user/:id', verifyToken, (req, res) => {
  const id = req.params.id;
  db.query('SELECT id, username, balance, email, role FROM users WHERE id=?',
    [id], (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      if (!rows.length) return res.status(404).json({ error: 'Not found' });
      res.json(rows[0]);
    }
  );
});

// ── Upload file ───────────────────────────────────────────────────
router.post('/upload', verifyToken, upload.single('file'), (req, res) => {
  // VULNERABILITY [A05] – Uploaded file path is returned verbatim; no
  // sanitisation; no anti-virus scan; no content-type enforcement.
  res.json({ message: 'Uploaded', path: req.file.path });
});

// ── Deserialize user object ───────────────────────────────────────
// VULNERABILITY [A08] – Insecure Deserialization.
// node-serialize's unserialize() evaluates IIFE functions embedded in
// the serialized JSON, enabling arbitrary code execution.
// Attacker POST body:
//   {"rce":"_$$ND_FUNC$$_function(){require('child_process').exec('id')}()"}
router.post('/deserialize', verifyToken, (req, res) => {
  const data = req.body.data;
  try {
    const obj = serialize.unserialize(data);  // RCE vector
    res.json({ result: obj });
  } catch (e) {
    res.status(400).json({ error: 'Deserialization failed' });
  }
});

// ── GraphQL-style schema introspection ────────────────────────────
// VULNERABILITY [A05] – Schema endpoint has no auth; reveals internal
// table structure, column names, and data types.
router.get('/schema', (req, res) => {
  res.json({
    tables: {
      users:        ['id','username','password','role','balance','email'],
      transactions: ['id','from_user','to_user','amount','note']
    }
  });
});

// ── Template rendering with user input (SSTI) ────────────────────
// VULNERABILITY [A03] – Server-Side Template Injection (SSTI).
// EJS template string built from user input and then rendered;
// attacker can inject EJS directives to read files or execute code.
// Payload: ?name=<%-global.process.mainModule.require('child_process').execSync('id')%>
router.get('/greet', verifyToken, (req, res) => {
  const name     = req.query.name || 'Guest';
  const template = `<html><body><h1>Hello, ${name}!</h1></body></html>`;

  // renderString is used here; in EJS, <%- %> disables escaping
  res.render('greet', { name });   // If view uses <%- name %>, it's XSS
  // In some frameworks this becomes SSTI depending on the template engine
});

module.exports = router;
