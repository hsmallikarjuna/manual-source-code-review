/**
 * routes/admin.js – Administrative panel routes.
 */

const express = require('express');
const router  = express.Router();
const db      = require('../db');

// ── Access control helper ─────────────────────────────────────────
// VULNERABILITY [A01] – Broken Function-Level Access Control.
// Role is read from the session which was set at login; however:
//   1. It is never re-validated against the database on each request.
//   2. Mass-assignment in /user/account/:id lets an attacker set their
//      own role to 'admin' in the DB, then log in again to get the
//      'admin' session value — full privilege escalation.
function requireAdmin(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Unauthenticated' });
  }
  if (req.session.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
}

// ── List all users ────────────────────────────────────────────────
// Returns password hashes in the response — unnecessary data exposure (A02)
router.get('/users', requireAdmin, (req, res) => {
  db.query('SELECT id, username, password, role, balance, email FROM users',
    (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      // Returns hashed passwords — not needed by the UI (A02)
      res.json(rows);
    }
  );
});

// ── Search users by field ─────────────────────────────────────────
// VULNERABILITY [A03] – SQL Injection via dynamic field name.
// Attacker controls 'field' parameter: ?field=1=1;DROP TABLE users--
router.get('/search', requireAdmin, (req, res) => {
  const field = req.query.field || 'username';
  const value = req.query.value || '';

  // Column name from user input — cannot be parameterised, so injection is possible
  const query = `SELECT * FROM users WHERE ${field} = '${value}'`;
  db.query(query, (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

// ── Delete user ───────────────────────────────────────────────────
// VULNERABILITY [A01] – No CSRF protection on destructive action.
router.delete('/users/:id', requireAdmin, (req, res) => {
  const userId = req.params.id;
  db.query('DELETE FROM users WHERE id=?', [userId], (err) => {
    if (err) return res.status(500).json({ error: err.message });
    // VULNERABILITY [A09] – Deletion not audited / logged.
    res.json({ message: `User ${userId} deleted` });
  });
});

// ── View transaction logs ─────────────────────────────────────────
router.get('/transactions', requireAdmin, (req, res) => {
  db.query('SELECT * FROM transactions', (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

module.exports = router;
