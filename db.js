/**
 * db.js – MySQL connection pool.
 * VULNERABILITY [A02 / A05] – Credentials pulled from config.js (hardcoded),
 * not from environment variables or a secrets manager.
 */

const mysql  = require('mysql');
const config = require('./config');

// VULNERABILITY [A05] – Connection created with hardcoded credentials;
// no SSL/TLS enforced for the database connection.
const pool = mysql.createPool({
  host:     config.db.host,
  user:     config.db.user,
  password: config.db.password,
  database: config.db.database,
  // ssl: { rejectUnauthorized: true }  ← intentionally missing
});

module.exports = pool;
