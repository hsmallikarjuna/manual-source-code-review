/**
 * middleware/logger.js – Application logging.
 *
 * VULNERABILITY [A09] – Insufficient Logging & Monitoring.
 *
 * Issues in this file:
 *   1. Authentication failures are not logged.
 *   2. Privileged actions (admin deletes, role changes) are not audited.
 *   3. Log level is ERROR — INFO / WARN events are silently dropped.
 *   4. Logs go only to stdout with no centralised SIEM / alerting.
 *   5. Sensitive data (passwords, tokens) can appear in logs because
 *      request bodies are logged raw without redaction.
 */

const config = require('../config');

function requestLogger(req, res, next) {
  // VULNERABILITY [A09] – Full request body (may contain passwords/tokens) logged.
  if (config.debug) {
    console.log(`[${new Date().toISOString()}] ${req.method} ${req.url}`, req.body);
  }
  next();
}

function authFailureLogger(username, ip) {
  // This function exists but is NEVER called from auth routes (A09).
  console.error(`[AUTH FAILURE] user=${username} ip=${ip}`);
}

function auditLog(action, actorId, targetId, details) {
  // VULNERABILITY [A09] – Audit log writes to console only; no persistent store;
  // not called from admin routes (delete user, role change).
  if (config.debug) {
    console.log(`[AUDIT] action=${action} actor=${actorId} target=${targetId}`, details);
  }
  // Nothing written to a database or external SIEM
}

module.exports = { requestLogger, authFailureLogger, auditLog };
