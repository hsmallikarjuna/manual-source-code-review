// Application configuration
// VULNERABILITY [A02] – Hardcoded credentials & secrets committed to source control

module.exports = {
  // Database credentials hardcoded (should be in env vars / secrets manager)
  db: {
    host:     "localhost",
    user:     "root",
    password: "Admin@1234",          // Hardcoded DB password
    database: "banking_db"
  },

  // Weak, hardcoded JWT secret (A02 / A07)
  jwtSecret: "secret123",

  // AWS credentials committed to repo (A02)
  aws: {
    accessKeyId:     "AKIAIOSFODNN7EXAMPLE",
    secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    region:          "us-east-1"
  },

  // Third-party API keys in plaintext (A02)
  stripeSecretKey:   "sk_live_XXXX_DEMO_FAKE_KEY_FOR_OWASP_TRAINING_ONLY",
  sendgridApiKey:    "SG.ABCDEFGHIJKLMNOPQRSTUVWXYZ.01234567890",

  // Session config – insecure flags (A05)
  session: {
    secret:            "session-secret-key",
    resave:            true,
    saveUninitialized: true,
    cookie: {
      httpOnly: false,    // Allows JS access to cookie → XSS cookie theft
      secure:   false,    // Cookie sent over plain HTTP
      maxAge:   null      // Session never expires
    }
  },

  // Debug & environment settings
  debug:    true,         // Debug mode left on in production (A05)
  port:     3000,
  host:     "0.0.0.0"    // Binding to all interfaces
};
