const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const fs = require('fs');

const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

const dbPath = path.join(dataDir, 'secure_auth.db');
const db = new sqlite3.Database(dbPath);

// Initialize Tables using schema definitions
db.serialize(() => {
  // Users Table
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      fullName TEXT NOT NULL,
      passwordHash TEXT NOT NULL,
      twoFactorSecret TEXT DEFAULT NULL,
      twoFactorEnabled INTEGER DEFAULT 0,
      failedLoginAttempts INTEGER DEFAULT 0,
      lockoutUntil INTEGER DEFAULT 0,
      createdAt DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Audit Logs Table
  db.run(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      userId INTEGER,
      email TEXT NOT NULL,
      action TEXT NOT NULL,
      status TEXT NOT NULL,
      ipAddress TEXT,
      userAgent TEXT,
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(userId) REFERENCES users(id)
    )
  `);
});

/**
 * Strict Parameterized Query Wrappers to prevent SQL Injection
 */
const dbHelper = {
  // Execute a query returning a single row with parameter array
  get: (sql, params = []) => {
    return new Promise((resolve, reject) => {
      db.get(sql, params, (err, row) => {
        if (err) reject(err);
        else resolve(row);
      });
    });
  },

  // Execute a query returning multiple rows with parameter array
  all: (sql, params = []) => {
    return new Promise((resolve, reject) => {
      db.all(sql, params, (err, rows) => {
        if (err) reject(err);
        else resolve(rows);
      });
    });
  },

  // Execute a write/insert query with parameter array
  run: (sql, params = []) => {
    return new Promise((resolve, reject) => {
      db.run(sql, params, function (err) {
        if (err) reject(err);
        else resolve({ lastID: this.lastID, changes: this.changes });
      });
    });
  },

  // Record security audit event
  logEvent: async (userId, email, action, status, ipAddress, userAgent) => {
    try {
      await dbHelper.run(
        `INSERT INTO audit_logs (userId, email, action, status, ipAddress, userAgent) VALUES (?, ?, ?, ?, ?, ?)`,
        [userId || null, email || 'unknown', action, status, ipAddress || '127.0.0.1', userAgent || 'Unknown']
      );
    } catch (err) {
      console.error('Failed to log audit event:', err.message);
    }
  }
};

module.exports = { db, dbHelper };
