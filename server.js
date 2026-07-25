const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const cors = require('cors');
const path = require('path');
const crypto = require('crypto');

const { dbHelper } = require('./db');
const {
  validatePasswordStrength,
  hashPassword,
  comparePassword,
  generate2FASecret,
  generateQRCode,
  verify2FAToken
} = require('./auth');
const { authLimiter, requireAuth, sanitizeInput } = require('./middleware');

const app = express();
const PORT = process.env.PORT || 3000;

// Security Headers with Helmet
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        imgSrc: ["'self'", "data:"]
      }
    }
  })
);

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(sanitizeInput);

// Express Session Management
app.use(
  session({
    name: 'sessionId',
    secret: process.env.SESSION_SECRET || 'secure-login-app-secret-key-32chars!!',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true, // Prevents XSS cookie theft
      secure: false, // Set to true in production with HTTPS
      sameSite: 'lax', // CSRF mitigation
      maxAge: 60 * 60 * 1000 // 1 hour session lifetime
    }
  })
);

// Serve static frontend UI
app.use(express.static(path.join(__dirname, 'public')));

// -------------------------------------------------------------
// API ENDPOINTS
// -------------------------------------------------------------

/**
 * Register Endpoint
 */
app.post('/api/register', authLimiter, async (req, res) => {
  try {
    const { email, fullName, password } = req.body;

    if (!email || !fullName || !password) {
      return res.status(400).json({ success: false, message: 'All fields are required.' });
    }

    // Email format validation
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res.status(400).json({ success: false, message: 'Invalid email format.' });
    }

    // Password strength check
    const strength = validatePasswordStrength(password);
    if (!strength.valid) {
      return res.status(400).json({ success: false, message: strength.reason });
    }

    // Parameterized lookup to check for existing email
    const existingUser = await dbHelper.get('SELECT id FROM users WHERE email = ?', [email.toLowerCase()]);
    if (existingUser) {
      return res.status(409).json({ success: false, message: 'Email address is already registered.' });
    }

    // Hash password with bcrypt (12 rounds)
    const passwordHash = await hashPassword(password);

    // Parameterized Insert
    const result = await dbHelper.run(
      'INSERT INTO users (email, fullName, passwordHash) VALUES (?, ?, ?)',
      [email.toLowerCase(), fullName, passwordHash]
    );

    // Audit Log
    await dbHelper.logEvent(
      result.lastID,
      email.toLowerCase(),
      'REGISTER',
      'SUCCESS',
      req.ip,
      req.headers['user-agent']
    );

    res.status(201).json({
      success: true,
      message: 'Account created successfully! You can now log in.'
    });
  } catch (err) {
    console.error('Registration Error:', err);
    res.status(500).json({ success: false, message: 'Server error during registration.' });
  }
});

/**
 * Login Endpoint with Rate Limiting, Account Lockout, & Optional 2FA
 */
app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const { email, password, twoFactorCode } = req.body;

    if (!email || !password) {
      return res.status(400).json({ success: false, message: 'Email and password are required.' });
    }

    // Parameterized query looking up user safely
    const user = await dbHelper.get('SELECT * FROM users WHERE email = ?', [email.toLowerCase()]);

    if (!user) {
      // Log failed attempt without exposing user existence
      await dbHelper.logEvent(null, email.toLowerCase(), 'LOGIN', 'FAILED_USER_NOT_FOUND', req.ip, req.headers['user-agent']);
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    // Check account lockout
    if (user.lockoutUntil && user.lockoutUntil > Date.now()) {
      const minutesRemaining = Math.ceil((user.lockoutUntil - Date.now()) / (60 * 1000));
      return res.status(429).json({
        success: false,
        message: `Account is temporarily locked due to multiple failed login attempts. Try again in ${minutesRemaining} minute(s).`
      });
    }

    // Compare bcrypt password hash
    const isPasswordValid = await comparePassword(password, user.passwordHash);

    if (!isPasswordValid) {
      const failedAttempts = (user.failedLoginAttempts || 0) + 1;
      let lockoutUntil = 0;

      // Lock account after 5 consecutive failures for 15 minutes
      if (failedAttempts >= 5) {
        lockoutUntil = Date.now() + 15 * 60 * 1000;
      }

      await dbHelper.run(
        'UPDATE users SET failedLoginAttempts = ?, lockoutUntil = ? WHERE id = ?',
        [failedAttempts, lockoutUntil, user.id]
      );

      await dbHelper.logEvent(user.id, user.email, 'LOGIN', 'FAILED_PASSWORD', req.ip, req.headers['user-agent']);

      const remainingAttempts = 5 - failedAttempts;
      const warningMessage = remainingAttempts > 0
        ? `Invalid email or password. ${remainingAttempts} attempt(s) remaining before account lockout.`
        : 'Account locked for 15 minutes due to 5 consecutive failed attempts.';

      return res.status(401).json({ success: false, message: warningMessage });
    }

    // Check if 2FA is enabled for this user
    if (user.twoFactorEnabled === 1) {
      if (!twoFactorCode) {
        return res.status(200).json({
          success: false,
          require2FA: true,
          message: 'Two-Factor Authentication required. Please enter your 6-digit code.'
        });
      }

      const is2FAValid = verify2FAToken(user.twoFactorSecret, twoFactorCode);
      if (!is2FAValid) {
        await dbHelper.logEvent(user.id, user.email, 'LOGIN', 'FAILED_2FA', req.ip, req.headers['user-agent']);
        return res.status(401).json({ success: false, message: 'Invalid 2FA authentication code.' });
      }
    }

    // Reset failed login count on success
    await dbHelper.run('UPDATE users SET failedLoginAttempts = 0, lockoutUntil = 0 WHERE id = ?', [user.id]);

    // Prevent Session Fixation: Regenerate session ID
    req.session.regenerate((err) => {
      if (err) {
        return res.status(500).json({ success: false, message: 'Session error on login.' });
      }

      req.session.userId = user.id;
      req.session.email = user.email;
      req.session.fullName = user.fullName;

      dbHelper.logEvent(user.id, user.email, 'LOGIN', 'SUCCESS', req.ip, req.headers['user-agent']);

      res.status(200).json({
        success: true,
        message: 'Login successful!',
        user: {
          id: user.id,
          email: user.email,
          fullName: user.fullName,
          twoFactorEnabled: !!user.twoFactorEnabled
        }
      });
    });
  } catch (err) {
    console.error('Login Error:', err);
    res.status(500).json({ success: false, message: 'Server error during login.' });
  }
});

/**
 * 2FA Setup - Generate Secret & QR Code
 */
app.post('/api/2fa/setup', requireAuth, async (req, res) => {
  try {
    const user = await dbHelper.get('SELECT email, twoFactorEnabled FROM users WHERE id = ?', [req.session.userId]);

    if (!user) {
      return res.status(404).json({ success: false, message: 'User not found.' });
    }

    const secret = generate2FASecret(user.email);
    const qrCodeUrl = await generateQRCode(secret.otpauth_url);

    // Save pending secret in session
    req.session.pending2FASecret = secret.base32;

    res.status(200).json({
      success: true,
      qrCodeUrl: qrCodeUrl,
      secretKey: secret.base32
    });
  } catch (err) {
    console.error('2FA Setup Error:', err);
    res.status(500).json({ success: false, message: 'Error setting up 2FA.' });
  }
});

/**
 * 2FA Confirm Enrollment
 */
app.post('/api/2fa/confirm', requireAuth, async (req, res) => {
  try {
    const { token } = req.body;
    const pendingSecret = req.session.pending2FASecret;

    if (!token || !pendingSecret) {
      return res.status(400).json({ success: false, message: 'Missing token or 2FA setup session.' });
    }

    const isValid = verify2FAToken(pendingSecret, token);
    if (!isValid) {
      return res.status(400).json({ success: false, message: 'Invalid 2FA code. Please verify and try again.' });
    }

    // Save secret & enable 2FA in DB using parameterized query
    await dbHelper.run(
      'UPDATE users SET twoFactorSecret = ?, twoFactorEnabled = 1 WHERE id = ?',
      [pendingSecret, req.session.userId]
    );

    delete req.session.pending2FASecret;

    await dbHelper.logEvent(req.session.userId, req.session.email, '2FA_ENABLE', 'SUCCESS', req.ip, req.headers['user-agent']);

    res.status(200).json({
      success: true,
      message: 'Two-Factor Authentication successfully enabled!'
    });
  } catch (err) {
    console.error('2FA Confirm Error:', err);
    res.status(500).json({ success: false, message: 'Error confirming 2FA.' });
  }
});

/**
 * 2FA Disable Endpoint
 */
app.post('/api/2fa/disable', requireAuth, async (req, res) => {
  try {
    const { password, twoFactorCode } = req.body;
    const user = await dbHelper.get('SELECT * FROM users WHERE id = ?', [req.session.userId]);

    if (!user) {
      return res.status(404).json({ success: false, message: 'User not found.' });
    }

    const isPasswordValid = await comparePassword(password, user.passwordHash);
    if (!isPasswordValid) {
      return res.status(401).json({ success: false, message: 'Invalid password.' });
    }

    if (user.twoFactorEnabled) {
      const is2FAValid = verify2FAToken(user.twoFactorSecret, twoFactorCode);
      if (!is2FAValid) {
        return res.status(401).json({ success: false, message: 'Invalid 2FA code.' });
      }
    }

    await dbHelper.run(
      'UPDATE users SET twoFactorSecret = NULL, twoFactorEnabled = 0 WHERE id = ?',
      [req.session.userId]
    );

    await dbHelper.logEvent(req.session.userId, req.session.email, '2FA_DISABLE', 'SUCCESS', req.ip, req.headers['user-agent']);

    res.status(200).json({
      success: true,
      message: 'Two-Factor Authentication disabled successfully.'
    });
  } catch (err) {
    console.error('2FA Disable Error:', err);
    res.status(500).json({ success: false, message: 'Error disabling 2FA.' });
  }
});

/**
 * Protected User Profile Endpoint
 */
app.get('/api/user', requireAuth, async (req, res) => {
  try {
    const user = await dbHelper.get(
      'SELECT id, email, fullName, twoFactorEnabled, createdAt FROM users WHERE id = ?',
      [req.session.userId]
    );

    if (!user) {
      return res.status(404).json({ success: false, message: 'User profile not found.' });
    }

    res.status(200).json({
      success: true,
      user: {
        ...user,
        twoFactorEnabled: !!user.twoFactorEnabled
      },
      session: {
        sessionID: crypto.createHash('sha256').update(req.sessionID).digest('hex').substring(0, 16) + '...',
        cookieExpires: req.session.cookie.expires
      }
    });
  } catch (err) {
    console.error('User Fetch Error:', err);
    res.status(500).json({ success: false, message: 'Error fetching user profile.' });
  }
});

/**
 * Logout Endpoint
 */
app.post('/api/logout', requireAuth, async (req, res) => {
  const userId = req.session.userId;
  const email = req.session.email;

  req.session.destroy(async (err) => {
    if (err) {
      return res.status(500).json({ success: false, message: 'Error logging out.' });
    }

    await dbHelper.logEvent(userId, email, 'LOGOUT', 'SUCCESS', req.ip, req.headers['user-agent']);
    res.clearCookie('sessionId');
    res.status(200).json({ success: true, message: 'Logged out successfully.' });
  });
});

/**
 * User Audit Logs Endpoint
 */
app.get('/api/audit-logs', requireAuth, async (req, res) => {
  try {
    const logs = await dbHelper.all(
      'SELECT id, action, status, ipAddress, userAgent, timestamp FROM audit_logs WHERE userId = ? ORDER BY id DESC LIMIT 20',
      [req.session.userId]
    );
    res.status(200).json({ success: true, logs });
  } catch (err) {
    console.error('Audit Log Fetch Error:', err);
    res.status(500).json({ success: false, message: 'Error fetching audit logs.' });
  }
});

/**
 * Interactive SQL Injection Security Demo Sandbox
 */
app.post('/api/demo/sqli', async (req, res) => {
  try {
    const { inputPayload, mode } = req.body;
    const testInput = inputPayload || "' OR '1'='1";

    if (mode === 'safe') {
      // Safe Parameterized Query: Payload treated purely as literal string parameter
      const rawSqlPattern = 'SELECT id, email, fullName FROM users WHERE email = ?';
      const results = await dbHelper.all('SELECT id, email, fullName FROM users WHERE email = ?', [testInput]);

      return res.status(200).json({
        success: true,
        mode: 'safe',
        queryTemplate: rawSqlPattern,
        boundParameter: testInput,
        matchedRowsCount: results.length,
        results: results,
        explanation: 'Parameterization separates code from data. The database driver escapes and treats the payload literally as a search string, preventing SQL command execution.'
      });
    } else {
      // Simulation of Unsafe Concatenation (DO NOT USE IN REAL CODE)
      const simulatedUnsafeSql = `SELECT id, email, fullName FROM users WHERE email = '${testInput}'`;

      return res.status(200).json({
        success: true,
        mode: 'vulnerable_simulation',
        constructedSql: simulatedUnsafeSql,
        explanation: `In an un-parameterized application, string concatenation transforms '${testInput}' into syntax modifications like OR '1'='1', allowing attackers to bypass authentication or extract raw table contents.`
      });
    }
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Start Express Server
app.listen(PORT, () => {
  console.log(`=================================================`);
  console.log(`🔒 Secure Authentication Server is live on http://localhost:${PORT}`);
  console.log(`=================================================`);
});

module.exports = app;
