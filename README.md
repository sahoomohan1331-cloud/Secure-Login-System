# 🔒 Secure Login System

A production-grade **secure authentication web application** built with Node.js and Express, featuring bcrypt password hashing, SQL injection prevention via parameterized queries, robust session management, TOTP-based Two-Factor Authentication (2FA), rate limiting, account lockout, and a full security audit log — all wrapped in a premium dark glassmorphism UI.

---

## 📌 Project Overview

This project demonstrates a complete, secure user authentication system that protects against the most common web application attacks including:

- Credential stuffing and brute-force via **account lockout + rate limiting**
- Password database breaches via **bcrypt hashing (12 salt rounds)**
- SQL Injection via **strict parameterized prepared statements**
- Session hijacking via **HttpOnly, SameSite cookies + session fixation prevention**
- Unauthorized access via **TOTP Two-Factor Authentication**
- XSS and clickjacking via **Helmet.js security headers + CSP**

---

## ✨ Key Features

### 🔐 Password Security
- Passwords hashed with **bcryptjs** (12 salt rounds) — never stored in plain text
- Live **password strength meter** with real-time checklist (length, uppercase, lowercase, number, special character)
- Password complexity enforced server-side before hashing

### 🛡️ SQL Injection Protection
- **100% parameterized queries** using SQLite3 prepared statements (`?` placeholders)
- Zero raw string concatenation in any database operation
- Interactive **SQL Injection Inspector** sandbox — demonstrates how attack payloads like `' OR '1'='1` are safely neutralized

### 🍪 Session Management
- Server-side sessions with **express-session**
- **HttpOnly** cookies — inaccessible to JavaScript (XSS protection)
- **SameSite: lax** — prevents cross-site request forgery (CSRF)
- **Session fixation prevention** — session ID regenerated on every login
- Complete **session destruction** on logout (server-side invalidation)
- 1-hour sliding session lifetime

### 📱 Two-Factor Authentication (TOTP)
- Time-based One-Time Password standard (**RFC 6238**)
- Compatible with **Google Authenticator**, **Authy**, **Microsoft Authenticator**
- QR code enrollment via `qrcode` library
- Secret key generation via `speakeasy`
- Configurable time-drift window (±30 seconds)
- Enrollment, verification, and revocation workflows

### ⚡ Rate Limiting & Account Lockout
- IP-level rate limiting: **15 requests per 15-minute window** via `express-rate-limit`
- Account lockout after **5 consecutive failed login attempts** (15-minute lockout)
- Remaining attempt warnings surfaced to the user in real-time

### 🪖 Security Headers (Helmet.js)
- `Content-Security-Policy` — restricts script/style/image sources
- `X-Frame-Options: DENY` — prevents clickjacking
- `X-Content-Type-Options: nosniff` — prevents MIME sniffing
- `Strict-Transport-Security` — enforces HTTPS
- `Referrer-Policy` — controls referrer information leakage

### 📋 Security Audit Logging
- All authentication events recorded: `LOGIN`, `REGISTER`, `LOGOUT`, `2FA_ENABLE`, `2FA_DISABLE`
- Each log entry captures: **timestamp**, **IP address**, **user agent**, **status**
- Live audit log table visible in the user dashboard

---

## 🗂️ Project Structure

```
Secure Login System/
├── server.js           # Express REST API — all routes & middleware
├── auth.js             # bcrypt hashing, TOTP 2FA logic
├── db.js               # SQLite database + parameterized query helpers
├── middleware.js       # Rate limiter, session guard, input sanitizer
├── test-auth.js        # Automated security test suite (10 tests)
├── package.json        # Dependencies manifest
├── data/
│   └── secure_auth.db  # SQLite database (auto-created on first run)
└── public/
    ├── index.html      # Single-page application markup (CSP compliant)
    ├── styles.css      # Dark glassmorphism UI with HSL color system
    └── app.js          # Client-side logic (addEventListener only, no inline handlers)
```

---

## 🔌 API Endpoints

| Method | Endpoint          | Description                          | Auth Required |
|--------|-------------------|--------------------------------------|:-------------:|
| POST   | `/api/register`   | Register new user with hashed password | ❌ |
| POST   | `/api/login`      | Login with optional 2FA verification | ❌ |
| GET    | `/api/user`       | Get authenticated user profile       | ✅ |
| POST   | `/api/logout`     | Destroy session server-side          | ✅ |
| POST   | `/api/2fa/setup`  | Generate 2FA secret & QR code        | ✅ |
| POST   | `/api/2fa/confirm`| Verify token & activate 2FA          | ✅ |
| POST   | `/api/2fa/disable`| Disable 2FA (requires password + code) | ✅ |
| GET    | `/api/audit-logs` | Retrieve security event history      | ✅ |
| POST   | `/api/demo/sqli`  | SQL injection sandbox demo           | ❌ |

---

## 🛠️ Tech Stack

| Layer        | Technology                          |
|--------------|--------------------------------------|
| Runtime      | Node.js v24                          |
| Framework    | Express.js v4                        |
| Database     | SQLite3 (via `sqlite3` npm package)  |
| Password Hash| bcryptjs (12 salt rounds)            |
| 2FA          | speakeasy (TOTP) + qrcode (QR gen)   |
| Sessions     | express-session (HttpOnly cookies)   |
| Rate Limiting| express-rate-limit                   |
| Security Headers | helmet                           |
| Frontend     | Vanilla HTML + CSS + JavaScript      |
| Fonts        | Inter + JetBrains Mono (Google Fonts)|

---

## ⚙️ Setup & Running

### Prerequisites
- Node.js v18 or higher
- npm

### Installation

```bash
# Clone or navigate to the project directory
cd "Secure Login System"

# Install dependencies
npm install
```

### Start the Server

```bash
node server.js
```

The server will start at: **http://localhost:3000**

### Run Automated Security Tests

```bash
node test-auth.js
```

---

## ✅ Automated Test Results

All 10 security validation checks pass:

| Test | Description | Result |
|------|-------------|--------|
| 1 | Weak password rejected by strength validator | ✅ PASS |
| 2 | Strong password accepted | ✅ PASS |
| 3 | bcrypt hash generated successfully | ✅ PASS |
| 4 | Correct password matches hash | ✅ PASS |
| 5 | Wrong password correctly rejected | ✅ PASS |
| 6 | SQL injection payload `' OR '1'='1` returns 0 rows | ✅ PASS |
| 7 | Valid email lookup returns correct user | ✅ PASS |
| 8 | TOTP secret generation succeeds | ✅ PASS |
| 9 | Valid TOTP code verified successfully | ✅ PASS |
| 10 | Invalid TOTP code correctly rejected | ✅ PASS |

---

## 🔒 Security Considerations

> **Note:** This project is configured for local development. For production deployment:
> - Set `cookie.secure = true` (requires HTTPS)
> - Use a strong random `SESSION_SECRET` via environment variable
> - Replace SQLite with PostgreSQL or MySQL for multi-instance deployments
> - Enable HTTPS with a valid TLS certificate
> - Store environment secrets in `.env` (never commit to version control)

---

## 📄 License

MIT License — Free to use for educational and internship portfolio purposes.
