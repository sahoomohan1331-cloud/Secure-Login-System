const bcrypt = require('bcryptjs');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');

/**
 * Validates password strength rules
 * Requirements: min 8 chars, 1 uppercase, 1 lowercase, 1 number, 1 special char
 */
function validatePasswordStrength(password) {
  if (!password || typeof password !== 'string') {
    return { valid: false, score: 0, reason: 'Password is required' };
  }

  const checks = {
    length: password.length >= 8,
    uppercase: /[A-Z]/.test(password),
    lowercase: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    special: /[^A-Za-z0-9]/.test(password)
  };

  const passedCount = Object.values(checks).filter(Boolean).length;
  let score = 0;
  if (checks.length) score += 20;
  if (checks.uppercase) score += 20;
  if (checks.lowercase) score += 20;
  if (checks.number) score += 20;
  if (checks.special) score += 20;

  if (password.length >= 12) score = Math.min(100, score + 10);

  const valid = passedCount === 5;
  const reasons = [];
  if (!checks.length) reasons.push('At least 8 characters long');
  if (!checks.uppercase) reasons.push('At least one uppercase letter (A-Z)');
  if (!checks.lowercase) reasons.push('At least one lowercase letter (a-z)');
  if (!checks.number) reasons.push('At least one number (0-9)');
  if (!checks.special) reasons.push('At least one special character (!@#$%^&*)');

  return {
    valid,
    score,
    checks,
    reason: valid ? 'Strong password' : `Missing requirements: ${reasons.join(', ')}`
  };
}

/**
 * Hashes plain text password using bcrypt with 12 salt rounds
 */
async function hashPassword(password) {
  const saltRounds = 12;
  return await bcrypt.hash(password, saltRounds);
}

/**
 * Compares plain text password against stored bcrypt hash
 */
async function comparePassword(password, hash) {
  return await bcrypt.compare(password, hash);
}

/**
 * Generates TOTP 2FA secret for user
 */
function generate2FASecret(email) {
  const secret = speakeasy.generateSecret({
    length: 20,
    name: `SecureAuthApp (${email})`,
    issuer: 'Secure Auth System'
  });
  return {
    base32: secret.base32,
    otpauth_url: secret.otpauth_url
  };
}

/**
 * Generates Data URL QR Code image from otpauth_url
 */
async function generateQRCode(otpauthUrl) {
  return await QRCode.toDataURL(otpauthUrl);
}

/**
 * Verifies 6-digit TOTP token against user secret
 */
function verify2FAToken(secret, token) {
  return speakeasy.totp.verify({
    secret: secret,
    encoding: 'base32',
    token: token.trim(),
    window: 1 // allows 30 seconds time clock drift flexibility
  });
}

module.exports = {
  validatePasswordStrength,
  hashPassword,
  comparePassword,
  generate2FASecret,
  generateQRCode,
  verify2FAToken
};
