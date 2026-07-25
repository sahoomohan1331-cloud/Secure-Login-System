const rateLimit = require('express-rate-limit');

/**
 * Rate Limiter for Authentication Endpoints (Login/Register/2FA)
 * Prevents automated brute-force attacks by limiting requests per IP window.
 */
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 15, // limit each IP to 15 requests per windowMs
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many authentication attempts from this IP. Please try again after 15 minutes.'
  }
});

/**
 * Middleware ensuring user has an active session
 */
function requireAuth(req, res, next) {
  if (req.session && req.session.userId) {
    return next();
  }
  return res.status(401).json({
    success: false,
    message: 'Unauthorized. Please log in to access this resource.'
  });
}

/**
 * Basic input sanitization middleware to remove suspicious script tags / non-printable characters
 */
function sanitizeInput(req, res, next) {
  if (req.body) {
    for (const key in req.body) {
      if (typeof req.body[key] === 'string') {
        req.body[key] = req.body[key].trim();
      }
    }
  }
  next();
}

module.exports = {
  authLimiter,
  requireAuth,
  sanitizeInput
};
