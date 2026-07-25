// ============================================================
// SecureAuth - Client-Side Application Logic
// All events are wired via addEventListener (CSP compliant).
// No inline event handlers used.
// ============================================================

let currentUser = null;

// ─────────────────────────────────────────────────────────────
// Initialization — DOM Ready
// ─────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  // Tab navigation
  document.querySelectorAll('.nav-btn[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  // Auth forms
  document.getElementById('login-form').addEventListener('submit', handleLogin);
  document.getElementById('register-form').addEventListener('submit', handleRegister);

  // Password toggle buttons
  document.getElementById('toggle-login-pwd').addEventListener('click', function () {
    togglePasswordVisibility('login-password', this);
  });
  document.getElementById('toggle-reg-pwd').addEventListener('click', function () {
    togglePasswordVisibility('reg-password', this);
  });

  // Live password strength evaluator
  document.getElementById('reg-password').addEventListener('input', function () {
    evaluatePasswordStrength(this.value);
  });

  // Dashboard buttons
  document.getElementById('btn-logout').addEventListener('click', handleLogout);
  document.getElementById('btn-refresh-logs').addEventListener('click', loadAuditLogs);
  document.getElementById('btn-enable-2fa').addEventListener('click', open2FAModal);
  document.getElementById('btn-disable-2fa').addEventListener('click', openDisable2FAModal);

  // 2FA Modal buttons
  document.getElementById('btn-close-2fa-modal').addEventListener('click', close2FAModal);
  document.getElementById('btn-cancel-2fa-modal').addEventListener('click', close2FAModal);
  document.getElementById('btn-confirm-2fa').addEventListener('click', confirm2FAEnrollment);
  document.getElementById('btn-copy-secret').addEventListener('click', copySecretKey);

  // Close modal when clicking the backdrop
  document.getElementById('modal-2fa').addEventListener('click', function (e) {
    if (e.target === this) close2FAModal();
  });

  // SQLi Inspector buttons
  document.getElementById('btn-sqli-safe').addEventListener('click', () => runSqliTest('safe'));
  document.getElementById('btn-sqli-vuln').addEventListener('click', () => runSqliTest('vulnerable'));

  // SQLi preset buttons
  document.querySelectorAll('.btn-preset[data-preset]').forEach((btn) => {
    btn.addEventListener('click', () => setSqliPreset(btn.dataset.preset));
  });

  // Check for existing session on load
  checkCurrentSession();
});

// ─────────────────────────────────────────────────────────────
// Toast Notification System
// ─────────────────────────────────────────────────────────────
function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.innerText = message;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(100%)';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

// ─────────────────────────────────────────────────────────────
// Tab Switcher
// ─────────────────────────────────────────────────────────────
function switchTab(tabName) {
  const tabs = ['login', 'register', 'dashboard', 'sqli'];

  tabs.forEach((tab) => {
    const section = document.getElementById(`${tab}-section`);
    const btn = document.getElementById(`tab-${tab}-btn`);
    if (tab === tabName) {
      if (section) section.classList.remove('hidden');
      if (btn) btn.classList.add('active');
    } else {
      if (section) section.classList.add('hidden');
      if (btn) btn.classList.remove('active');
    }
  });
}

// ─────────────────────────────────────────────────────────────
// Password Visibility Toggle
// ─────────────────────────────────────────────────────────────
function togglePasswordVisibility(inputId, btn) {
  const input = document.getElementById(inputId);
  if (input.type === 'password') {
    input.type = 'text';
    btn.innerText = 'Hide';
  } else {
    input.type = 'password';
    btn.innerText = 'Show';
  }
}

// ─────────────────────────────────────────────────────────────
// Live Password Strength Evaluator
// ─────────────────────────────────────────────────────────────
function evaluatePasswordStrength(password) {
  const bar = document.getElementById('strength-bar');
  const label = document.getElementById('strength-label');

  const hasLength = password.length >= 8;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSpecial = /[^A-Za-z0-9]/.test(password);

  updateCheckItem('chk-length', hasLength);
  updateCheckItem('chk-upper', hasUpper);
  updateCheckItem('chk-lower', hasLower);
  updateCheckItem('chk-number', hasNumber);
  updateCheckItem('chk-special', hasSpecial);

  const passedCount = [hasLength, hasUpper, hasLower, hasNumber, hasSpecial].filter(Boolean).length;

  let percent = 0;
  let color = 'var(--accent-red)';
  let labelText = 'None';

  if (passedCount === 0) {
    percent = 0;
    labelText = 'None';
  } else if (passedCount <= 2) {
    percent = 30;
    color = 'var(--accent-red)';
    labelText = 'Weak';
  } else if (passedCount <= 4) {
    percent = 65;
    color = 'var(--accent-yellow)';
    labelText = 'Medium';
  } else {
    percent = 100;
    color = 'var(--accent-green)';
    labelText = 'Strong ✓';
  }

  bar.style.width = `${percent}%`;
  bar.style.backgroundColor = color;
  label.innerText = labelText;
  label.style.color = color;
}

function updateCheckItem(id, passed) {
  const el = document.getElementById(id);
  if (!el) return;
  const icon = el.querySelector('.chk-icon');
  if (passed) {
    el.classList.add('passed');
    if (icon) icon.innerText = '✓';
  } else {
    el.classList.remove('passed');
    if (icon) icon.innerText = '✕';
  }
}

// ─────────────────────────────────────────────────────────────
// Session Check (on page load)
// ─────────────────────────────────────────────────────────────
async function checkCurrentSession() {
  try {
    const res = await fetch('/api/user');
    if (res.ok) {
      const data = await res.json();
      if (data.success && data.user) {
        currentUser = data.user;
        renderDashboard(data.user, data.session);
        document.getElementById('tab-dashboard-btn').classList.remove('hidden');
        switchTab('dashboard');
        return;
      }
    }
  } catch (err) {
    // No active session — stay on login tab
  }
  currentUser = null;
  document.getElementById('tab-dashboard-btn').classList.add('hidden');
  switchTab('login');
}

// ─────────────────────────────────────────────────────────────
// Registration
// ─────────────────────────────────────────────────────────────
async function handleRegister(event) {
  event.preventDefault();

  const fullName = document.getElementById('reg-fullname').value;
  const email = document.getElementById('reg-email').value;
  const password = document.getElementById('reg-password').value;
  const confirm = document.getElementById('reg-confirm').value;

  if (password !== confirm) {
    showToast('Passwords do not match.', 'error');
    return;
  }

  const submitBtn = document.getElementById('register-submit-btn');
  submitBtn.disabled = true;
  submitBtn.querySelector('span').innerText = 'Hashing Password & Saving...';

  try {
    const res = await fetch('/api/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fullName, email, password })
    });

    const data = await res.json();

    if (data.success) {
      showToast(data.message, 'success');
      document.getElementById('register-form').reset();
      evaluatePasswordStrength('');
      switchTab('login');
      document.getElementById('login-email').value = email;
    } else {
      showToast(data.message || 'Registration failed.', 'error');
    }
  } catch (err) {
    showToast('Server communication error.', 'error');
  } finally {
    submitBtn.disabled = false;
    submitBtn.querySelector('span').innerText = 'Create Secure Account';
  }
}

// ─────────────────────────────────────────────────────────────
// Login
// ─────────────────────────────────────────────────────────────
async function handleLogin(event) {
  event.preventDefault();

  const email = document.getElementById('login-email').value;
  const password = document.getElementById('login-password').value;
  const twoFactorCode = document.getElementById('login-2fa').value;

  const submitBtn = document.getElementById('login-submit-btn');
  submitBtn.disabled = true;
  submitBtn.querySelector('span').innerText = 'Authenticating...';

  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password, twoFactorCode })
    });

    const data = await res.json();

    if (data.require2FA) {
      document.getElementById('2fa-input-group').classList.remove('hidden');
      showToast(data.message, 'info');
      document.getElementById('login-2fa').focus();
    } else if (data.success) {
      showToast(data.message, 'success');
      currentUser = data.user;
      document.getElementById('login-form').reset();
      document.getElementById('2fa-input-group').classList.add('hidden');
      document.getElementById('tab-dashboard-btn').classList.remove('hidden');
      await checkCurrentSession();
    } else {
      showToast(data.message || 'Login failed.', 'error');
    }
  } catch (err) {
    showToast('Server communication error during login.', 'error');
  } finally {
    submitBtn.disabled = false;
    submitBtn.querySelector('span').innerText = 'Authenticate & Access';
  }
}

// ─────────────────────────────────────────────────────────────
// Dashboard Rendering
// ─────────────────────────────────────────────────────────────
function renderDashboard(user, session) {
  document.getElementById('dash-user-email').innerText = user.email;
  document.getElementById('dash-fullname').innerText = user.fullName;
  document.getElementById('dash-userid').innerText = `#${user.id}`;

  const createdDate = new Date(user.createdAt).toLocaleDateString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
  });
  document.getElementById('dash-createdat').innerText = createdDate;

  const statusPill = document.getElementById('dash-2fa-status');
  const enableBtn = document.getElementById('btn-enable-2fa');
  const disableBtn = document.getElementById('btn-disable-2fa');

  if (user.twoFactorEnabled) {
    statusPill.className = 'status-pill enabled';
    statusPill.innerText = 'Active (Enforced)';
    enableBtn.classList.add('hidden');
    disableBtn.classList.remove('hidden');
  } else {
    statusPill.className = 'status-pill disabled';
    statusPill.innerText = 'Disabled';
    enableBtn.classList.remove('hidden');
    disableBtn.classList.add('hidden');
  }

  if (session) {
    document.getElementById('dash-session-id').innerText = session.sessionID;
    const expDate = new Date(session.cookieExpires).toLocaleTimeString();
    document.getElementById('dash-session-exp').innerText = `Valid until ${expDate}`;
  }

  loadAuditLogs();
}

// ─────────────────────────────────────────────────────────────
// Audit Logs
// ─────────────────────────────────────────────────────────────
async function loadAuditLogs() {
  const tableBody = document.getElementById('logs-table-body');
  tableBody.innerHTML = `<tr><td colspan="5" class="text-center">Loading...</td></tr>`;

  try {
    const res = await fetch('/api/audit-logs');
    const data = await res.json();

    if (data.success && data.logs) {
      if (data.logs.length === 0) {
        tableBody.innerHTML = `<tr><td colspan="5" class="text-center">No logs recorded yet.</td></tr>`;
        return;
      }
      tableBody.innerHTML = data.logs.map((log) => {
        const time = new Date(log.timestamp).toLocaleString();
        const isSuccess = log.status === 'SUCCESS';
        const statusClass = isSuccess ? 'badge-success' : 'status-pill disabled';
        return `
          <tr>
            <td class="mono">${time}</td>
            <td><strong>${escapeHtml(log.action)}</strong></td>
            <td><span class="${statusClass}">${escapeHtml(log.status)}</span></td>
            <td class="mono">${escapeHtml(log.ipAddress || '127.0.0.1')}</td>
            <td class="text-sm">${escapeHtml((log.userAgent || '').substring(0, 40))}...</td>
          </tr>
        `;
      }).join('');
    }
  } catch (err) {
    tableBody.innerHTML = `<tr><td colspan="5" class="text-center">Failed to load audit logs.</td></tr>`;
  }
}

// ─────────────────────────────────────────────────────────────
// Logout
// ─────────────────────────────────────────────────────────────
async function handleLogout() {
  try {
    const res = await fetch('/api/logout', { method: 'POST' });
    const data = await res.json();

    if (data.success) {
      showToast('Session ended. Logged out successfully.', 'info');
      currentUser = null;
      document.getElementById('tab-dashboard-btn').classList.add('hidden');
      switchTab('login');
    }
  } catch (err) {
    showToast('Error during logout.', 'error');
  }
}

// ─────────────────────────────────────────────────────────────
// 2FA — Setup Modal
// ─────────────────────────────────────────────────────────────
async function open2FAModal() {
  try {
    const res = await fetch('/api/2fa/setup', { method: 'POST' });
    const data = await res.json();

    if (data.success) {
      document.getElementById('qr-code-img').src = data.qrCodeUrl;
      document.getElementById('secret-key-text').innerText = data.secretKey;
      document.getElementById('setup-2fa-code').value = '';
      document.getElementById('modal-2fa').classList.remove('hidden');
    } else {
      showToast(data.message || 'Unable to initiate 2FA setup.', 'error');
    }
  } catch (err) {
    showToast('Failed to connect to 2FA server.', 'error');
  }
}

function close2FAModal() {
  document.getElementById('modal-2fa').classList.add('hidden');
  document.getElementById('setup-2fa-code').value = '';
}

function copySecretKey() {
  const key = document.getElementById('secret-key-text').innerText;
  navigator.clipboard.writeText(key).then(() => {
    showToast('Secret key copied to clipboard!', 'info');
  });
}

async function confirm2FAEnrollment() {
  const token = document.getElementById('setup-2fa-code').value.trim();

  if (!token || token.length !== 6) {
    showToast('Please enter a valid 6-digit code.', 'error');
    return;
  }

  try {
    const res = await fetch('/api/2fa/confirm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token })
    });

    const data = await res.json();

    if (data.success) {
      showToast(data.message, 'success');
      close2FAModal();
      await checkCurrentSession();
    } else {
      showToast(data.message || '2FA code verification failed.', 'error');
    }
  } catch (err) {
    showToast('Error confirming 2FA setup.', 'error');
  }
}

// ─────────────────────────────────────────────────────────────
// 2FA — Disable
// ─────────────────────────────────────────────────────────────
async function openDisable2FAModal() {
  const password = prompt('Enter your password to confirm disabling 2FA:');
  if (!password) return;

  const twoFactorCode = prompt('Enter 6-digit 2FA code from your authenticator app:');
  if (!twoFactorCode) return;

  try {
    const res = await fetch('/api/2fa/disable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password, twoFactorCode })
    });

    const data = await res.json();

    if (data.success) {
      showToast(data.message, 'success');
      await checkCurrentSession();
    } else {
      showToast(data.message || 'Failed to disable 2FA.', 'error');
    }
  } catch (err) {
    showToast('Server error while disabling 2FA.', 'error');
  }
}

// ─────────────────────────────────────────────────────────────
// SQL Injection Inspector
// ─────────────────────────────────────────────────────────────
function setSqliPreset(val) {
  document.getElementById('sqli-input').value = val;
}

async function runSqliTest(mode) {
  const inputPayload = document.getElementById('sqli-input').value;
  const modeTag = document.getElementById('sqli-mode-tag');
  const queryDisplay = document.getElementById('sqli-query-display');
  const resultDisplay = document.getElementById('sqli-result-display');

  queryDisplay.innerText = 'Running...';
  resultDisplay.innerText = 'Running...';

  try {
    const res = await fetch('/api/demo/sqli', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputPayload, mode })
    });

    const data = await res.json();

    if (data.mode === 'safe') {
      modeTag.className = 'status-pill enabled';
      modeTag.innerText = 'SECURE (Parameterized)';
      queryDisplay.innerText =
        `Query Template: ${data.queryTemplate}\nBound Parameter: [ "${data.boundParameter}" ]`;
      resultDisplay.innerText =
        `Matched Rows: ${data.matchedRowsCount}\n` +
        `Data: ${JSON.stringify(data.results, null, 2)}\n\n` +
        `EXPLANATION:\n${data.explanation}`;
    } else {
      modeTag.className = 'status-pill disabled';
      modeTag.innerText = 'VULNERABLE (Unsafe String Query)';
      queryDisplay.innerText = `Constructed Raw SQL:\n${data.constructedSql}`;
      resultDisplay.innerText =
        `⚠ Attack payloads manipulate SQL query logic!\n\nEXPLANATION:\n${data.explanation}`;
    }
  } catch (err) {
    queryDisplay.innerText = 'Error running SQLi test';
    resultDisplay.innerText = err.message;
  }
}

// ─────────────────────────────────────────────────────────────
// Utilities
// ─────────────────────────────────────────────────────────────
function escapeHtml(str) {
  if (typeof str !== 'string') return '';
  return str.replace(/[&<>"']/g, (m) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'
  })[m]);
}
