import 'dotenv/config';
import express from 'express';
import Database from 'better-sqlite3';
import bcrypt from 'bcryptjs';
import nodemailer from 'nodemailer';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const SESSION_COOKIE_NAME = 'auth_session';
const SESSION_DURATION_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const VERIFICATION_CODE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_VERIFICATION_ATTEMPTS = 5;

// Initialize SQLite database
const db = new Database(path.join(__dirname, 'users.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS pending_registrations (
    email TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

const findUserByEmail = db.prepare(
  'SELECT id, name, email, password_hash, created_at FROM users WHERE email = ?'
);
const insertUser = db.prepare(
  'INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)'
);
const findPendingByEmail = db.prepare(
  'SELECT email, name, password_hash, code_hash, expires_at, attempts FROM pending_registrations WHERE email = ?'
);
const upsertPendingRegistration = db.prepare(`
  INSERT INTO pending_registrations (email, name, password_hash, code_hash, expires_at, attempts)
  VALUES (?, ?, ?, ?, ?, 0)
  ON CONFLICT(email) DO UPDATE SET
    name = excluded.name,
    password_hash = excluded.password_hash,
    code_hash = excluded.code_hash,
    expires_at = excluded.expires_at,
    attempts = 0,
    created_at = CURRENT_TIMESTAMP
`);
const updatePendingCode = db.prepare(
  'UPDATE pending_registrations SET code_hash = ?, expires_at = ?, attempts = 0 WHERE email = ?'
);
const incrementPendingAttempts = db.prepare(
  'UPDATE pending_registrations SET attempts = attempts + 1 WHERE email = ?'
);
const deletePendingByEmail = db.prepare(
  'DELETE FROM pending_registrations WHERE email = ?'
);
const deleteExpiredPending = db.prepare(
  'DELETE FROM pending_registrations WHERE expires_at <= ?'
);

const insertSession = db.prepare(
  'INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)'
);
const findSessionWithUser = db.prepare(`
  SELECT
    sessions.token AS session_token,
    sessions.expires_at AS expires_at,
    users.id AS id,
    users.name AS name,
    users.email AS email,
    users.created_at AS created_at
  FROM sessions
  INNER JOIN users ON users.id = sessions.user_id
  WHERE sessions.token = ?
`);
const deleteSessionByToken = db.prepare('DELETE FROM sessions WHERE token = ?');
const deleteExpiredSessions = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');
const deleteUserById = db.prepare('DELETE FROM users WHERE id = ?');
const findUserPasswordById = db.prepare('SELECT password_hash FROM users WHERE id = ?');

const completeRegistrationTx = db.transaction((email, name, passwordHash) => {
  const existing = findUserByEmail.get(email);
  if (existing) {
    return { alreadyExists: true };
  }
  const result = insertUser.run(name, email, passwordHash);
  deletePendingByEmail.run(email);
  return {
    alreadyExists: false,
    user: {
      id: Number(result.lastInsertRowid),
      name,
      email,
    },
  };
});

// Configure optional SMTP transporter
const smtpConfigured = Boolean(
  process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS
);

const mailTransporter = smtpConfigured
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT) || 587,
      secure: process.env.SMTP_SECURE === 'true',
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
      },
    })
  : null;

function generateVerificationCode() {
  return String(crypto.randomInt(100000, 1000000));
}

function hashVerificationCode(email, code) {
  return crypto
    .createHash('sha256')
    .update(`${email}:${code}`)
    .digest('hex');
}

async function sendVerificationEmail(email, name, code) {
  if (mailTransporter) {
    const from = process.env.SMTP_FROM || process.env.SMTP_USER;
    await mailTransporter.sendMail({
      from,
      to: email,
      subject: 'Your verification code',
      text: `Hi ${name},\n\nYour verification code is: ${code}\n\nThis code expires in 10 minutes.\n`,
      html: `
        <div style="font-family: sans-serif; line-height: 1.5; color: #0f172a;">
          <h2 style="margin: 0 0 12px;">Verify your email address</h2>
          <p style="margin: 0 0 16px;">Hi ${name}, use the 6-digit code below to finish creating your account:</p>
          <p style="font-size: 28px; font-weight: 700; letter-spacing: 6px; margin: 0 0 16px;">${code}</p>
          <p style="margin: 0; color: #475569; font-size: 14px;">This code expires in 10 minutes.</p>
        </div>
      `,
    });
    return { deliveryMode: 'smtp' };
  }

  console.log(`[Email Verification] Code for ${email}: ${code}`);
  return { deliveryMode: 'local', previewCode: code };
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function parseCookies(cookieHeader = '') {
  const cookies = {};
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (key) {
      cookies[key] = decodeURIComponent(value);
    }
  }
  return cookies;
}

function getSessionToken(req) {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[SESSION_COOKIE_NAME] || null;
}

function isHttpsRequest(req) {
  return req.secure || req.headers['x-forwarded-proto'] === 'https';
}

function setSessionCookie(res, req, token) {
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${Math.floor(SESSION_DURATION_MS / 1000)}`,
  ];

  if (isHttpsRequest(req)) {
    attrs.push('SameSite=None', 'Secure');
  } else {
    attrs.push('SameSite=Lax');
  }

  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(res, req) {
  const attrs = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
  ];

  if (isHttpsRequest(req)) {
    attrs.push('SameSite=None', 'Secure');
  } else {
    attrs.push('SameSite=Lax');
  }

  res.setHeader('Set-Cookie', attrs.join('; '));
}

// Step 1 of registration: validate details, hash password, and send 6-digit verification code
app.post('/api/register', async (req, res) => {
  try {
    const rawName = typeof req.body?.name === 'string' ? req.body.name : '';
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    const name = rawName.trim();
    const email = rawEmail.trim().toLowerCase();

    if (!name || !email || !password) {
      return res.status(400).json({
        error: 'Please fill in all fields (name, email, and password).',
      });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({
        error: 'Please enter a valid email address.',
      });
    }

    if (password.length < 6) {
      return res.status(400).json({
        error: 'Password must be at least 6 characters long.',
      });
    }

    const existingUser = findUserByEmail.get(email);
    if (existingUser) {
      return res.status(409).json({
        error: 'This email is already registered. Please log in instead.',
      });
    }

    deleteExpiredPending.run(Date.now());

    const passwordHash = await bcrypt.hash(password, 10);
    const code = generateVerificationCode();
    const codeHash = hashVerificationCode(email, code);
    const expiresAt = Date.now() + VERIFICATION_CODE_TTL_MS;

    upsertPendingRegistration.run(email, name, passwordHash, codeHash, expiresAt);

    const delivery = await sendVerificationEmail(email, name, code);

    return res.status(200).json({
      requiresVerification: true,
      email,
      message: `A 6-digit verification code has been sent to ${email}.`,
      deliveryMode: delivery.deliveryMode,
      ...(delivery.previewCode ? { previewCode: delivery.previewCode } : {}),
    });
  } catch (err) {
    console.error('Register error:', err);
    return res.status(500).json({
      error: 'Something went wrong while sending the verification code. Please try again.',
    });
  }
});

// Step 2 of registration: verify the 6-digit code and create the user account
app.post('/api/verify-registration', (req, res) => {
  try {
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
    const rawCode = typeof req.body?.code === 'string' ? req.body.code : '';
    const email = rawEmail.trim().toLowerCase();
    const code = rawCode.trim();

    if (!email || !code) {
      return res.status(400).json({
        error: 'Please enter the 6-digit verification code.',
      });
    }

    if (!/^\d{6}$/.test(code)) {
      return res.status(400).json({
        error: 'Verification code must be 6 digits.',
      });
    }

    const pending = findPendingByEmail.get(email);
    if (!pending) {
      const existingUser = findUserByEmail.get(email);
      if (existingUser) {
        return res.status(409).json({
          error: 'This email is already verified and registered. Please sign in.',
        });
      }
      return res.status(404).json({
        error: 'No pending registration found for this email. Please register again.',
      });
    }

    if (pending.expires_at <= Date.now()) {
      return res.status(400).json({
        error: 'Verification code has expired. Please request a new code.',
      });
    }

    if (pending.attempts >= MAX_VERIFICATION_ATTEMPTS) {
      return res.status(429).json({
        error: 'Too many incorrect attempts. Please request a new verification code.',
      });
    }

    const incomingHash = hashVerificationCode(email, code);
    if (incomingHash !== pending.code_hash) {
      incrementPendingAttempts.run(email);
      const remaining = MAX_VERIFICATION_ATTEMPTS - (pending.attempts + 1);
      return res.status(400).json({
        error:
          remaining > 0
            ? `Invalid verification code. ${remaining} attempt${remaining === 1 ? '' : 's'} remaining.`
            : 'Invalid verification code. Please request a new code.',
      });
    }

    const result = completeRegistrationTx(pending.email, pending.name, pending.password_hash);
    if (result.alreadyExists) {
      deletePendingByEmail.run(email);
      return res.status(409).json({
        error: 'This email is already registered. Please log in instead.',
      });
    }

    return res.status(201).json({
      message: 'Email verified and account created! Please sign in.',
      user: result.user,
    });
  } catch (err) {
    console.error('Verify registration error:', err);
    return res.status(500).json({
      error: 'Something went wrong while verifying your code. Please try again.',
    });
  }
});

// Resend a fresh 6-digit verification code for a pending registration
app.post('/api/resend-code', async (req, res) => {
  try {
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
    const email = rawEmail.trim().toLowerCase();

    if (!email) {
      return res.status(400).json({
        error: 'Email address is required to resend a verification code.',
      });
    }

    const pending = findPendingByEmail.get(email);
    if (!pending) {
      return res.status(404).json({
        error: 'No pending registration found for this email. Please register again.',
      });
    }

    const code = generateVerificationCode();
    const codeHash = hashVerificationCode(email, code);
    const expiresAt = Date.now() + VERIFICATION_CODE_TTL_MS;

    updatePendingCode.run(codeHash, expiresAt, email);
    const delivery = await sendVerificationEmail(email, pending.name, code);

    return res.json({
      message: `A new 6-digit verification code has been sent to ${email}.`,
      deliveryMode: delivery.deliveryMode,
      ...(delivery.previewCode ? { previewCode: delivery.previewCode } : {}),
    });
  } catch (err) {
    console.error('Resend code error:', err);
    return res.status(500).json({
      error: 'Unable to resend verification code. Please try again.',
    });
  }
});

// Log in an existing verified user
app.post('/api/login', async (req, res) => {
  try {
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const email = rawEmail.trim().toLowerCase();

    if (!email || !password) {
      return res.status(400).json({
        error: 'Please enter both your email and password.',
      });
    }

    const user = findUserByEmail.get(email);
    if (!user) {
      const pending = findPendingByEmail.get(email);
      if (pending) {
        return res.status(403).json({
          error: 'Please verify your email with the 6-digit code before signing in.',
          needsVerification: true,
          email,
        });
      }
      return res.status(401).json({
        error: 'No account found with this email address.',
      });
    }

    const passwordMatches = await bcrypt.compare(password, user.password_hash);
    if (!passwordMatches) {
      return res.status(401).json({
        error: 'Incorrect password. Please try again.',
      });
    }

    deleteExpiredSessions.run(Date.now());

    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = Date.now() + SESSION_DURATION_MS;
    insertSession.run(token, user.id, expiresAt);
    setSessionCookie(res, req, token);

    return res.json({
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        created_at: user.created_at,
      },
      token,
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({
      error: 'Something went wrong while signing in. Please try again.',
    });
  }
});

// Get the currently logged-in user
app.get('/api/me', (req, res) => {
  try {
    const token = getSessionToken(req);
    if (!token) {
      return res.status(401).json({ error: 'Not authenticated.' });
    }

    const row = findSessionWithUser.get(token);
    if (!row) {
      clearSessionCookie(res, req);
      return res.status(401).json({ error: 'Session not found.' });
    }

    if (row.expires_at <= Date.now()) {
      deleteSessionByToken.run(token);
      clearSessionCookie(res, req);
      return res.status(401).json({ error: 'Session expired. Please log in again.' });
    }

    return res.json({
      user: {
        id: row.id,
        name: row.name,
        email: row.email,
        created_at: row.created_at,
      },
    });
  } catch (err) {
    console.error('Session lookup error:', err);
    return res.status(500).json({ error: 'Failed to verify session.' });
  }
});

// Log out the current user
app.post('/api/logout', (req, res) => {
  try {
    const token = getSessionToken(req);
    if (token) {
      deleteSessionByToken.run(token);
    }
    clearSessionCookie(res, req);
    return res.json({ message: 'Logged out successfully.' });
  } catch (err) {
    console.error('Logout error:', err);
    return res.status(500).json({ error: 'Failed to log out.' });
  }
});

// Delete the currently logged-in user's account
app.delete('/api/account', async (req, res) => {
  try {
    const token = getSessionToken(req);
    if (!token) {
      return res.status(401).json({ error: 'Not authenticated.' });
    }

    const sessionRow = findSessionWithUser.get(token);
    if (!sessionRow || sessionRow.expires_at <= Date.now()) {
      if (sessionRow) deleteSessionByToken.run(token);
      clearSessionCookie(res, req);
      return res.status(401).json({ error: 'Session expired. Please sign in again.' });
    }

    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!password) {
      return res.status(400).json({
        error: 'Please enter your password to confirm account deletion.',
      });
    }

    const userRow = findUserPasswordById.get(sessionRow.id);
    if (!userRow) {
      clearSessionCookie(res, req);
      return res.status(404).json({ error: 'Account not found.' });
    }

    const passwordMatches = await bcrypt.compare(password, userRow.password_hash);
    if (!passwordMatches) {
      return res.status(401).json({
        error: 'Incorrect password. Account was not deleted.',
      });
    }

    deleteUserById.run(sessionRow.id);
    deletePendingByEmail.run(sessionRow.email);
    clearSessionCookie(res, req);

    return res.json({ message: 'Your account has been permanently deleted.' });
  } catch (err) {
    console.error('Delete account error:', err);
    return res.status(500).json({
      error: 'Something went wrong while deleting your account. Please try again.',
    });
  }
});

// Fallback to plain HTML frontend
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
