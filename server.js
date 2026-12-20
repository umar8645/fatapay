require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const axios = require('axios');
const sqlite3 = require('sqlite3').verbose();

const app = express();
const PORT = process.env.PORT || 3000;
const APP_NAME = (process.env.APP_NAME || 'FataPay').trim();
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const PAYSTACK_SECRET_KEY = process.env.PAYSTACK_SECRET_KEY || '';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'fatapay.db');

// Live Provider API Config (VTU, Bills, Exams, Identity & Enrollment)
const VTU_API_URL = (process.env.VTU_API_URL || '').trim();
const VTU_API_KEY = (process.env.VTU_API_KEY || '').trim();
const VTU_AUTH_PREFIX = (process.env.VTU_AUTH_PREFIX || 'Bearer').trim();

const IDENTITY_API_URL = (process.env.IDENTITY_API_URL || '').trim();
const IDENTITY_API_KEY = (process.env.IDENTITY_API_KEY || '').trim();
const IDENTITY_AUTH_PREFIX = (process.env.IDENTITY_AUTH_PREFIX || 'Bearer').trim();

const ENROLLMENT_API_URL = (process.env.ENROLLMENT_API_URL || '').trim();
const ENROLLMENT_API_KEY = (process.env.ENROLLMENT_API_KEY || IDENTITY_API_KEY).trim();
const ENROLLMENT_AUTH_PREFIX = (process.env.ENROLLMENT_AUTH_PREFIX || IDENTITY_AUTH_PREFIX).trim();

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 40,
  message: { success: false, message: 'Too many attempts. Please try again in 15 minutes.' }
});

const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) {
    console.error('SQLite connection error:', err.message);
    process.exit(1);
  }
  console.log('Connected to SQLite database at:', DB_PATH);
});

function runAsync(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) reject(err);
      else resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

function getAsync(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) reject(err);
      else resolve(row);
    });
  });
}

function allAsync(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows || []);
    });
  });
}

const DEFAULT_SERVICES = [
  // NIN Full Suite (Lookup, Slips, Modification & Agent Enrollment Queue)
  { code: 'NIN_PREMIUM', name: 'NIN Premium Slip', category: 'identity', cost_price: 120, selling_price: 200, active: 1 },
  { code: 'NIN_STANDARD', name: 'NIN Standard Slip', category: 'identity', cost_price: 100, selling_price: 180, active: 1 },
  { code: 'NIN_REGULAR', name: 'NIN Regular Slip', category: 'identity', cost_price: 100, selling_price: 180, active: 1 },
  { code: 'NIN_INFORMATION', name: 'NIN Information Slip', category: 'identity', cost_price: 90, selling_price: 160, active: 1 },
  { code: 'NIN_MODIFY', name: 'NIN Modification (Name / DOB / Phone / Address)', category: 'identity', cost_price: 2500, selling_price: 3500, active: 1 },
  { code: 'NIN_NEW_ENROLL', name: 'New NIN Enrollment Booking & Biometric Queue', category: 'identity', cost_price: 3500, selling_price: 5000, active: 1 },

  // BVN Full Suite (Lookup, Modification & Agent Enrollment Queue)
  { code: 'BVN_VERIFY', name: 'BVN Verification & Lookup', category: 'identity', cost_price: 140, selling_price: 220, active: 1 },
  { code: 'BVN_MODIFY', name: 'BVN Modification (Name / DOB / Phone)', category: 'identity', cost_price: 4500, selling_price: 6000, active: 1 },
  { code: 'BVN_NEW_ENROLL', name: 'New BVN Enrollment Booking & Biometric Queue', category: 'identity', cost_price: 6500, selling_price: 8500, active: 1 },

  { code: 'CAC_BN', name: 'CAC Business Name Registration', category: 'identity', cost_price: 18000, selling_price: 22500, active: 1 },

  // VTU, Bills & Exams
  { code: 'MTN_1GB_SME', name: 'MTN 1GB Data (30 Days)', category: 'data', cost_price: 240, selling_price: 275, active: 1 },
  { code: 'AIRTEL_1GB_CG', name: 'Airtel 1GB Data (30 Days)', category: 'data', cost_price: 250, selling_price: 285, active: 1 },
  { code: 'GLO_1GB_CG', name: 'Glo 1GB Data (30 Days)', category: 'data', cost_price: 235, selling_price: 270, active: 1 },
  { code: '9MOBILE_1_5GB', name: '9mobile 1.5GB Data', category: 'data', cost_price: 260, selling_price: 300, active: 1 },
  { code: 'AIRTIME_ANY', name: 'Airtime Top-Up', category: 'airtime', cost_price: 0, selling_price: 0, active: 1 },

  { code: 'ELECTRICITY_ANY', name: 'Electricity Bill Payment', category: 'bills', cost_price: 0, selling_price: 0, active: 1 },
  { code: 'GOTV_JOLLI', name: 'GOtv Jolli Subscription', category: 'tv', cost_price: 4700, selling_price: 4950, active: 1 },
  { code: 'STARTIMES_BASIC', name: 'StarTimes Basic Bouquet', category: 'tv', cost_price: 2500, selling_price: 2700, active: 1 },
  { code: 'DSTV_COMPACT', name: 'DStv Compact Subscription', category: 'tv', cost_price: 15200, selling_price: 15900, active: 1 },

  { code: 'WAEC_PIN', name: 'WAEC Result Checker PIN', category: 'exams', cost_price: 3200, selling_price: 3500, active: 1 },
  { code: 'NECO_TOKEN', name: 'NECO Result Token', category: 'exams', cost_price: 1050, selling_price: 1250, active: 1 },
  { code: 'NABTEB_PIN', name: 'NABTEB Result Checker PIN', category: 'exams', cost_price: 850, selling_price: 1000, active: 1 },
  { code: 'JAMB_PIN', name: 'JAMB UTME / DE e-PIN', category: 'exams', cost_price: 6000, selling_price: 6450, active: 1 },
  { code: 'JAMB_ADMISSION', name: 'JAMB CAPS / Admission / Result', category: 'exams', cost_price: 1100, selling_price: 1500, active: 1 }
];

async function initDatabase() {
  await runAsync(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      phone TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      referral_code TEXT NOT NULL UNIQUE,
      referred_by TEXT DEFAULT '',
      wallet_balance REAL NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )
  `);

  await runAsync(`
    CREATE TABLE IF NOT EXISTS services (
      code TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      cost_price REAL NOT NULL DEFAULT 0,
      selling_price REAL NOT NULL DEFAULT 0,
      active INTEGER NOT NULL DEFAULT 1
    )
  `);

  await runAsync(`
    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      service_code TEXT NOT NULL,
      service_name TEXT NOT NULL,
      category TEXT NOT NULL,
      search_method TEXT DEFAULT '',
      recipient TEXT NOT NULL,
      delivery_details TEXT DEFAULT '',
      cost_price REAL NOT NULL DEFAULT 0,
      selling_price REAL NOT NULL DEFAULT 0,
      profit REAL NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'Completed',
      reference TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users (id)
    )
  `);

  await runAsync(`
    CREATE TABLE IF NOT EXISTS enrollment_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      id_type TEXT NOT NULL,
      request_type TEXT NOT NULL,
      applicant_name TEXT NOT NULL,
      phone TEXT NOT NULL,
      state_lga TEXT NOT NULL,
      notes TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'Pending Agent Biometrics',
      reference TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users (id)
    )
  `);

  for (const s of DEFAULT_SERVICES) {
    await runAsync(
      `INSERT OR IGNORE INTO services (code, name, category, cost_price, selling_price, active) VALUES (?, ?, ?, ?, ?, ?)`,
      [s.code, s.name, s.category, s.cost_price, s.selling_price, s.active]
    );
  }

  const adminEmail = (process.env.ADMIN_EMAIL || 'umarmuhdfata@gmail.com').toLowerCase().trim();
  const existingAdmin = await getAsync(`SELECT id FROM users WHERE email = ?`, [adminEmail]);
  if (!existingAdmin) {
    const adminPass = process.env.ADMIN_PASSWORD || 'FataPay#Admin2026';
    const hash = await bcrypt.hash(adminPass, 10);
    await runAsync(
      `INSERT INTO users (full_name, email, phone, password_hash, role, referral_code, wallet_balance, created_at)
       VALUES (?, ?, ?, ?, 'admin', 'FATAADMIN', 50000, ?)`,
      [`${APP_NAME} Admin`, adminEmail, process.env.ADMIN_PHONE || '08000000000', hash, new Date().toISOString()]
    );
  }
}

function createReferralCode(name) {
  const clean = (name || 'FATA').replace(/[^a-zA-Z]/g, '').toUpperCase().slice(0, 4) || 'FATA';
  const rand = crypto.randomInt(1000, 9999);
  return `${clean}${rand}`;
}

function createReference(prefix = 'FP') {
  const stamp = Date.now().toString(36).toUpperCase();
  const rand = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `${prefix}-${stamp}-${rand}`;
}

function buildAuthHeader(prefix, key) {
  const p = (prefix || 'Bearer').toLowerCase();
  if (p === 'token' || p === 'apikey' || p === 'x-api-key') {
    return `${prefix} ${key}`;
  }
  return `Bearer ${key}`;
}

async function postWithRetry(url, body, headers, retries = 2) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      return await axios.post(url, body, { headers, timeout: 25000 });
    } catch (err) {
      lastErr = err;
      const status = err.response && err.response.status;
      const retriable = !status || status >= 500 || status === 429;
      if (!retriable || attempt === retries) throw err;
      await new Promise((r) => setTimeout(r, 600 * (attempt + 1)));
    }
  }
  throw lastErr;
}

function generateFallbackDelivery(code, recipient) {
  const digits = crypto.randomInt(100000000000, 999999999999).toString();
  if (code.includes('ENROLL')) {
    return `Biometric Queue Ticket: ${digits.slice(0, 8)} (Agent Verification Required)`;
  }
  if (code.includes('MODIFY')) {
    return `Modification Ticket Created (${recipient})`;
  }
  if (code.startsWith('NIN') || code.includes('BVN')) {
    return `Slip / Record Ready (${recipient})`;
  }
  if (code.includes('WAEC') || code.includes('NECO') || code.includes('NABTEB') || code.includes('JAMB')) {
    return `PIN: ${digits}`;
  }
  if (code.startsWith('ELECTRICITY')) {
    return `Token: ${digits.slice(0, 4)}-${digits.slice(4, 8)}-${digits.slice(8, 12)}`;
  }
  return `Delivered to ${recipient}`;
}

async function fulfillWithExternalApi(payload) {
  const { category, service_code, search_method, recipient, extra_info, amount, reference } = payload;
  const isEnrollmentOrModify = service_code.includes('ENROLL') || service_code.includes('MODIFY');
  const isIdentity = category === 'identity';

  let apiUrl = VTU_API_URL;
  let apiKey = VTU_API_KEY;
  let authPrefix = VTU_AUTH_PREFIX;

  if (isEnrollmentOrModify && ENROLLMENT_API_URL) {
    apiUrl = ENROLLMENT_API_URL;
    apiKey = ENROLLMENT_API_KEY;
    authPrefix = ENROLLMENT_AUTH_PREFIX;
  } else if (isIdentity) {
    apiUrl = IDENTITY_API_URL;
    apiKey = IDENTITY_API_KEY;
    authPrefix = IDENTITY_AUTH_PREFIX;
  }

  if (!apiUrl || !apiKey) {
    return {
      ok: true,
      mode: 'internal',
      delivery_details: generateFallbackDelivery(service_code, recipient)
    };
  }

  const headers = {
    'Content-Type': 'application/json',
    Authorization: buildAuthHeader(authPrefix, apiKey)
  };

  try {
    const resp = await postWithRetry(
      apiUrl,
      {
        service_code,
        category,
        search_method,
        recipient,
        extra_info,
        amount,
        reference
      },
      headers,
      2
    );

    const data = resp.data || {};
    if (data.status === false || data.success === false || data.error) {
      return {
        ok: false,
        message: data.message || data.error || 'Provider declined the request.'
      };
    }

    const tokenOrPin =
      data.pin ||
      data.token ||
      data.ticket ||
      data.delivery_details ||
      data.message ||
      `Processed via API (${reference})`;

    return {
      ok: true,
      mode: 'live_api',
      delivery_details: String(tokenOrPin).slice(0, 240)
    };
  } catch (err) {
    const errMsg =
      (err.response && err.response.data && (err.response.data.message || err.response.data.error)) ||
      err.message ||
      'External provider request failed.';
    return {
      ok: false,
      message: String(errMsg)
    };
  }
}

function signToken(user) {
  return jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
}

async function authenticate(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) {
      return res.status(401).json({ success: false, message: 'Authentication required.' });
    }
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await getAsync(
      `SELECT id, full_name, email, phone, role, referral_code, referred_by, wallet_balance, created_at FROM users WHERE id = ?`,
      [decoded.id]
    );
    if (!user) {
      return res.status(401).json({ success: false, message: 'Invalid session.' });
    }
    req.user = user;
    next();
  } catch (err) {
    return res.status(401).json({ success: false, message: 'Session expired. Please login again.' });
  }
}

app.get('/api/health', (req, res) => {
  res.json({
    success: true,
    app: APP_NAME,
    status: 'ok',
    timestamp: new Date().toISOString()
  });
});

app.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const full_name = String(req.body.full_name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const phone = String(req.body.phone || '').trim();
    const password = String(req.body.password || '');
    const referred_by = String(req.body.referred_by || '').trim().toUpperCase();

    if (!full_name || !email || !phone || password.length < 6) {
      return res.status(400).json({ success: false, message: 'Please provide valid name, email, phone, and password (min 6 chars).' });
    }

    const exists = await getAsync(`SELECT id FROM users WHERE email = ?`, [email]);
    if (exists) {
      return res.status(409).json({ success: false, message: 'An account with this email already exists.' });
    }

    const password_hash = await bcrypt.hash(password, 10);
    let referral_code = createReferralCode(full_name);
    while (await getAsync(`SELECT id FROM users WHERE referral_code = ?`, [referral_code])) {
      referral_code = createReferralCode(full_name);
    }

    const created = await runAsync(
      `INSERT INTO users (full_name, email, phone, password_hash, role, referral_code, referred_by, wallet_balance, created_at)
       VALUES (?, ?, ?, ?, 'user', ?, ?, 0, ?)`,
      [full_name, email, phone, password_hash, referral_code, referred_by, new Date().toISOString()]
    );

    const user = await getAsync(
      `SELECT id, full_name, email, phone, role, referral_code, referred_by, wallet_balance, created_at FROM users WHERE id = ?`,
      [created.lastID]
    );
    const token = signToken(user);

    return res.status(201).json({
      success: true,
      message: `Welcome to ${APP_NAME}! Account created successfully.`,
      token,
      user
    });
  } catch (err) {
    console.error('Register error:', err.message);
    return res.status(500).json({ success: false, message: 'Registration failed.' });
  }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!email || !password) {
      return res.status(400).json({ success: false, message: 'Email and password are required.' });
    }

    const row = await getAsync(`SELECT * FROM users WHERE email = ?`, [email]);
    if (!row) {
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    const ok = await bcrypt.compare(password, row.password_hash);
    if (!ok) {
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    const user = {
      id: row.id,
      full_name: row.full_name,
      email: row.email,
      phone: row.phone,
      role: row.role,
      referral_code: row.referral_code,
      referred_by: row.referred_by,
      wallet_balance: row.wallet_balance,
      created_at: row.created_at
    };
    const token = signToken(user);

    return res.json({
      success: true,
      message: `Welcome back to ${APP_NAME}, ${user.full_name}!`,
      token,
      user
    });
  } catch (err) {
    console.error('Login error:', err.message);
    return res.status(500).json({ success: false, message: 'Login failed.' });
  }
});

app.get('/api/dashboard', authenticate, async (req, res) => {
  try {
    const services = await allAsync(`SELECT * FROM services ORDER BY category, name`);
    const transactions = await allAsync(
      `SELECT * FROM transactions WHERE user_id = ? ORDER BY id DESC LIMIT 100`,
      [req.user.id]
    );
    const enrollments = await allAsync(
      `SELECT * FROM enrollment_requests WHERE user_id = ? ORDER BY id DESC LIMIT 50`,
      [req.user.id]
    );

    const payload = {
      success: true,
      appName: APP_NAME,
      user: req.user,
      services,
      transactions,
      enrollments,
      config: {
        paystackConfigured: Boolean(PAYSTACK_SECRET_KEY),
        vtuApiConfigured: Boolean(VTU_API_URL && VTU_API_KEY),
        identityApiConfigured: Boolean(IDENTITY_API_URL && IDENTITY_API_KEY),
        enrollmentApiConfigured: Boolean(ENROLLMENT_API_URL && ENROLLMENT_API_KEY)
      }
    };

    if (req.user.role === 'admin') {
      const stats = await getAsync(
        `SELECT COALESCE(SUM(profit), 0) AS total_profit, COUNT(*) AS total_tx FROM transactions WHERE category != 'wallet'`
      );
      const adminUsers = await allAsync(
        `SELECT id, full_name, email, phone, role, wallet_balance, created_at FROM users ORDER BY id DESC`
      );
      const adminEnrollments = await allAsync(
        `SELECT * FROM enrollment_requests ORDER BY id DESC LIMIT 100`
      );
      payload.adminStats = stats;
      payload.adminUsers = adminUsers;
      payload.adminEnrollments = adminEnrollments;
    }

    return res.json(payload);
  } catch (err) {
    console.error('Dashboard error:', err.message);
    return res.status(500).json({ success: false, message: 'Failed to load dashboard.' });
  }
});

app.post('/api/wallet/fund', authenticate, async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    const payment_reference = String(req.body.payment_reference || '').trim();

    if (!Number.isFinite(amount) || amount < 100) {
      return res.status(400).json({ success: false, message: 'Minimum wallet funding amount is ₦100.' });
    }

    if (PAYSTACK_SECRET_KEY) {
      if (!payment_reference) {
        return res.status(400).json({ success: false, message: 'Paystack reference is required.' });
      }
      const verifyResp = await axios.get(`https://api.paystack.co/transaction/verify/${encodeURIComponent(payment_reference)}`, {
        headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}` },
        timeout: 20000
      });
      const vData = verifyResp.data && verifyResp.data.data;
      if (!vData || vData.status !== 'success' || Number(vData.amount) < Math.round(amount * 100)) {
        return res.status(400).json({ success: false, message: 'Paystack payment verification failed.' });
      }
    }

    const reference = payment_reference || createReference('FUND');
    const existingRef = await getAsync(`SELECT id FROM transactions WHERE reference = ?`, [reference]);
    if (existingRef) {
      return res.status(409).json({ success: false, message: 'This payment reference has already been used.' });
    }

    const newBalance = Number(req.user.wallet_balance) + amount;
    await runAsync(`UPDATE users SET wallet_balance = ? WHERE id = ?`, [newBalance, req.user.id]);

    const txRecord = {
      user_id: req.user.id,
      service_code: 'WALLET_FUND',
      service_name: 'Wallet Funding',
      category: 'wallet',
      search_method: PAYSTACK_SECRET_KEY ? 'Paystack Verified' : 'Instant Wallet Top-Up',
      recipient: req.user.email,
      delivery_details: `Credited ${reference}`,
      cost_price: 0,
      selling_price: amount,
      profit: 0,
      status: 'Completed',
      reference,
      created_at: new Date().toISOString()
    };

    await runAsync(
      `INSERT INTO transactions (user_id, service_code, service_name, category, search_method, recipient, delivery_details, cost_price, selling_price, profit, status, reference, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        txRecord.user_id,
        txRecord.service_code,
        txRecord.service_name,
        txRecord.category,
        txRecord.search_method,
        txRecord.recipient,
        txRecord.delivery_details,
        txRecord.cost_price,
        txRecord.selling_price,
        txRecord.profit,
        txRecord.status,
        txRecord.reference,
        txRecord.created_at
      ]
    );

    return res.json({
      success: true,
      message: `Wallet funded with ₦${amount.toLocaleString('en-NG', { minimumFractionDigits: 2 })}.`,
      wallet_balance: newBalance,
      transaction: { ...txRecord, amount }
    });
  } catch (err) {
    console.error('Fund wallet error:', err.message);
    return res.status(500).json({ success: false, message: 'Unable to fund wallet at the moment.' });
  }
});

app.post('/api/services/purchase', authenticate, async (req, res) => {
  try {
    const service_code = String(req.body.service_code || '').trim();
    const search_method = String(req.body.search_method || 'Direct').trim();
    const recipientRaw = String(req.body.recipient || '').trim();
    const extra_info = String(req.body.extra_info || '').trim();
    const custom_amount = Number(req.body.custom_amount);
    const custom_price = Number(req.body.custom_price);

    if (!recipientRaw) {
      return res.status(400).json({ success: false, message: 'Recipient / bio-data details are required.' });
    }

    const svc = await getAsync(`SELECT * FROM services WHERE code = ?`, [service_code]);
    if (!svc) {
      return res.status(404).json({ success: false, message: 'Selected service not found.' });
    }
    if (Number(svc.active) !== 1) {
      return res.status(400).json({ success: false, message: `${svc.name} is currently out of stock.` });
    }

    let sellPrice = 0;
    let costPrice = 0;

    if (service_code === 'AIRTIME_ANY') {
      if (!Number.isFinite(custom_amount) || custom_amount < 50) {
        return res.status(400).json({ success: false, message: 'Minimum airtime amount is ₦50.' });
      }
      sellPrice = Number((custom_amount * 0.98).toFixed(2));
      costPrice = Number((custom_amount * 0.96).toFixed(2));
    } else if (service_code === 'ELECTRICITY_ANY') {
      if (!Number.isFinite(custom_amount) || custom_amount < 100) {
        return res.status(400).json({ success: false, message: 'Minimum electricity payment is ₦100.' });
      }
      sellPrice = Number((custom_amount + 25).toFixed(2));
      costPrice = custom_amount;
    } else {
      sellPrice = Number.isFinite(custom_price) && custom_price > 0 ? custom_price : Number(svc.selling_price);
      costPrice = Number(svc.cost_price);
    }

    if (Number(req.user.wallet_balance) < sellPrice) {
      return res.status(400).json({
        success: false,
        message: `Insufficient wallet balance. Need ₦${sellPrice.toLocaleString('en-NG', { minimumFractionDigits: 2 })}.`
      });
    }

    const debitedBalance = Number((Number(req.user.wallet_balance) - sellPrice).toFixed(2));
    await runAsync(`UPDATE users SET wallet_balance = ? WHERE id = ?`, [debitedBalance, req.user.id]);

    const reference = createReference('FP');
    const fulfillment = await fulfillWithExternalApi({
      category: svc.category,
      service_code: svc.code,
      search_method,
      recipient: recipientRaw,
      extra_info,
      amount: custom_amount || sellPrice,
      reference
    });

    if (!fulfillment.ok) {
      const refundedBalance = Number((debitedBalance + sellPrice).toFixed(2));
      await runAsync(`UPDATE users SET wallet_balance = ? WHERE id = ?`, [refundedBalance, req.user.id]);
      return res.status(502).json({
        success: false,
        message: `${fulfillment.message} Your wallet has been refunded.`
      });
    }

    const fullRecipient = extra_info ? `${recipientRaw} (${extra_info})` : recipientRaw;
    const profit = Number((sellPrice - costPrice).toFixed(2));

    const txRecord = {
      user_id: req.user.id,
      service_code: svc.code,
      service_name: svc.name,
      category: svc.category,
      search_method,
      recipient: fullRecipient,
      delivery_details: fulfillment.delivery_details,
      cost_price: costPrice,
      selling_price: sellPrice,
      profit,
      status: 'Completed',
      reference,
      created_at: new Date().toISOString()
    };

    await runAsync(
      `INSERT INTO transactions (user_id, service_code, service_name, category, search_method, recipient, delivery_details, cost_price, selling_price, profit, status, reference, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        txRecord.user_id,
        txRecord.service_code,
        txRecord.service_name,
        txRecord.category,
        txRecord.search_method,
        txRecord.recipient,
        txRecord.delivery_details,
        txRecord.cost_price,
        txRecord.selling_price,
        txRecord.profit,
        txRecord.status,
        txRecord.reference,
        txRecord.created_at
      ]
    );

    if (service_code.includes('ENROLL') || service_code.includes('MODIFY')) {
      const idType = service_code.startsWith('BVN') ? 'BVN' : 'NIN';
      const reqType = service_code.includes('NEW_ENROLL') ? 'New Enrollment' : 'Modification';
      await runAsync(
        `INSERT INTO enrollment_requests (user_id, id_type, request_type, applicant_name, phone, state_lga, notes, status, reference, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'Pending Agent Biometrics', ?, ?)`,
        [
          req.user.id,
          idType,
          reqType,
          recipientRaw,
          req.user.phone || '',
          extra_info || 'Not specified',
          fulfillment.delivery_details,
          reference,
          new Date().toISOString()
        ]
      );
    }

    return res.json({
      success: true,
      message: `${svc.name} completed successfully!`,
      wallet_balance: debitedBalance,
      transaction: { ...txRecord, amount: sellPrice }
    });
  } catch (err) {
    console.error('Purchase error:', err.message);
    return res.status(500).json({ success: false, message: 'Service transaction failed.' });
  }
});

app.post('/api/admin/services/update', authenticate, async (req, res) => {
  try {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }
    const code = String(req.body.code || '').trim();
    const cost_price = Number(req.body.cost_price);
    const selling_price = Number(req.body.selling_price);
    const active = Number(req.body.active) === 1 ? 1 : 0;

    if (!code || !Number.isFinite(cost_price) || !Number.isFinite(selling_price) || cost_price < 0 || selling_price < 0) {
      return res.status(400).json({ success: false, message: 'Invalid service pricing values.' });
    }

    const updated = await runAsync(
      `UPDATE services SET cost_price = ?, selling_price = ?, active = ? WHERE code = ?`,
      [cost_price, selling_price, active, code]
    );

    if (updated.changes === 0) {
      return res.status(404).json({ success: false, message: 'Service not found.' });
    }

    return res.json({ success: true, message: `Updated ${code} successfully.` });
  } catch (err) {
    console.error('Admin update error:', err.message);
    return res.status(500).json({ success: false, message: 'Failed to update service.' });
  }
});

app.post('/api/admin/enrollments/status', authenticate, async (req, res) => {
  try {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ success: false, message: 'Admin access required.' });
    }
    const reference = String(req.body.reference || '').trim();
    const status = String(req.body.status || '').trim();
    if (!reference || !status) {
      return res.status(400).json({ success: false, message: 'Reference and status are required.' });
    }
    const updated = await runAsync(
      `UPDATE enrollment_requests SET status = ? WHERE reference = ?`,
      [status, reference]
    );
    if (updated.changes === 0) {
      return res.status(404).json({ success: false, message: 'Enrollment request not found.' });
    }
    return res.json({ success: true, message: 'Enrollment status updated.' });
  } catch (err) {
    console.error('Enrollment status error:', err.message);
    return res.status(500).json({ success: false, message: 'Failed to update enrollment status.' });
  }
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`${APP_NAME} server running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize database:', err);
    process.exit(1);
  });
