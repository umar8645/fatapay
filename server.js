require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3').verbose();

const app = express();
const PORT = Number(process.env.PORT || 10000);
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_jwt_secret_in_production';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'admin@fatapay.local').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'FataPay#Admin2026';
const ADMIN_PHONE = (process.env.ADMIN_PHONE || '07066763784').trim();
const PAYSTACK_SECRET_KEY = (process.env.PAYSTACK_SECRET_KEY || '').trim();

const DEFAULT_DB_PATH = fs.existsSync('/opt/render/project/src')
  ? '/opt/render/project/src/fatapay.db'
  : path.join(__dirname, 'fatapay.db');
const DB_PATH = process.env.DB_PATH || DEFAULT_DB_PATH;
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

const db = new sqlite3.Database(DB_PATH);

app.use(cors());
app.use(
  express.json({
    limit: '2mb',
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);
app.use(express.static(path.join(__dirname, 'public')));

function runAsync(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function onRun(err) {
      if (err) return reject(err);
      resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

function getAsync(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) return reject(err);
      resolve(row);
    });
  });
}

function allAsync(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) return reject(err);
      resolve(rows || []);
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchJsonWithRetry(url, options = {}, config = {}) {
  const retries = Number(config.retries ?? 2);
  const timeoutMs = Number(config.timeoutMs ?? 12000);
  let lastErr;

  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, {
        ...options,
        signal: controller.signal,
      });
      clearTimeout(timer);

      const rawText = await response.text();
      let data;
      try {
        data = rawText ? JSON.parse(rawText) : {};
      } catch {
        data = { raw: rawText };
      }

      if (!response.ok) {
        const err = new Error(`HTTP ${response.status}`);
        err.status = response.status;
        err.data = data;
        if (response.status >= 500 && attempt < retries) {
          lastErr = err;
          await sleep(400 * (attempt + 1));
          continue;
        }
        throw err;
      }

      return { ok: true, status: response.status, data };
    } catch (err) {
      clearTimeout(timer);
      lastErr = err;
      if (attempt < retries) {
        await sleep(400 * (attempt + 1));
      }
    }
  }

  return {
    ok: false,
    error: lastErr?.message || 'External API request failed',
    data: lastErr?.data || null,
  };
}

async function initDb() {
  await runAsync(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      phone TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      balance INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await runAsync(`
    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      reference TEXT UNIQUE NOT NULL,
      user_id INTEGER NOT NULL,
      category TEXT NOT NULL,
      service_code TEXT NOT NULL,
      target TEXT NOT NULL,
      amount INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      provider TEXT NOT NULL DEFAULT 'internal',
      meta_json TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);

  await runAsync(`
    CREATE TABLE IF NOT EXISTS agent_queue (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      reference TEXT UNIQUE NOT NULL,
      user_id INTEGER NOT NULL,
      request_type TEXT NOT NULL,
      id_type TEXT NOT NULL,
      applicant_name TEXT NOT NULL,
      phone TEXT NOT NULL,
      notes TEXT,
      fee INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'queued',
      agent_note TEXT,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);

  await runAsync(`
    CREATE TABLE IF NOT EXISTS funding_refs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      reference TEXT UNIQUE NOT NULL,
      user_id INTEGER NOT NULL,
      amount INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);

  const existingAdmin = await getAsync('SELECT id FROM users WHERE email = ?', [ADMIN_EMAIL]);
  const hash = bcrypt.hashSync(ADMIN_PASSWORD, 10);
  if (!existingAdmin) {
    await runAsync(
      `INSERT INTO users (full_name, email, phone, password_hash, role, balance)
       VALUES (?, ?, ?, ?, 'admin', 50000)`,
      ['FataPay Admin', ADMIN_EMAIL, ADMIN_PHONE, hash]
    );
  } else {
    await runAsync(
      `UPDATE users SET password_hash = ?, phone = ?, role = 'admin' WHERE id = ?`,
      [hash, ADMIN_PHONE, existingAdmin.id]
    );
  }
}

function signToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
}

async function authRequired(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await getAsync(
      'SELECT id, full_name, email, phone, role, balance, created_at FROM users WHERE id = ?',
      [decoded.id]
    );
    if (!user) return res.status(401).json({ error: 'User not found' });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function adminRequired(req, res, next) {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
}

function makeRef(prefix) {
  return `${prefix}_${Date.now()}_${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
}

function buildAuthHeaders(prefix, key, extra = {}) {
  const headers = { 'Content-Type': 'application/json', ...extra };
  if (key) {
    const normalizedPrefix = (prefix || 'Bearer').trim();
    headers.Authorization = normalizedPrefix ? `${normalizedPrefix} ${key}` : key;
  }
  return headers;
}

async function fulfillWithExternalApi(kind, payload) {
  if (kind === 'vtu') {
    const url = (process.env.VTU_API_URL || '').trim();
    const key = (process.env.VTU_API_KEY || '').trim();
    const prefix = (process.env.VTU_AUTH_PREFIX || 'Bearer').trim();

    if (!url || !key) {
      return {
        ok: true,
        provider: 'internal-sandbox',
        data: { message: 'Queued/fulfilled in internal mode (configure VTU_API_URL & VTU_API_KEY for live)' },
      };
    }

    const extraHeaders = {};
    if (process.env.VTU_PUBLIC_KEY) extraHeaders['public-key'] = process.env.VTU_PUBLIC_KEY.trim();
    if (process.env.VTU_SECRET_KEY) extraHeaders['secret-key'] = process.env.VTU_SECRET_KEY.trim();

    const res = await fetchJsonWithRetry(url, {
      method: 'POST',
      headers: buildAuthHeaders(prefix, key, extraHeaders),
      body: JSON.stringify(payload),
    });
    return { ...res, provider: 'vtpass-or-vtu-api' };
  }

  if (kind === 'identity') {
    const url = (process.env.IDENTITY_API_URL || '').trim();
    const key = (process.env.IDENTITY_API_KEY || '').trim();
    const prefix = (process.env.IDENTITY_AUTH_PREFIX || 'Bearer').trim();

    if (!url || !key) {
      return {
        ok: true,
        provider: 'internal-lookup',
        data: {
          status: 'verified-preview',
          query: payload.query,
          id_type: payload.id_type,
          note: 'Configure IDENTITY_API_URL & IDENTITY_API_KEY for live Dojah/Prembly lookup',
        },
      };
    }

    const extraHeaders = {};
    if (process.env.IDENTITY_APP_ID) extraHeaders.AppId = process.env.IDENTITY_APP_ID.trim();

    const res = await fetchJsonWithRetry(url, {
      method: 'POST',
      headers: buildAuthHeaders(prefix, key, extraHeaders),
      body: JSON.stringify(payload),
    });
    return { ...res, provider: 'identity-api' };
  }

  return { ok: false, provider: 'none', error: 'Unsupported fulfillment kind' };
}

// Health check
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'FataPay',
    dbPath: DB_PATH,
    liveConfig: {
      vtu: Boolean(process.env.VTU_API_URL && process.env.VTU_API_KEY),
      identity: Boolean(process.env.IDENTITY_API_URL && process.env.IDENTITY_API_KEY),
      paystack: Boolean(PAYSTACK_SECRET_KEY),
    },
  });
});

// Auth routes
app.post('/api/auth/register', async (req, res) => {
  try {
    const fullName = String(req.body.full_name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const phone = String(req.body.phone || '').trim();
    const password = String(req.body.password || '');

    if (!fullName || !email || !phone || password.length < 6) {
      return res.status(400).json({ error: 'Name, email, phone, and 6+ char password are required' });
    }

    const existing = await getAsync('SELECT id FROM users WHERE email = ?', [email]);
    if (existing) return res.status(409).json({ error: 'Email already registered' });

    const passwordHash = bcrypt.hashSync(password, 10);
    const created = await runAsync(
      `INSERT INTO users (full_name, email, phone, password_hash, role, balance)
       VALUES (?, ?, ?, ?, 'user', 0)`,
      [fullName, email, phone, passwordHash]
    );

    const user = await getAsync(
      'SELECT id, full_name, email, phone, role, balance, created_at FROM users WHERE id = ?',
      [created.lastID]
    );
    return res.status(201).json({ token: signToken(user), user });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const userRow = await getAsync('SELECT * FROM users WHERE email = ?', [email]);
    if (!userRow || !bcrypt.compareSync(password, userRow.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const user = {
      id: userRow.id,
      full_name: userRow.full_name,
      email: userRow.email,
      phone: userRow.phone,
      role: userRow.role,
      balance: userRow.balance,
      created_at: userRow.created_at,
    };
    return res.json({ token: signToken(user), user });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get('/api/me', authRequired, async (req, res) => {
  const transactions = await allAsync(
    'SELECT * FROM transactions WHERE user_id = ? ORDER BY id DESC LIMIT 50',
    [req.user.id]
  );
  const queue = await allAsync(
    'SELECT * FROM agent_queue WHERE user_id = ? ORDER BY id DESC LIMIT 50',
    [req.user.id]
  );
  res.json({ user: req.user, transactions, queue });
});

// Paystack funding init + verify + webhook
app.post('/api/wallet/fund/init', authRequired, async (req, res) => {
  try {
    const amountNaira = Number(req.body.amount || 0);
    if (!Number.isFinite(amountNaira) || amountNaira < 100) {
      return res.status(400).json({ error: 'Minimum funding is ₦100' });
    }

    const reference = makeRef('FP_FUND');
    await runAsync(
      'INSERT INTO funding_refs (reference, user_id, amount, status) VALUES (?, ?, ?, ?)',
      [reference, req.user.id, Math.round(amountNaira), 'pending']
    );

    if (!PAYSTACK_SECRET_KEY) {
      return res.json({
        mode: 'manual-sandbox',
        reference,
        amount: Math.round(amountNaira),
        message: 'PAYSTACK_SECRET_KEY not set. Use /api/wallet/fund/verify in test mode or configure Paystack.',
      });
    }

    const initResp = await fetchJsonWithRetry('https://api.paystack.co/transaction/initialize', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        email: req.user.email,
        amount: Math.round(amountNaira) * 100,
        reference,
        callback_url: `${req.protocol}://${req.get('host')}/?ref=${reference}`,
      }),
    });

    if (!initResp.ok) {
      return res.status(502).json({ error: 'Paystack init failed', details: initResp.data });
    }

    return res.json({ reference, ...initResp.data.data });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.post('/api/wallet/fund/verify', authRequired, async (req, res) => {
  try {
    const reference = String(req.body.reference || '').trim();
    if (!reference) return res.status(400).json({ error: 'reference is required' });

    const funding = await getAsync(
      'SELECT * FROM funding_refs WHERE reference = ? AND user_id = ?',
      [reference, req.user.id]
    );
    if (!funding) return res.status(404).json({ error: 'Funding reference not found' });
    if (funding.status === 'credited') {
      const updatedUser = await getAsync('SELECT balance FROM users WHERE id = ?', [req.user.id]);
      return res.json({ ok: true, alreadyCredited: true, balance: updatedUser.balance });
    }

    let creditedAmount = funding.amount;

    if (PAYSTACK_SECRET_KEY) {
      const verifyResp = await fetchJsonWithRetry(
        `https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`,
        {
          headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}` },
        }
      );
      const tx = verifyResp?.data?.data;
      if (!verifyResp.ok || tx?.status !== 'success') {
        return res.status(400).json({ error: 'Paystack payment not successful' });
      }
      creditedAmount = Math.floor(Number(tx.amount || 0) / 100);
    }

    await runAsync('BEGIN IMMEDIATE');
    try {
      await runAsync('UPDATE funding_refs SET status = ? WHERE id = ?', ['credited', funding.id]);
      await runAsync('UPDATE users SET balance = balance + ? WHERE id = ?', [creditedAmount, req.user.id]);
      await runAsync(
        `INSERT INTO transactions (reference, user_id, category, service_code, target, amount, status, provider, meta_json)
         VALUES (?, ?, 'wallet_fund', 'PAYSTACK', ?, ?, 'success', 'paystack', ?)`,
        [reference, req.user.id, req.user.email, creditedAmount, JSON.stringify({ fundingId: funding.id })]
      );
      await runAsync('COMMIT');
    } catch (txErr) {
      await runAsync('ROLLBACK');
      throw txErr;
    }

    const updatedUser = await getAsync('SELECT balance FROM users WHERE id = ?', [req.user.id]);
    return res.json({ ok: true, creditedAmount, balance: updatedUser.balance });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.post('/api/webhooks/paystack', async (req, res) => {
  try {
    if (PAYSTACK_SECRET_KEY) {
      const signature = req.headers['x-paystack-signature'];
      const expected = crypto
        .createHmac('sha512', PAYSTACK_SECRET_KEY)
        .update(req.rawBody || Buffer.from(''))
        .digest('hex');
      if (!signature || signature !== expected) {
        return res.status(401).json({ error: 'Invalid webhook signature' });
      }
    }

    const event = req.body?.event;
    const data = req.body?.data;
    if (event === 'charge.success' && data?.reference) {
      const funding = await getAsync('SELECT * FROM funding_refs WHERE reference = ?', [data.reference]);
      if (funding && funding.status !== 'credited') {
        const amount = Math.floor(Number(data.amount || 0) / 100);
        await runAsync('BEGIN IMMEDIATE');
        try {
          await runAsync('UPDATE funding_refs SET status = ? WHERE id = ?', ['credited', funding.id]);
          await runAsync('UPDATE users SET balance = balance + ? WHERE id = ?', [amount, funding.user_id]);
          await runAsync(
            `INSERT OR IGNORE INTO transactions (reference, user_id, category, service_code, target, amount, status, provider, meta_json)
             VALUES (?, ?, 'wallet_fund', 'PAYSTACK_WEBHOOK', ?, ?, 'success', 'paystack', ?)`,
            [data.reference, funding.user_id, data.customer?.email || '', amount, JSON.stringify(data)]
          );
          await runAsync('COMMIT');
        } catch (err) {
          await runAsync('ROLLBACK');
          throw err;
        }
      }
    }

    return res.json({ received: true });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

// VTU / Data / Bills / Exam PIN purchase with debit + auto-refund
app.post('/api/services/vtu', authRequired, async (req, res) => {
  const category = String(req.body.category || 'airtime').trim();
  const serviceCode = String(req.body.service_code || 'MTN').trim();
  const target = String(req.body.target || '').trim();
  const amount = Math.round(Number(req.body.amount || 0));

  if (!target || !Number.isFinite(amount) || amount < 50) {
    return res.status(400).json({ error: 'Valid target and amount (>= ₦50) required' });
  }

  const ref = makeRef('FP_VTU');

  try {
    await runAsync('BEGIN IMMEDIATE');
    const debit = await runAsync(
      'UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?',
      [amount, req.user.id, amount]
    );
    if (debit.changes === 0) {
      await runAsync('ROLLBACK');
      return res.status(402).json({ error: 'Insufficient wallet balance' });
    }
    await runAsync(
      `INSERT INTO transactions (reference, user_id, category, service_code, target, amount, status, provider)
       VALUES (?, ?, ?, ?, ?, ?, 'processing', 'pending')`,
      [ref, req.user.id, category, serviceCode, target, amount]
    );
    await runAsync('COMMIT');
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }

  const apiResult = await fulfillWithExternalApi('vtu', {
    request_id: ref,
    category,
    serviceID: serviceCode,
    billersCode: target,
    amount,
  });

  if (!apiResult.ok) {
    await runAsync('BEGIN IMMEDIATE');
    try {
      await runAsync('UPDATE users SET balance = balance + ? WHERE id = ?', [amount, req.user.id]);
      await runAsync(
        `UPDATE transactions SET status = 'refunded', provider = ?, meta_json = ? WHERE reference = ?`,
        [apiResult.provider, JSON.stringify({ error: apiResult.error, details: apiResult.data }), ref]
      );
      await runAsync('COMMIT');
    } catch {
      await runAsync('ROLLBACK');
    }
    return res.status(502).json({
      error: 'Provider failed; wallet auto-refunded',
      reference: ref,
      details: apiResult.error,
    });
  }

  await runAsync(
    `UPDATE transactions SET status = 'success', provider = ?, meta_json = ? WHERE reference = ?`,
    [apiResult.provider, JSON.stringify(apiResult.data), ref]
  );

  const updatedUser = await getAsync('SELECT balance FROM users WHERE id = ?', [req.user.id]);
  return res.json({
    ok: true,
    reference: ref,
    provider: apiResult.provider,
    balance: updatedUser.balance,
    data: apiResult.data,
  });
});

// Identity lookup (NIN / BVN / Phone / Account) with debit + auto-refund
app.post('/api/services/identity/lookup', authRequired, async (req, res) => {
  const idType = String(req.body.id_type || 'NIN').trim().toUpperCase();
  const query = String(req.body.query || '').trim();
  const fee = Math.max(100, Math.round(Number(req.body.fee || 250)));

  if (!query) return res.status(400).json({ error: 'Lookup query is required' });
  const ref = makeRef('FP_ID');

  try {
    await runAsync('BEGIN IMMEDIATE');
    const debit = await runAsync(
      'UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?',
      [fee, req.user.id, fee]
    );
    if (debit.changes === 0) {
      await runAsync('ROLLBACK');
      return res.status(402).json({ error: 'Insufficient wallet balance' });
    }
    await runAsync(
      `INSERT INTO transactions (reference, user_id, category, service_code, target, amount, status, provider)
       VALUES (?, ?, 'identity_lookup', ?, ?, ?, 'processing', 'pending')`,
      [ref, req.user.id, idType, query, fee]
    );
    await runAsync('COMMIT');
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }

  const lookup = await fulfillWithExternalApi('identity', { id_type: idType, query, reference: ref });
  if (!lookup.ok) {
    await runAsync('BEGIN IMMEDIATE');
    try {
      await runAsync('UPDATE users SET balance = balance + ? WHERE id = ?', [fee, req.user.id]);
      await runAsync(
        `UPDATE transactions SET status = 'refunded', provider = ?, meta_json = ? WHERE reference = ?`,
        [lookup.provider, JSON.stringify({ error: lookup.error }), ref]
      );
      await runAsync('COMMIT');
    } catch {
      await runAsync('ROLLBACK');
    }
    return res.status(502).json({ error: 'Identity lookup failed; auto-refunded', reference: ref });
  }

  await runAsync(
    `UPDATE transactions SET status = 'success', provider = ?, meta_json = ? WHERE reference = ?`,
    [lookup.provider, JSON.stringify(lookup.data), ref]
  );

  const updatedUser = await getAsync('SELECT balance FROM users WHERE id = ?', [req.user.id]);
  return res.json({
    ok: true,
    reference: ref,
    provider: lookup.provider,
    balance: updatedUser.balance,
    result: lookup.data,
  });
});

// NIN / BVN Enrollment & Biometrics Agent Queue
app.post('/api/services/enrollment/queue', authRequired, async (req, res) => {
  const requestType = String(req.body.request_type || 'enrollment').trim();
  const idType = String(req.body.id_type || 'NIN').trim().toUpperCase();
  const applicantName = String(req.body.applicant_name || '').trim();
  const phone = String(req.body.phone || '').trim();
  const notes = String(req.body.notes || '').trim();
  const fee = Math.max(500, Math.round(Number(req.body.fee || 2500)));

  if (!applicantName || !phone) {
    return res.status(400).json({ error: 'Applicant name and phone are required' });
  }

  const ref = makeRef('FP_Q');

  try {
    await runAsync('BEGIN IMMEDIATE');
    const debit = await runAsync(
      'UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?',
      [fee, req.user.id, fee]
    );
    if (debit.changes === 0) {
      await runAsync('ROLLBACK');
      return res.status(402).json({ error: 'Insufficient wallet balance' });
    }
    await runAsync(
      `INSERT INTO agent_queue (reference, user_id, request_type, id_type, applicant_name, phone, notes, fee, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued')`,
      [ref, req.user.id, requestType, idType, applicantName, phone, notes, fee]
    );
    await runAsync(
      `INSERT INTO transactions (reference, user_id, category, service_code, target, amount, status, provider)
       VALUES (?, ?, 'agent_queue', ?, ?, ?, 'queued', 'agent-desk')`,
      [ref, req.user.id, requestType.toUpperCase(), `${idType}:${phone}`, fee]
    );
    await runAsync('COMMIT');
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }

  const updatedUser = await getAsync('SELECT balance FROM users WHERE id = ?', [req.user.id]);
  return res.status(201).json({ ok: true, reference: ref, balance: updatedUser.balance });
});

// Admin routes
app.get('/api/admin/overview', authRequired, adminRequired, async (_req, res) => {
  const users = await allAsync(
    'SELECT id, full_name, email, phone, role, balance, created_at FROM users ORDER BY id DESC LIMIT 100'
  );
  const transactions = await allAsync('SELECT * FROM transactions ORDER BY id DESC LIMIT 100');
  const queue = await allAsync('SELECT * FROM agent_queue ORDER BY id DESC LIMIT 100');
  res.json({ users, transactions, queue });
});

app.patch('/api/admin/queue/:id', authRequired, adminRequired, async (req, res) => {
  const id = Number(req.params.id);
  const status = String(req.body.status || 'processing').trim();
  const agentNote = String(req.body.agent_note || '').trim();
  await runAsync(
    `UPDATE agent_queue SET status = ?, agent_note = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
    [status, agentNote, id]
  );
  res.json({ ok: true });
});

app.post('/api/admin/wallet/credit', authRequired, adminRequired, async (req, res) => {
  const userId = Number(req.body.user_id);
  const amount = Math.round(Number(req.body.amount || 0));
  if (!userId || !amount) return res.status(400).json({ error: 'user_id and amount required' });

  await runAsync('UPDATE users SET balance = balance + ? WHERE id = ?', [amount, userId]);
  const ref = makeRef('FP_ADJ');
  await runAsync(
    `INSERT INTO transactions (reference, user_id, category, service_code, target, amount, status, provider)
     VALUES (?, ?, 'admin_credit', 'ADJUST', ?, ?, 'success', 'admin')`,
    [ref, userId, `USER_${userId}`, amount]
  );
  res.json({ ok: true, reference: ref });
});

// SPA fallback
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`FataPay server running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize FataPay:', err);
    process.exit(1);
  });
