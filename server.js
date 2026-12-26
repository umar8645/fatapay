require('dotenv').config();
const path = require('path');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const axios = require('axios');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 5000;

// PostgreSQL Pool
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});

// Auto-initialize tables on startup when DATABASE_URL is configured
async function initDatabase() {
  if (!process.env.DATABASE_URL) {
    console.warn('DATABASE_URL not set yet; skipping DB init');
    return;
  }
  await pool.query(`
    CREATE EXTENSION IF NOT EXISTS "pgcrypto";

    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      full_name VARCHAR(120) NOT NULL,
      email VARCHAR(180) UNIQUE NOT NULL,
      phone VARCHAR(20) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      pin_hash TEXT NOT NULL,
      role VARCHAR(20) DEFAULT 'user',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS wallets (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      balance NUMERIC(14, 2) NOT NULL DEFAULT 0.00 CHECK (balance >= 0),
      currency VARCHAR(5) NOT NULL DEFAULT 'NGN',
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS transactions (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      reference VARCHAR(80) UNIQUE NOT NULL,
      idempotency_key VARCHAR(100) UNIQUE,
      type VARCHAR(20) NOT NULL,
      category VARCHAR(40) NOT NULL,
      amount NUMERIC(14, 2) NOT NULL CHECK (amount > 0),
      fee NUMERIC(14, 2) NOT NULL DEFAULT 0.00,
      status VARCHAR(20) NOT NULL DEFAULT 'pending',
      description TEXT,
      recipient VARCHAR(120),
      provider_ref VARCHAR(120),
      metadata JSONB DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS invoices (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      invoice_number VARCHAR(60) UNIQUE NOT NULL,
      customer_name VARCHAR(120) NOT NULL,
      customer_phone VARCHAR(30),
      items JSONB NOT NULL,
      total_amount NUMERIC(14, 2) NOT NULL,
      status VARCHAR(20) DEFAULT 'unpaid',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_transactions_user_created ON transactions(user_id, created_at DESC);
  `);
  console.log('Database tables ready');
}

// Security & CORS
app.use(
  helmet({
    contentSecurityPolicy: false,
  })
);
app.use(
  cors({
    origin: process.env.FRONTEND_URL ? process.env.FRONTEND_URL.split(',').map((s) => s.trim()) : '*',
    credentials: true,
  })
);

// Rate limiting
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 150,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use('/api/', apiLimiter);

// Capture raw body for Paystack webhook signature verification
app.use(
  express.json({
    verify: (req, res, buf) => {
      if (req.originalUrl === '/api/webhooks/paystack') {
        req.rawBody = buf.toString('utf8');
      }
    },
  })
);

// Serve frontend directly on root URL
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Helper: Generate reference
const makeRef = (prefix = 'FTP') =>
  `${prefix}-${Date.now()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

// Helper: Auth Middleware
function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Authentication required' });

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET || 'dev-secret-change-me');
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// Health check
app.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', service: 'FataPay API', timestamp: new Date().toISOString() });
  } catch (err) {
    res.status(500).json({ status: 'error', message: 'Database connection failed' });
  }
});

// 1. AUTHENTICATION
app.post('/api/auth/register', async (req, res) => {
  const { fullName, email, phone, password, pin } = req.body;

  if (!fullName || !email || !phone || !password || !pin) {
    return res.status(400).json({ error: 'All fields (fullName, email, phone, password, pin) are required' });
  }
  if (!/^\d{4}$/.test(String(pin))) {
    return res.status(400).json({ error: 'Transaction PIN must be exactly 4 digits' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const passwordHash = await bcrypt.hash(password, 10);
    const pinHash = await bcrypt.hash(String(pin), 10);

    const userRes = await client.query(
      `INSERT INTO users (full_name, email, phone, password_hash, pin_hash)
       VALUES ($1, LOWER($2), $3, $4, $5)
       RETURNING id, full_name, email, phone, role, created_at`,
      [fullName.trim(), email.trim(), phone.trim(), passwordHash, pinHash]
    );
    const user = userRes.rows[0];

    await client.query(
      `INSERT INTO wallets (user_id, balance, currency) VALUES ($1, 0.00, 'NGN')`,
      [user.id]
    );

    await client.query('COMMIT');

    const token = jwt.sign(
      { id: user.id, email: user.email, role: user.role },
      process.env.JWT_SECRET || 'dev-secret-change-me',
      { expiresIn: '7d' }
    );

    res.status(201).json({ user, token });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505') {
      return res.status(409).json({ error: 'Email or phone number already registered' });
    }
    console.error('Register error:', err);
    res.status(500).json({ error: 'Registration failed' });
  } finally {
    client.release();
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }

  try {
    const result = await pool.query(
      `SELECT u.id, u.full_name, u.email, u.phone, u.role, u.password_hash, w.balance
       FROM users u
       JOIN wallets w ON w.user_id = u.id
       WHERE u.email = LOWER($1)`,
      [email.trim()]
    );
    const user = result.rows[0];
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign(
      { id: user.id, email: user.email, role: user.role },
      process.env.JWT_SECRET || 'dev-secret-change-me',
      { expiresIn: '7d' }
    );

    delete user.password_hash;
    res.json({ user, token });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Login failed' });
  }
});

// 2. WALLET & TRANSACTIONS
app.get('/api/wallet', authenticate, async (req, res) => {
  try {
    const walletRes = await pool.query(
      `SELECT balance, currency, updated_at FROM wallets WHERE user_id = $1`,
      [req.user.id]
    );
    const txRes = await pool.query(
      `SELECT id, reference, type, category, amount, fee, status, description, recipient, created_at
       FROM transactions
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT 30`,
      [req.user.id]
    );

    res.json({
      wallet: walletRes.rows[0],
      transactions: txRes.rows,
    });
  } catch (err) {
    console.error('Wallet fetch error:', err);
    res.status(500).json({ error: 'Failed to load wallet' });
  }
});

app.post('/api/wallet/fund/init', authenticate, async (req, res) => {
  const amount = Number(req.body.amount);
  if (!amount || amount < 100) {
    return res.status(400).json({ error: 'Minimum funding amount is NGN 100' });
  }

  const reference = makeRef('FTP-FUND');
  try {
    const psRes = await axios.post(
      'https://api.paystack.co/transaction/initialize',
      {
        email: req.user.email,
        amount: Math.round(amount * 100),
        reference,
        metadata: { userId: req.user.id },
      },
      {
        headers: {
          Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
          'Content-Type': 'application/json',
        },
      }
    );

    await pool.query(
      `INSERT INTO transactions (user_id, reference, type, category, amount, status, description)
       VALUES ($1, $2, 'credit', 'funding', $3, 'pending', 'Wallet funding via Paystack')`,
      [req.user.id, reference, amount]
    );

    res.json({
      reference,
      authorization_url: psRes.data.data.authorization_url,
      access_code: psRes.data.data.access_code,
    });
  } catch (err) {
    console.error('Paystack init error:', err.response?.data || err.message);
    res.status(500).json({ error: 'Could not initialize payment' });
  }
});

app.post('/api/webhooks/paystack', async (req, res) => {
  const signature = req.headers['x-paystack-signature'];
  const hash = crypto
    .createHmac('sha512', process.env.PAYSTACK_SECRET_KEY || '')
    .update(req.rawBody || '')
    .digest('hex');

  if (hash !== signature) {
    return res.status(401).send('Invalid signature');
  }

  const event = req.body;
  if (event.event !== 'charge.success') {
    return res.sendStatus(200);
  }

  const { reference, amount, id: providerRef } = event.data;
  const amountNaira = Number(amount) / 100;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const txRes = await client.query(
      `SELECT id, user_id, status FROM transactions WHERE reference = $1 FOR UPDATE`,
      [reference]
    );
    const tx = txRes.rows[0];
    if (!tx || tx.status === 'success') {
      await client.query('COMMIT');
      return res.sendStatus(200);
    }

    await client.query(
      `UPDATE transactions SET status = 'success', provider_ref = $1 WHERE id = $2`,
      [String(providerRef), tx.id]
    );
    await client.query(
      `UPDATE wallets SET balance = balance + $1, updated_at = NOW() WHERE user_id = $2`,
      [amountNaira, tx.user_id]
    );

    await client.query('COMMIT');
    res.sendStatus(200);
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('Webhook processing error:', err);
    res.sendStatus(500);
  } finally {
    client.release();
  }
});

// 3. VTPASS PURCHASE
app.post('/api/services/purchase', authenticate, async (req, res) => {
  const { category, serviceID, billersCode, variation_code, phone, amount, pin, idempotencyKey } = req.body;
  const numericAmount = Number(amount);

  if (!category || !serviceID || !phone || !numericAmount || numericAmount <= 0 || !pin) {
    return res.status(400).json({ error: 'Missing required purchase fields' });
  }

  const client = await pool.connect();
  const reference = makeRef('FTP-PAY');
  let txId;

  try {
    if (idempotencyKey) {
      const existing = await client.query(
        `SELECT * FROM transactions WHERE idempotency_key = $1 AND user_id = $2`,
        [idempotencyKey, req.user.id]
      );
      if (existing.rows[0]) {
        return res.json({ message: 'Duplicate request ignored', transaction: existing.rows[0] });
      }
    }

    const userRes = await client.query(`SELECT pin_hash FROM users WHERE id = $1`, [req.user.id]);
    const pinValid = await bcrypt.compare(String(pin), userRes.rows[0].pin_hash);
    if (!pinValid) {
      return res.status(403).json({ error: 'Incorrect transaction PIN' });
    }

    await client.query('BEGIN');

    const walletRes = await client.query(
      `UPDATE wallets
       SET balance = balance - $1, updated_at = NOW()
       WHERE user_id = $2 AND balance >= $1
       RETURNING balance`,
      [numericAmount, req.user.id]
    );
    if (walletRes.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Insufficient wallet balance' });
    }

    const txInsert = await client.query(
      `INSERT INTO transactions
       (user_id, reference, idempotency_key, type, category, amount, status, description, recipient)
       VALUES ($1, $2, $3, 'debit', $4, $5, 'pending', $6, $7)
       RETURNING id`,
      [
        req.user.id,
        reference,
        idempotencyKey || null,
        category,
        numericAmount,
        `${serviceID.toUpperCase()} purchase`,
        billersCode || phone,
      ]
    );
    txId = txInsert.rows[0].id;

    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('Pre-purchase DB error:', err);
    return res.status(500).json({ error: 'Transaction could not be started' });
  } finally {
    client.release();
  }

  try {
    const vtRes = await axios.post(
      `${process.env.VTPASS_BASE_URL}/pay`,
      {
        request_id: reference,
        serviceID,
        billersCode: billersCode || undefined,
        variation_code: variation_code || undefined,
        amount: numericAmount,
        phone,
      },
      {
        headers: {
          'api-key': process.env.VTPASS_API_KEY,
          'secret-key': process.env.VTPASS_SECRET_KEY,
          'Content-Type': 'application/json',
        },
        timeout: 30000,
      }
    );

    const isSuccess = vtRes.data?.code === '000';
    if (isSuccess) {
      await pool.query(
        `UPDATE transactions SET status = 'success', provider_ref = $1, metadata = $2 WHERE id = $3`,
        [vtRes.data?.requestId || reference, JSON.stringify(vtRes.data), txId]
      );
      return res.json({ status: 'success', reference, data: vtRes.data });
    }

    throw new Error(vtRes.data?.response_description || 'Provider declined transaction');
  } catch (err) {
    console.error('VTpass error, refunding user:', err.response?.data || err.message);

    const refundClient = await pool.connect();
    try {
      await refundClient.query('BEGIN');
      await refundClient.query(`UPDATE transactions SET status = 'failed' WHERE id = $1`, [txId]);
      await refundClient.query(
        `UPDATE wallets SET balance = balance + $1, updated_at = NOW() WHERE user_id = $2`,
        [numericAmount, req.user.id]
      );
      await refundClient.query(
        `INSERT INTO transactions (user_id, reference, type, category, amount, status, description)
         VALUES ($1, $2, 'credit', 'refund', $3, 'success', $4)`,
        [req.user.id, makeRef('FTP-REF'), numericAmount, `Auto-refund for failed ${reference}`]
      );
      await refundClient.query('COMMIT');
    } catch (refundErr) {
      await refundClient.query('ROLLBACK');
      console.error('CRITICAL REFUND ERROR:', refundErr);
    } finally {
      refundClient.release();
    }

    return res.status(502).json({
      status: 'failed',
      error: 'Service provider failed. Your wallet has been automatically refunded.',
      reference,
    });
  }
});

// 4. SHOPKEEPER INVOICES
app.post('/api/invoices', authenticate, async (req, res) => {
  const { customerName, customerPhone, items, totalAmount } = req.body;
  if (!customerName || !Array.isArray(items) || !totalAmount) {
    return res.status(400).json({ error: 'customerName, items array, and totalAmount are required' });
  }

  try {
    const invoiceNumber = makeRef('INV');
    const result = await pool.query(
      `INSERT INTO invoices (user_id, invoice_number, customer_name, customer_phone, items, total_amount)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING *`,
      [req.user.id, invoiceNumber, customerName, customerPhone || null, JSON.stringify(items), totalAmount]
    );
    res.status(201).json({ invoice: result.rows[0] });
  } catch (err) {
    console.error('Invoice error:', err);
    res.status(500).json({ error: 'Failed to save invoice' });
  }
});

app.get('/api/invoices', authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM invoices WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50`,
      [req.user.id]
    );
    res.json({ invoices: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load invoices' });
  }
});

initDatabase()
  .catch((err) => console.error('DB init warning:', err.message))
  .finally(() => {
    app.listen(PORT, () => {
      console.log(`FataPay backend running on port ${PORT}`);
    });
  });
