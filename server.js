require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3').verbose();
const axios = require('axios');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'fatapay_production_secret_2026';

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 40,
  message: { success: false, message: 'Too many authentication attempts. Please try again later.' }
});

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 250,
  message: { success: false, message: 'Rate limit exceeded. Please slow down.' }
});

app.use('/api/auth/', authLimiter);
app.use('/api/', apiLimiter);

const db = new sqlite3.Database('./fatapay.sqlite', (err) => {
  if (err) {
    console.error('Database connection failed:', err.message);
  } else {
    console.log('Connected to FataPay database.');
  }
});

db.serialize(() => {
  db.run('PRAGMA foreign_keys = ON');

  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    phone TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    wallet_balance REAL DEFAULT 0.0,
    referral_code TEXT UNIQUE NOT NULL,
    referred_by TEXT,
    role TEXT DEFAULT 'user',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    reference TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    service_name TEXT NOT NULL,
    recipient TEXT NOT NULL,
    cost_price REAL NOT NULL,
    selling_price REAL NOT NULL,
    profit REAL NOT NULL,
    status TEXT DEFAULT 'completed',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    name TEXT NOT NULL,
    cost_price REAL NOT NULL,
    selling_price REAL NOT NULL,
    active INTEGER DEFAULT 1
  )`);

  const defaultServices = [
    ['MTN_1GB_SME', 'data', 'MTN 1GB SME Data (30 Days)', 255, 270],
    ['MTN_2GB_SME', 'data', 'MTN 2GB SME Data (30 Days)', 510, 535],
    ['AIRTEL_1GB', 'data', 'Airtel 1GB Corporate Data', 260, 280],
    ['GLO_1GB', 'data', 'Glo 1GB Corporate Data', 245, 265],
    ['9MOBILE_1GB', 'data', '9mobile 1GB Data', 180, 200],
    ['WAEC_PIN', 'education', 'WAEC Result Checker PIN', 3350, 3500],
    ['NECO_TOKEN', 'education', 'NECO Result Checker Token', 1150, 1250],
    ['JAMB_PIN', 'education', 'JAMB e-PIN Vending', 6200, 6400],
    ['NIN_PREMIUM', 'identity', 'NIN Verification (Premium Slip)', 140, 200],
    ['NIN_STANDARD', 'identity', 'NIN Verification (Standard Slip)', 130, 180],
    ['BVN_VERIFY', 'identity', 'BVN Verification & Retrieval', 150, 220],
    ['CAC_BN', 'identity', 'CAC Business Name Registration', 18000, 22000]
  ];

  const stmt = db.prepare(
    `INSERT OR IGNORE INTO services (code, category, name, cost_price, selling_price) VALUES (?, ?, ?, ?, ?)`
  );
  defaultServices.forEach((srv) => stmt.run(srv));
  stmt.finalize();
});

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) {
    return res.status(401).json({ success: false, message: 'Authentication required.' });
  }

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(403).json({ success: false, message: 'Invalid or expired session token.' });
    }
    req.user = decoded;
    next();
  });
}

function generateReferralCode(name) {
  const clean = name.replace(/[^a-zA-Z]/g, '').substring(0, 4).toUpperCase() || 'FATA';
  const digits = Math.floor(1000 + Math.random() * 9000);
  return `${clean}${digits}`;
}

app.get('/health', (req, res) => {
  res.status(200).json({ status: 'ok', service: 'FataPay' });
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const { full_name, email, phone, password, referred_by } = req.body;
    if (!full_name || !email || !phone || !password) {
      return res.status(400).json({ success: false, message: 'Please fill in all required fields.' });
    }
    if (String(password).length < 6) {
      return res.status(400).json({ success: false, message: 'Password must be at least 6 characters.' });
    }

    const normalizedEmail = String(email).toLowerCase().trim();
    const cleanPhone = String(phone).trim();
    const cleanName = String(full_name).trim();
    const cleanRefBy = referred_by ? String(referred_by).trim().toUpperCase() : null;

    const password_hash = await bcrypt.hash(String(password), 12);
    const referral_code = generateReferralCode(cleanName);
    const role =
      process.env.ADMIN_EMAIL && normalizedEmail === process.env.ADMIN_EMAIL.toLowerCase().trim()
        ? 'admin'
        : 'user';

    db.run(
      `INSERT INTO users (full_name, email, phone, password_hash, referral_code, referred_by, role)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [cleanName, normalizedEmail, cleanPhone, password_hash, referral_code, cleanRefBy, role],
      function (err) {
        if (err) {
          return res.status(400).json({
            success: false,
            message: 'An account with this email or phone number already exists.'
          });
        }
        const token = jwt.sign(
          { id: this.lastID, email: normalizedEmail, role },
          JWT_SECRET,
          { expiresIn: '7d' }
        );
        return res.status(201).json({
          success: true,
          message: 'FataPay account created successfully.',
          token
        });
      }
    );
  } catch (error) {
    return res.status(500).json({ success: false, message: 'Server error during registration.' });
  }
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ success: false, message: 'Email and password are required.' });
  }

  const normalizedEmail = String(email).toLowerCase().trim();
  db.get(`SELECT * FROM users WHERE email = ?`, [normalizedEmail], async (err, user) => {
    if (err || !user) {
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    const isMatch = await bcrypt.compare(String(password), user.password_hash);
    if (!isMatch) {
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email, role: user.role },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    return res.json({ success: true, message: 'Welcome back to FataPay.', token });
  });
});

app.get('/api/dashboard', authenticateToken, (req, res) => {
  db.get(
    `SELECT id, full_name, email, phone, wallet_balance, referral_code, referred_by, role, created_at
     FROM users WHERE id = ?`,
    [req.user.id],
    (err, user) => {
      if (err || !user) {
        return res.status(404).json({ success: false, message: 'User account not found.' });
      }

      db.all(`SELECT * FROM services WHERE active = 1 ORDER BY id ASC`, [], (srvErr, services) => {
        db.all(
          `SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT 25`,
          [req.user.id],
          (txErr, transactions) => {
            if (user.role === 'admin') {
              db.get(
                `SELECT COALESCE(SUM(profit), 0) AS total_profit, COUNT(*) AS total_tx
                 FROM transactions WHERE status = 'completed'`,
                [],
                (statErr, stats) => {
                  return res.json({
                    success: true,
                    user,
                    services: services || [],
                    transactions: transactions || [],
                    adminStats: stats || { total_profit: 0, total_tx: 0 }
                  });
                }
              );
            } else {
              return res.json({
                success: true,
                user,
                services: services || [],
                transactions: transactions || []
              });
            }
          }
        );
      });
    }
  );
});

app.post('/api/wallet/fund', authenticateToken, async (req, res) => {
  const numAmount = Number(req.body.amount);
  const paymentRef = req.body.payment_reference ? String(req.body.payment_reference).trim() : null;

  if (!Number.isFinite(numAmount) || numAmount < 100) {
    return res.status(400).json({ success: false, message: 'Minimum wallet top-up is ₦100.' });
  }

  const ref = paymentRef || `FP-FUND-${Date.now()}-${Math.floor(1000 + Math.random() * 9000)}`;

  if (process.env.PAYSTACK_SECRET_KEY && !process.env.PAYSTACK_SECRET_KEY.includes('your_paystack')) {
    if (!paymentRef) {
      return res.status(400).json({ success: false, message: 'Payment reference is required for verification.' });
    }
    try {
      const verifyRes = await axios.get(
        `https://api.paystack.co/transaction/verify/${encodeURIComponent(paymentRef)}`,
        {
          headers: { Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}` }
        }
      );
      const txData = verifyRes.data && verifyRes.data.data;
      if (!txData || txData.status !== 'success') {
        return res.status(400).json({ success: false, message: 'Payment verification failed.' });
      }
    } catch (e) {
      return res.status(400).json({ success: false, message: 'Unable to verify payment with provider.' });
    }
  }

  db.serialize(() => {
    db.run('BEGIN IMMEDIATE TRANSACTION');
    db.run(
      `UPDATE users SET wallet_balance = ROUND(wallet_balance + ?, 2) WHERE id = ?`,
      [numAmount, req.user.id],
      function (updErr) {
        if (updErr) {
          db.run('ROLLBACK');
          return res.status(500).json({ success: false, message: 'Failed to credit wallet.' });
        }

        db.run(
          `INSERT INTO transactions (user_id, reference, category, service_name, recipient, cost_price, selling_price, profit, status)
           VALUES (?, ?, 'wallet', 'Wallet Funding', 'FataPay Wallet', ?, ?, 0, 'completed')`,
          [req.user.id, ref, numAmount, numAmount],
          function (insErr) {
            if (insErr) {
              db.run('ROLLBACK');
              return res.status(400).json({ success: false, message: 'Duplicate payment reference.' });
            }
            db.run('COMMIT');
            return res.json({
              success: true,
              message: `₦${numAmount.toLocaleString('en-NG', { minimumFractionDigits: 2 })} added to your wallet.`,
              reference: ref
            });
          }
        );
      }
    );
  });
});

app.post('/api/services/purchase', authenticateToken, async (req, res) => {
  const { service_code, recipient, custom_amount } = req.body;
  if (!service_code || !recipient || !String(recipient).trim()) {
    return res.status(400).json({ success: false, message: 'Service and recipient details are required.' });
  }

  const cleanRecipient = String(recipient).trim();
  const code = String(service_code).trim();

  db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], async (err, user) => {
    if (err || !user) {
      return res.status(404).json({ success: false, message: 'User account not found.' });
    }

    let serviceName = '';
    let category = '';
    let costPrice = 0;
    let sellingPrice = 0;

    if (code === 'AIRTIME_ANY' || code === 'ELECTRICITY_BILL') {
      const amt = Number(custom_amount);
      if (!Number.isFinite(amt) || amt < 50) {
        return res.status(400).json({ success: false, message: 'Amount must be at least ₦50.' });
      }
      category = 'bills';
      if (code === 'AIRTIME_ANY') {
        serviceName = `Airtime Top-up (₦${amt.toLocaleString()})`;
        sellingPrice = Number((amt * 0.98).toFixed(2));
        costPrice = Number((amt * 0.965).toFixed(2));
      } else {
        serviceName = `Electricity Bill (₦${amt.toLocaleString()})`;
        sellingPrice = Number((amt + 20).toFixed(2));
        costPrice = Number(amt.toFixed(2));
      }
    } else {
      const srv = await new Promise((resolve) => {
        db.get(`SELECT * FROM services WHERE code = ? AND active = 1`, [code], (sErr, row) => resolve(row || null));
      });
      if (!srv) {
        return res.status(404).json({ success: false, message: 'Selected service is unavailable.' });
      }
      serviceName = srv.name;
      category = srv.category;
      costPrice = Number(srv.cost_price);
      sellingPrice = Number(srv.selling_price);
    }

    const profit = Number((sellingPrice - costPrice).toFixed(2));
    const ref = `FP-${Date.now()}-${Math.floor(1000 + Math.random() * 9000)}`;

    if (process.env.VTU_API_KEY && !process.env.VTU_API_KEY.includes('your_vtu')) {
      try {
        await axios.post(
          `${process.env.VTU_API_BASE_URL}/vend`,
          { service_code: code, recipient: cleanRecipient, reference: ref, amount: sellingPrice },
          { headers: { Authorization: `Bearer ${process.env.VTU_API_KEY}` } }
        );
      } catch (apiErr) {
        return res.status(502).json({
          success: false,
          message: 'Upstream provider failed to process order. No funds were deducted.'
        });
      }
    }

    db.serialize(() => {
      db.run('BEGIN IMMEDIATE TRANSACTION');
      db.run(
        `UPDATE users SET wallet_balance = ROUND(wallet_balance - ?, 2)
         WHERE id = ? AND wallet_balance >= ?`,
        [sellingPrice, user.id, sellingPrice],
        function (updErr) {
          if (updErr || this.changes === 0) {
            db.run('ROLLBACK');
            return res.status(400).json({
              success: false,
              message: `Insufficient wallet balance. Required: ₦${sellingPrice.toLocaleString('en-NG', { minimumFractionDigits: 2 })}.`
            });
          }

          db.run(
            `INSERT INTO transactions (user_id, reference, category, service_name, recipient, cost_price, selling_price, profit, status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'completed')`,
            [user.id, ref, category, serviceName, cleanRecipient, costPrice, sellingPrice, profit],
            function (insErr) {
              if (insErr) {
                db.run('ROLLBACK');
                return res.status(500).json({ success: false, message: 'Failed to record transaction.' });
              }
              db.run('COMMIT');
              return res.json({
                success: true,
                message: `${serviceName} completed for ${cleanRecipient}.`,
                reference: ref
              });
            }
          );
        }
      );
    });
  });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`FataPay server running on port ${PORT}`);
});
