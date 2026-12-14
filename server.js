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
const JWT_SECRET = process.env.JWT_SECRET || 'fatapay_default_secret_2026';

// Security & Middleware
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  message: { success: false, message: 'Yawan bukatu ya yi yawa, dan jira kadan.' }
});
app.use('/api/', apiLimiter);

// Initialize SQLite Database (Can be swapped to PostgreSQL via DATABASE_URL on Render)
const db = new sqlite3.Database('./fatapay.sqlite', (err) => {
  if (err) console.error('Database connection error:', err.message);
  else console.log('Connected to Fatapay SQLite database.');
});

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    phone TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    pin_hash TEXT,
    wallet_balance REAL DEFAULT 0.0,
    referral_code TEXT UNIQUE,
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
    meta_data TEXT,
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

  // Seed default affordable pricing (Cost vs Selling price = Your Profit)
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

  const stmt = db.prepare(`INSERT OR IGNORE INTO services (code, category, name, cost_price, selling_price) VALUES (?, ?, ?, ?, ?)`);
  defaultServices.forEach((srv) => stmt.run(srv));
  stmt.finalize();
});

// Authentication Middleware
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ success: false, message: 'Da fatan za a shiga asusu (Login).' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ success: false, message: 'Token ya kare ko ba daidai ba ne.' });
    req.user = user;
    next();
  });
}

// Helper: Generate Referral Code
function generateRefCode(name) {
  const prefix = name.replace(/[^a-zA-Z]/g, '').substring(0, 4).toUpperCase() || 'FATA';
  const rand = Math.floor(1000 + Math.random() * 9000);
  return `${prefix}${rand}`;
}

// 1. Register Endpoint
app.post('/api/auth/register', async (req, res) => {
  try {
    const { full_name, email, phone, password, referred_by } = req.body;
    if (!full_name || !email || !phone || !password) {
      return res.status(400).json({ success: false, message: 'Cike dukkan guraben da ake bukata.' });
    }

    const password_hash = await bcrypt.hash(password, 10);
    const referral_code = generateRefCode(full_name);
    const role = (process.env.ADMIN_EMAIL && email.toLowerCase() === process.env.ADMIN_EMAIL.toLowerCase()) ? 'admin' : 'user';

    db.run(
      `INSERT INTO users (full_name, email, phone, password_hash, referral_code, referred_by, role) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [full_name.trim(), email.toLowerCase().trim(), phone.trim(), password_hash, referral_code, referred_by || null, role],
      function (err) {
        if (err) {
          return res.status(400).json({ success: false, message: 'Imel ko lambar waya ta riga ta yi rajista.' });
        }
        const token = jwt.sign({ id: this.lastID, email: email.toLowerCase(), role }, JWT_SECRET, { expiresIn: '7d' });
        res.json({ success: true, message: 'An bude asusun Fatapay cikin nasara!', token });
      }
    );
  } catch (error) {
    res.status(500).json({ success: false, message: 'Kuskuren uwar garke.' });
  }
});

// 2. Login Endpoint
app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ success: false, message: 'Shigar da imel da kalmar sirri.' });
  }

  db.get(`SELECT * FROM users WHERE email = ?`, [email.toLowerCase().trim()], async (err, user) => {
    if (err || !user) {
      return res.status(401).json({ success: false, message: 'Imel ko kalmar sirri ba daidai ba ne.' });
    }

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      return res.status(401).json({ success: false, message: 'Imel ko kalmar sirri ba daidai ba ne.' });
    }

    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ success: true, message: 'Barka da dawowa Fatapay!', token });
  });
});

// 3. Get Dashboard Data (User, Wallet, Services, Transactions, Admin Profit)
app.get('/api/dashboard', authenticateToken, (req, res) => {
  db.get(
    `SELECT id, full_name, email, phone, wallet_balance, referral_code, role, created_at FROM users WHERE id = ?`,
    [req.user.id],
    (err, user) => {
      if (err || !user) return res.status(404).json({ success: false, message: 'Ba a sami mai amfani ba.' });

      db.all(`SELECT * FROM services WHERE active = 1`, [], (err, services) => {
        db.all(
          `SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT 20`,
          [req.user.id],
          (err, transactions) => {
            if (user.role === 'admin') {
              db.get(`SELECT SUM(profit) as total_profit, COUNT(*) as total_tx FROM transactions WHERE status = 'completed'`, [], (err, stats) => {
                res.json({ success: true, user, services, transactions, adminStats: stats || { total_profit: 0, total_tx: 0 } });
              });
            } else {
              res.json({ success: true, user, services, transactions });
            }
          }
        );
      });
    }
  );
});

// 4. Fund Wallet (Initialize / Verify Gateway Payment)
app.post('/api/wallet/fund', authenticateToken, async (req, res) => {
  const { amount, payment_reference } = req.body;
  const numAmount = parseFloat(amount);
  if (!numAmount || numAmount < 100) {
    return res.status(400).json({ success: false, message: 'Mafi karancin kudin da za a saka shi ne ₦100.' });
  }

  const ref = payment_reference || `FP-FUND-${Date.now()}-${Math.floor(Math.random() * 1000)}`;

  // If PAYSTACK_SECRET_KEY is configured in production, verify with Paystack API
  if (process.env.PAYSTACK_SECRET_KEY && !process.env.PAYSTACK_SECRET_KEY.includes('your_paystack')) {
    try {
      const verifyRes = await axios.get(`https://api.paystack.co/transaction/verify/${ref}`, {
        headers: { Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}` }
      });
      if (verifyRes.data.data.status !== 'success') {
        return res.status(400).json({ success: false, message: 'Ba a tabbatar da biyan kudin ba.' });
      }
    } catch (e) {
      return res.status(400).json({ success: false, message: 'Kuskure wajen tabbatar da biya daga Paystack.' });
    }
  }

  db.serialize(() => {
    db.run(`UPDATE users SET wallet_balance = wallet_balance + ? WHERE id = ?`, [numAmount, req.user.id]);
    db.run(
      `INSERT INTO transactions (user_id, reference, category, service_name, recipient, cost_price, selling_price, profit, status)
       VALUES (?, ?, 'wallet', 'Wallet Top-up', 'Fatapay Wallet', ?, ?, 0, 'completed')`,
      [req.user.id, ref, numAmount, numAmount],
      function (err) {
        if (err) return res.status(400).json({ success: false, message: 'Wannan lambar biya ta riga ta yi aiki.' });
        res.json({ success: true, message: `An kara ₦${numAmount.toLocaleString()} a walet dinka!`, reference: ref });
      }
    );
  });
});

// 5. Purchase Service (Data, Airtime, Bills, Education, NIN/BVN)
app.post('/api/services/purchase', authenticateToken, (req, res) => {
  const { service_code, recipient, custom_amount } = req.body;
  if (!service_code || !recipient) {
    return res.status(400).json({ success: false, message: 'Zabi sabis kuma ka shigar da lambar mai karba.' });
  }

  db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], (err, user) => {
    if (err || !user) return res.status(404).json({ success: false, message: 'Ba a sami asusu ba.' });

    // Handle dynamic Airtime / Electricity bills
    if (service_code === 'AIRTIME_ANY' || service_code === 'ELECTRICITY_BILL') {
      const amt = parseFloat(custom_amount);
      if (!amt || amt < 50) return res.status(400).json({ success: false, message: 'Shigar da adadin kudi daga ₦50 zuwa sama.' });

      const discount = service_code === 'AIRTIME_ANY' ? amt * 0.02 : 0; // 2% discount for user
      const providerCost = service_code === 'AIRTIME_ANY' ? amt * 0.965 : amt - 30; // Your wholesale rate
      const sellingPrice = amt - discount;
      const profit = sellingPrice - providerCost;

      if (user.wallet_balance < sellingPrice) {
        return res.status(400).json({ success: false, message: 'Kudin walet dinka bai isa ba. Kara kudi a walet.' });
      }

      const ref = `FP-${Date.now()}-${Math.floor(Math.random() * 9999)}`;
      const title = service_code === 'AIRTIME_ANY' ? `Airtime Topup (₦${amt})` : `Electricity Bill (₦${amt})`;

      db.serialize(() => {
        db.run(`UPDATE users SET wallet_balance = wallet_balance - ? WHERE id = ?`, [sellingPrice, user.id]);
        db.run(
          `INSERT INTO transactions (user_id, reference, category, service_name, recipient, cost_price, selling_price, profit, status)
           VALUES (?, ?, 'bills', ?, ?, ?, ?, ?, 'completed')`,
          [user.id, ref, title, recipient, providerCost, sellingPrice, profit],
          () => {
            res.json({ success: true, message: `${title} ya tafi zuwa ${recipient} cikin nasara!`, reference: ref });
          }
        );
      });
      return;
    }

    // Handle Fixed Catalog Services (Data, Exam PINs, NIN/BVN)
    db.get(`SELECT * FROM services WHERE code = ? AND active = 1`, [service_code], async (err, srv) => {
      if (err || !srv) return res.status(404).json({ success: false, message: 'Wannan sabis din ba ya nan a yanzu.' });

      if (user.wallet_balance < srv.selling_price) {
        return res.status(400).json({ success: false, message: `Kudin walet bai isa ba (Ana bukatar ₦${srv.selling_price}).` });
      }

      const ref = `FP-${Date.now()}-${Math.floor(Math.random() * 9999)}`;
      const profit = srv.selling_price - srv.cost_price;

      // External API Hook: Connect your real VTU / Identity API key in .env
      if (process.env.VTU_API_KEY && !process.env.VTU_API_KEY.includes('your_vtu')) {
        try {
          await axios.post(
            `${process.env.VTU_API_BASE_URL}/vend`,
            { service: srv.code, recipient, reference: ref },
            { headers: { Authorization: `Bearer ${process.env.VTU_API_KEY}` } }
          );
        } catch (apiErr) {
          return res.status(502).json({ success: false, message: 'Kamfanin sadarwa bai amsa ba, ba a cire kudinka ba.' });
        }
      }

      db.serialize(() => {
        db.run(`UPDATE users SET wallet_balance = wallet_balance - ? WHERE id = ?`, [srv.selling_price, user.id]);
        db.run(
          `INSERT INTO transactions (user_id, reference, category, service_name, recipient, cost_price, selling_price, profit, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'completed')`,
          [user.id, ref, srv.category, srv.name, recipient, srv.cost_price, srv.selling_price, profit],
          () => {
            res.json({
              success: true,
              message: `An kammala ${srv.name} don ${recipient} cikin nasara!`,
              reference: ref
            });
          }
        );
      });
    });
  });
});

// Fallback to index.html for SPA
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Fatapay Server yana aiki a tashar http://localhost:${PORT}`);
});
