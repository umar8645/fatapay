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
  max: 300,
  message: { success: false, message: 'Too many requests. Please slow down.' }
});

app.use('/api/auth/', authLimiter);
app.use('/api/', apiLimiter);

const db = new sqlite3.Database('./fatapay.sqlite', (err) => {
  if (err) {
    console.error('Database connection failed:', err.message);
  } else {
    console.log('FataPay database connected.');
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
    usd_balance REAL DEFAULT 0.0,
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
    search_method TEXT,
    cost_price REAL NOT NULL,
    selling_price REAL NOT NULL,
    profit REAL NOT NULL,
    provider_ref TEXT,
    delivery_details TEXT,
    status TEXT DEFAULT 'completed',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    brand TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    cost_price REAL NOT NULL,
    selling_price REAL NOT NULL,
    active INTEGER DEFAULT 1
  )`);

  // Safe migration if transactions table already existed without delivery_details
  db.run(`ALTER TABLE transactions ADD COLUMN delivery_details TEXT`, () => {});

  const catalog = [
    ['MTN_1GB_SME', 'data', 'MTN', 'MTN 1GB SME Data', 'Valid 30 days • Instant top-up', 255, 275],
    ['MTN_2GB_SME', 'data', 'MTN', 'MTN 2GB SME Data', 'Valid 30 days • Instant top-up', 510, 540],
    ['MTN_5GB_SME', 'data', 'MTN', 'MTN 5GB SME Data', 'Valid 30 days • Instant top-up', 1275, 1340],
    ['AIRTEL_1GB_CG', 'data', 'AIRTEL', 'Airtel 1GB Corporate Data', 'Valid 30 days • All devices', 260, 285],
    ['GLO_1GB_CG', 'data', 'GLO', 'Glo 1GB Corporate Data', 'Valid 30 days • High speed', 245, 270],
    ['9MOBILE_1_5GB', 'data', '9MOBILE', '9mobile 1.5GB Data Plan', 'Valid 30 days • Instant top-up', 270, 300],
    ['NIN_PREMIUM', 'identity', 'NIMC', 'NIN Slip (Premium Layout)', 'Search via NIN, Phone, or Name + DOB', 140, 200],
    ['NIN_STANDARD', 'identity', 'NIMC', 'NIN Slip (Standard Layout)', 'Search via NIN, Phone, or Name + DOB', 130, 180],
    ['NIN_REGULAR', 'identity', 'NIMC', 'NIN Slip (Regular Long Slip)', 'Search via NIN, Phone, or Name + DOB', 130, 180],
    ['NIN_INFORMATION', 'identity', 'NIMC', 'NIN Information Slip', 'Search via NIN, Phone, or Name + DOB', 110, 160],
    ['BVN_VERIFY', 'identity', 'BVN', 'BVN Verification & Retrieval', 'Search via BVN, Phone, or Account Number', 150, 220],
    ['CAC_BN', 'identity', 'CAC', 'CAC Business Name Registration', 'Official enterprise registration', 18000, 22500],
    ['WAEC_PIN', 'education', 'WAEC', 'WAEC Result Checker PIN', 'Instant scratch card PIN & serial', 3350, 3500],
    ['NECO_TOKEN', 'education', 'NECO', 'NECO Result Checker Token', 'Instant result verification token', 1150, 1250],
    ['NABTEB_PIN', 'education', 'NABTEB', 'NABTEB Result Checker PIN', 'Instant PIN for result checking', 900, 1000],
    ['JAMB_PIN', 'education', 'JAMB', 'JAMB e-PIN Vending', 'UTME / Direct Entry profile vending', 6200, 6450],
    ['JAMB_ADMISSION', 'education', 'JAMB', 'JAMB Admission & Result Services', 'Admission letter, CAPS, course change & slips', 1200, 1500],
    ['DSTV_COMPACT', 'bills', 'DSTV', 'DStv Compact Bouquet', 'Monthly subscription', 15700, 15900],
    ['GOTV_JOLLI', 'bills', 'GOTV', 'GOtv Jolli Package', 'Monthly subscription', 4850, 4950],
    ['STARTIMES_BASIC', 'bills', 'STARTIMES', 'StarTimes Basic Bouquet', 'Monthly subscription', 2600, 2700]
  ];

  const stmt = db.prepare(
    `INSERT OR IGNORE INTO services (code, category, brand, name, description, cost_price, selling_price)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  );
  catalog.forEach((item) => stmt.run(item));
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
  const prefix = name.replace(/[^a-zA-Z]/g, '').substring(0, 4).toUpperCase() || 'FATA';
  const suffix = Math.floor(1000 + Math.random() * 9000);
  return `${prefix}${suffix}`;
}

function hasLivePaystackKey() {
  return Boolean(
    process.env.PAYSTACK_SECRET_KEY &&
      !process.env.PAYSTACK_SECRET_KEY.includes('your_paystack') &&
      process.env.PAYSTACK_SECRET_KEY.trim().length > 10
  );
}

function hasLiveVtuProvider() {
  return Boolean(
    process.env.VTU_API_BASE_URL &&
      process.env.VTU_API_KEY &&
      !process.env.VTU_API_BASE_URL.includes('your-vtu-provider') &&
      !process.env.VTU_API_KEY.includes('your_vtu')
  );
}

app.get('/health', (req, res) => {
  res.status(200).json({
    status: 'ok',
    service: 'FataPay',
    paystackConfigured: hasLivePaystackKey(),
    vtuProviderConfigured: hasLiveVtuProvider()
  });
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const { full_name, email, phone, password, referred_by } = req.body;
    if (!full_name || !email || !phone || !password) {
      return res.status(400).json({ success: false, message: 'Please complete all required fields.' });
    }
    if (String(password).length < 6) {
      return res.status(400).json({ success: false, message: 'Password must be at least 6 characters.' });
    }

    const cleanName = String(full_name).trim();
    const normalizedEmail = String(email).toLowerCase().trim();
    const cleanPhone = String(phone).trim();
    const cleanRef = referred_by ? String(referred_by).trim().toUpperCase() : null;

    const password_hash = await bcrypt.hash(String(password), 12);
    const referral_code = generateReferralCode(cleanName);
    const role =
      process.env.ADMIN_EMAIL && normalizedEmail === process.env.ADMIN_EMAIL.toLowerCase().trim()
        ? 'admin'
        : 'user';

    db.run(
      `INSERT INTO users (full_name, email, phone, password_hash, referral_code, referred_by, role)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [cleanName, normalizedEmail, cleanPhone, password_hash, referral_code, cleanRef, role],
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
          message: 'Account created successfully.',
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
    const valid = await bcrypt.compare(String(password), user.password_hash);
    if (!valid) {
      return res.status(401).json({ success: false, message: 'Invalid email or password.' });
    }

    const effectiveRole =
      process.env.ADMIN_EMAIL && user.email.toLowerCase() === process.env.ADMIN_EMAIL.toLowerCase().trim()
        ? 'admin'
        : user.role;

    if (effectiveRole !== user.role) {
      db.run(`UPDATE users SET role = ? WHERE id = ?`, [effectiveRole, user.id]);
    }

    const token = jwt.sign(
      { id: user.id, email: user.email, role: effectiveRole },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    return res.json({ success: true, message: 'Welcome back to FataPay.', token });
  });
});

app.get('/api/dashboard', authenticateToken, (req, res) => {
  db.get(
    `SELECT id, full_name, email, phone, wallet_balance, usd_balance, referral_code, referred_by, role, created_at
     FROM users WHERE id = ?`,
    [req.user.id],
    (err, user) => {
      if (err || !user) {
        return res.status(404).json({ success: false, message: 'User profile not found.' });
      }

      db.all(`SELECT * FROM services ORDER BY id ASC`, [], (srvErr, services) => {
        db.all(
          `SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT 50`,
          [req.user.id],
          (txErr, transactions) => {
            const payload = {
              success: true,
              user,
              services: services || [],
              transactions: transactions || [],
              config: {
                paystackConfigured: hasLivePaystackKey(),
                vtuProviderConfigured: hasLiveVtuProvider()
              }
            };

            if (user.role === 'admin') {
              db.get(
                `SELECT COALESCE(SUM(profit), 0) AS total_profit, COUNT(*) AS total_tx
                 FROM transactions WHERE status = 'completed'`,
                [],
                (statErr, stats) => {
                  db.all(
                    `SELECT id, full_name, email, phone, wallet_balance, role, created_at
                     FROM users ORDER BY id DESC LIMIT 100`,
                    [],
                    (uErr, allUsers) => {
                      payload.adminStats = stats || { total_profit: 0, total_tx: 0 };
                      payload.adminUsers = allUsers || [];
                      return res.json(payload);
                    }
                  );
                }
              );
            } else {
              return res.json(payload);
            }
          }
        );
      });
    }
  );
});

app.post('/api/admin/services/update', authenticateToken, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: 'Admin privileges required.' });
  }
  const { code, cost_price, selling_price, active } = req.body;
  const costNum = Number(cost_price);
  const sellNum = Number(selling_price);
  const actNum = Number(active) === 0 ? 0 : 1;

  if (!code || !Number.isFinite(costNum) || !Number.isFinite(sellNum) || costNum < 0 || sellNum <= 0) {
    return res.status(400).json({ success: false, message: 'Invalid service pricing values.' });
  }

  db.run(
    `UPDATE services SET cost_price = ?, selling_price = ?, active = ? WHERE code = ?`,
    [costNum, sellNum, actNum, String(code).trim()],
    function (err) {
      if (err || this.changes === 0) {
        return res.status(404).json({ success: false, message: 'Service not found.' });
      }
      return res.json({ success: true, message: `${code} updated successfully.` });
    }
  );
});

app.post('/api/wallet/fund', authenticateToken, async (req, res) => {
  const numAmount = Number(req.body.amount);
  const paymentRef = req.body.payment_reference ? String(req.body.payment_reference).trim() : '';

  if (!Number.isFinite(numAmount) || numAmount < 100) {
    return res.status(400).json({ success: false, message: 'Minimum funding amount is ₦100.' });
  }

  let verifiedAmount = numAmount;
  let providerRef = paymentRef || `FP-FUND-${Date.now()}-${Math.floor(1000 + Math.random() * 9000)}`;

  if (hasLivePaystackKey()) {
    if (!paymentRef) {
      return res.status(400).json({
        success: false,
        message: 'A valid Paystack payment reference is required.'
      });
    }
    try {
      const verifyRes = await axios.get(
        `https://api.paystack.co/transaction/verify/${encodeURIComponent(paymentRef)}`,
        {
          headers: { Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY.trim()}` },
          timeout: 15000
        }
      );
      const tx = verifyRes.data && verifyRes.data.data;
      if (!tx || tx.status !== 'success') {
        return res.status(400).json({ success: false, message: 'Paystack verification failed.' });
      }
      verifiedAmount = Number((Number(tx.amount) / 100).toFixed(2));
      providerRef = tx.reference || paymentRef;
    } catch (e) {
      return res.status(502).json({ success: false, message: 'Unable to verify payment with Paystack.' });
    }
  }

  db.serialize(() => {
    db.run('BEGIN IMMEDIATE TRANSACTION');
    db.run(
      `UPDATE users SET wallet_balance = ROUND(wallet_balance + ?, 2) WHERE id = ?`,
      [verifiedAmount, req.user.id],
      function (updErr) {
        if (updErr) {
          db.run('ROLLBACK');
          return res.status(500).json({ success: false, message: 'Wallet credit failed.' });
        }

        db.run(
          `INSERT INTO transactions (user_id, reference, category, service_name, recipient, search_method, cost_price, selling_price, profit, provider_ref, delivery_details, status)
           VALUES (?, ?, 'wallet', 'Wallet Funding', 'FataPay NGN Wallet', 'Gateway', ?, ?, 0, ?, 'Wallet Credited', 'completed')`,
          [req.user.id, providerRef, verifiedAmount, verifiedAmount, providerRef],
          function (insErr) {
            if (insErr) {
              db.run('ROLLBACK');
              return res.status(400).json({ success: false, message: 'Duplicate payment reference.' });
            }
            db.run('COMMIT');
            return res.json({
              success: true,
              message: `₦${verifiedAmount.toLocaleString('en-NG', { minimumFractionDigits: 2 })} credited to wallet.`,
              transaction: {
                reference: providerRef,
                service_name: 'Wallet Funding',
                recipient: 'FataPay NGN Wallet',
                search_method: 'Gateway',
                delivery_details: 'Wallet Credited',
                amount: verifiedAmount,
                status: 'completed'
              }
            });
          }
        );
      }
    );
  });
});

app.post('/api/services/purchase', authenticateToken, async (req, res) => {
  const { service_code, recipient, search_method, extra_info, custom_amount, custom_price } = req.body;
  if (!service_code || !recipient || !String(recipient).trim()) {
    return res.status(400).json({ success: false, message: 'Service and recipient details are required.' });
  }

  const code = String(service_code).trim();
  const cleanRecipient = String(recipient).trim();
  const methodLabel = search_method ? String(search_method).trim() : 'Direct';
  const formattedRecipient = extra_info ? `${cleanRecipient} • ${String(extra_info).trim()}` : cleanRecipient;

  db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], async (err, user) => {
    if (err || !user) {
      return res.status(404).json({ success: false, message: 'User account not found.' });
    }

    let serviceName = '';
    let category = '';
    let costPrice = 0;
    let sellingPrice = 0;

    if (code === 'AIRTIME_ANY' || code === 'ELECTRICITY_ANY') {
      const amt = Number(custom_amount);
      if (!Number.isFinite(amt) || amt < 50) {
        return res.status(400).json({ success: false, message: 'Enter an amount of at least ₦50.' });
      }
      category = 'bills';
      if (code === 'AIRTIME_ANY') {
        serviceName = `${methodLabel} Airtime (₦${amt.toLocaleString()})`;
        sellingPrice = Number((amt * 0.98).toFixed(2));
        costPrice = Number((amt * 0.965).toFixed(2));
      } else {
        serviceName = `${methodLabel} Electricity (₦${amt.toLocaleString()})`;
        sellingPrice = Number((amt + 25).toFixed(2));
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
      const overridePrice = Number(custom_price);
      sellingPrice = Number.isFinite(overridePrice) && overridePrice > 0 ? overridePrice : Number(srv.selling_price);
      costPrice = Number(srv.cost_price);
      if (costPrice > sellingPrice) {
        costPrice = Number((sellingPrice * 0.85).toFixed(2));
      }
    }

    if (Number(user.wallet_balance) < sellingPrice) {
      return res.status(400).json({
        success: false,
        message: `Insufficient wallet balance. Required: ₦${sellingPrice.toLocaleString('en-NG', { minimumFractionDigits: 2 })}.`
      });
    }

    const ref = `FP-${Date.now()}-${Math.floor(1000 + Math.random() * 9000)}`;
    const profit = Number((sellingPrice - costPrice).toFixed(2));
    let providerRef = ref;
    let deliveryDetails = `Processed via ${methodLabel}`;

    if (hasLiveVtuProvider()) {
      try {
        const baseUrl = process.env.VTU_API_BASE_URL.trim().replace(/\/+$/, '');
        const vendPath = (process.env.VTU_VEND_PATH || '/vend').trim();
        const cleanPath = vendPath.startsWith('/') ? vendPath : `/${vendPath}`;

        const apiRes = await axios.post(
          `${baseUrl}${cleanPath}`,
          {
            service_code: code,
            category,
            search_method: methodLabel,
            recipient: cleanRecipient,
            extra_info: extra_info || '',
            amount: sellingPrice,
            reference: ref
          },
          {
            headers: {
              Authorization: `Bearer ${process.env.VTU_API_KEY.trim()}`,
              'Content-Type': 'application/json'
            },
            timeout: 20000
          }
        );

        const apiPayload = (apiRes && apiRes.data) || {};
        const nested = apiPayload.data && typeof apiPayload.data === 'object' ? apiPayload.data : {};
        if (apiPayload.reference || nested.reference) {
          providerRef = String(apiPayload.reference || nested.reference);
        }

        const tokenOrPin =
          nested.token ||
          nested.pin ||
          nested.voucher ||
          apiPayload.token ||
          apiPayload.pin ||
          apiPayload.voucher ||
          '';
        const serialVal = nested.serial || apiPayload.serial || '';
        const msgVal = nested.message || apiPayload.message || '';

        if (tokenOrPin && serialVal) {
          deliveryDetails = `PIN/Token: ${tokenOrPin} | Serial: ${serialVal}`;
        } else if (tokenOrPin) {
          deliveryDetails = `PIN/Token: ${tokenOrPin}`;
        } else if (msgVal) {
          deliveryDetails = String(msgVal);
        } else {
          deliveryDetails = `Completed • Provider Ref: ${providerRef}`;
        }
      } catch (apiErr) {
        return res.status(502).json({
          success: false,
          message: 'Provider API could not complete this request. Your wallet was not charged.'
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
            return res.status(400).json({ success: false, message: 'Insufficient wallet balance.' });
          }

          db.run(
            `INSERT INTO transactions (user_id, reference, category, service_name, recipient, search_method, cost_price, selling_price, profit, provider_ref, delivery_details, status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'completed')`,
            [
              user.id,
              ref,
              category,
              serviceName,
              formattedRecipient,
              methodLabel,
              costPrice,
              sellingPrice,
              profit,
              providerRef,
              deliveryDetails
            ],
            function (insErr) {
              if (insErr) {
                db.run('ROLLBACK');
                return res.status(500).json({ success: false, message: 'Failed to record transaction.' });
              }
              db.run('COMMIT');
              return res.json({
                success: true,
                message: `${serviceName} completed successfully.`,
                transaction: {
                  reference: ref,
                  provider_ref: providerRef,
                  service_name: serviceName,
                  recipient: formattedRecipient,
                  search_method: methodLabel,
                  delivery_details: deliveryDetails,
                  amount: sellingPrice,
                  status: 'completed'
                }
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
