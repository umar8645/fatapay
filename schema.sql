-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Users table
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  full_name VARCHAR(120) NOT NULL,
  email VARCHAR(180) UNIQUE NOT NULL,
  phone VARCHAR(20) UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  pin_hash TEXT NOT NULL,
  role VARCHAR(20) DEFAULT 'user', -- 'user', 'reseller', 'admin'
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Wallets table (one per user, balance cannot go below 0)
CREATE TABLE IF NOT EXISTS wallets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  balance NUMERIC(14, 2) NOT NULL DEFAULT 0.00 CHECK (balance >= 0),
  currency VARCHAR(5) NOT NULL DEFAULT 'NGN',
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Transactions ledger (supports idempotency keys)
CREATE TABLE IF NOT EXISTS transactions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reference VARCHAR(80) UNIQUE NOT NULL,
  idempotency_key VARCHAR(100) UNIQUE,
  type VARCHAR(20) NOT NULL, -- 'credit' | 'debit'
  category VARCHAR(40) NOT NULL, -- 'funding', 'airtime', 'data', 'electricity', 'cable', 'refund'
  amount NUMERIC(14, 2) NOT NULL CHECK (amount > 0),
  fee NUMERIC(14, 2) NOT NULL DEFAULT 0.00,
  status VARCHAR(20) NOT NULL DEFAULT 'pending', -- 'pending' | 'success' | 'failed'
  description TEXT,
  recipient VARCHAR(120),
  provider_ref VARCHAR(120),
  metadata JSONB DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Invoices table (for shopkeepers)
CREATE TABLE IF NOT EXISTS invoices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  invoice_number VARCHAR(60) UNIQUE NOT NULL,
  customer_name VARCHAR(120) NOT NULL,
  customer_phone VARCHAR(30),
  items JSONB NOT NULL,
  total_amount NUMERIC(14, 2) NOT NULL,
  status VARCHAR(20) DEFAULT 'unpaid', -- 'unpaid' | 'paid'
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_transactions_user_created ON transactions(user_id, created_at DESC);
