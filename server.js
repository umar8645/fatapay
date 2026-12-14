let allServices = [];
let currentUser = null;

function showToast(message, isError = false) {
  const toast = document.getElementById('toast');
  toast.textContent = message;
  toast.className = `fixed top-5 right-5 z-50 max-w-sm rounded-xl px-5 py-4 text-sm font-bold text-white shadow-2xl transition-all ${
    isError ? 'bg-rose-600' : 'bg-emerald-600'
  }`;
  toast.classList.remove('hidden');
  setTimeout(() => toast.classList.add('hidden'), 4000);
}

function switchAuthTab(tab) {
  const loginForm = document.getElementById('login-form');
  const regForm = document.getElementById('register-form');
  const tabLogin = document.getElementById('tab-login');
  const tabReg = document.getElementById('tab-register');

  if (tab === 'login') {
    loginForm.classList.remove('hidden');
    regForm.classList.add('hidden');
    tabLogin.className = 'rounded-lg bg-white py-2.5 text-sm font-bold text-emerald-700 shadow-sm transition';
    tabReg.className = 'rounded-lg py-2.5 text-sm font-semibold text-slate-600 transition';
  } else {
    loginForm.classList.add('hidden');
    regForm.classList.remove('hidden');
    tabReg.className = 'rounded-lg bg-white py-2.5 text-sm font-bold text-emerald-700 shadow-sm transition';
    tabLogin.className = 'rounded-lg py-2.5 text-sm font-semibold text-slate-600 transition';
  }
}

async function handleRegister(e) {
  e.preventDefault();
  const payload = {
    full_name: document.getElementById('reg-name').value,
    email: document.getElementById('reg-email').value,
    phone: document.getElementById('reg-phone').value,
    password: document.getElementById('reg-password').value,
    referred_by: document.getElementById('reg-ref').value
  };

  const res = await fetch('/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  if (data.success) {
    localStorage.setItem('fatapay_token', data.token);
    showToast(data.message);
    loadDashboard();
  } else {
    showToast(data.message, true);
  }
}

async function handleLogin(e) {
  e.preventDefault();
  const payload = {
    email: document.getElementById('login-email').value,
    password: document.getElementById('login-password').value
  };

  const res = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  if (data.success) {
    localStorage.setItem('fatapay_token', data.token);
    showToast(data.message);
    loadDashboard();
  } else {
    showToast(data.message, true);
  }
}

function logout() {
  localStorage.removeItem('fatapay_token');
  document.getElementById('dashboard-screen').classList.add('hidden');
  document.getElementById('auth-screen').classList.remove('hidden');
}

async function loadDashboard() {
  const token = localStorage.getItem('fatapay_token');
  if (!token) return;

  const res = await fetch('/api/dashboard', {
    headers: { Authorization: `Bearer ${token}` }
  });
  const data = await res.json();

  if (!data.success) {
    logout();
    return;
  }

  currentUser = data.user;
  allServices = data.services;

  document.getElementById('auth-screen').classList.add('hidden');
  document.getElementById('dashboard-screen').classList.remove('hidden');

  document.getElementById('nav-username').textContent = `Barka, ${currentUser.full_name}`;
  document.getElementById('wallet-balance').textContent = `₦${Number(currentUser.wallet_balance).toLocaleString('en-NG', { minimumFractionDigits: 2 })}`;
  document.getElementById('ref-code').textContent = currentUser.referral_code;

  if (data.adminStats) {
    document.getElementById('admin-banner').classList.remove('hidden');
    document.getElementById('admin-profit').textContent = `₦${Number(data.adminStats.total_profit || 0).toLocaleString('en-NG', { minimumFractionDigits: 2 })}`;
    document.getElementById('admin-tx-count').textContent = data.adminStats.total_tx || 0;
  }

  renderServices(allServices);
  renderTransactions(data.transactions);
}

function renderServices(list) {
  const grid = document.getElementById('services-grid');
  grid.innerHTML = list
    .map(
      (srv) => `
    <div class="rounded-2xl border border-slate-200 p-4 hover:border-emerald-500 hover:shadow-md transition flex flex-col justify-between bg-slate-50/50">
      <div>
        <span class="inline-block rounded-md bg-emerald-100 px-2 py-0.5 text-[10px] font-extrabold uppercase text-emerald-800">${srv.category}</span>
        <h4 class="text-sm font-bold text-slate-900 mt-2">${srv.name}</h4>
      </div>
      <div class="mt-4 flex items-center justify-between">
        <span class="text-base font-extrabold text-emerald-700">₦${Number(srv.selling_price).toLocaleString()}</span>
        <button onclick="openServiceModal('${srv.code}', '${srv.name}', ${srv.selling_price})" class="rounded-xl bg-slate-900 px-3.5 py-2 text-xs font-bold text-white hover:bg-emerald-600 transition">
          Saya
        </button>
      </div>
    </div>
  `
    )
    .join('');
}

function filterServices(cat) {
  if (cat === 'all') renderServices(allServices);
  else renderServices(allServices.filter((s) => s.category === cat));
}

function renderTransactions(txs) {
  const tbody = document.getElementById('tx-table-body');
  if (!txs.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="py-6 text-center text-slate-400 text-xs">Ba a yi wani ciniki ba tukuna.</td></tr>`;
    return;
  }
  tbody.innerHTML = txs
    .map(
      (tx) => `
    <tr>
      <td class="py-3 px-2 font-bold text-slate-800">${tx.service_name}</td>
      <td class="py-3 px-2 text-slate-600">${tx.recipient}</td>
      <td class="py-3 px-2 font-extrabold text-slate-900">₦${Number(tx.selling_price).toLocaleString()}</td>
      <td class="py-3 px-2"><span class="rounded-full bg-emerald-100 px-2.5 py-0.5 text-xs font-bold text-emerald-800">${tx.status}</span></td>
      <td class="py-3 px-2 font-mono text-xs text-slate-400">${tx.reference}</td>
    </tr>
  `
    )
    .join('');
}

function openFundModal() {
  document.getElementById('fund-modal').classList.remove('hidden');
}

function openServiceModal(code, name, price) {
  document.getElementById('modal-srv-code').value = code;
  document.getElementById('modal-srv-title').textContent = name;
  document.getElementById('modal-srv-price').textContent = `Farashi: ₦${Number(price).toLocaleString()}`;
  document.getElementById('custom-amount-box').classList.add('hidden');
  document.getElementById('purchase-modal').classList.remove('hidden');
}

function openDynamicModal(code, title) {
  document.getElementById('modal-srv-code').value = code;
  document.getElementById('modal-srv-title').textContent = title;
  document.getElementById('modal-srv-price').textContent = 'Shigar da adadin kudin da kake so';
  document.getElementById('custom-amount-box').classList.remove('hidden');
  document.getElementById('purchase-modal').classList.remove('hidden');
}

function closeModals() {
  document.getElementById('fund-modal').classList.add('hidden');
  document.getElementById('purchase-modal').classList.add('hidden');
}

async function handleFundWallet(e) {
  e.preventDefault();
  const amount = document.getElementById('fund-amount').value;
  const token = localStorage.getItem('fatapay_token');

  const res = await fetch('/api/wallet/fund', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ amount })
  });
  const data = await res.json();
  closeModals();
  if (data.success) {
    showToast(data.message);
    loadDashboard();
  } else {
    showToast(data.message, true);
  }
}

async function handlePurchase(e) {
  e.preventDefault();
  const token = localStorage.getItem('fatapay_token');
  const payload = {
    service_code: document.getElementById('modal-srv-code').value,
    recipient: document.getElementById('modal-recipient').value,
    custom_amount: document.getElementById('modal-custom-amount').value
  };

  const res = await fetch('/api/services/purchase', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  closeModals();
  if (data.success) {
    showToast(data.message);
    loadDashboard();
  } else {
    showToast(data.message, true);
  }
}

function copyReferral() {
  if (!currentUser) return;
  navigator.clipboard.writeText(currentUser.referral_code);
  showToast(`An kwafi lambar gayyata: ${currentUser.referral_code}`);
}

// Auto-load on startup
loadDashboard();
