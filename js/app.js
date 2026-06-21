/**
 * ══════════════════════════════════════════════════════════════
 *  MAIN APP UI LOGIC  ·  CryptoVault
 * ══════════════════════════════════════════════════════════════
 */
document.addEventListener('DOMContentLoaded', () => {
  CryptoLog.init();
  updateNav();
  refreshDBInspector();

  // ── View Management ─────────────────────────────────────────
  function switchView(viewId) {
    document.querySelectorAll('.view').forEach(el => el.classList.remove('active'));
    document.getElementById(viewId).classList.add('active');
    if (viewId === 'view-dashboard') loadDashboard();
  }

  function updateNav() {
    const nav = document.getElementById('header-nav');
    if (Auth.isLoggedIn()) {
      nav.innerHTML = `
        <span class="text-sm text-muted mr-3">Logged in as <strong>${Auth.getSession().username}</strong></span>
        <button id="btn-logout" class="btn btn-small">Logout</button>
      `;
      document.getElementById('btn-logout').addEventListener('click', () => {
        Auth.logout();
        switchView('view-auth');
        updateNav();
      });
    } else {
      nav.innerHTML = ``;
    }
  }

  // ── Auth Tabs ───────────────────────────────────────────────
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.auth-form').forEach(f => f.classList.remove('active'));
      e.target.classList.add('active');
      document.getElementById(e.target.dataset.target).classList.add('active');
    });
  });

  // ── Login Form ──────────────────────────────────────────────
  document.getElementById('form-login').addEventListener('submit', async (e) => {
    e.preventDefault();
    const u = document.getElementById('login-user').value;
    const p = document.getElementById('login-pass').value;
    const err = document.getElementById('login-error');
    const spin = document.getElementById('login-spinner');
    
    err.textContent = '';
    spin.classList.add('active');
    try {
      await Auth.login(u, p);
      document.getElementById('form-login').reset();
      updateNav();
      switchView('view-dashboard');
    } catch (error) {
      err.textContent = error.message;
    } finally {
      spin.classList.remove('active');
      refreshDBInspector();
    }
  });

  // ── Register Form ───────────────────────────────────────────
  document.getElementById('form-register').addEventListener('submit', async (e) => {
    e.preventDefault();
    const u = document.getElementById('reg-user').value;
    const p = document.getElementById('reg-pass').value;
    const n = document.getElementById('reg-name').value;
    const em = document.getElementById('reg-email').value;
    const err = document.getElementById('reg-error');
    const spin = document.getElementById('reg-spinner');
    
    err.textContent = '';
    spin.classList.add('active');
    try {
      await Auth.register(u, p, n, em, '');
      document.getElementById('form-register').reset();
      updateNav();
      switchView('view-dashboard');
    } catch (error) {
      err.textContent = error.message;
    } finally {
      spin.classList.remove('active');
      refreshDBInspector();
    }
  });

  // ── Dashboard Data ──────────────────────────────────────────
  async function loadDashboard() {
    // 1. Profile
    const profile = await Auth.getDecryptedProfile();
    const html = `
      <div class="profile-row"><div class="p-label">Username</div><div class="p-value">@${profile.username}</div></div>
      <div class="profile-row"><div class="p-label">Full Name</div><div class="p-value">${profile.name}</div></div>
      <div class="profile-row"><div class="p-label">Email Address</div><div class="p-value">${profile.email}</div></div>
    `;
    document.getElementById('profile-content').innerHTML = html;

    // 2. Posts
    refreshFeed();
  }

  // ── Posts Feed ──────────────────────────────────────────────
  document.getElementById('form-post').addEventListener('submit', async (e) => {
    e.preventDefault();
    const title = document.getElementById('post-title').value;
    const body = document.getElementById('post-body').value;
    await Posts.createPost(title, body);
    document.getElementById('form-post').reset();
    refreshFeed();
    refreshDBInspector();
  });

  document.getElementById('btn-refresh-feed').addEventListener('click', refreshFeed);

  async function refreshFeed() {
    const feedEl = document.getElementById('posts-feed');
    feedEl.innerHTML = '<div class="text-muted text-sm">Decrypting feed...</div>';
    
    const posts = await Posts.getDecryptedPosts();
    if (posts.length === 0) {
      feedEl.innerHTML = '<div class="text-muted text-sm">No posts yet.</div>';
      return;
    }

    feedEl.innerHTML = posts.map(p => `
      <div class="post-card ${p.tampered ? 'post-tampered' : ''}">
        <div class="post-header">
          <div class="post-title">${p.title}</div>
          <div class="post-meta">@${p.author} · ${new Date(p.timestamp).toLocaleTimeString()}</div>
        </div>
        <div class="${p.locked ? 'post-locked' : 'post-body'}">${p.body}</div>
      </div>
    `).join('');
  }

  // ── ECC Demo (Lab 7) ────────────────────────────────────────
  document.getElementById('btn-demo-ecc').addEventListener('click', () => {
    const session = Auth.getSession();
    if (!session) return;
    
    // You are Alice, using your RSA private d as your ECC private key scalar
    const myPriv = session.rsaKeys.d; 
    // Bob generates a random private key scalar
    const bobPriv = BigInt(Math.floor(Math.random() * 1000) + 1);

    CryptoLog.add('keygen', 'ECC Key Exchange [Lab 7] · scalar_mult(k, P)',
      'Generating shared secret', '...', 'processing');

    const result = KeyManager.ECC.keyExchange(myPriv, bobPriv);
    
    const out = document.getElementById('ecc-output');
    out.classList.remove('hidden');
    out.innerHTML = `
Curve: y² = x³ + ${KeyManager.ECC.a}x + ${KeyManager.ECC.b} mod ${KeyManager.ECC.p}
Base Point G: ${result.G}

[Your Keys]
Private Scalar (d): ${result.alicePriv.toString().slice(0,8)}...
Public Point: ${result.alicePub}

[Peer Keys]
Private Scalar: ${result.bobPriv}
Public Point: ${result.bobPub}

[Exchange Result]
Your Shared Secret: ${result.aliceShared}
Peer Shared Secret: ${result.bobShared}
Match: ${result.match ? '✅ YES' : '❌ NO'}
    `.trim();

    CryptoLog.update('success', result.match ? 'Secrets match!' : 'Failed');
  });

  // ── DB Inspector ────────────────────────────────────────────
  function refreshDBInspector() {
    const pre = document.getElementById('db-raw-dump');
    if (!pre) return;
    const dump = DB.getRawDump();
    pre.textContent = JSON.stringify(dump, null, 2);
  }

  document.getElementById('btn-db-refresh')?.addEventListener('click', refreshDBInspector);
  document.getElementById('btn-db-clear')?.addEventListener('click', () => {
    if (confirm('Are you sure you want to delete all users and posts?')) {
      DB.clearAll();
      refreshDBInspector();
      if (Auth.isLoggedIn()) {
        Auth.logout();
        switchView('view-auth');
        updateNav();
      }
    }
  });
});
