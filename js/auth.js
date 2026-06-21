/**
 * ══════════════════════════════════════════════════════════════
 *  AUTHENTICATION MODULE  ·  CryptoVault
 * ══════════════════════════════════════════════════════════════
 *  Req #2  — Encrypt userinfo at rest (AES-CBC, Lab 4)
 *  Req #3  — Password hashed + salted (iterated SHA-256)
 *  Req #4  — Separate verifyCredentials() function
 *  Req #5  — Key Management via KeyManager (Lab 6 RSA + Lab 7 ECC)
 *  Req #7  — Every DB field encrypted (nothing readable without key)
 *  Req #8  — MAC integrity on each record (Lab 2 HMAC)
 * ══════════════════════════════════════════════════════════════
 */
const Auth = (() => {
  /* In-memory session — NEVER stored in localStorage */
  let session = null;

  /* ── Req #4: Separate Credential Check Function ─────────────── */
  async function verifyCredentials(username, password) {
    const user = DB.getUser(username);
    if (!user) throw new Error('Username not found.');

    CryptoLog.add('verify', 'Credential Check [SHA-256 × 1000]',
      username, '...', 'processing');
    const salt = CryptoEngine.fromHex(user.saltHex);
    const computed = await CryptoEngine.hashPassword(password, salt);

    if (computed !== user.passwordHash) {
      CryptoLog.update('error', 'Hash mismatch ✗ — Wrong password');
      throw new Error('Incorrect password.');
    }
    CryptoLog.update('success', 'Hash match ✓ — Credentials verified');
    return true;
  }

  /* ── Registration ────────────────────────────────────────────── */
  async function register(username, password, name, email, bio) {
    if (!username || !password || !name || !email)
      throw new Error('All fields are required.');
    if (DB.getUser(username))
      throw new Error('Username already taken.');

    // ── Step 1: Random salt (Req #3) ──────────────────────────
    const salt    = CryptoEngine.randBytes(16);
    const saltHex = CryptoEngine.toHex(salt);
    CryptoLog.add('hash', 'Salt Generation · crypto.getRandomValues()',
      '16 random bytes', saltHex.slice(0,20), 'success');

    // ── Step 2: Hash password (Req #3) ───────────────────────
    CryptoLog.add('hash', 'Password Hash [SHA-256 × 1000]',
      password.replace(/./g, '•'), '...', 'processing');
    const passwordHash = await CryptoEngine.hashPassword(password, salt);
    CryptoLog.update('success', passwordHash.slice(0,28));

    // ── Step 3: Derive AES session key ───────────────────────
    CryptoLog.add('keygen', 'AES Key Derivation [PBKDF2-SHA256]',
      `salt=${saltHex.slice(0,12)}…`, '...', 'processing');
    const aesKey = await CryptoEngine.deriveAESKey(password, salt);
    const rawKey = new Uint8Array(await crypto.subtle.exportKey('raw', aesKey));
    CryptoLog.update('success', CryptoEngine.toHex(rawKey).slice(0,28));

    // ── Step 4: RSA key pair (Lab 6) ──────────────────────────
    CryptoLog.add('keygen', 'RSA KeyGen [Lab 6] · p,q prime · d=inverse(e,φ)',
      'getPrime(128) × 2', '...', 'processing');
    const rsaKeys = KeyManager.generateRSAKeys();
    CryptoLog.update('success', `e=${rsaKeys.e} | n=${rsaKeys.n.toString().slice(0,18)}…`);

    // ── Step 5: Wrap AES key with RSA public key (Lab 6) ──────
    CryptoLog.add('wrap', 'RSA Wrap AES Key [Lab 6] · c=pow(m,e,n)',
      CryptoEngine.toHex(rawKey).slice(0,24), '...', 'processing');
    const wrappedKey = KeyManager.wrapAESKey(rawKey, rsaKeys);
    CryptoLog.update('success', wrappedKey.slice(0,28));

    // ── Step 6: Encrypt RSA private key with AES (Lab 4) ──────
    const privJson = JSON.stringify({ d: rsaKeys.d.toString(), n: rsaKeys.n.toString() });
    const encPriv  = await CryptoEngine.aesCBCEncrypt(privJson, aesKey, 'RSA private key');

    // ── Step 7: Encrypt all user fields (Req #2, Lab 4) ───────
    const encName  = await CryptoEngine.aesCBCEncrypt(name,    aesKey, 'Full Name');
    const encEmail = await CryptoEngine.aesCBCEncrypt(email,   aesKey, 'Email');
    const encBio   = await CryptoEngine.aesCBCEncrypt(bio||'', aesKey, 'Bio');

    // ── Step 8: Derive MAC key from AES key ───────────────────
    const macKeyBytes = await CryptoEngine.deriveMACKey(aesKey);

    // Build record (no plaintext fields)
    const record = {
      passwordHash, saltHex, wrappedKey,
      rsaPubE: rsaKeys.e.toString(), rsaPubN: rsaKeys.n.toString(),
      encPriv, encName, encEmail, encBio
    };

    // ── Step 9: Compute HMAC integrity tag (Req #8, Lab 2) ────
    CryptoLog.add('sign',
      'HMAC [Lab 2] · mac=SHA256(k‖SHA256(k‖msg))',
      JSON.stringify(record).slice(0,24), '...', 'processing');
    const mac = await CryptoEngine.hmacCustom(JSON.stringify(record), macKeyBytes);
    CryptoLog.update('success', mac.slice(0,28));

    // ── Step 10: Persist encrypted record ─────────────────────
    DB.saveUser(username, { ...record, mac });
    CryptoLog.add('info', 'Record saved to DB (all fields encrypted)',
      username, 'Stored as hex ciphertext only', 'success');

    // ── Set in-memory session ──────────────────────────────────
    session = { username, aesKey, macKeyBytes,
      rsaKeys: { e: rsaKeys.e, d: rsaKeys.d, n: rsaKeys.n } };
    return true;
  }

  /* ── Login ───────────────────────────────────────────────────── */
  async function login(username, password) {
    // Req #4: credential check is a separate function
    await verifyCredentials(username, password);

    const user = DB.getUser(username);
    const salt = CryptoEngine.fromHex(user.saltHex);

    // Re-derive the same AES key from password + salt
    const aesKey = await CryptoEngine.deriveAESKey(password, salt);
    const macKeyBytes = await CryptoEngine.deriveMACKey(aesKey);

    // ── Verify HMAC integrity before decrypting (Lab 2) ────────
    const { mac, ...record } = user;
    CryptoLog.add('verify', 'HMAC Integrity [Lab 2] · verify_hmac()',
      JSON.stringify(record).slice(0,24), '...', 'processing');
    const ok = await CryptoEngine.verifyHMAC(JSON.stringify(record), mac, macKeyBytes);
    if (!ok) {
      CryptoLog.update('error', '❌ Integrity FAILED — Data was tampered!');
      throw new Error('⚠️ Data integrity check failed! Record may have been tampered with.');
    }
    CryptoLog.update('success', 'Integrity ✓ — Record untampered');

    // ── Decrypt RSA private key ─────────────────────────────────
    const privJson = await CryptoEngine.aesCBCDecrypt(user.encPriv, aesKey, 'RSA private key');
    const { d, n } = JSON.parse(privJson);

    // ── Demonstrate RSA unwrap (Lab 6) ──────────────────────────
    CryptoLog.add('unwrap', 'RSA Unwrap AES Key [Lab 6] · m=pow(c,d,n)',
      user.wrappedKey.slice(0,24), '...', 'processing');
    const rsaUnwrapped = KeyManager.unwrapAESKey(user.wrappedKey, { d: BigInt(d), n: BigInt(n) });
    CryptoLog.update('success', CryptoEngine.toHex(rsaUnwrapped).slice(0,28));

    session = { username, aesKey, macKeyBytes,
      rsaKeys: { e: BigInt(user.rsaPubE), d: BigInt(d), n: BigInt(n) } };
    return true;
  }

  function logout() {
    session = null;
    CryptoLog.add('info', 'Session terminated — all keys cleared from memory',
      '—', 'No keys remain', 'success');
  }

  async function getDecryptedProfile() {
    if (!session) return null;
    const user = DB.getUser(session.username);
    const name  = await CryptoEngine.aesCBCDecrypt(user.encName,  session.aesKey, 'Full Name');
    const email = await CryptoEngine.aesCBCDecrypt(user.encEmail, session.aesKey, 'Email');
    const bio   = await CryptoEngine.aesCBCDecrypt(user.encBio,   session.aesKey, 'Bio');
    return { username: session.username, name, email, bio };
  }

  return {
    register, login, logout, verifyCredentials, getDecryptedProfile,
    getSession: () => session,
    isLoggedIn: () => session !== null
  };
})();
