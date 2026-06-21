/**
 * ══════════════════════════════════════════════════════════════
 *  CRYPTO ENGINE  ·  CryptoVault
 * ══════════════════════════════════════════════════════════════
 *  Lab 2 — Custom HMAC   : hmac_custom(message, key)
 *                          verify_hmac(received_message, received_hmac, key)
 *  Lab 3 — PKCS#7 Padding: pad_text / unpad_text  (DES block size logic)
 *  Lab 4 — AES-CBC       : encrypt(pt, key, mode=2, iv) / decrypt(...)
 * ══════════════════════════════════════════════════════════════
 */
const CryptoEngine = (() => {

  /* ── Hex helpers ─────────────────────────────────────────────── */
  const toHex  = b => Array.from(b).map(x => x.toString(16).padStart(2,'0')).join('');
  const fromHex = h => new Uint8Array(h.match(/.{2}/g).map(b => parseInt(b,16)));
  const randBytes = n => crypto.getRandomValues(new Uint8Array(n));

  /* ── SHA-256 helper ──────────────────────────────────────────── */
  async function sha256(data) {
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
    return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  }

  /* ══════════════════════════════════════════════════════════════
   *  LAB 3 — PKCS#7 Padding  (pad_text / unpad_text)
   * ══════════════════════════════════════════════════════════════ */
  function pkcs7Pad(data, blockSize = 16) {
    // Lab 3: padding_length = blockSize - (len(text) % blockSize)
    //        padding = bytes([padding_length]) * padding_length
    const padLen = blockSize - (data.length % blockSize);
    const out = new Uint8Array(data.length + padLen);
    out.set(data);
    out.fill(padLen, data.length);
    return out;
  }

  function pkcs7Unpad(data) {
    // Lab 3: padding_length = padded_text[-1]
    const padLen = data[data.length - 1];
    return data.slice(0, data.length - padLen);
  }

  /* ══════════════════════════════════════════════════════════════
   *  LAB 4 — AES-CBC  (mode=2 from encrypt/decrypt functions)
   *  Web Crypto implements the exact same algorithm as PyCryptodome
   * ══════════════════════════════════════════════════════════════ */
  async function deriveAESKey(password, saltBytes) {
    // Derive 128-bit AES-CBC key using PBKDF2 (HMAC-SHA256 × 10,000)
    const keyMat = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations: 10000, hash: 'SHA-256' },
      keyMat,
      { name: 'AES-CBC', length: 128 },
      true, ['encrypt','decrypt']);
  }

  async function aesCBCEncrypt(plaintext, aesKey, label = '') {
    // Lab 4: encrypt(pt, key, mode=2, iv)  ←  CBC mode
    const iv  = randBytes(16);                        // random 16-byte IV
    const enc = new TextEncoder().encode(plaintext);
    CryptoLog.add('encrypt', `AES-CBC [Lab 4]${label ? ' · ' + label : ''}`,
      plaintext.slice(0,24), '...', 'processing');
    const ct = await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, aesKey, enc);
    const result = { iv: toHex(iv), ciphertext: toHex(new Uint8Array(ct)) };
    CryptoLog.update('success', result.ciphertext.slice(0,28));
    return result;
  }

  async function aesCBCDecrypt(encObj, aesKey, label = '') {
    // Lab 4: decrypt(ct, key, mode=2, iv)
    const iv = fromHex(encObj.iv);
    const ct = fromHex(encObj.ciphertext);
    CryptoLog.add('decrypt', `AES-CBC [Lab 4]${label ? ' · ' + label : ''}`,
      encObj.ciphertext.slice(0,24), '...', 'processing');
    const pt = await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, aesKey, ct);
    const text = new TextDecoder().decode(pt);
    CryptoLog.update('success', text.slice(0,28));
    return text;
  }

  /* ══════════════════════════════════════════════════════════════
   *  LAB 2 — Custom HMAC  (exact translation of Python code)
   *
   *  Python:
   *    def hmac_custom(message, key):
   *        step1 = key + message.encode()
   *        hash1 = hashlib.sha256(step1).digest()
   *        step3 = key + hash1
   *        final_hash = hashlib.sha256(step3).digest()
   *        return binascii.hexlify(final_hash).decode()
   * ══════════════════════════════════════════════════════════════ */
  async function hmacCustom(message, keyBytes) {
    const msgBytes = typeof message === 'string'
      ? new TextEncoder().encode(message) : message;

    // step1 = key + message.encode()
    const step1 = new Uint8Array([...keyBytes, ...msgBytes]);
    // hash1 = hashlib.sha256(step1).digest()
    const hash1 = await sha256(step1);
    // step3 = key + hash1
    const step3 = new Uint8Array([...keyBytes, ...hash1]);
    // final_hash = hashlib.sha256(step3).digest()
    const finalHash = await sha256(step3);
    return toHex(finalHash);
  }

  /* Lab 2: verify_hmac(received_message, received_hmac, key) */
  async function verifyHMAC(message, expectedMAC, keyBytes) {
    const computed = await hmacCustom(message, keyBytes);
    return computed === expectedMAC;
  }

  /* ── Password hashing (iterated SHA-256 with salt) ──────────── */
  async function hashPassword(password, saltBytes) {
    // SHA-256(salt ‖ password) iterated 1000× (educational; production uses more)
    let buf = new Uint8Array([...saltBytes, ...new TextEncoder().encode(password)]);
    for (let i = 0; i < 1000; i++) buf = await sha256(buf);
    return toHex(buf);
  }

  /* ── Derive MAC key from AES key raw bytes ───────────────────── */
  async function deriveMACKey(aesKey) {
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', aesKey));
    return await sha256(raw);  // 32-byte MAC key, different from AES key
  }

  return {
    toHex, fromHex, randBytes, sha256,
    pkcs7Pad, pkcs7Unpad,
    deriveAESKey, aesCBCEncrypt, aesCBCDecrypt,
    hmacCustom, verifyHMAC,
    hashPassword, deriveMACKey
  };
})();
