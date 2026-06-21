/**
 * ══════════════════════════════════════════════════════════════
 *  KEY MANAGEMENT MODULE  ·  CryptoVault
 * ══════════════════════════════════════════════════════════════
 *  Lab 6 — RSA: key generation, encrypt/decrypt (pow(m,e,n))
 *  Lab 7 — ECC: point_add, scalar_mult, ECDH key exchange
 * ══════════════════════════════════════════════════════════════
 */
const KeyManager = (() => {

  /* ── Shared: BigInt modular exponentiation ─────────────────── */
  function modPow(base, exp, mod) {
    let result = 1n;
    base = ((base % mod) + mod) % mod;
    while (exp > 0n) {
      if (exp & 1n) result = result * base % mod;
      exp >>= 1n;
      base = base * base % mod;
    }
    return result;
  }

  /* ══════════════════════════════════════════════════════════════
   *  LAB 7 — ECC  (direct JS translation of Python notebook)
   *  Parameters: a=2, b=2, p=17, G=(5,1)  [Lab 7, 2nd example]
   * ══════════════════════════════════════════════════════════════ */
  const ECC = {
    a: 2n, b: 2n, p: 17n, G: [5n, 1n],

    // Lab 7: def inverse_mod(self, k): return pow(k, self.p-2, self.p)
    inverseMod(k) {
      return modPow(((k % this.p) + this.p) % this.p, this.p - 2n, this.p);
    },

    // Lab 7: def point_add(self, P, Q): ...
    pointAdd(P, Q) {
      if (P === null) return Q;
      if (Q === null) return P;
      const [x1, y1] = P, [x2, y2] = Q;
      if (x1 === x2 && (y1 + y2) % this.p === 0n) return null;
      let m;
      if (x1 === x2 && y1 === y2) {
        m = (3n * x1 * x1 + this.a) * this.inverseMod(2n * y1) % this.p;
      } else {
        m = (y2 - y1) * this.inverseMod(x2 - x1) % this.p;
      }
      m = ((m % this.p) + this.p) % this.p;
      const x3 = ((m * m - x1 - x2) % this.p + this.p) % this.p;
      const y3 = ((m * (x1 - x3) - y1) % this.p + this.p) % this.p;
      return [x3, y3];
    },

    // Lab 7: def scalar_mult(self, k, P): ...
    scalarMult(k, P) {
      k = BigInt(k);
      let result = null, addend = P;
      while (k > 0n) {
        if (k & 1n) result = this.pointAdd(result, addend);
        addend = this.pointAdd(addend, addend);
        k >>= 1n;
      }
      return result;
    },

    // Lab 7: Full ECDH — Alice computes k_A*B_pub, Bob computes k_B*A_pub
    keyExchange(alicePriv, bobPriv) {
      const aPriv = BigInt(alicePriv), bPriv = BigInt(bobPriv);
      const alicePub  = this.scalarMult(aPriv, this.G);
      const bobPub    = this.scalarMult(bPriv, this.G);
      const aliceShared = this.scalarMult(aPriv, bobPub);
      const bobShared   = this.scalarMult(bPriv, alicePub);
      const match = aliceShared && bobShared &&
                    aliceShared[0] === bobShared[0] && aliceShared[1] === bobShared[1];
      const fmt = pt => pt ? `(${pt[0]}, ${pt[1]})` : 'null';
      return { alicePriv: aPriv.toString(), bobPriv: bPriv.toString(),
               alicePub: fmt(alicePub), bobPub: fmt(bobPub),
               aliceShared: fmt(aliceShared), bobShared: fmt(bobShared),
               G: `(${this.G[0]}, ${this.G[1]})`, p: this.p.toString(), match };
    }
  };

  /* ══════════════════════════════════════════════════════════════
   *  LAB 6 — RSA  (direct JS translation of Python notebook)
   *  Uses pre-computed 128-bit primes (same scale as Lab 6 getPrime(128))
   * ══════════════════════════════════════════════════════════════ */

  // Lab 6: from Crypto.Util.number import inverse  →  Extended Euclidean
  function rsaModInverse(e, phi) {
    let [old_r, r] = [phi, e], [old_s, s] = [0n, 1n];
    while (r !== 0n) {
      const q = old_r / r;
      [old_r, r] = [r, old_r - q * r];
      [old_s, s] = [s, old_s - q * s];
    }
    return old_s < 0n ? old_s + phi : old_s;
  }

  // Lab 6 style: p, q = getPrime(128)  →  pre-computed 128-bit primes for demo speed
  const RSA_P = 269919613886100150391141147573956469841n; // Lab 6 example prime p
  const RSA_Q = 241652064894395921871959145270281812889n; // Lab 6 example prime q

  function generateRSAKeys() {
    // Lab 6: n = p * q;  phi = (p - 1) * (q - 1);  e = 65537;  d = inverse(e, phi)
    const p = RSA_P, q = RSA_Q;
    const n   = p * q;
    const phi = (p - 1n) * (q - 1n);
    const e   = 65537n;       // standard public exponent
    const d   = rsaModInverse(e, phi);
    return { p, q, n, phi, e, d,
             pubKey:  { e: e.toString(), n: n.toString() },
             privKey: { d: d.toString(), n: n.toString() } };
  }

  // Lab 6: c = pow(m, e, n)
  function rsaEncrypt(mBigInt, keys) { return modPow(mBigInt, keys.e, keys.n); }
  // Lab 6: m = pow(c, d, n)
  function rsaDecrypt(cBigInt, keys) { return modPow(cBigInt, keys.d, keys.n); }

  // Wrap AES-128 key bytes (16 bytes = 128-bit integer < n_256bit) with RSA public key
  function wrapAESKey(keyBytes, keys) {
    const hex = Array.from(keyBytes).map(b => b.toString(16).padStart(2,'0')).join('');
    const m = BigInt('0x' + hex);
    const c = rsaEncrypt(m, keys);
    return c.toString(16);
  }

  // Unwrap with RSA private key
  function unwrapAESKey(wrappedHex, keys) {
    const c = BigInt('0x' + wrappedHex);
    const m = rsaDecrypt(c, keys);
    const hex = m.toString(16).padStart(32, '0');
    return new Uint8Array(hex.match(/.{2}/g).map(b => parseInt(b, 16)));
  }

  return { ECC, generateRSAKeys, rsaEncrypt, rsaDecrypt, wrapAESKey, unwrapAESKey, modPow };
})();
