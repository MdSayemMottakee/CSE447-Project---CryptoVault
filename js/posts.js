/**
 * ══════════════════════════════════════════════════════════════
 *  POSTS MODULE  ·  CryptoVault
 *  Req #6 — Users can post/view using encryption and decryption
 *           Post title & body: AES-CBC (Lab 4)
 *           Post integrity:    Custom HMAC (Lab 2)
 * ══════════════════════════════════════════════════════════════
 */
const Posts = (() => {

  async function createPost(title, body) {
    const session = Auth.getSession();
    if (!session) throw new Error('Not logged in.');

    // Encrypt title and body with AES-CBC (Lab 4)
    const encTitle = await CryptoEngine.aesCBCEncrypt(title, session.aesKey, 'Post Title');
    const encBody  = await CryptoEngine.aesCBCEncrypt(body,  session.aesKey, 'Post Body');

    const postData = {
      id       : crypto.randomUUID(),
      author   : session.username,
      encTitle, encBody,
      timestamp: Date.now()
    };

    // MAC over the post record (Lab 2)
    CryptoLog.add('sign', 'HMAC Post [Lab 2] · integrity tag',
      title.slice(0,20), '...', 'processing');
    const mac = await CryptoEngine.hmacCustom(JSON.stringify(postData), session.macKeyBytes);
    CryptoLog.update('success', mac.slice(0,28));

    DB.savePost({ ...postData, mac });
  }

  async function getDecryptedPosts() {
    const session = Auth.getSession();
    if (!session) return [];

    const rawPosts = DB.getPosts();
    const results  = [];

    for (const post of rawPosts) {
      try {
        // Verify MAC before decrypting (Lab 2)
        const { mac, ...postData } = post;
        const ok = await CryptoEngine.verifyHMAC(
          JSON.stringify(postData), mac, session.macKeyBytes);

        if (!ok) {
          results.push({ id: post.id, title: '⚠️ [Integrity Check Failed]',
            body: 'This post may have been tampered with.', author: post.author,
            timestamp: post.timestamp, tampered: true });
          continue;
        }

        // Only decrypt posts authored by the current user (they hold the key)
        if (post.author === session.username) {
          const title = await CryptoEngine.aesCBCDecrypt(post.encTitle, session.aesKey, '');
          const body  = await CryptoEngine.aesCBCDecrypt(post.encBody,  session.aesKey, '');
          results.push({ id: post.id, title, body, author: post.author,
            timestamp: post.timestamp, tampered: false });
        } else {
          results.push({ id: post.id,
            title: '🔐 [Encrypted — authored by another user]',
            body: `Ciphertext: ${post.encTitle.ciphertext.slice(0,32)}…`,
            author: post.author, timestamp: post.timestamp, locked: true });
        }
      } catch {
        results.push({ id: post.id, title: '❌ [Decryption Error]',
          body: '', author: post.author, timestamp: post.timestamp, error: true });
      }
    }
    return results;
  }

  return { createPost, getDecryptedPosts };
})();
