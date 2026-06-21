/**
 * ══════════════════════════════════════════════════════════════
 *  ENCRYPTED DATABASE  ·  CryptoVault
 *  All values stored as hex ciphertext — attacker sees nothing.
 * ══════════════════════════════════════════════════════════════
 */
const DB = (() => {
  const USERS_KEY = 'cv_users';
  const POSTS_KEY = 'cv_posts';

  function getUsers() {
    try { return JSON.parse(localStorage.getItem(USERS_KEY) || '{}'); }
    catch { return {}; }
  }

  function saveUser(username, record) {
    const users = getUsers();
    users[username] = record;
    localStorage.setItem(USERS_KEY, JSON.stringify(users));
  }

  function getUser(username) {
    return getUsers()[username] || null;
  }

  function getPosts() {
    try { return JSON.parse(localStorage.getItem(POSTS_KEY) || '[]'); }
    catch { return []; }
  }

  function savePost(post) {
    const posts = getPosts();
    posts.unshift(post);          // newest first
    localStorage.setItem(POSTS_KEY, JSON.stringify(posts));
  }

  function getRawDump() {
    // Returns everything in localStorage for the DB Inspector view
    const dump = {};
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k.startsWith('cv_')) {
        try { dump[k] = JSON.parse(localStorage.getItem(k)); }
        catch { dump[k] = localStorage.getItem(k); }
      }
    }
    return dump;
  }

  function clearAll() {
    localStorage.removeItem(USERS_KEY);
    localStorage.removeItem(POSTS_KEY);
  }

  return { getUsers, saveUser, getUser, getPosts, savePost, getRawDump, clearAll };
})();
