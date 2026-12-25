// The encryption of the published viewer, the same file for the publisher (Node), the passphrase page and the service worker. WebCrypto only.
//   passphrase + public salt --PBKDF2--> master --HKDF--> one key per file, bound to the file's name
//   a file: gzip, cut into pieces of 1 MB, each AES-256-GCM. A piece's nonce is its number and whether it is the last: pieces cannot be swapped, left out or cut off.
// The name of a file is a keyed hash of its compressed content, so one key never encrypts two different contents, and what did not change keeps its name.
globalThis.Vault = (() => {
  const PIECE = 1 << 20, TAG = 16, text = new TextEncoder(), S = crypto.subtle, hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
  const bytes = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
  // capitals, accents typed in another way, and spaces do not matter
  const tidy = (phrase) => phrase.normalize('NFKC').toLowerCase().trim().replace(/[\s-]+/g, ' ');
  async function master(phrase, salt, rounds) {                // cannot be read out of the browser again, only used
    const p = await S.importKey('raw', text.encode(tidy(phrase)), 'PBKDF2', false, ['deriveBits']);
    const bits = await S.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: bytes(salt), iterations: rounds }, p, 256);
    return S.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  }
  const derive = (m, info, to, use) => S.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: text.encode(info) }, m, to, false, use);
  const fileKey = (m, name, use) => derive(m, 'file ' + name, { name: 'AES-GCM', length: 256 }, [use]);
  const nonce = (i, last) => { const n = new Uint8Array(12); new DataView(n.buffer).setUint32(0, i); n[11] = last ? 1 : 0; return n; };

  async function seal(m, packed) {                             // packed: compressed bytes
    const h = await derive(m, 'names', { name: 'HMAC', hash: 'SHA-256', length: 256 }, ['sign']), name = hex(await S.sign('HMAC', h, packed)).slice(0, 40);
    const key = await fileKey(m, name, 'encrypt'), out = [];
    for (let i = 0, at = 0; ; i++, at += PIECE) {
      const last = at + PIECE >= packed.length;
      out.push(new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv: nonce(i, last) }, key, packed.subarray(at, at + PIECE)))); if (last) break;
    }
    return { name, pieces: out };
  }
  // the stream of a sealed file -> the stream of what was in it. Fails at the first piece that is not as it was sealed
  function open(m, name, stream) {
    const FULL = PIECE + TAG; let key, i = 0, have = [], n = 0;
    const take = (k) => { const all = new Uint8Array(k); let at = 0; while (at < k) { const c = have[0], r = Math.min(c.length, k - at); all.set(c.subarray(0, r), at); at += r; if (r === c.length) have.shift(); else have[0] = c.subarray(r); } n -= k; return all; };
    const next = async (out, last) => out.enqueue(new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv: nonce(i++, last) }, key, take(Math.min(n, FULL)))));
    return stream.pipeThrough(new TransformStream({
      async start() { key = await fileKey(m, name, 'decrypt'); },
      async transform(c, out) { have.push(c); n += c.length; while (n > FULL) await next(out, false); },      // a full piece at the very end may be the last
      flush: (out) => next(out, true),
    })).pipeThrough(new DecompressionStream('gzip'));
  }
  const read = (m, name, stream) => new Response(open(m, name, stream)).arrayBuffer();

  // what this browser remembers: the master key
  const db = (mode, f) => new Promise((ok, no) => {
    const r = indexedDB.open('vault', 1); r.onupgradeneeded = () => r.result.createObjectStore('keys'); r.onerror = () => no(r.error);
    r.onsuccess = () => { const t = r.result.transaction('keys', mode), q = f(t.objectStore('keys')); t.oncomplete = () => { r.result.close(); ok(q.result); }; t.onerror = t.onabort = () => { r.result.close(); no(t.error); }; };
  });
  const remember = (at, key) => db('readwrite', (s) => s.put(key, at)), recall = (at) => db('readonly', (s) => s.get(at)), forget = (at) => db('readwrite', (s) => s.delete(at));
  return { tidy, master, seal, open, read, remember, recall, forget };
})();
