// Stands between the viewer and the server: whatever the viewer asks for under app/ or /api/ is fetched encrypted, checked, decrypted and handed over as if it had been there all along.
importScripts('vault.js');
const HOME = self.registration.scope, APP = new URL('app/', HOME).href, STORE = 'files ' + HOME, TYPES = { html: 'text/html', js: 'text/javascript', json: 'application/json', glb: 'model/gltf-binary', jpg: 'image/jpeg', png: 'image/png', webp: 'image/webp' };
let now = null;                                              // { key, files }: what the site holds, read again whenever the viewer is opened
const load = async () => {
  const [key, site] = await Promise.all([Vault.recall(HOME), fetch(`${HOME}site.json?${Date.now()}`, { cache: 'no-store' }).then((r) => r.json())]); if (!key) return null;
  const r = await fetch(`${HOME}files/${site.list}`); if (!r.ok) throw new Error('list');
  const { files } = JSON.parse(new TextDecoder().decode(await Vault.read(key, site.list, r.body)));
  return { key, files };
};
const ready = (again) => { if (again || !now) { const p = load().then((x) => { if (!x) now = null; return x; }, (e) => { now = null; throw e; }); now = p; } return now; };

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('message', (e) => {
  if (e.data === 'fresh') now = null;
  if (e.data === 'lock') e.waitUntil((async () => {
    now = null; await Vault.forget(HOME); await caches.delete(STORE);
    for (const c of await self.clients.matchAll()) if (c.url.startsWith(APP)) await c.navigate(HOME).catch(() => {});
  })());
});
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url); if (u.origin !== location.origin) return;
  const path = u.href.split(/[?#]/)[0], api = u.pathname.startsWith('/api/') ? u.pathname.slice(5) : path.startsWith(APP + 'api/') ? path.slice(APP.length + 4) : null;
  if (api !== null) e.respondWith(answer(e, 'api/' + api, true)); else if (path.startsWith(APP)) e.respondWith(answer(e, decodeURIComponent(path.slice(APP.length)) || 'index.html', false));
});
async function answer(e, path, api) {
  if (e.request.method !== 'GET') return new Response('', { status: 403 });
  let site; const page = e.request.mode === 'navigate';
  try { site = await ready(page); } catch { site = null; }
  if (!site) return page ? Response.redirect(HOME + new URL(e.request.url).search) : new Response('', { status: 401 });
  const f = Object.hasOwn(site.files, path) ? site.files[path] : null;
  if (!f) return api && path !== 'api/diag' ? Response.json({ items: [] }) : new Response('', { status: 404 });      // lists that are not published are empty
  try {
    const r = await sealed(e, f.name, site);
    return new Response(whole(Vault.open(site.key, f.name, r.body), f.name), { headers: { 'Content-Type': TYPES[path.split('.').pop()] || (api ? TYPES.json : 'application/octet-stream'), 'X-File-Size': f.size, 'Cache-Control': 'no-store' } });
  } catch { return new Response('', { status: 502 }); }
}
// a file that turns out damaged is not kept: the next try fetches it again
function whole(stream, name) {
  const from = stream.getReader();
  return new ReadableStream({
    async pull(to) { try { const { done, value } = await from.read(); if (done) to.close(); else to.enqueue(value); } catch (x) { await (await caches.open(STORE)).delete(`${HOME}files/${name}`).catch(() => {}); to.error(x); } },
    cancel: (why) => from.cancel(why),
  });
}
// encrypted files stay in this browser, still encrypted, until the site no longer has them
async function sealed(e, name, site) {
  const url = `${HOME}files/${name}`, store = await caches.open(STORE).catch(() => null), had = store && await store.match(url);
  if (had) return had;
  const r = await fetch(url, { cache: 'no-store' }); if (!r.ok) throw new Error(r.status);
  if (store) e.waitUntil(store.put(url, r.clone()).then(() => tidy(store, site)).catch(() => {}));      // no room: next time from the server again
  return r;
}
async function tidy(store, site) {
  if (site.tidied) return; site.tidied = true; const names = new Set(Object.values(site.files).map((f) => f.name));
  for (const q of await store.keys()) if (!names.has(q.url.split('/').pop())) await store.delete(q);
}
