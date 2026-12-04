// Service worker: cho app mở được khi mạng yếu hoặc mất mạng.
// - Trang chính: lấy bản mới từ mạng trước, mất mạng thì dùng bản đã lưu.
// - File dữ liệu/JS/icon cùng trang: dùng bản đã lưu ngay, đồng thời tải bản mới ở nền.
// - /api/ và trang ngoài (Google, font): không đụng tới.
// Đổi VERSION khi muốn xoá bộ nhớ đệm cũ.
const VERSION = 'htmn-v1';
const SHELL = ['/', '/hanzi-writer.min.js', '/manifest.webmanifest', '/icons/icon-192.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(VERSION).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== VERSION).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin || url.pathname.startsWith('/api/')) return;

  if (req.mode === 'navigate') {
    e.respondWith(
      fetch(req)
        .then(res => { const copy = res.clone(); caches.open(VERSION).then(c => c.put('/', copy)); return res; })
        .catch(() => caches.match('/'))
    );
    return;
  }

  e.respondWith(
    caches.open(VERSION).then(async c => {
      const hit = await c.match(req);
      const net = fetch(req).then(res => { if (res.ok) c.put(req, res.clone()); return res; });
      if (hit) { e.waitUntil(net.catch(() => {})); return hit; }
      return net;
    })
  );
});
