// アルデン戦記 オンラインサーバー
// index.html を配信し、/ws の WebSocket でプレイヤー同士の状態（位置・HP・チャット・攻撃など）を中継する。
// 管理者パスワードは Render の Environment で ADMIN_PASSWORD に設定する（未設定なら管理者機能はオンラインでは使えない）。
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const page = () => fs.readFileSync(path.join(__dirname, 'index.html'));

const origin = (req) => {
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost').split(',')[0].trim();
  const proto = String(req.headers['x-forwarded-proto'] || (host.startsWith('localhost') ? 'http' : 'https')).split(',')[0].trim();
  return proto + '://' + host;
};

const server = http.createServer((req, res) => {
  const url = req.url.split('?')[0];
  if (url === '/' || url === '/index.html') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' });
    res.end(page());
  } else if (url === '/robots.txt') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('User-agent: *\nAllow: /\nSitemap: ' + origin(req) + '/sitemap.xml\n');
  } else if (url === '/sitemap.xml') {
    res.writeHead(200, { 'content-type': 'application/xml; charset=utf-8' });
    res.end('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>' + origin(req) + '/</loc><changefreq>weekly</changefreq></url></urlset>\n');
  } else if (url === '/health') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
  } else {
    res.writeHead(404);
    res.end('not found');
  }
});

const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 16 * 1024 });
const players = new Map(); // id -> presence object
let seq = 0;

function broadcast(msg, except) {
  const s = JSON.stringify(msg);
  for (const c of wss.clients) if (c !== except && c.readyState === 1) c.send(s);
}

function samePw(a) {
  if (!ADMIN_PASSWORD || typeof a !== 'string') return false;
  const x = crypto.createHash('sha256').update(a).digest(), y = crypto.createHash('sha256').update(ADMIN_PASSWORD).digest();
  return crypto.timingSafeEqual(x, y);
}

wss.on('connection', (ws) => {
  if (wss.clients.size > 64) { ws.close(1013, 'full'); return; }
  const id = 'p' + (++seq).toString(36) + Math.random().toString(36).slice(2, 7);
  ws.alive = true;
  ws.admin = false;
  let tries = 0;
  players.set(id, {});
  ws.send(JSON.stringify({ t: 'hello', id, all: [...players.entries()].filter(([k]) => k !== id) }));

  let count = 0, windowStart = Date.now();
  ws.on('pong', () => { ws.alive = true; });
  ws.on('message', (data) => {
    const now = Date.now();
    if (now - windowStart > 1000) { windowStart = now; count = 0; }
    if (++count > 40) return; // 1秒に40回まで
    let m;
    try { m = JSON.parse(data); } catch (e) { return; }
    if (!m) return;
    if (m.t === 'auth') { // 管理者パスワードの確認（1回の接続で5回まで）
      if (++tries > 5) { ws.send(JSON.stringify({ t: 'auth', ok: false, why: 'tries' })); return; }
      ws.admin = samePw(m.pw);
      ws.send(JSON.stringify({ t: 'auth', ok: ws.admin, why: ADMIN_PASSWORD ? (ws.admin ? '' : 'bad') : 'none' }));
      return;
    }
    if (m.t !== 'p' || !m.p || typeof m.p !== 'object' || Array.isArray(m.p)) return;
    if (JSON.stringify(m.p).length > 6000) return;
    // 管理者でない人からの管理者操作・お知らせは捨てる
    if (!ws.admin && Array.isArray(m.p.ev)) m.p.ev = m.p.ev.filter(e => !e || (e.k !== 'admin' && e.k !== 'ann'));
    players.set(id, m.p);
    broadcast({ t: 'p', id, p: m.p }, ws);
  });
  ws.on('close', () => {
    players.delete(id);
    broadcast({ t: 'bye', id });
  });
});

// 切れた接続を掃除する
setInterval(() => {
  for (const c of wss.clients) {
    if (!c.alive) { c.terminate(); continue; }
    c.alive = false;
    c.ping();
  }
}, 30000);

server.listen(PORT, () => console.log('アルデン戦記サーバー起動: http://localhost:' + PORT + (ADMIN_PASSWORD ? '' : '（ADMIN_PASSWORD 未設定：管理者機能は無効）')));
