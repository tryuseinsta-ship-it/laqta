// لَقطة — Laqta: paste a public page link, get its images and a short summary.
// Single-file Node.js server. No npm install needed. Requires Node 18+.
// Run:  node laqta.mjs        then open  http://localhost:8080
// Port: PORT=3000 node laqta.mjs
//
// Safety model (do not weaken):
// - Only http/https page URLs, no credentials in the URL, no non-default ports.
// - Hostname is resolved with DNS and EVERY resolved address must be public;
//   the connection is then made to that validated address, so DNS cannot flip
//   to a private address afterwards.
// - Redirects are followed manually, at most 4 hops, and every hop is
//   re-validated the same way before any request is sent to it.
// - Fetches are bounded: 4 MiB per page, 5 MiB per image, 15 s per request.
// - No cookies or credentials are ever sent. Fetched markup is parsed as text
//   and is never executed; the client renders everything with textContent.

import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns/promises';
import net from 'node:net';
import { URL } from 'node:url';

const PORT = Number(process.env.PORT || 8080);
const MAX_HTML = 4 * 1024 * 1024;
const MAX_IMG = 5 * 1024 * 1024;
const REQ_TIMEOUT_MS = 15000;
const MAX_REDIRECTS = 4;
const MAX_IMAGES = 60;
const MAX_PER_DAY = Number(process.env.LAQTA_MAX_PER_DAY || 500); // global extraction cap per UTC day
const UA = 'Laqta/1.0 (+self-hosted page reader)';

// ---------- validation ----------

class UserError extends Error {} // message is safe to show the user

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    const [a, b] = p;
    if (a === 0 || a === 10 || a === 127) return true;              // this host, private, loopback
    if (a === 169 && b === 254) return true;                        // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;               // private
    if (a === 192 && b === 168) return true;                        // private
    if (a === 100 && b >= 64 && b <= 127) return true;              // CGNAT
    if (a === 192 && b === 0) return true;                          // IETF protocol assignments
    if (a === 198 && (b === 18 || b === 19)) return true;           // benchmarking
    if (a === 198 && b === 51) return true;                         // documentation
    if (a === 203 && b === 0) return true;                          // documentation
    if (a >= 224) return true;                                      // multicast / reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    const s = ip.toLowerCase();
    if (s === '::' || s === '::1') return true;
    if (s.startsWith('fc') || s.startsWith('fd')) return true;      // unique local
    if (s.startsWith('fe80') || s.startsWith('fe90') || s.startsWith('fea0') || s.startsWith('feb0')) return true; // link-local
    if (s.startsWith('::ffff:')) {                                  // IPv4-mapped
      const v4 = s.slice(7);
      if (net.isIPv4(v4)) return isPrivateIp(v4);
      return true;                                                  // hex form: treat as unknown
    }
    if (s.startsWith('ff')) return true;                            // multicast
    return false;
  }
  return true; // not an IP we understand: refuse
}

function parsePublicHttpUrl(str) {
  let u;
  try { u = new URL(str); } catch { throw new UserError('اللينك مش مفهوم. الصق لينك صفحة كامل يبدأ بـ https'); }
  if (u.protocol !== 'https:' && u.protocol !== 'http:')
    throw new UserError('نوع اللينك ده مش مدعوم. استخدم لينك http أو https');
  if (u.username || u.password)
    throw new UserError('استخدم لينك من غير بيانات دخول');
  if (u.port && u.port !== '80' && u.port !== '443')
    throw new UserError('استخدم لينك من غير رقم منفذ');
  u.hash = '';
  return u;
}

async function resolvePublic(hostname) {
  if (net.isIP(hostname)) {
    if (isPrivateIp(hostname)) throw new UserError('العنوان ده مش متاح');
    return { address: hostname, family: net.isIPv6(hostname) ? 6 : 4 };
  }
  let addrs;
  try {
    addrs = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new UserError('مقدرناش نوصل للموقع ده. اتأكد من اللينك');
  }
  if (!addrs.length) throw new UserError('مقدرناش نوصل للموقع ده. اتأكد من اللينك');
  for (const a of addrs) {
    if (isPrivateIp(a.address)) throw new UserError('العنوان ده مش متاح');
  }
  return addrs[0];
}

// ---------- bounded, validated fetching ----------

function rawRequest(u, address, family, accept, deadline) {
  return new Promise((resolve, reject) => {
    const isTls = u.protocol === 'https:';
    const mod = isTls ? https : http;
    const remaining = deadline - Date.now();
    if (remaining <= 0) { reject(new UserError('الموقع خد وقت طويل')); return; }
    const opts = {
      host: address,
      port: u.port ? Number(u.port) : (isTls ? 443 : 80),
      path: (u.pathname || '/') + (u.search || ''),
      method: 'GET',
      family,
      timeout: remaining,
      headers: {
        'Host': u.host,
        'User-Agent': UA,
        'Accept': accept,
        'Accept-Language': 'ar,en;q=0.8',
        'Accept-Encoding': 'identity',
        'Connection': 'close',
      },
    };
    if (isTls) opts.servername = u.hostname;
    const req = mod.request(opts, (res) => resolve(res));
    req.on('timeout', () => { req.destroy(new UserError('الموقع خد وقت طويل')); });
    req.on('error', () => { reject(new UserError('مقدرناش نوصل للموقع ده')); });
    req.end();
  });
}

function readBody(res, maxBytes, deadline) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    const timer = setInterval(() => {
      if (Date.now() > deadline) {
        clearInterval(timer);
        res.destroy();
        reject(new UserError('الموقع خد وقت طويل'));
      }
    }, 250);
    res.on('data', (c) => {
      total += c.length;
      if (total > maxBytes) {
        clearInterval(timer);
        res.destroy();
        reject(new UserError('الصفحة أكبر من الحد المسموح'));
        return;
      }
      chunks.push(c);
    });
    res.on('end', () => { clearInterval(timer); resolve(Buffer.concat(chunks)); });
    res.on('error', () => { clearInterval(timer); reject(new UserError('مقدرناش نوصل للموقع ده')); });
  });
}

// Fetch a URL after full validation; follow redirects manually with the same
// validation on every hop. Returns { buffer, contentType, finalUrl }.
async function fetchValidated(urlStr, { accept, maxBytes }) {
  const deadline = Date.now() + REQ_TIMEOUT_MS;
  let current = urlStr;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const u = parsePublicHttpUrl(current);
    const { address, family } = await resolvePublic(u.hostname);
    const res = await rawRequest(u, address, family, accept, deadline);
    const code = res.statusCode || 0;
    if (code >= 300 && code < 400 && res.headers.location) {
      res.resume();
      let next;
      try { next = new URL(res.headers.location, u).href; }
      catch { throw new UserError('الموقع بيحوّل لعنوان مش مفهوم'); }
      current = next;
      continue;
    }
    if (code !== 200) {
      res.resume();
      throw new UserError('الموقع رد بخطأ (HTTP ' + code + ')');
    }
    const buffer = await readBody(res, maxBytes, deadline);
    return { buffer, contentType: String(res.headers['content-type'] || ''), finalUrl: u.href };
  }
  throw new UserError('الموقع بيحوّل لعناوين كتير');
}

// ---------- HTML extraction (text parsing only; nothing is executed) ----------

function decodeHtml(buffer, contentType) {
  let charset = /charset=([\w-]+)/i.exec(contentType)?.[1];
  if (!charset) {
    const head = buffer.subarray(0, 4096).toString('latin1');
    charset = /<meta[^>]+charset=["']?([\w-]+)/i.exec(head)?.[1];
  }
  try {
    return new TextDecoder((charset || 'utf-8').toLowerCase()).decode(buffer);
  } catch {
    return new TextDecoder('utf-8').decode(buffer);
  }
}

const ENT = { amp: '&', quot: '"', apos: "'", lt: '<', gt: '>', nbsp: ' ' };
function decodeEntities(s) {
  return s.replace(/&(#x?[0-9a-f]+|\w+);/gi, (m, g) => {
    if (g[0] === '#') {
      const n = g[1] === 'x' || g[1] === 'X' ? parseInt(g.slice(2), 16) : parseInt(g.slice(1), 10);
      return Number.isFinite(n) && n > 0 && n <= 0x10FFFF ? String.fromCodePoint(n) : m;
    }
    return ENT[g.toLowerCase()] ?? m;
  });
}

function attrs(tag) {
  const out = {};
  const re = /([a-zA-Z][\w:-]*)\s*=\s*("([^"]*)"|'([^']*)'|[^\s>]+)/g;
  let m;
  while ((m = re.exec(tag))) out[m[1].toLowerCase()] = decodeEntities(m[3] ?? m[4] ?? m[5] ?? '');
  return out;
}

function absolute(ref, base) {
  if (!ref) return null;
  ref = ref.trim();
  if (!ref || ref.startsWith('data:') || ref.startsWith('blob:') || ref.startsWith('javascript:')) return null;
  try {
    const u = new URL(ref, base);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    u.hash = '';
    return u.href;
  } catch { return null; }
}

function extractPage(html, finalUrl) {
  const base = (() => {
    const b = /<base[^>]*>/i.exec(html);
    if (b) { const h = attrs(b[0]).href; const a = absolute(h, finalUrl); if (a) return a; }
    return finalUrl;
  })();

  let title = '', siteName = '', description = '';
  const metas = html.match(/<meta\b[^>]*>/gi) || [];
  for (const t of metas) {
    const a = attrs(t);
    const key = (a.property || a.name || '').toLowerCase();
    const c = a.content || '';
    if (!c) continue;
    if (key === 'og:title' && !title) title = c;
    else if (key === 'og:site_name' && !siteName) siteName = c;
    else if ((key === 'og:description' || key === 'description' || key === 'twitter:description') && !description) description = c;
  }
  if (!title) {
    const t = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
    if (t) title = decodeEntities(t[1].replace(/<[^>]+>/g, '')).trim();
  }
  title = title.trim().slice(0, 200);
  description = description.trim().slice(0, 600);

  const images = [];
  const seen = new Set();
  const push = (ref) => {
    const a = absolute(ref, base);
    if (!a) return;
    if (seen.has(a)) return;
    seen.add(a);
    // Merge the same photo referenced at different sizes (e.g. /thumb/.../800px-x.jpg).
    let dedupe = a;
    try {
      const iu = new URL(a);
      const seg = decodeURIComponent(iu.pathname.split('/').pop() || '');
      const name = seg.replace(/^\d+px-/, '');
      if (name) dedupe = iu.hostname + '|' + name;
    } catch { /* keep full URL */ }
    if (seen.has(dedupe)) return;
    seen.add(dedupe);
    images.push(a);
  };
  for (const t of metas) {
    const a = attrs(t);
    const key = (a.property || a.name || '').toLowerCase();
    if (key === 'og:image' || key === 'og:image:url' || key === 'twitter:image' || key === 'twitter:image:src') push(a.content);
  }
  const imgTags = html.match(/<img\b[^>]*>/gi) || [];
  for (const t of imgTags) { const a = attrs(t); push(a.src); if (a.srcset) push(a.srcset.split(',')[0]?.trim().split(/\s+/)[0]); }
  const srcTags = html.match(/<source\b[^>]*>/gi) || [];
  for (const t of srcTags) { const a = attrs(t); if (a.srcset) push(a.srcset.split(',')[0]?.trim().split(/\s+/)[0]); }

  let summary = description;
  if (!summary) {
    const cleaned = html
      .replace(/<script\b[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style\b[\s\S]*?<\/style>/gi, ' ')
      .replace(/<noscript\b[\s\S]*?<\/noscript>/gi, ' ')
      .replace(/<template\b[\s\S]*?<\/template>/gi, ' ')
      .replace(/<!--[\s\S]*?-->/g, ' ');
    const ps = cleaned.match(/<p\b[^>]*>[\s\S]*?<\/p>/gi) || [];
    for (const p of ps) {
      const txt = decodeEntities(p.replace(/<[^>]+>/g, ' '))
        .replace(/\s+/g, ' ')
        .replace(/\s+([,.!?;:،؟])/g, '$1')
        .trim();
      if (txt.length < 60) continue;
      // Skip paragraphs that are really data blobs (JSON, wikitext, code).
      if (/[{}<>]|\\n|"[\w-]+":/.test(txt)) continue;
      const letters = (txt.match(/[A-Za-z\u0600-\u06FF\u0400-\u04FF]/g) || []).length;
      if (letters / txt.length < 0.45) continue;
      summary = txt;
      break;
    }
  }
  if (summary.length > 320) {
    summary = summary.slice(0, 320);
    const sp = summary.lastIndexOf(' ');
    if (sp > 200) summary = summary.slice(0, sp);
    summary += '…';
  }

  let host = '';
  try { host = new URL(finalUrl).hostname.replace(/^www\./, ''); } catch { /* keep empty */ }
  return {
    title,
    site: siteName ? `${siteName} · ${host}` : host,
    summary,
    images: images.slice(0, MAX_IMAGES),
    finalUrl,
  };
}

// ---------- rate limiting (per client IP, in memory) ----------

let dayStamp = '';
let dayCount = 0;
function dayAllowed() {
  const d = new Date().toISOString().slice(0, 10);
  if (d !== dayStamp) { dayStamp = d; dayCount = 0; }
  dayCount++;
  return dayCount <= MAX_PER_DAY;
}

const buckets = new Map();
function allowed(ip, key, limit, windowMs) {
  const k = key + '|' + ip;
  const now = Date.now();
  let b = buckets.get(k);
  if (!b || now - b.start > windowMs) { b = { start: now, n: 0 }; buckets.set(k, b); }
  b.n++;
  if (buckets.size > 5000) buckets.clear();
  return b.n <= limit;
}

// ---------- client page ----------

const CLIENT = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<title>لَقطة | صور وملخص صفحة</title>
<style>
  :root{--bg:#0d0f1a;--card:#161a2e;--line:#2a3055;--txt:#eef0ff;--dim:#9aa0c3;--acc:#7c6cff;--acc2:#4dd0c4;--bad:#ff6b81;}
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:radial-gradient(1200px 600px at 80% -10%,#1b2050 0%,var(--bg) 55%) fixed,var(--bg);color:var(--txt);min-height:100vh;padding:0 14px 48px}
  .wrap{max-width:760px;margin:0 auto}
  header{padding:32px 0 16px;text-align:center}
  h1{font-size:30px;letter-spacing:.5px}
  .sub{color:var(--dim);font-size:14px;margin-top:6px}
  form{display:flex;gap:8px;margin:18px 0 8px}
  input{flex:1;min-width:0;background:var(--card);border:1px solid var(--line);border-radius:12px;color:var(--txt);padding:13px 14px;font-size:15px;direction:ltr;text-align:left}
  input:focus{outline:2px solid var(--acc);outline-offset:-1px}
  button{background:var(--acc);border:0;border-radius:12px;color:#fff;font-size:15px;font-weight:600;padding:0 18px;cursor:pointer;white-space:nowrap}
  button:disabled{opacity:.55;cursor:default}
  .msg{border-radius:12px;padding:11px 13px;font-size:14px;margin:10px 0;display:none}
  .msg.show{display:block}
  .msg.err{background:#3a1522;border:1px solid #6b2438;color:#ffb9c6}
  .msg.info{background:var(--card);border:1px solid var(--line);color:var(--dim)}
  .meta{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 15px;margin:14px 0 4px;display:none}
  .meta.show{display:block}
  .meta h2{font-size:17px;line-height:1.5;word-break:break-word}
  .site{color:var(--acc2);font-size:12.5px;margin:5px 0 0;direction:ltr;text-align:right}
  .sum{color:#c9cdea;font-size:14px;line-height:1.8;margin-top:9px}
  .count{color:var(--dim);font-size:13px;margin:12px 2px}
  .grid{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-top:6px}
  @media (max-width:520px){.grid{grid-template-columns:repeat(2,1fr)}}
  .cell{position:relative;display:block;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden;aspect-ratio:1/1}
  .cell img{width:100%;height:100%;object-fit:cover;display:block}
  .cell.tile{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;padding:8px;text-decoration:none}
  .cell.tile .th{color:var(--acc2);font-size:11px;direction:ltr;word-break:break-all;text-align:center}
  .cell.tile .tic{font-size:20px}
  footer{color:var(--dim);font-size:12px;line-height:1.9;margin-top:26px;border-top:1px solid var(--line);padding-top:14px}
  .spin{display:inline-block;width:14px;height:14px;border:2px solid var(--dim);border-top-color:transparent;border-radius:50%;animation:r .8s linear infinite;vertical-align:-2px;margin-left:6px}
  @keyframes r{to{transform:rotate(360deg)}}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>لَقطة</h1>
    <p class="sub">الصق لينك أي صفحة عامة، وهتشوف صورها وملخص قصير ليها</p>
  </header>
  <form id="f">
    <input id="u" type="url" inputmode="url" placeholder="https://example.com/article" autocomplete="off" required>
    <button id="b" type="submit">لَقطة</button>
  </form>
  <div id="m" class="msg"></div>
  <section id="meta" class="meta">
    <h2 id="t"></h2>
    <p id="s" class="site"></p>
    <p id="d" class="sum"></p>
  </section>
  <div id="c" class="count"></div>
  <div id="g" class="grid"></div>
  <footer>
    الصفحات العامة بس. السيرفر بتاعك هو اللي بيقرأ الصفحة، مفيش طرف تالت.
    الحدود: ٦٠ صورة، والصفحة لحد ٤ ميجا. مفيش تشغيل لأي كود من الصفحة المقروءة.
  </footer>
</div>
<script>
const f=document.getElementById('f'),u=document.getElementById('u'),b=document.getElementById('b');
const m=document.getElementById('m'),meta=document.getElementById('meta'),g=document.getElementById('g'),c=document.getElementById('c');
const t=document.getElementById('t'),s=document.getElementById('s'),d=document.getElementById('d');
function say(txt,kind){m.textContent=txt;m.className='msg show '+kind;}
function clearAll(){m.className='msg';meta.className='meta';g.textContent='';c.textContent='';}
async function run(url){
  clearAll();
  b.disabled=true;
  const sp=document.createElement('span');sp.className='spin';
  m.textContent='';m.className='msg show info';m.append('بنقرأ الصفحة');m.appendChild(sp);
  try{
    const r=await fetch('/api/extract?url='+encodeURIComponent(url));
    const data=await r.json();
    if(!data.ok){say(data.error||'حصل خطأ','err');return;}
    m.className='msg';
    t.textContent=data.title||data.finalUrl;t.dir='auto';
    s.textContent=data.site||'';
    d.textContent=data.summary||'';d.dir='auto';
    meta.className='meta show';
    if(!data.images.length){say('الصفحة اتقريت، بس ملقيناش فيها صور.','info');return;}
    let shown=0,links=0,left=data.images.length;
    const done=()=>{c.textContent=shown+' صورة ظاهرة · '+links+' لينك صورة'+(left>0?' · بيحمّل…':'');};
    done();
    for(const src of data.images){
      const a=document.createElement('a');a.className='cell';a.href=src;a.target='_blank';a.rel='noopener noreferrer';
      const img=document.createElement('img');img.loading='lazy';img.decoding='async';img.alt='';
      a.appendChild(img);
      img.src='/img?u='+encodeURIComponent(src);
      img.onload=()=>{
        left--;
        if(img.naturalWidth<64||img.naturalHeight<64){a.remove();}
        else{shown++;}
        done();
      };
      img.onerror=()=>{
        left--;links++;
        a.classList.add('tile');
        const i=document.createElement('span');i.className='tic';i.textContent='↗';
        const h=document.createElement('span');h.className='th';
        try{h.textContent=new URL(src).hostname;}catch{h.textContent=src;}
        a.append(i,h);
        done();
      };
      g.appendChild(a);
    }
    if(!data.summary)say('الصفحة اتقريت، بس مفيش وصف نستخرجه.','info');
  }catch(e){
    say('مقدرناش نوصل للسيرفر. اتأكد إنه شغّال.','err');
  }finally{
    b.disabled=false;
  }
}
f.addEventListener('submit',(e)=>{e.preventDefault();const v=u.value.trim();if(v)run(v);});
const q=new URLSearchParams(location.search).get('url');
if(q){u.value=q;run(q);}
</script>
</body>
</html>`;

// ---------- HTTP server ----------

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  const ip = String(req.socket.remoteAddress || '');
  let u;
  try { u = new URL(req.url, 'http://localhost'); } catch { sendJson(res, 400, { ok: false, error: 'طلب مش مفهوم' }); return; }

  if (u.pathname === '/' || u.pathname === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(CLIENT);
    return;
  }

  if (u.pathname === '/api/extract') {
    if (!allowed(ip, 'extract', 30, 60000)) { sendJson(res, 429, { ok: false, error: 'طلبات كتير. استنى دقيقة وجرب تاني' }); return; }
    if (!dayAllowed()) { sendJson(res, 429, { ok: false, error: 'وصلنا للحد اليومي. جرب بكرة' }); return; }
    const target = u.searchParams.get('url') || '';
    try {
      const page = await fetchValidated(target, { accept: 'text/html,application/xhtml+xml', maxBytes: MAX_HTML });
      if (page.contentType && !/text\/html|application\/xhtml/i.test(page.contentType))
        throw new UserError('اللينك ده مش صفحة ويب');
      const html = decodeHtml(page.buffer, page.contentType);
      sendJson(res, 200, { ok: true, ...extractPage(html, page.finalUrl) });
    } catch (e) {
      if (e instanceof UserError) sendJson(res, 200, { ok: false, error: e.message });
      else sendJson(res, 200, { ok: false, error: 'مقدرناش نقرأ الصفحة دي' });
    }
    return;
  }

  if (u.pathname === '/img') {
    if (!allowed(ip, 'img', 300, 60000)) { res.writeHead(429); res.end(); return; }
    const target = u.searchParams.get('u') || '';
    try {
      const img = await fetchValidated(target, { accept: 'image/*,*/*;q=0.5', maxBytes: MAX_IMG });
      if (!/^image\//i.test(img.contentType)) { res.writeHead(415); res.end(); return; }
      res.writeHead(200, {
        'Content-Type': img.contentType.split(';')[0],
        'Cache-Control': 'public, max-age=300',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "sandbox; default-src 'none'",
      });
      res.end(img.buffer);
    } catch {
      res.writeHead(404); res.end();
    }
    return;
  }

  sendJson(res, 404, { ok: false, error: 'مش موجود' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('Laqta running on port ' + PORT);
});
