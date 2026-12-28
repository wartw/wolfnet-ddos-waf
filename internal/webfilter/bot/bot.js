// 機器人驗證：在瀏覽器完成一段需要記憶體的運算（scrypt），再把答案交給伺服器。
// 同一個檔案同時用於頁面與背景執行緒。運算參數必須與 pow.go 相同。
'use strict';
(() => {
  const N = 1024, PARTS = 2, STAMP = 1 << 15;
  /** 把文字轉成位元組；這裡的內容都是英數字。 */
  const bytes = s => Uint8Array.from(s, c => c.charCodeAt(0));

  // 不使用 crypto.subtle，因為沒有 HTTPS 的網站無法使用它。
  const K = new Int32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const W = new Int32Array(64);

  /** 計算 SHA-256，回傳 32 個位元組。 */
  function sha256(m) {
    const len = m.length, size = (len + 72) >> 6 << 6, b = new Uint8Array(size), v = new DataView(b.buffer);
    b.set(m);
    b[len] = 128;
    v.setUint32(size - 4, len * 8);
    const s = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    for (let p = 0; p < size; p += 64) {
      for (let i = 0; i < 16; i++) W[i] = v.getInt32(p + i * 4);
      for (let i = 16; i < 64; i++) {
        const x = W[i - 15], y = W[i - 2];
        W[i] = W[i - 16] + W[i - 7] + ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ x >>> 3) + ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ y >>> 10) | 0;
      }
      let a = s[0], c = s[1], d = s[2], e = s[3], f = s[4], g = s[5], h = s[6], j = s[7];
      for (let i = 0; i < 64; i++) {
        const t = j + ((f >>> 6 | f << 26) ^ (f >>> 11 | f << 21) ^ (f >>> 25 | f << 7)) + (f & g ^ ~f & h) + K[i] + W[i] | 0;
        const u = ((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + (a & c ^ a & d ^ c & d) | 0;
        j = h; h = g; g = f; f = e + t | 0; e = d; d = c; c = a; a = t + u | 0;
      }
      s[0] += a; s[1] += c; s[2] += d; s[3] += e; s[4] += f; s[5] += g; s[6] += h; s[7] += j;
    }
    const out = new DataView(new ArrayBuffer(32));
    s.forEach((x, i) => out.setInt32(i * 4, x));
    return new Uint8Array(out.buffer);
  }

  /** PBKDF2-HMAC-SHA256，只做一輪；key 不可超過 64 個位元組。 */
  function pbkdf2(key, salt, len) {
    const inner = new Uint8Array(64 + salt.length + 4).fill(0x36, 0, 64), outer = new Uint8Array(96).fill(0x5c, 0, 64), out = new Uint8Array(len);
    key.forEach((x, i) => { inner[i] ^= x; outer[i] ^= x; });
    inner.set(salt, 64);
    for (let i = 0; i * 32 < len; i++) {
      inner[inner.length - 1] = i + 1; // 長度最多 1024，區塊編號不會超過一個位元組
      outer.set(sha256(inner), 64);
      out.set(sha256(outer), i * 32);
    }
    return out;
  }

  let V;
  const T = new Int32Array(256);
  /** scrypt 的 BlockMix（r = 8），直接改寫 X。展開成區域變數才能被瀏覽器最佳化。 */
  function mix(X) {
    let a = X[240], b = X[241], c = X[242], d = X[243], e = X[244], f = X[245], g = X[246], h = X[247], i = X[248], j = X[249], k = X[250], l = X[251], m = X[252], n = X[253], o = X[254], p = X[255], u = 0;
    for (let s = 0; s < 16; s++) {
      const x = s * 16, y = ((s >> 1) + ((s & 1) << 3)) * 16;
      const A = a ^= X[x], B = b ^= X[x + 1], C = c ^= X[x + 2], D = d ^= X[x + 3], E = e ^= X[x + 4], F = f ^= X[x + 5], G = g ^= X[x + 6], H = h ^= X[x + 7];
      const I = i ^= X[x + 8], J = j ^= X[x + 9], KK = k ^= X[x + 10], L = l ^= X[x + 11], M = m ^= X[x + 12], NN = n ^= X[x + 13], O = o ^= X[x + 14], P = p ^= X[x + 15];
      for (let q = 0; q < 4; q++) {
        u = a + m | 0; e ^= u << 7 | u >>> 25; u = e + a | 0; i ^= u << 9 | u >>> 23; u = i + e | 0; m ^= u << 13 | u >>> 19; u = m + i | 0; a ^= u << 18 | u >>> 14;
        u = f + b | 0; j ^= u << 7 | u >>> 25; u = j + f | 0; n ^= u << 9 | u >>> 23; u = n + j | 0; b ^= u << 13 | u >>> 19; u = b + n | 0; f ^= u << 18 | u >>> 14;
        u = k + g | 0; o ^= u << 7 | u >>> 25; u = o + k | 0; c ^= u << 9 | u >>> 23; u = c + o | 0; g ^= u << 13 | u >>> 19; u = g + c | 0; k ^= u << 18 | u >>> 14;
        u = p + l | 0; d ^= u << 7 | u >>> 25; u = d + p | 0; h ^= u << 9 | u >>> 23; u = h + d | 0; l ^= u << 13 | u >>> 19; u = l + h | 0; p ^= u << 18 | u >>> 14;
        u = a + d | 0; b ^= u << 7 | u >>> 25; u = b + a | 0; c ^= u << 9 | u >>> 23; u = c + b | 0; d ^= u << 13 | u >>> 19; u = d + c | 0; a ^= u << 18 | u >>> 14;
        u = f + e | 0; g ^= u << 7 | u >>> 25; u = g + f | 0; h ^= u << 9 | u >>> 23; u = h + g | 0; e ^= u << 13 | u >>> 19; u = e + h | 0; f ^= u << 18 | u >>> 14;
        u = k + j | 0; l ^= u << 7 | u >>> 25; u = l + k | 0; i ^= u << 9 | u >>> 23; u = i + l | 0; j ^= u << 13 | u >>> 19; u = j + i | 0; k ^= u << 18 | u >>> 14;
        u = p + o | 0; m ^= u << 7 | u >>> 25; u = m + p | 0; n ^= u << 9 | u >>> 23; u = n + m | 0; o ^= u << 13 | u >>> 19; u = o + n | 0; p ^= u << 18 | u >>> 14;
      }
      T[y] = a = a + A | 0; T[y + 1] = b = b + B | 0; T[y + 2] = c = c + C | 0; T[y + 3] = d = d + D | 0; T[y + 4] = e = e + E | 0; T[y + 5] = f = f + F | 0; T[y + 6] = g = g + G | 0; T[y + 7] = h = h + H | 0;
      T[y + 8] = i = i + I | 0; T[y + 9] = j = j + J | 0; T[y + 10] = k = k + KK | 0; T[y + 11] = l = l + L | 0; T[y + 12] = m = m + M | 0; T[y + 13] = n = n + NN | 0; T[y + 14] = o = o + O | 0; T[y + 15] = p = p + P | 0;
    }
    X.set(T);
  }

  /** scrypt(N=1024, r=8, p=1)，回傳結果的前 32 位元。 */
  function scrypt(pass, salt) {
    V = V || new Int32Array(N * 256);
    const key = bytes(pass), raw = pbkdf2(key, bytes(salt), 1024), view = new DataView(raw.buffer), X = new Int32Array(256);
    for (let i = 0; i < 256; i++) X[i] = view.getInt32(i * 4, true);
    for (let i = 0; i < N; i++) { V.set(X, i * 256); mix(X); }
    for (let i = 0; i < N; i++) {
      const at = (X[240] & N - 1) * 256;
      for (let k = 0; k < 256; k++) X[k] ^= V[at + k];
      mix(X);
    }
    for (let i = 0; i < 256; i++) view.setInt32(i * 4, X[i], true);
    return head(pbkdf2(key, raw, 32));
  }
  /** 取出前 32 位元，用來與門檻比較。 */
  const head = b => new DataView(b.buffer).getUint32(0);
  /** 平均嘗試 work 次才會低於的門檻。 */
  const limit = work => Math.min(4294967295, Math.floor(4294967296 / Math.max(1, work)));

  /** 嘗試一小段範圍，回傳找到的數字；沒有時為 -1。 */
  function search(q) {
    for (let i = 0; i < q.count; i++) {
      const n = q.from + i * q.step;
      if ((q.kind === 'stamp' ? head(sha256(bytes(`stamp:${q.seed}:${n}`))) : scrypt(`${q.seed}:${n}`, q.salt)) < q.limit) return n;
    }
    return -1;
  }

  /** 回報這個執行環境看到的瀏覽器資訊，供頁面與背景執行緒比對。 */
  const env = () => [navigator.userAgent, navigator.platform, navigator.hardwareConcurrency, navigator.language].join('|');

  if (typeof document === 'undefined') { // 背景執行緒
    onmessage = e => postMessage(e.data === 'env' ? env() : search(e.data));
    return;
  }

  const zh = /^zh/i.test(navigator.language || 'zh'), el = id => document.getElementById(id), data = document.body.dataset;
  const say = zh ? {
    work: '瀏覽器正在進行一段運算，通常只需要幾秒，完成後會自動進入網站。', click: '請按下面的按鈕，開始確認。', done: '確認完成，正在進入網站。',
    post: '確認完成。你剛才送出的內容還沒有送達，請按下面的按鈕重新送出。', resend: '重新送出', auto: '偵測到自動化瀏覽器，因此無法進入。如果你是使用一般瀏覽器，請把編號告訴網站管理者。',
    cookie: '驗證已完成，但瀏覽器沒有保留結果。請允許這個網站使用 Cookie 後重新整理。', net: '暫時無法完成確認，請重新整理再試一次。',
  } : {
    title: 'Checking that you are not a bot', go: 'I am human, continue', help: 'If you cannot get through, give the site owner this ID: ',
    work: 'Your browser is doing a short calculation. This usually takes a few seconds, then you will enter the site.', click: 'Press the button below to start the check.', done: 'Check complete. Entering the site.',
    post: 'Check complete. The form you just sent has not been delivered yet. Press the button below to send it again.', resend: 'Send again', auto: 'An automated browser was detected, so access is denied. If this is a normal browser, give the ID below to the site owner.',
    cookie: 'The check passed, but your browser did not keep the result. Allow cookies for this site and reload.', net: 'The check could not be completed. Please reload and try again.',
  };
  if (!zh) {
    document.documentElement.lang = 'en';
    document.title = el('title').textContent = say.title;
    el('go').textContent = say.go;
    el('help').textContent = say.help;
  }
  const sleep = ms => new Promise(f => setTimeout(f, ms));
  /** 顯示說明；沒有進度可顯示時收起進度條。 */
  const show = (text, bar) => { el('text').textContent = text; el('bar').hidden = !bar; };
  /** 等待訪客按下按鈕，回傳是否為真實的輸入。 */
  const press = label => new Promise(f => {
    const b = el('go');
    if (label) b.textContent = label;
    b.hidden = false;
    b.addEventListener('click', e => { b.hidden = true; f(e.isTrusted); }, { once: true });
  });

  /** 開啟背景執行緒；瀏覽器不支援時改在頁面計算。 */
  function openPool() {
    const src = document.currentScript.src, pool = [];
    try {
      for (let i = 0; i < Math.min(8, Math.max(1, navigator.hardwareConcurrency || 2)); i++) pool.push(new Worker(src));
    } catch { /* 沒有背景執行緒 */ }
    const local = async q => { await sleep(0); return q === 'env' ? env() : search(q); };
    return pool.length ? pool.map(w => q => new Promise(f => { w.onmessage = e => f(e.data); w.onerror = () => { w.onerror = null; local(q).then(f); }; w.postMessage(q); })) : [local];
  }

  /** 用所有背景執行緒找出一個符合門檻的數字。 */
  async function solve(pool, q, tick) {
    let found = -1;
    await Promise.all(pool.map(async (run, i) => {
      for (let from = i; found < 0; from += q.count * pool.length) {
        const n = await run({ ...q, from, step: pool.length });
        if (n >= 0 && found < 0) found = n;
        tick(q.count);
      }
    }));
    return found;
  }

  /** 收集自動化工具留下的痕跡。只回報是或否，不蒐集可用來追蹤訪客的內容。 */
  async function inspect(pool) {
    const known = ['callPhantom', '_phantom', '__nightmare', 'domAutomation', 'domAutomationController', '_selenium', '__webdriver_evaluate', '__selenium_evaluate', '__driver_evaluate', '__playwright__binding__', '__pwInitScripts', '__puppeteer_evaluation_script__', 'awesomium', 'cdc_adoQpoasnfa76pfcZLmcfl_Array'];
    let software = false;
    try {
      const gl = document.createElement('canvas').getContext('webgl'), x = gl && gl.getExtension('WEBGL_debug_renderer_info');
      software = !gl || !!x && /swiftshader|llvmpipe|softpipe/i.test(gl.getParameter(x.UNMASKED_RENDERER_WEBGL));
    } catch { /* 無法判斷 */ }
    return {
      webdriver: navigator.webdriver === true, globals: known.filter(k => k in window || k in document), agent: navigator.userAgent.slice(0, 512),
      worker: await pool[0]('env') !== env(), patched: Object.getOwnPropertyNames(navigator).length > 0,
      langs: (navigator.languages || []).length, outer: !window.outerWidth && !window.outerHeight, software,
    };
  }

  /** 避免 Cookie 無法保存時不斷重新載入。 */
  function tooMany() {
    try {
      const now = Date.now(), list = JSON.parse(sessionStorage.getItem('scrubd') || '[]').filter(t => now - t < 60000).concat(now);
      sessionStorage.setItem('scrubd', JSON.stringify(list));
      return list.length > 4;
    } catch { return false; }
  }

  /** 送出答案；伺服器忙碌時稍後重試。 */
  async function submit(body) {
    for (let i = 0; i < 6; i++) {
      const r = await fetch('/.scrubd/verify', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      if (r.status !== 503 && r.status !== 429) return r.json();
      await sleep(1000 * (i + 1) + Math.random() * 1000);
    }
    throw new Error('busy');
  }

  async function main() {
    if (!navigator.cookieEnabled) return show(say.cookie);
    const pool = openPool(), probe = await inspect(pool);
    let token = data.token, work = +data.work, click = data.click === 'true';
    for (;;) {
      if (click) { show(say.click); probe.click = await press(); }
      show(say.work, true);
      let done = 0;
      const tick = n => { done += n; el('fill').style.width = 100 * (1 - Math.exp(-1.5 * done / work)) + '%'; };
      const seed = await seedOf(token), nonces = [];
      for (let i = 0; i < PARTS; i++) nonces.push(await solve(pool, { kind: 'work', seed: seed + ':' + i, salt: seed, limit: limit(Math.floor(work / PARTS)), count: 4 }, tick));
      const stamp = await solve(pool, { kind: 'stamp', seed: [seed, ...nonces].join(':'), limit: limit(STAMP), count: 4096 }, () => {});
      const r = await submit({ token, nonces, stamp, probe });
      if (r.ok) break;
      if (r.token) { ({ token, work } = r); click = true; continue; } // 伺服器要求再確認一次
      if (r.error === 'automated') return show(say.auto);
      return tooMany() ? show(say.net) : location.reload();
    }
    if (tooMany()) return show(say.cookie);
    if (data.post === 'true') { show(say.post); await press(say.resend); } else show(say.done, true);
    location.reload();
  }
  /** 由題目算出起點，做法與 powSeed 相同。 */
  const seedOf = async token => Array.from(sha256(bytes(token)).slice(0, 16), x => x.toString(16).padStart(2, '0')).join('');
  main().catch(() => show(say.net));
})();
