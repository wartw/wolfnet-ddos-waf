// 管理介面前端。所有資料都以 textContent 放進畫面，不使用 innerHTML，
// 因為事件與稽核內容可能包含攻擊者送來的文字。

import { $, h, client, loginForm } from '/shared/ui.js';
import { accessPage } from './access.js';
import { botSection } from './bot.js';
import { dhcpPages } from './dhcp.js';
import { hostPage } from './host.js';
import { networkPages } from './network.js';
import { dnsActions, dnsPages } from './dns.js';
import { logPages } from './logs.js';
import { netguardPage } from './netguard.js';
import { qosPage } from './qos.js';
import { wanPages } from './sdwan.js';
import { settingsPages } from './settings.js';
import { vulnPages } from './vuln.js';
import { scanPanel } from './scan.js';
import { xdrPages } from './xdr.js';

let me = null;          // 目前登入者與啟用的功能
let timer = null;       // 自動更新計時器
let countdown = null;   // 規則確認倒數計時器
let paused = false;     // 重新啟動服務期間停止自動更新
let draft = null;       // 編輯中、尚未套用的防火牆與轉發規則
let unit = 'bps', range = 15; // 趨勢圖的單位與分鐘數

/** 建立 SVG 元素。 */
function svg(tag, props = {}, ...kids) {
  const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(props)) e.setAttribute(k, v);
  e.append(...kids);
  return e;
}

/** 顯示短暫訊息。 */
function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toast.t);
  toast.t = setTimeout(() => t.classList.remove('show'), 5000);
}

/** 呼叫 API；登入失效時回到登入畫面。 */
const api = client(() => showLogin());

/** 執行使用者操作，失敗時顯示原因。 */
async function run(fn, done) {
  try { await fn(); if (done) toast(done); } catch (e) { toast(e.message); }
}

/** 補成兩位數。 */
const pad = n => String(n).padStart(2, '0');
/** 格式化日期時間。 */
const when = s => { const d = new Date(s); return `${d.getMonth() + 1}/${d.getDate()} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
/** 以 K、M、G 縮寫大數字。 */
function short(n, u = '') {
  for (const [v, s] of [[1e12, 'T'], [1e9, 'G'], [1e6, 'M'], [1e3, 'K']]) if (n >= v) return (n / v).toFixed(n / v < 10 ? 1 : 0) + ' ' + s + u;
  return Math.round(n) + (u ? ' ' + u : '');
}
/** 格式化檔案大小。 */
const size = n => n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + ' MB' : Math.ceil(n / 1024) + ' KB';
/** 目前登入者是否為管理員。 */
const isAdmin = () => me.role === 'admin';

/** 建立表格；沒有資料時顯示說明。cols 為 [標題, 取值函式, 樣式]。 */
function table(cols, rows, empty) {
  if (!rows?.length) return h('div', { class: 'scroll' }, h('div', { class: 'empty' }, empty));
  return h('div', { class: 'scroll' }, h('table', {},
    h('thead', {}, h('tr', {}, cols.map(c => h('th', { class: c[2] }, c[0])))),
    h('tbody', {}, rows.map((r, i) => h('tr', {}, cols.map(c => h('td', { class: c[2] }, c[1](r, i) ?? '')))))));
}

/** 頁首：標題、說明與操作按鈕。 */
const head = (title, desc, ...actions) => h('div', { class: 'head' }, h('div', {}, h('h1', {}, title), h('p', { class: 'dim' }, desc)), h('div', { class: 'actions' }, actions));
/** 單一數字卡片。 */
const tile = (k, v, s) => h('div', { class: 'tile' }, h('div', { class: 'k' }, k), h('div', { class: 'v' }, v), h('div', { class: 's' }, s || ''));

/** 繪製流量趨勢圖，含座標軸與游標提示。 */
function chart(points) {
  const now = Date.now() / 1000, from = now - range * 60;
  const ps = (points || []).filter(p => p.t >= from);
  const box = h('div', { class: 'chart panel' });
  const legend = h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'l1' }), '入向流量'), h('span', {}, h('i', { class: 'l2' }), '已丟棄'));
  if (ps.length < 2) { box.append(legend, h('div', { class: 'empty' }, '正在累積流量資料，約 20 秒後開始顯示')); return box; }
  const W = Math.max(320, $('page').clientWidth - 34), H = 240, L = 70, R = 12, T = 14, B = 28;
  const a = 'in_' + unit, b = 'drop_' + unit;
  const raw = Math.max(1, ...ps.map(p => Math.max(p[a], p[b])));
  const mag = 10 ** Math.floor(Math.log10(raw));
  const top = [1, 2, 4, 5, 10].map(m => m * mag).find(v => v >= raw);
  /** 把時間與數值換算成圖上的座標。 */
  const x = t => L + (t - from) / (now - from) * (W - L - R), y = v => T + (1 - v / top) * (H - T - B);
  const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `入向流量趨勢，最高 ${short(raw, unit)}` });
  for (let i = 0; i <= 4; i++) {
    const v = top * i / 4;
    const tx = svg('text', { x: L - 8, y: y(v) + 4, 'text-anchor': 'end' }); tx.textContent = short(v, unit);
    s.append(svg('line', { class: i ? 'gridline' : 'axis', x1: L, x2: W - R, y1: y(v), y2: y(v) }), tx);
  }
  for (let i = 0; i <= 4; i++) {
    const t = from + (now - from) * i / 4, d = new Date(t * 1000);
    const tx = svg('text', { x: x(t), y: H - 8, 'text-anchor': i === 0 ? 'start' : i === 4 ? 'end' : 'middle' });
    tx.textContent = `${pad(d.getHours())}:${pad(d.getMinutes())}`; s.append(tx);
  }
  for (const [k, c] of [[a, 'p1'], [b, 'p2']]) s.append(svg('path', { class: c, d: ps.map((p, i) => (i ? 'L' : 'M') + x(p.t).toFixed(1) + ' ' + y(p[k]).toFixed(1)).join('') }));
  const cross = svg('line', { class: 'cross', y1: T, y2: H - B, visibility: 'hidden' }); s.append(cross);
  const tip = h('div', { class: 'tip', hidden: true });
  s.addEventListener('pointermove', e => {
    const r = s.getBoundingClientRect(), t = from + ((e.clientX - r.left) / r.width * W - L) / (W - L - R) * (now - from);
    const p = ps.reduce((m, q) => Math.abs(q.t - t) < Math.abs(m.t - t) ? q : m);
    cross.setAttribute('x1', x(p.t)); cross.setAttribute('x2', x(p.t)); cross.setAttribute('visibility', 'visible');
    tip.hidden = false;
    tip.replaceChildren(h('div', { class: 'dim' }, when(p.t * 1000)), h('div', {}, '入向 ' + short(p[a], unit)), h('div', {}, '丟棄 ' + short(p[b], unit)));
    const left = x(p.t) / W * r.width;
    tip.style.left = (left > r.width / 2 ? left - tip.offsetWidth - 4 : left + 28) + 'px'; tip.style.top = '50px';
  });
  s.addEventListener('pointerleave', () => { tip.hidden = true; cross.setAttribute('visibility', 'hidden'); });
  box.append(legend, s, tip);
  return box;
}

const mods = { main: '系統', scrub: '流量偵測', engine: '清洗引擎', guard: '封鎖管理', policy: '防火牆', feed: '動態名單', web: '網站過濾', acme: '自動憑證', cert: '上傳憑證', bastion: '堡壘機', admin: '管理介面', 'admin-login': '登入限制', suricata: '封包規則', dns: 'DNS 過濾', dhcp: 'DHCP', app: '應用程式控制', inspect: 'SSL 解密', analysis: '日誌分析', syslog: 'Syslog', sdwan: '多線路', vuln: '弱點掃描', edr: '主機偵測', qos: 'QoS' };
const levels = { info: '一般', warn: '注意', alert: '警示' };
/** 事件表格。 */
const eventTable = es => table([['時間', e => when(e.time), 'nw'], ['等級', e => h('span', { class: 'tag' + (e.level === 'alert' ? ' bad' : '') }, levels[e.level])],
  ['模組', e => mods[e.module] || e.module, 'nw'], ['內容', e => e.text, 'wide']], es, '目前沒有事件');

/** 總覽頁。 */
async function overview(bg) {
  const [d, es] = await Promise.all([api('overview', undefined, bg), api('events', undefined, bg)]);
  const r = d.rate || {}, out = [head('流量總覽', `${d.backend}，已運作 ${Math.floor(d.uptime / 3600)} 小時 ${Math.floor(d.uptime % 3600 / 60)} 分`)];
  const tiles = [];
  if (me.features.scrub) tiles.push(
    tile('入向流量', short(r.in_bps || 0, 'bps'), short(r.in_pps || 0, 'pps')),
    ...(me.caps.kernel_limit ? [tile('已丟棄', short(r.drop_bps || 0, 'bps'), short(r.drop_pps || 0, 'pps'))] : []),
    tile('連入連線', d.conns.toLocaleString(), d.track_max ? `追蹤表 ${d.tracked.toLocaleString()} / ${d.track_max.toLocaleString()}` : ''));
  tiles.push(tile('封鎖中', d.blocks.toLocaleString(), d.dry_run ? '觀察模式，未實際阻擋' : ''));
  if (d.web) tiles.push(tile('網站請求', short(d.web.requests), `攻擊 ${short(d.web.matched)}，限速 ${short(d.web.limited)}`));
  if (d.sessions != null) tiles.push(tile('堡壘機連線', d.sessions, '進行中'));
  if (d.samples != null) tiles.push(tile('留樣封包', short(d.samples), '本次啟動以來'));
  out.push(h('div', { class: 'tiles' }, tiles));
  if (me.features.scrub) {
    /** 建立切換按鈕。 */
    const pick = (label, on, fn) => h('button', { class: 'small', 'aria-pressed': String(on), onclick: () => { fn(); render(); } }, label);
    out.push(h('div', { class: 'head' }, h('h2', {}, '入向趨勢'), h('div', { class: 'actions' },
      pick('bps', unit === 'bps', () => unit = 'bps'), pick('pps', unit === 'pps', () => unit = 'pps'),
      pick('15 分鐘', range === 15, () => range = 15), pick('1 小時', range === 60, () => range = 60), pick('6 小時', range === 360, () => range = 360))),
      chart(d.history), h('h2', {}, '連線數最多的來源'),
      table([['來源', t => t.addr], ...(me.features.geo ? [['國家與 ASN', t => originOf(d, t.addr), 'wide']] : []), ['連線數', t => t.conns.toLocaleString(), 'num']], (d.talkers || []).slice(0, 10), '目前沒有外部連線'));
  }
  out.push(h('h2', {}, '最近事件'), eventTable(es.slice(0, 10)));
  return out;
}

/** 封鎖與可疑來源頁。 */
async function blocks(bg) {
  const d = await api('blocks', undefined, bg), out = [head('封鎖與可疑來源', '自動與手動封鎖都列在這裡。允許名單內的位址永遠不會被封鎖。')];
  if (isAdmin()) {
    out.push(h('form', { class: 'panel form', onsubmit: e => {
      e.preventDefault();
      const f = new FormData(e.target);
      run(async () => { await api('blocks', { prefix: f.get('prefix').trim(), minutes: +f.get('minutes'), reason: f.get('reason').trim() }); await render(); }, '已加入封鎖');
    } }, h('label', {}, 'IP 或網段', h('input', { name: 'prefix', required: true, placeholder: '203.0.113.5' })),
      h('label', {}, '時間', h('select', { name: 'minutes' }, [[60, '1 小時'], [1440, '1 天']].map(([v, t]) => h('option', { value: v }, t)))),
      h('label', {}, '原因', h('input', { name: 'reason', maxlength: 100 })), h('button', { class: 'primary' }, '封鎖')));
  }
  out.push(h('h2', {}, `封鎖中（${d.blocks.length}）`), table([['來源', b => b.prefix, 'nw'], ...(me.features.geo ? [['國家與 ASN', b => originOf(d, b.prefix)]] : []), ['原因', b => b.reason, 'wide'], ['開始', b => when(b.created), 'nw'], ['到期', b => when(b.expires), 'nw'],
    ['', b => isAdmin() && h('button', { class: 'small', onclick: () => run(async () => { await api('blocks/remove', { prefix: b.prefix }); await render(); }, '已解除封鎖') }, '解除')]],
    d.blocks, '目前沒有封鎖任何來源'));
  out.push(h('h2', {}, '可疑來源'), h('p', { class: 'dim' }, '網站、堡壘機、管理介面與封包偵測的訊號會合併計分，滿 100 分自動封鎖。'),
    table([['來源', s => s.prefix], ...(me.features.geo ? [['國家與 ASN', s => originOf(d, s.prefix)]] : []), ['分數', s => s.score, 'num'], ['訊號', s => Object.entries(s.signals).map(([k, v]) => `${kinds[k] || k} ${v} 次`).join('、'), 'wide'], ['最後出現', s => when(s.last), 'nw']],
      d.suspects, '目前沒有可疑來源'));
  return out;
}
/** 清洗引擎的兩種模式：[名稱, 說明]。 */
const engines = {
  nftables: ['nftables', '由 Linux 核心處理所有封包。任何網卡都能使用，適合一般流量。'],
  xdp: ['nftables + XDP', '在網卡驅動就丟掉封鎖名單、動態名單與超量 SYN 的封包，其餘功能照常由 nftables 處理。適合承受大量小封包的攻擊。']
};
const attachStates = { native: ['驅動執行', 'good'], generic: ['相容模式', ''], missing: ['未掛載', 'bad'] };
const dropReasons = { block: '封鎖名單', feed: '動態名單', syn: '超量 SYN' };

/** 清洗引擎頁：查看狀態與切換模式。 */
async function enginePage(bg) {
  const d = await api('engine', undefined, bg), s = d.status, cur = d.selected;
  showPending(d, 'engine', '清洗引擎已切換');
  const out = [head('清洗引擎', '選擇由誰丟棄攻擊封包。切換期間防護不會中斷，但部分網卡可能斷線一兩秒。')];
  if (s.fault) out.push(h('div', { class: 'note' }, `XDP 無法使用，目前由 nftables 防護：${s.fault}`));
  if (d.dry_run) out.push(h('div', { class: 'note' }, '目前為觀察模式，XDP 可以掛載，但不會丟棄任何封包。'));
  out.push(h('div', { class: 'tiles' }, tile('執行中', engines[s.mode][0], d.pending ? '等待確認' : ''),
    s.drops.map(x => tile('XDP 丟棄：' + dropReasons[x.reason], short(x.packets), size(x.bytes)))));
  if (s.attach.length) out.push(h('h2', {}, '掛載狀態'), table([['介面', a => a.name, 'nw'], ['狀態', a => tag(attachStates[a.state]), 'nw'],
    ['說明', a => a.error || (a.state === 'generic' ? '封包進入核心後才處理，防護相同，效能提升較少。' + a.note : '由網卡驅動處理，效能最好'), 'wide']], s.attach));
  if (!isAdmin()) return out;
  // 沒有設定過時，預先勾選對外介面。
  const chosen = cur.interfaces?.length ? cur.interfaces : d.interfaces.filter(i => i.default).map(i => i.name);
  const box = h('div', {}, h('strong', {}, '掛載的網路介面'), h('p', { class: 'dim' }, '選擇攻擊流量進入的介面，通常只有對外的那一個。'),
    d.interfaces.map(i => h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'iface', value: i.name, checked: chosen.includes(i.name) }),
      i.name, h('span', { class: 'dim' }, [i.default && '對外', i.driver, !i.up && '未啟用'].filter(Boolean).join('，')))),
    h('p', { class: 'dim' }, '任何網卡都能使用：驅動不支援 XDP 時，會自動改用核心的相容模式。使用 PPPoE 撥號時，選擇實體網卡或 ppp 介面其中一個即可，不要同時選。'));
  box.hidden = cur.mode !== 'xdp';
  out.push(h('h2', {}, '切換模式'), h('form', { class: 'panel choices', onsubmit: e => {
    e.preventDefault();
    const f = new FormData(e.target), mode = f.get('mode');
    run(async () => {
      await api('engine', mode === 'xdp' ? { mode, interfaces: f.getAll('iface') } : { mode });
      await render();
    });
  } }, Object.entries(engines).map(([id, [name, desc]]) => h('label', { class: 'choice' },
    h('input', { type: 'radio', name: 'mode', value: id, checked: cur.mode === id, onchange: () => { box.hidden = id !== 'xdp'; } }), h('span', {}, h('strong', {}, name), h('span', { class: 'dim' }, desc)))),
    box, h('button', { class: 'primary', disabled: d.pending }, '切換')));
  return out;
}
const kinds = { waf: '網站攻擊', http_rate: '請求過快', ssh_login: '堡壘機登入失敗', admin_login: '管理介面登入失敗', ids: '封包規則告警', access: '存取受限路徑', bot: '機器人', block: '封鎖', login_ok: '登入成功', host_login: '主機登入失敗', device_ids: '設備入侵告警', device_deny: '設備拒絕連線', host_process: '可疑程序', host_file: '檔案變更', host_persist: '自動執行變更', host_account: '帳號變更', host_network: '可疑連線', host_malware: '惡意程式', host_agent: '代理狀態', edr_enroll: '主機註冊失敗', ad_login: 'Windows 與 AD 登入失敗', ad_alert: 'AD 高風險事件', ad_lockout: 'AD 帳號鎖定', ad_change: 'AD 帳號與群組變更', vuln: '新的弱點' };

/** 確認草稿是最新的；有未套用的編輯時保留。 */
async function loadPolicy(bg) {
  const st = await api('policy', undefined, bg);
  showPending(st);
  if (!draft) draft = { data: structuredClone(st.policy), dirty: false };
  if (!draft.dirty) draft.data = structuredClone(st.policy);
  return st;
}

/** 顯示確認倒數。path 是確認與復原的 API，what 是等待確認的內容。 */
function showPending(st, path = 'policy', what = '新規則已套用') {
  clearInterval(countdown);
  const b = $('banner');
  b.replaceChildren();
  if (!st?.pending) return;
  const left = h('strong', {});
  /** 更新剩餘秒數；時間到就重新載入。 */
  const tick = () => {
    const s = Math.ceil((new Date(st.deadline) - Date.now()) / 1000);
    left.textContent = `${what}，請在 ${Math.max(0, s)} 秒內確認，否則自動復原。`;
    if (s <= 0) { clearInterval(countdown); setTimeout(() => render(), 1500); }
  };
  tick(); countdown = setInterval(tick, 500);
  b.append(h('div', { class: 'note' }, left, isAdmin() && h('div', { class: 'actions' },
    h('button', { class: 'primary', onclick: () => run(async () => { await api(path + '/confirm', {}); await render(); }, '已儲存') }, '確認保留'),
    h('button', { onclick: () => run(async () => { await api(path + '/revert', {}); await render(); }, '已復原') }, '立即復原'))));
}

/** 套用與捨棄按鈕。 */
function policyActions(st) {
  if (!isAdmin()) return [];
  const p = draft.data;
  return [draft.dirty && h('button', { onclick: () => { draft = null; render(); } }, '捨棄編輯'),
    h('button', { class: 'primary', disabled: !draft.dirty || st.pending, onclick: () => run(async () => {
      await api('policy', p); draft = null; await render();
    }) }, '套用變更')];
}

/** 開啟編輯視窗。fields 為 [欄位, 標題, 類型, 選項或提示]。預設把結果放進草稿；live 為 true 時由 save 直接送到伺服器；live 為文字時由呼叫者自行保存，文字是按鈕名稱。 */
function edit(title, fields, value, save, live) {
  const inputs = {};
  const err = h('p', { class: 'error', role: 'alert' });
  const dlg = h('dialog', { 'aria-label': title }, h('h1', {}, title), h('form', { onsubmit: async e => {
    e.preventDefault();
    const v = {};
    for (const [k, , type] of fields) {
      const i = inputs[k];
      v[k] = type === 'check' ? i.checked : type === 'list' ? i.value.split(/[\s,]+/).filter(Boolean).map(x => x.includes('/') ? x : x + (x.includes(':') ? '/128' : '/32'))
        : type === 'words' ? i.value.split(/[\s,、]+/).filter(Boolean) : type === 'apps' || type === 'pick' || type === 'order' || type === 'geo' || type === 'hosts' ? i.picked() : type === 'port' ? +i.value || 0 : type === 'lines' ? i.value.split('\n').map(x => x.trim()).filter(Boolean) : i.value.trim();
    }
    let bad; // 回傳文字代表內容有問題，保留視窗讓使用者修正
    const btn = dlg.querySelector('button.primary');
    btn.disabled = true;
    try { bad = await save(v); } catch (x) { bad = x.message; } finally { btn.disabled = false; }
    if (typeof bad === 'string') { err.textContent = bad; return; }
    if (!live) draft.dirty = true;
    dlg.close(); render();
  } }, h('div', { class: 'form' }, fields.map(([k, label, type, extra]) => {
    const cur = value[k];
    if (type === 'apps') return inputs[k] = appPicker(label, cur || []);
    if (type === 'pick') return inputs[k] = picker(label, extra, cur || []);
    if (type === 'order') return inputs[k] = orderPicker(label, extra, cur || []);
    if (type === 'geo') return inputs[k] = geoPicker(label, cur || {});
    if (type === 'hosts') return inputs[k] = hostPicker(label, extra, cur || []);
    if (type === 'pem') {
      const box = inputs[k] = h('textarea', { rows: 4, spellcheck: false, autocomplete: 'off', placeholder: extra || '' });
      return h('div', { class: 'full' }, h('label', {}, label, box), h('input', { type: 'file', 'aria-label': '選擇檔案：' + label, onchange: async e => {
        const f = e.target.files[0];
        if (f) box.value = f.size > 262144 ? '' : await f.text();
      } }));
    }
    if (type === 'check') return h('label', { class: 'check' }, inputs[k] = h('input', { type: 'checkbox', checked: !!cur }), label);
    if (type === 'select') {
      inputs[k] = h('select', {}, extra.map(([v, t]) => h('option', { value: v, selected: v === cur }, t)));
      return h('label', {}, label, inputs[k]);
    }
    if (type === 'lines') {
      inputs[k] = h('textarea', { rows: 3, placeholder: extra || '' }, (cur || []).join('\n'));
      return h('label', { class: 'full' }, label, inputs[k]);
    }
    inputs[k] = h('input', { type: type === 'secret' ? 'password' : 'text', autocomplete: 'off', placeholder: extra || '', value: type === 'list' || type === 'words' ? (cur || []).join(', ') : cur || '', inputmode: type === 'port' ? 'numeric' : null });
    return h('label', {}, label, inputs[k]);
  })), err, h('div', { class: 'actions' }, h('button', { class: 'primary' }, live === true ? '儲存並套用' : live || '完成'), h('button', { type: 'button', onclick: () => dlg.close() }, '取消'))));
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
}

/** 逐一設定網址與憑證。options 會依網域提供可選的憑證。回傳的元素帶有 picked() 取得 [{ host, ref }]。 */
function hostPicker(label, options, cur) {
  const list = h('div', { class: 'hosts' }), rows = new Set();
  /** 加入一列。 */
  const add = (host = '', ref = '') => {
    const name = h('input', { value: host, placeholder: 'www.example.com', 'aria-label': '網域', oninput: () => fill() });
    const pick = h('select', { 'aria-label': '憑證' });
    /** 依輸入的網域重新列出憑證，保留原本的選擇。 */
    const fill = () => {
      const was = pick.options.length ? pick.value : ref, opts = options(name.value.trim().toLowerCase());
      if (was && !opts.some(o => o[0] === was)) opts.push([was, '（目前的選擇不適用這個網域）']);
      pick.replaceChildren(...opts.map(([v, t]) => h('option', { value: v, selected: v === was }, t)));
    };
    fill();
    const row = { get: () => ({ host: name.value.trim().toLowerCase(), ref: pick.value }) };
    const el = h('div', { class: 'host' }, name, pick, h('button', { type: 'button', class: 'small', 'aria-label': '移除這個網址', onclick: () => { rows.delete(row); el.remove(); } }, '移除'));
    rows.add(row); list.append(el);
    return name;
  };
  if (cur.length) cur.forEach(c => add(c.host, c.ref)); else add('', options('')[0][0]);
  const box = h('fieldset', { class: 'picker' }, h('legend', {}, label), list, h('button', { type: 'button', class: 'small', onclick: () => add('', [...rows].at(-1)?.get().ref ?? options('')[0][0]).focus() }, '加入網址'));
  box.picked = () => [...rows].map(r => r.get()).filter(r => r.host);
  return box;
}

/** 多選清單。已選但不在選項內的項目仍會列出，避免編輯時默默消失。回傳的元素帶有 picked() 取得結果。 */
function picker(label, options, cur) {
  const picked = new Set(cur), all = [...new Set([...options, ...cur])];
  const box = h('fieldset', { class: 'picker' }, h('legend', {}, label), all.length ? h('div', { class: 'grid' }, all.map(o => h('label', { class: 'check' },
    h('input', { type: 'checkbox', checked: picked.has(o), onchange: e => { if (e.target.checked) picked.add(o); else picked.delete(o); } }), o))) : h('span', { class: 'dim' }, '沒有可選的項目'));
  box.picked = () => all.filter(o => picked.has(o));
  return box;
}

/** 依勾選先後決定順序的清單。options 為 [值, 名稱]。回傳的元素帶有 picked() 取得依序排列的值。 */
function orderPicker(label, options, cur) {
  const order = cur.filter(v => options.some(o => o[0] === v)), marks = new Map();
  /** 更新每個項目的順位。 */
  const sync = () => { for (const [v, m] of marks) m.textContent = order.includes(v) ? `第 ${order.indexOf(v) + 1} 順位` : ''; };
  const box = h('fieldset', { class: 'picker' }, h('legend', {}, label), h('div', { class: 'grid' }, options.map(([v, name]) => {
    const mark = h('span', { class: 'dim' });
    marks.set(v, mark);
    return h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: order.includes(v), onchange: e => { if (e.target.checked) order.push(v); else order.splice(order.indexOf(v), 1); sync(); } }), name, ' ', mark);
  })));
  sync();
  box.picked = () => [...order];
  return box;
}

const regionNames = new Intl.DisplayNames(['zh-Hant'], { type: 'region' });
/** 國家代碼轉成中文名稱；瀏覽器不認得時顯示代碼。 */
function countryName(code) {
  try { const n = regionNames.of(code); return n && n !== code ? `${n}（${code}）` : code; } catch { return code; }
}

const asnNames = new Map(); // ASN 編號 → 名稱
const asnText = n => 'AS' + n + (asnNames.get(n) ? ' ' + asnNames.get(n) : '');
/** 把國家與 ASN 條件轉成文字清單。 */
const geoText = g => [...(g?.countries || []).map(countryName), ...(g?.asns || []).map(asnText)];
/** 顯示一個位址所屬的國家與 ASN。 */
const originText = i => i ? [i.country && countryName(i.country), i.asn && `AS${i.asn} ${i.name}`].filter(Boolean).join('，') : '';
/** 內部位址沒有國家與 ASN，直接留白。prefix 可以是單一位址或網段。 */
const originOf = (d, prefix) => originText(d.origins?.[prefix.split('/')[0]]);

/** 載入國家清單，並補上 p 用到的 ASN 名稱；功能未啟用時回傳 null。 */
async function loadGeo(p, bg) {
  if (!me.features.geo) return null;
  const used = [...(p.rules || []).flatMap(r => [r.src_geo, r.dst_geo]), ...(p.addrs || []).map(a => a.geo)].flatMap(g => g?.asns || []);
  const need = [...new Set(used)].filter(n => !asnNames.has(n)).slice(0, 1000);
  if (geoData?.country_ready && geoData.asn_ready && !need.length) return geoData;
  geoData = await api('geo' + (need.length ? '?ids=' + need.join(',') : ''), undefined, bg);
  if (geoData.asn_ready) for (const a of geoData.asns) asnNames.set(a.asn, a.name || '（目前沒有任何網段）');
  return geoData;
}

/** ASN 搜尋框；輸入停頓後才查詢。choose 會收到選取的編號。 */
function asnSearch(button, choose) {
  const list = h('div', { class: 'grid' });
  let wait, turn = 0;
  const input = h('input', { type: 'search', placeholder: '輸入編號或名稱，例如 3462、HiNet', 'aria-label': '搜尋 ASN', onkeydown: e => { if (e.key === 'Enter') e.preventDefault(); }, oninput: () => {
    clearTimeout(wait);
    const mine = ++turn, q = input.value.trim();
    if (!q) { list.replaceChildren(); return; }
    wait = setTimeout(() => run(async () => {
      const found = await api('geo/asns?q=' + encodeURIComponent(q));
      if (mine !== turn) return; // 使用者已經輸入別的內容
      list.replaceChildren(...(found.length ? found.map(a => {
        asnNames.set(a.asn, a.name);
        return h('button', { type: 'button', class: 'small', title: `IPv4 ${a.v4} 段，IPv6 ${a.v6} 段`, onclick: () => choose(a.asn) }, button + asnText(a.asn));
      }) : [h('span', { class: 'dim' }, '找不到符合的 ASN')]));
    }), 300);
  } });
  return h('div', {}, input, list);
}

/** 國家與 ASN 的選擇區。回傳的元素帶有 picked() 取得 { countries, asns }。 */
function geoPicker(label, cur) {
  const countries = new Set(cur.countries), asns = new Set(cur.asns);
  const count = h('span', { class: 'dim' }), chips = h('div', { class: 'actions chips' });
  /** 更新已選的項目；點選即移除。 */
  const sync = () => {
    count.textContent = countries.size + asns.size ? `已選 ${countries.size} 個國家、${asns.size} 個 ASN` : '不限';
    chips.replaceChildren(...[...countries].map(c => h('button', { type: 'button', class: 'small', 'aria-label': '移除 ' + countryName(c), onclick: () => {
      countries.delete(c); const i = box.querySelector(`input[value="${c}"]`); if (i) i.checked = false; sync();
    } }, countryName(c) + ' ✕')), ...[...asns].map(n => h('button', { type: 'button', class: 'small', 'aria-label': '移除 AS' + n, onclick: () => { asns.delete(n); sync(); } }, asnText(n) + ' ✕')));
  };
  const all = [...new Set([...(geoData?.countries || []).map(c => c.code), ...countries])].map(c => [c, countryName(c)]).sort((a, b) => a[1].localeCompare(b[1], 'zh-Hant'));
  const items = all.map(([c, name]) => h('label', { class: 'check' }, h('input', { type: 'checkbox', value: c, checked: countries.has(c), onchange: e => { if (e.target.checked) countries.add(c); else countries.delete(c); sync(); } }), name));
  const filter = h('input', { type: 'search', placeholder: '篩選國家名稱或代碼', 'aria-label': '篩選國家', onkeydown: e => { if (e.key === 'Enter') e.preventDefault(); }, oninput: () => {
    const q = filter.value.trim().toLowerCase();
    items.forEach((el, i) => { el.hidden = !all[i][1].toLowerCase().includes(q); });
  } });
  const box = h('fieldset', { class: 'picker' }, h('legend', {}, label), h('div', {}, count), chips,
    h('details', {}, h('summary', {}, '選擇國家'), filter, h('div', { class: 'grid' }, items)),
    h('details', {}, h('summary', {}, '選擇 ASN'), asnSearch('加入 ', n => { asns.add(n); sync(); })));
  box.picked = () => ({ countries: [...countries].sort(), asns: [...asns].sort((a, b) => a - b) });
  sync();
  return box;
}

const protos = [['tcp', 'TCP'], ['udp', 'UDP'], ['tcp+udp', 'TCP 與 UDP']];
const protoText = Object.fromEntries([...protos, ['any', '全部'], ['icmp', 'ICMP']]);
/** 把清單轉成文字，空白代表不限。 */
const any = l => l?.length ? l.join('、') : '不限';

/** 規則列的操作按鈕；copy 為選用的複製功能，changed 在內容改變後執行，remove 可取代預設的刪除方式。 */
function rowButtons(list, i, open, copy, changed = () => { draft.dirty = true; render(); }, remove = () => { list.splice(i, 1); changed(); }) {
  if (!isAdmin()) return null;
  /** 調整規則順序。 */
  const move = d => { const [x] = list.splice(i, 1); list.splice(i + d, 0, x); changed(); };
  return h('div', { class: 'actions' }, h('button', { class: 'small', onclick: open }, '編輯'),
    h('button', { class: 'small', disabled: i === 0, 'aria-label': '往上移', onclick: () => move(-1) }, '↑'),
    h('button', { class: 'small', disabled: i === list.length - 1, 'aria-label': '往下移', onclick: () => move(1) }, '↓'), copy && h('button', { class: 'small', onclick: copy }, '複製'),
    h('button', { class: 'small danger', onclick: () => remove() }, '刪除'));
}

const ruleActions = { accept: ['放行', 'good'], drop: ['封鎖', 'bad'], reject: ['拒絕', 'bad'] };
const directions = [['', '進入本機與轉送'], ['in', '只有進入本機'], ['forward', '只有轉送'], ['out', '本機送出']];
/** 防火牆（ACL）規則頁。 */
async function firewall(bg) {
  const [st, auto] = await Promise.all([loadPolicy(bg), api('ports', undefined, bg)]), p = draft.data;
  p.rules ||= [];
  const geo = await loadGeo(p, bg);
  const names = l => (l || []).map(x => x.name);
  const fields = [['name', '名稱', 'text'], ['action', '動作', 'select', [['drop', '封鎖（不回應）'], ['reject', '拒絕（告知對方）'], ['accept', '放行']]], ['direction', '方向', 'select', directions],
    ['proto', '協定', 'select', [['any', '全部'], ...protos, ['icmp', 'ICMP']]], ['ports', '目的連接埠', 'text', '80,443,8000-8100'], ['src_ports', '來源連接埠', 'text', '多半留空'],
    ['src', '來源網段', 'list', '留空代表不限'], ['dst', '目的網段', 'list', '留空代表不限'], ['enabled', '啟用', 'check'], ...(me.caps.sampling ? [['sample', '保留封包樣本', 'check']] : []),
    ['services', '服務（選了就不必填協定與目的連接埠）', 'pick', names(p.services)], ['src_groups', '來源群組', 'pick', names(p.addrs)], ['dst_groups', '目的群組', 'pick', names(p.addrs)],
    ...(geo ? [['src_geo', '來源國家與 ASN', 'geo'], ['dst_geo', '目的國家與 ASN', 'geo']] : []),
    ['if_in', '進入介面', 'pick', st.interfaces], ['if_out', '送出介面（方向須為轉送或本機送出）', 'pick', st.interfaces]];
  /** 檢查並保存一條規則；其餘檢查由伺服器在套用時執行。 */
  const save = (v, i) => {
    v.sample ??= false;
    if (!geo && i != null) for (const k of ['src_geo', 'dst_geo']) if (p.rules[i][k]) v[k] = p.rules[i][k]; // 功能停用時保留原本的條件
    if (v.services.length) {
      if (v.ports) return '已選擇服務，目的連接埠請留空。';
      v.proto = 'any';
    }
    if (v.if_out.length && !['forward', 'out'].includes(v.direction)) return '指定送出介面時，方向請選「只有轉送」或「本機送出」。';
    if (v.if_in.length && v.direction === 'out') return '本機送出的流量沒有進入介面。';
    if (i == null) p.rules.push(v); else p.rules[i] = v;
  };
  /** 開啟編輯視窗；沒有指定編號時為新增。 */
  const open = i => edit(i == null ? '新增規則' : '編輯規則', fields, i == null ? { action: 'drop', direction: '', proto: 'tcp', enabled: true } : p.rules[i], v => save(v, i));
  /** 在原規則下方加入一份停用的複本。 */
  const copy = i => { p.rules.splice(i + 1, 0, { ...structuredClone(p.rules[i]), name: ((p.rules[i].name || '未命名') + ' 複本').slice(0, 30), enabled: false }); draft.dirty = true; render(); };
  /** 顯示命中次數；編輯中的規則順序可能已改變，所以不顯示。 */
  const hits = i => draft.dirty || !st.hits ? '' : p.rules[i].enabled ? st.hits[i].packets.toLocaleString() : '';
  /** 合併直接填寫的網段、群組與介面。 */
  const side = (list, groups, geo, ifs, ports) => [...geoText(geo), ...(groups || []).map(g => '群組 ' + g), ...(list || []), ...(ifs?.length ? ['介面 ' + ifs.join('、')] : []), ...(ports ? ['連接埠 ' + ports] : [])].join('、') || '不限';
  return [head('防火牆規則（ACL）', '由上往下比對，先符合的先生效。套用後需在 60 秒內確認，避免把自己鎖在外面。', policyActions(st)),
    h('p', { class: 'dim' }, '規則只影響新連線，已建立的連線不會中斷；要立即切斷某個來源，請用「封鎖與可疑來源」。允許名單內的位址不受這裡的規則限制。'),
    h('div', { class: 'head' }, h('label', {}, '沒有符合任何規則時（不含本機送出）', h('select', { disabled: !isAdmin(), onchange: e => { p.default = e.target.value; draft.dirty = true; render(); } },
      [['accept', '放行'], ['drop', '封鎖']].map(([v, t]) => h('option', { value: v, selected: p.default === v }, t)))), isAdmin() && h('button', { onclick: () => open() }, '新增規則')),
    table([['順序', (_, i) => i + 1, 'num'], ['名稱', r => r.name || '未命名', 'name'], ['動作', r => h('span', { class: 'tag ' + ruleActions[r.action][1] }, ruleActions[r.action][0])], ['方向', r => directions.find(d => d[0] === (r.direction || ''))[1], 'nw'],
      ['服務', r => r.services?.length ? r.services.join('、') : protoText[r.proto] + (r.ports ? ' ' + r.ports : '')], ['來源', r => side(r.src, r.src_groups, r.src_geo, r.if_in, r.src_ports), 'wide'], ['目的', r => side(r.dst, r.dst_groups, r.dst_geo, r.if_out)],
      ['命中', (_, i) => hits(i), 'num'], ['狀態', r => r.enabled ? (r.sample ? '啟用，留樣' : '啟用') : '停用', 'nw'],
      ['', (_, i) => rowButtons(p.rules, i, () => open(i), () => copy(i))]], p.rules, '尚未建立規則'),
    h('p', { class: 'dim' }, '命中是上次套用規則以來符合的封包數。放行的連線只計算開頭的封包。'),
    ...autoPorts(auto)];
}

/** 自動放行的連接埠：啟用功能時由系統加入，停用時收回。 */
function autoPorts(a) {
  const from = r => [...(r.ifaces?.length ? ['介面 ' + r.ifaces.join('、')] : []), ...(r.src || [])].join('、') || '不限';
  return [h('h2', {}, '自動放行的連接埠'),
    h('p', { class: 'dim' }, a.enabled ? '啟用功能時，系統會自動在主機的防火牆放行所需的連接埠，停用時收回。排在你的規則之後；你已替某個連接埠寫過規則時，以你的規則為準。' : '已在「系統設定」關閉。啟用功能後，請自行在主機的防火牆放行連接埠。'),
    ...(a.errors || []).map(e => h('p', { class: 'error' }, e)),
    ...(a.enabled ? [table([['功能', r => r.name, 'name'], ['連接埠', r => r.proto.toUpperCase() + ' ' + r.port, 'nw'], ['可以連入的來源', from, 'wide'],
      ['狀態', r => r.kept.length ? '沿用你的設定：' + r.kept.join('、') : '已放行']], a.ports || [], '目前沒有功能需要放行'),
    a.transit && h('p', { class: 'dim' }, a.transit === 'out' ? '內部網路連往外部的流量也已在主機防火牆放行。外部主動連入內部網路不會放行；需要時請用連接埠轉送，或把上方「沒有符合任何規則時」改為封鎖，再逐條放行。' : '轉送流量已在主機防火牆放行，能不能通過完全由上方的規則決定。'),
    h('p', { class: 'dim' }, '同步的防火牆：' + ((a.firewalls || []).join('、') || '沒有偵測到會擋下連入的防火牆'))] : [])];
}

// 常用服務；只在使用者要求時加入，加入後可自行修改。
const commonServices = [['HTTP', 'tcp', '80'], ['HTTPS', 'tcp', '443'], ['SSH', 'tcp', '22'], ['RDP', 'tcp+udp', '3389'], ['DNS', 'tcp+udp', '53'], ['SMB', 'tcp', '445'], ['SMTP', 'tcp', '25,465,587'], ['MySQL', 'tcp', '3306'], ['Ping', 'icmp', '']];
/** 位址群組與服務頁。 */
async function objects(bg) {
  const st = await loadPolicy(bg), p = draft.data;
  p.addrs ||= []; p.services ||= []; p.rules ||= [];
  const geo = await loadGeo(p, bg);
  /** 列出引用某個名稱的規則編號。 */
  const users = (name, keys) => p.rules.flatMap((r, i) => keys.some(k => r[k]?.includes(name)) ? [i + 1] : []);
  /** 保存群組或服務；改名時一併更新引用它的規則。 */
  const save = (list, i, keys, v) => {
    if (!v.name) return '請填寫名稱。';
    if (list.some((x, j) => j !== i && x.name === v.name)) return '名稱已經有人使用。';
    if (keys.length > 1) {
      if (!geo && list[i]?.geo) v.geo = list[i].geo; // 功能停用時保留原本的條件
      if (!v.prefixes.length && !geoText(v.geo).length) return '請至少填寫一個網段、國家或 ASN。';
    }
    if (i == null) { list.push(v); return; }
    const old = list[i].name;
    for (const r of p.rules) for (const k of keys) if (r[k]) r[k] = r[k].map(n => n === old ? v.name : n);
    list[i] = v;
  };
  /** 建立一個區塊：標題、新增按鈕與表格。 */
  const block = (title, list, keys, fields, blank, cols, empty, ...extra) => {
    const open = i => edit(title + (i == null ? '：新增' : '：編輯'), fields, i == null ? blank : list[i], v => save(list, i, keys, v));
    return [h('div', { class: 'head' }, h('h2', {}, title), isAdmin() && h('div', { class: 'actions' }, extra, h('button', { onclick: () => open() }, '新增'))),
      table([['名稱', x => x.name], ...cols, ['使用中的規則', x => users(x.name, keys).map(n => '第 ' + n + ' 條').join('、') || '沒有'],
        ['', (x, i) => isAdmin() && h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => open(i) }, '編輯'),
          h('button', { class: 'small danger', disabled: users(x.name, keys).length > 0, title: users(x.name, keys).length ? '仍有規則使用，無法刪除' : null, onclick: () => { list.splice(i, 1); draft.dirty = true; render(); } }, '刪除'))]], list, empty)];
  };
  /** 加入尚未存在的常用服務。 */
  const addCommon = () => { for (const [name, proto, ports] of commonServices) if (!p.services.some(s => s.name === name)) p.services.push({ name, proto, ports }); draft.dirty = true; render(); };
  return [head('位址群組與服務', '先定義好，再到防火牆規則中選用。修改後，所有使用它的規則會一起更新。', policyActions(st)),
    ...block('位址群組', p.addrs, ['src_groups', 'dst_groups'], [['name', '名稱', 'text', '辦公室'], ['prefixes', '網段', 'list', '10.0.0.0/8, 203.0.113.5'], ...(geo ? [['geo', '國家與 ASN', 'geo']] : [])], {}, [['內容', x => [...geoText(x.geo), ...(x.prefixes || [])].join('、'), 'wide']], '尚未建立位址群組'),
    ...block('服務', p.services, ['services'], [['name', '名稱', 'text', '內部網站'], ['proto', '協定', 'select', [...protos, ['icmp', 'ICMP'], ['any', '全部']]], ['ports', '目的連接埠', 'text', '80,443']], { proto: 'tcp' },
      [['協定', x => protoText[x.proto], 'nw'], ['連接埠', x => x.ports || '不限']], '尚未建立服務', h('button', { onclick: addCommon }, '加入常用服務'))];
}

/** 國家與 ASN 頁：快速建立封鎖規則、查詢位址。 */
async function geoPage(bg) {
  const st = await loadPolicy(bg), p = draft.data;
  p.rules ||= [];
  const g = await loadGeo(p, bg);
  const fields = [['geo', '要封鎖的國家與 ASN', 'geo'], ['dir', '範圍', 'select', [['src', '從這些地方連進來'], ['dst', '連往這些地方'], ['both', '兩者都封鎖']]], ['name', '名稱', 'text', '留空會自動命名']];
  /** 在規則最上方加入封鎖規則；仍要到套用後才生效。 */
  const save = v => {
    const n = v.geo.countries.length + v.geo.asns.length;
    if (!n) return '請至少選擇一個國家或 ASN。';
    const first = geoText(v.geo)[0].slice(0, 14), name = (v.name || first + (n > 1 ? ` 等 ${n} 項` : '')).slice(0, 26);
    const rule = (prefix, key, direction) => ({ name: prefix + name, enabled: true, action: 'drop', direction, proto: 'any', ports: '', src: [], dst: [], sample: false, [key]: structuredClone(v.geo) });
    if (v.dir !== 'src') p.rules.unshift(...(me.caps.gateway && st.gateway ? [rule('轉送到 ', 'dst_geo', 'forward')] : []), rule('本機連往 ', 'dst_geo', 'out'));
    if (v.dir !== 'dst') p.rules.unshift(rule('來自 ', 'src_geo', ''));
  };
  const using = p.rules.map((r, i) => [r, i + 1]).filter(([r]) => geoText(r.src_geo).length || geoText(r.dst_geo).length || [...(r.src_groups || []), ...(r.dst_groups || [])].some(n => geoText(p.addrs?.find(a => a.name === n)?.geo).length));
  const result = h('p', { role: 'status' });
  /** 顯示查詢結果。 */
  const lookup = e => { e.preventDefault(); const ip = new FormData(e.target).get('ip').trim(); run(async () => { result.textContent = `${ip}：${originText(await api('geo/lookup?ip=' + encodeURIComponent(ip))) || '沒有資料，可能是內部或未分配的位址'}`; }); };
  const ready = g.country_ready && g.asn_ready;
  return [head('國家與 ASN', '依位址登記的國家或所屬網路（ASN）封鎖。套用後需在 60 秒內確認。', policyActions(st)),
    !ready && h('div', { class: 'note' }, '資料尚未下載完成，請到「動態名單與 CVE」查看狀態。'),
    h('div', { class: 'head' }, h('h2', {}, '使用中的規則'), isAdmin() && h('button', { disabled: !ready, onclick: () => edit('封鎖國家或 ASN', fields, { dir: 'src' }, save) }, '新增封鎖')),
    table([['順序', x => x[1], 'num'], ['名稱', x => x[0].name || '未命名', 'name'], ['動作', x => h('span', { class: 'tag ' + ruleActions[x[0].action][1] }, ruleActions[x[0].action][0])], ['方向', x => directions.find(d => d[0] === (x[0].direction || ''))[1], 'nw'],
      ['來源', x => [...geoText(x[0].src_geo), ...(x[0].src_groups || []).map(n => '群組 ' + n)].join('、'), 'wide'], ['目的', x => [...geoText(x[0].dst_geo), ...(x[0].dst_groups || []).map(n => '群組 ' + n)].join('、'), 'wide'], ['狀態', x => x[0].enabled ? '啟用' : '停用', 'nw']], using, '尚未封鎖任何國家或 ASN'),
    h('p', { class: 'dim' }, '新規則會放在最上方。要調整順序、連接埠或設定例外，請到「防火牆規則（ACL）」。'),
    h('h2', {}, '查詢 IP 屬於哪裡'), h('form', { class: 'panel form', onsubmit: lookup }, h('label', {}, 'IP', h('input', { name: 'ip', required: true, placeholder: '203.0.113.5' })), h('button', {}, '查詢')), result,
    h('p', { class: 'dim' }, '國家資料是推估值，VPN、雲端與跨國網路可能與實際位置不同。')];
}

const modes = { dnat: '目的轉換（保留來源 IP）', full: 'Full NAT（來源與目的都轉換）', fullcone: 'Full Cone NAT' };
/** 轉發與 NAT 頁。 */
async function nat(bg) {
  const st = await loadPolicy(bg), p = draft.data;
  p.nat ||= [];
  const fields = [['name', '名稱', 'text'], ['mode', '模式', 'select', Object.entries(modes)], ['proto', '協定', 'select', protos], ['ports', '對外連接埠', 'text', '8080 或 3000-4000'],
    ['target', '內部主機', 'text', '10.0.0.5'], ['target_port', '內部連接埠', 'port', '留空代表相同'], ['listen', '對外位址', 'text', '留空代表本機所有位址'], ['snat', '轉換後的來源位址', 'text', '留空代表自動'],
    ['src', '允許的來源', 'list', '留空代表不限'], ['enabled', '啟用', 'check']];
  /** 開啟編輯視窗；沒有指定編號時為新增。 */
  const open = i => edit(i == null ? '新增轉發' : '編輯轉發', fields, i == null ? { mode: me.caps.gateway ? 'dnat' : 'full', proto: 'tcp', enabled: true } : p.nat[i],
    v => { if (i == null) p.nat.push(v); else p.nat[i] = v; });
  return [head('轉發與 NAT', 'Full Cone NAT 會讓任何外部來源都能連入指定範圍，適合遊戲主機；一般服務請用另外兩種。', policyActions(st)),
    isAdmin() && h('div', { class: 'head' }, h('span', { class: 'dim' }, me.caps.gateway ? '' : me.caps.note), h('button', { onclick: () => open() }, '新增轉發')),
    table([['名稱', r => r.name || '未命名'], ['模式', r => modes[r.mode]], ['協定', r => protoText[r.proto], 'nw'], ['對外', r => (r.listen ? r.listen + ' ' : '') + '連接埠 ' + r.ports],
      ['內部', r => r.target + (r.target_port ? ' 連接埠 ' + r.target_port : '')], ['允許來源', r => any(r.src)], ['狀態', r => r.enabled ? '啟用' : '停用', 'nw'],
      ['', (_, i) => rowButtons(p.nat, i, () => open(i))]], p.nat, '尚未建立轉發')];
}

let geoData = null; // 國家清單；載入完成後沿用
let catalog = null; // 應用目錄；登入期間不會變動
/** 載入應用目錄與使用量。 */
async function loadApps(bg) { return catalog = await api('apps', undefined, bg); }
/** 把應用代號轉成名稱。 */
const appName = id => id === 'all' ? '所有應用' : id.startsWith('cat:') ? '全部' + (catalog.categories.find(c => 'cat:' + c.id === id)?.name || id) : catalog.apps.find(a => a.id === id)?.name || id;

/** 應用選擇器：可選整個分類或個別應用。回傳的元素帶有 picked() 取得結果。 */
function appPicker(label, cur) {
  const picked = new Set(cur), count = h('span', { class: 'dim' });
  /** 更新已選數量。 */
  const sync = () => { count.textContent = picked.size ? `已選 ${picked.size} 項` : '尚未選擇'; };
  /** 建立一個可勾選的項目。 */
  const item = (id, name) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: picked.has(id), onchange: e => { if (e.target.checked) picked.add(id); else picked.delete(id); sync(); } }), name);
  const box = h('fieldset', { class: 'picker' }, h('legend', {}, label + ' ', count), item('all', '所有應用（用於「其餘全部封鎖」）'),
    catalog.categories.map(c => {
      const list = catalog.apps.filter(a => a.category === c.id);
      return h('details', { open: list.some(a => picked.has(a.id)) }, h('summary', {}, c.name), h('div', { class: 'grid' }, item('cat:' + c.id, '全部' + c.name), list.map(a => item(a.id, a.name))));
    }));
  sync();
  box.picked = () => [...picked];
  return box;
}

/** 確認草稿內有指定的設定區塊；舊版規則檔沒有這些欄位。 */
function section(name) { const s = draft.data[name] ||= {}; if (name === 'apps') s.rules ||= []; return s; }
/** 切換設定並標記為已編輯。 */
const change = (obj, key, v) => { obj[key] = v; draft.dirty = true; render(); };
/** 建立勾選設定。 */
const toggle = (obj, key, label) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!obj[key], disabled: !isAdmin(), onchange: e => change(obj, key, e.target.checked) }), label);

/** 應用程式控制頁。 */
async function appsPage(bg) {
  const [st, d] = await Promise.all([loadPolicy(bg), loadApps(bg)]), a = section('apps');
  const fields = [['name', '名稱', 'text'], ['action', '動作', 'select', [['drop', '封鎖'], ['accept', '放行']]], ['src', '來源網段', 'list', '留空代表不限'],
    ['domains', '其他網域', 'words', 'example.com, example.com/videos'], ['enabled', '啟用', 'check'], ['apps', '應用', 'apps']];
  /** 開啟編輯視窗；沒有指定編號時為新增。 */
  const open = i => edit(i == null ? '新增應用規則' : '編輯應用規則', fields, i == null ? { action: 'drop', enabled: true } : a.rules[i], v => { if (i == null) a.rules.push(v); else a.rules[i] = v; });
  /** 編輯辨識範圍。 */
  const scope = () => edit('辨識範圍', [['src', '內部網段', 'list', '10.0.0.0/8；留空代表所有轉送流量']], a, v => { a.src = v.src; });
  return [head('應用程式控制', '由上往下比對，先符合的先生效，都不符合時放行。只影響之後建立的新連線。', policyActions(st)),
    h('div', { class: 'panel' }, toggle(a, 'enabled', '啟用應用辨識與控制'), h('p', {}, '辨識範圍：' + (a.src?.length ? a.src.join('、') : '所有轉送流量') + ' ', isAdmin() && h('button', { class: 'small', onclick: scope }, '修改')),
      toggle(a, 'allow_quic', '允許 QUIC（HTTP/3）'), h('p', { class: 'dim' }, 'QUIC 看不到網站名稱，允許後 YouTube 等服務可能避開規則。封鎖時瀏覽器會自動改用一般加密連線。允許名單內的來源不受這裡的規則限制。')),
    h('div', { class: 'head' }, h('h2', {}, '規則'), isAdmin() && h('button', { onclick: () => open() }, '新增規則')),
    table([['順序', (_, i) => i + 1, 'num'], ['名稱', r => r.name || '未命名'], ['動作', r => h('span', { class: 'tag ' + (r.action === 'drop' ? 'bad' : 'good') }, r.action === 'drop' ? '封鎖' : '放行')],
      ['應用與網域', r => [...(r.apps || []).map(appName), ...(r.domains || [])].join('、'), 'wide'], ['來源', r => any(r.src)], ['狀態', r => r.enabled ? '啟用' : '停用', 'nw'],
      ['', (_, i) => rowButtons(a.rules, i, () => open(i))]], a.rules, '尚未建立規則；啟用後仍會統計使用的應用'),
    h('h2', {}, '使用中的應用'), h('p', { class: 'dim' }, `本次啟動以來的連線數。目前可辨識 ${d.domains.toLocaleString()} 個網域。`),
    table([['應用', u => u.name], ['分類', u => d.categories.find(c => c.id === u.category)?.name, 'nw'], ['連線', u => u.conns.toLocaleString(), 'num'], ['已封鎖', u => u.blocked.toLocaleString(), 'num'], ['最後出現', u => when(u.last), 'nw']], d.usage, '尚未辨識到任何連線')];
}

/** 連線辨識紀錄頁。 */
async function appFlows(bg) {
  const d = await api('apps/flows', undefined, bg);
  return [head('連線辨識紀錄', '最近 500 條新連線，只保存在記憶體。'),
    table([['時間', f => when(f.time), 'nw'], ['來源', f => f.src, 'nw'], ['應用', f => f.app], ['網站', f => f.host, 'wide'], ['目的', f => f.dst + ' 連接埠 ' + f.port], ['解密', f => f.decrypted ? '是' : '', 'nw'],
      ['結果', f => f.blocked ? h('span', { class: 'tag bad' }, '已封鎖') : '放行', 'nw'], ['規則', f => f.rule]], d, '尚未辨識到任何連線')];
}

// 第一次啟用時帶入的豁免：通訊軟體與系統更新多半綁定自己的憑證，金融網站則為了隱私。
const defaultExempt = ['cat:finance', 'line', 'whatsapp', 'telegram', 'signal', 'messenger', 'apple', 'icloud', 'apple-music', 'gplay', 'microsoft'];
/** SSL 解密檢查頁。 */
async function inspectPage(bg) {
  const [st, d] = await Promise.all([loadPolicy(bg), api('inspect', undefined, bg), catalog || loadApps(bg)]), p = section('inspect');
  const s = d.stats;
  /** 編輯範圍與豁免。 */
  const open = () => edit('範圍與豁免', [['src', '要解密的來源網段', 'list', '只填已安裝根憑證的裝置，例如 10.0.5.0/24'], ['ports', '連接埠', 'text', '留空代表 443'],
    ['exempt_dst', '完全略過的目的網段', 'list', '例如使用自簽憑證的內部主機'], ['exempt_domains', '不解密的網域', 'words', 'example.com'], ['exempt_apps', '不解密的應用', 'apps']],
    p.src?.length ? p : { ...p, exempt_apps: p.exempt_apps?.length ? p.exempt_apps : defaultExempt }, v => Object.assign(p, v));
  /** 把網站加入豁免。 */
  const exempt = host => { p.exempt_domains = [...new Set([...(p.exempt_domains || []), host])]; draft.dirty = true; render(); };
  return [head('SSL 解密檢查', '解開內部裝置對外的加密連線，檢查完再重新加密送出。', policyActions(st)),
    h('div', { class: 'note' }, '解密前請先告知使用者，並確認符合公司規定與當地法律。根憑證的私鑰一旦外洩，持有者就能攔截所有已安裝裝置的連線。'),
    h('div', { class: 'tiles' }, tile('進行中', s.active.toLocaleString(), '連線'), tile('已解密', s.decrypted.toLocaleString(), `豁免 ${s.exempted.toLocaleString()}`), tile('已封鎖', s.blocked.toLocaleString(), '連線或請求'),
      tile('網站憑證無效', s.bad_cert.toLocaleString(), '已封鎖'), tile('裝置不接受', s.refused.toLocaleString(), '見下方清單')),
    h('h2', {}, '第一步：在裝置安裝根憑證'), h('p', {}, h('a', { href: '/api/inspect/ca.crt', download: 'scrubd-inspect-ca.crt' }, '下載根憑證'), `，有效至 ${new Date(d.expires).toLocaleDateString('zh-TW')}。安裝時請核對 SHA-256 指紋：`), h('p', { class: 'wide' }, h('code', {}, d.fingerprint)),
    h('div', { class: 'head' }, h('h2', {}, '第二步：設定範圍'), isAdmin() && h('button', { onclick: open }, '修改範圍與豁免')),
    h('div', { class: 'panel' }, toggle(p, 'enabled', '啟用解密檢查'), toggle(p, 'block_files', '封鎖下載執行檔與安裝檔'),
      h('p', {}, '解密來源：' + (p.src?.length ? p.src.join('、') : '尚未設定') + '；連接埠 ' + (p.ports || '443')), h('p', {}, '不解密：' + ([...(p.exempt_apps || []).map(appName), ...(p.exempt_domains || []), ...(p.exempt_dst || [])].join('、') || '沒有'))),
    h('h2', {}, '不接受解密憑證的網站'), h('p', { class: 'dim' }, '所有網站都出現時，代表裝置還沒安裝根憑證；只有少數出現時，通常是程式只認自己的憑證，需要加入豁免。'),
    table([['網站', x => x.host, 'wide'], ['最近來源', x => x.src, 'nw'], ['次數', x => x.count.toLocaleString(), 'num'], ['最後出現', x => when(x.last), 'nw'],
      ['', x => isAdmin() && h('button', { class: 'small', disabled: p.exempt_domains?.includes(x.host), onclick: () => exempt(x.host) }, '加入豁免')]], d.pinned, '目前沒有')];
}

/** 要求確認後才執行無法直接復原的動作。 */
function ask(title, text, label, fn) {
  const dlg = h('dialog', { 'aria-label': title }, h('h1', {}, title), h('div', {}, text), h('div', { class: 'actions' },
    h('button', { class: 'primary', onclick: () => { dlg.close(); run(fn); } }, label), h('button', { onclick: () => dlg.close() }, '取消')));
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
}

const wafModes = { off: ['只轉送', ''], detect: ['觀察', ''], block: ['阻擋', 'good'] };
const certStates = { valid: ['正常', 'good'], pending: ['等待申請', ''], busy: ['申請中', ''], error: ['申請失敗', 'bad'] };
/** 以標籤顯示狀態。 */
const tag = ([text, cls]) => h('span', { class: 'tag ' + cls }, text);
/** 儲存整份網站清單；rev 用來發現其他人同時修改。 */
const saveSites = (d, sites) => api('web/sites', { rev: d.rev, sites });

/** 網站與 WAF 頁。 */
async function webPage(bg) {
  const [d, c] = await Promise.all([api('web', undefined, bg), api('certs', undefined, bg)]);
  const sites = d.sites, hits = Object.fromEntries(d.site_stats.map(s => [s.name, s.matched]));
  /** 列出某個網域可以選用的憑證；上傳的憑證只列出涵蓋這個網域的。 */
  const choices = host => [...(c.acme ? [['acme:', 'ACME 自動申請：預設'], ...c.profiles.map(p => ['acme:' + p.id, 'ACME 自動申請：' + p.name])] : []),
    ...c.files.filter(f => !host || covers(f, host)).map(f => ['file:' + f.id, `上傳的憑證：${f.name}（${day(f.not_after)} 到期）`]),
    ['', d.info.static ? '共用憑證' : '不使用憑證']];
  /** 開啟網站編輯視窗；沒有指定編號時為新增。 */
  const open = i => {
    const s = i == null ? { enabled: true, mode: 'detect', paranoia: 1, force_https: true, hosts: [], certs: {} } : sites[i];
    edit(i == null ? '新增網站' : '編輯網站', [['name', '名稱', 'text'], ['upstream', '後端網址', 'text', 'http://10.0.0.5:8080'], ['hosts', '網址與憑證', 'hosts', choices],
      ['mode', '防護模式', 'select', [['detect', '觀察：只記錄'], ['block', '阻擋：直接擋下攻擊'], ['off', '只轉送，不檢查']]],
      ['paranoia', '嚴格程度', 'select', [[1, '1（建議）'], [2, '2'], [3, '3'], [4, '4（誤判最多）']]],
      ['rate_per_sec', '單一來源每秒請求上限', 'port', `留空為 ${d.info.rate_per_sec}`], ['max_body_mb', '上傳上限（MB）', 'port', `留空為 ${d.info.max_body_mb}`],
      ['enabled', '啟用', 'check'], ['force_https', '自動轉到 HTTPS', 'check'], ['hsts', 'HSTS：瀏覽器一年內只用 HTTPS', 'check'],
      ['skip_verify', '不驗證後端的 HTTPS 憑證', 'check'],
      ['limits', '路徑限速，每行一條：路徑、每個來源每分鐘次數', 'lines', '/login 10'], ['access', '路徑只允許指定來源，每行一條：路徑、來源網段', 'lines', '/admin 10.0.0.0/8, 203.0.113.10/32']],
    { ...s, hosts: s.hosts.map(x => ({ host: x, ref: refKey(s.certs?.[x]) })), limits: (s.limits || []).map(l => `${l.path} ${l.per_minute}`), access: (s.access || []).map(a => `${a.path} ${a.allow.join(', ')}`) }, async v => {
      const limits = [], access = [];
      for (const l of v.limits) {
        const [path, n, more] = l.split(/\s+/);
        if (!/^\d+$/.test(n || '') || more) return `路徑限速「${l}」的格式應為：/login 10`;
        limits.push({ path, per_minute: +n });
      }
      for (const l of v.access) {
        const [path, ...from] = l.split(/[\s,]+/).filter(Boolean);
        if (!from.length) return `「${l}」沒有填寫允許的來源`;
        access.push({ path, allow: from.map(x => x.includes('/') ? x : x + (x.includes(':') ? '/128' : '/32')) });
      }
      const certs = {};
      for (const { host, ref } of v.hosts) {
        if (!ref) continue;
        const at = ref.indexOf(':');
        certs[host] = { source: ref.slice(0, at), id: ref.slice(at + 1) };
      }
      const hosts = v.hosts.map(x => x.host);
      const twice = hosts.find((x, n) => hosts.indexOf(x) !== n);
      if (twice) return `網域 ${twice} 重複`;
      const next = { ...(i == null ? {} : s), ...v, hosts, certs, paranoia: +v.paranoia, limits, access };
      await saveSites(d, i == null ? [...sites, next] : sites.map((x, n) => n === i ? next : x));
    }, true);
  };
  /** 一個網址的憑證狀態。 */
  const cert = (s, host) => {
    const ref = s.certs?.[host];
    if (ref?.source === 'acme') {
      const x = c.certs.find(x => x.host === host);
      return [c.acme ? tag(certStates[x?.state || 'pending']) : tag(['acme 沒有啟用', 'bad']), ' ACME：' + (c.profiles.find(p => p.id === ref.id)?.name || '預設')];
    }
    if (ref?.source === 'file') {
      const f = c.files.find(f => f.id === ref.id);
      return f ? [tag(fileState(f)), ' 上傳：' + f.name] : [tag(['憑證無法讀取', 'bad'])];
    }
    return [d.info.static ? '共用憑證' : d.info.tls ? tag(['沒有憑證', 'bad']) : '沒有使用 HTTPS'];
  };
  const ex = sites.flatMap((s, i) => (s.exceptions || []).map((e, n) => ({ s, i, e, n })));
  return [head('網站與 WAF', `服務位址 ${d.info.listen}。修改後立即生效，不會中斷進行中的連線。`, isAdmin() && h('button', { class: 'primary', onclick: () => open() }, '新增網站')),
    h('div', { class: 'tiles' }, tile('請求', short(d.stats.requests), '本次啟動以來'), tile('判定為攻擊', short(d.stats.matched), ''), tile('超過頻率', short(d.stats.limited), ''), tile('來源被拒', short(d.stats.denied), '')),
    h('div', { class: 'note' }, '新網站請先用「觀察」執行一段時間，在攻擊紀錄把誤判加入例外，再改成「阻擋」。'),
    table([['名稱', s => s.name, 'name'], ['網址與憑證', s => s.hosts.map(x => h('div', {}, x, ' ', cert(s, x))), 'wide'], ['後端', s => s.upstream], ['防護', s => s.enabled ? tag(wafModes[s.mode]) : tag(['停用', '']), 'nw'], ['攻擊', s => (hits[s.name] || 0).toLocaleString(), 'num'],
      ['', (s, i) => isAdmin() && h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => open(i) }, '編輯'),
        h('button', { class: 'small danger', onclick: () => ask('刪除網站', `刪除「${s.name}」後，訪客會立即無法連到這個網站。`, '刪除', async () => { await saveSites(d, sites.filter((_, n) => n !== i)); toast('已刪除'); await render(); }) }, '刪除'))]], sites, '尚未建立網站'),
    ...botSection({ edit, table, tag, isAdmin }, d, next => saveSites(d, next)),
    h('h2', {}, `例外（${ex.length}）`), h('p', { class: 'dim' }, '讓指定路徑略過造成誤判的規則。通常從攻擊紀錄加入。'),
    table([['網站', x => x.s.name], ['路徑', x => x.e.path], ['規則', x => x.e.rules.join('、'), 'wide'], ['欄位', x => x.e.target || '全部'], ['說明', x => x.e.note, 'wide'],
      ['', x => isAdmin() && h('button', { class: 'small danger', onclick: () => run(async () => {
        await saveSites(d, sites.map((s, i) => i === x.i ? { ...s, exceptions: s.exceptions.filter((_, n) => n !== x.n) } : s)); await render();
      }, '已移除例外') }, '移除')]], ex, '目前沒有例外')];
}

/** 網站攻擊紀錄頁。 */
async function webAttacks(bg) {
  const [d, w] = await Promise.all([api('web/attacks', undefined, bg), api('web', undefined, bg)]);
  /** 從一筆紀錄建立例外。 */
  const except = a => {
    const i = w.sites.findIndex(s => s.name === a.site);
    if (i < 0) { toast('這個網站已被刪除或改名'); return; }
    const path = a.uri.split('?')[0], targets = [...new Set(a.hits.map(x => x.target))];
    edit('加入例外', [['path', '路徑（包含底下所有頁面）', 'text'], ['rules', '要略過的規則', 'words'], ['target', '只略過這個欄位；留空代表整條規則', 'text', 'ARGS:content'], ['note', '說明', 'text']],
      { path: /^\/[\w/.~-]*$/.test(path) ? path : '/', rules: a.hits.filter(x => x.id >= 911000).map(x => x.id), target: targets.length === 1 && /^(ARGS|REQUEST_COOKIES|REQUEST_HEADERS):[\w.-]+$/.test(targets[0]) ? targets[0] : '' },
      async v => { const e = { ...v, rules: v.rules.map(Number) }; await saveSites(w, w.sites.map((s, n) => n === i ? { ...s, exceptions: [...(s.exceptions || []), e] } : s)); toast('已加入例外'); }, true);
  };
  return [head('網站攻擊紀錄', '最近 500 筆，可能是密碼的內容會遮蔽。完整紀錄保存在 web-attacks.jsonl。'),
    d.dropped > 0 && h('div', { class: 'note' }, `攻擊量過大，有 ${d.dropped.toLocaleString()} 筆來不及記錄。`),
    table([['時間', a => when(a.time), 'nw'], ['來源', a => a.source, 'nw'], ['網站', a => a.site], ['請求', a => h('div', {}, h('code', {}, a.method + ' ' + a.uri), h('div', { class: 'dim' }, '編號 ' + a.id)), 'wide'],
      ['原因', a => a.kind === 'access' ? '不在允許的來源內' : a.kind === 'bot' ? '機器人：' + (a.hits?.[0]?.msg || '') : (a.hits || []).slice(0, 3).map(x => h('div', {}, `${x.id} ${x.msg}`, h('div', { class: 'dim' }, x.target + (x.data ? '：' + x.data.slice(0, 80) : '')))), 'wide'],
      ['結果', a => tag(a.action === 'blocked' ? ['已阻擋', 'bad'] : ['僅記錄', '']), 'nw'], ['', a => (a.hits || []).some(x => x.id >= 911000) && h('button', { class: 'small', onclick: () => except(a) }, '加入例外')]], d.attacks, '目前沒有攻擊紀錄')];
}

/** 只顯示日期。 */
const day = s => s ? new Date(s).toLocaleDateString('zh-TW') : '';
/** 上傳憑證的狀態。 */
const fileState = f => {
  const days = Math.floor((new Date(f.not_after) - Date.now()) / 864e5);
  return days < 0 ? ['已過期', 'bad'] : days < 30 ? [`剩 ${days} 天`, 'bad'] : ['正常', 'good'];
};
/** 判斷憑證是否涵蓋某個網域；萬用字元只涵蓋一層。伺服器儲存時會再檢查一次。 */
const covers = (f, host) => f.hosts.some(x => x.toLowerCase() === host || x.startsWith('*.') && host.includes('.') && x.slice(1).toLowerCase() === host.slice(host.indexOf('.')));
/** 把憑證選擇轉成選單的值。 */
const refKey = c => c ? c.source + ':' + c.id : '';

// 常用的 ACME 憑證機構：[名稱, 網址, 是否需要 EAB]
const cas = [["Let's Encrypt", 'https://acme-v02.api.letsencrypt.org/directory', false], ["Let's Encrypt 測試環境", 'https://acme-staging-v02.api.letsencrypt.org/directory', false],
  ['ZeroSSL', 'https://acme.zerossl.com/v2/DV90', true], ['Google Trust Services', 'https://dv.acme-v02.api.pki.goog/directory', true]];

/** HTTPS 憑證頁。 */
async function certsPage(bg) {
  const [d, w] = await Promise.all([api('certs', undefined, bg), me.features.web ? api('web', undefined, bg) : null]);
  /** 列出使用某個憑證來源的網址。 */
  const users = (source, id) => (w?.sites || []).flatMap(s => Object.entries(s.certs || {}).filter(([, c]) => c.source === source && c.id === id).map(([x]) => x)).join('、');
  /** 上傳或更換憑證。 */
  const upload = f => edit(f ? '更換憑證' : '上傳憑證', [['name', '名稱', 'text', '例如 example.com 2027'], ['cert', '憑證（PEM，包含中繼憑證）', 'pem', '-----BEGIN CERTIFICATE-----'], ['key', '私鑰（PEM；已包含在上面時可留空）', 'pem', '-----BEGIN PRIVATE KEY-----']],
    { name: f?.name }, async v => { await api('certs/files', { id: f?.id || '', ...v }); toast(f ? '已更換，使用中的網址立即生效' : '已上傳，請在「網站與 WAF」選用'); }, true);
  /** 新增或修改 ACME 設定。 */
  const profile = p => {
    const known = cas.some(c => c[1] === p?.url);
    edit(p ? '編輯 ACME 設定' : '新增 ACME 設定', [['name', '名稱', 'text', '例如 公司 ZeroSSL'], ['ca', '憑證機構', 'select', [...cas.map(c => [c[1], c[0] + (c[2] ? '（需要 EAB）' : '')]), ['', '自訂網址']]],
      ['custom', '自訂 ACME 網址', 'text', '選擇「自訂網址」時填寫'], ['email', '聯絡信箱', 'text', '選填'], ['eab_kid', 'EAB Key ID', 'text', '憑證機構要求時填寫'], ['eab_key', 'EAB HMAC Key', 'secret', p?.eab_kid ? '留空代表沿用原本的' : '憑證機構要求時填寫'],
      ['key_type', '憑證金鑰', 'select', [['ecdsa', 'ECDSA P-256（建議）'], ['rsa2048', 'RSA 2048（相容舊裝置）']]], ['backup', '失敗時改用預設的憑證機構', 'check'], ['agree_tos', '我同意這個憑證機構的服務條款', 'check']],
    { key_type: 'ecdsa', backup: true, ...p, ca: p && !known ? '' : p?.url || cas[0][1], custom: p && !known ? p.url : '' }, async v => {
      const { ca, custom, ...rest } = v, url = ca || custom;
      if (!url) return '請填寫自訂 ACME 網址';
      if (cas.some(c => c[1] === url && c[2]) && !v.eab_kid) return '這個憑證機構需要 EAB，請先到它的網站註冊取得';
      await api('certs/profiles', { id: p?.id || '', url, ...rest });
    }, true);
  };
  /** 刪除按鈕。 */
  const del = (path, x, text) => h('button', { class: 'small danger', onclick: () => ask('刪除「' + x.name + '」', text, '刪除', async () => { await api(path, { id: x.id }); toast('已刪除'); await render(); }) }, '刪除');
  const caName = url => cas.find(c => c[1] === url)?.[0] || new URL(url).host;
  return [head('HTTPS 憑證', '每個網址可以各自使用上傳的憑證或 ACME 自動申請，在「網站與 WAF」編輯網站時選擇。', d.web && isAdmin() && h('button', { class: 'primary', onclick: () => upload() }, '上傳憑證')),
    ...(d.web ? [h('h2', {}, `上傳的憑證（${d.files.length}）`), h('p', { class: 'dim' }, '不會自動續期。使用中的憑證在到期前 30、14、7、1 天會出現在事件中。'),
      table([['名稱', x => x.name, 'name'], ['包含的網域', x => x.hosts.join('、'), 'wide'], ['使用中的網址', x => users('file', x.id) || '沒有', 'wide'], ['狀態', x => [tag(fileState(x)), ' ', !x.trusted && tag(['系統無法驗證', 'bad'])], 'nw'], ['核發機構', x => x.issuer], ['到期', x => day(x.not_after), 'nw'],
        ['', x => isAdmin() && h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => upload(x) }, '更換'), del('certs/files/delete', x, '憑證與私鑰會永久刪除，無法復原。'))]], d.files, '尚未上傳憑證'),
      d.files.some(x => !x.trusted) && h('p', { class: 'dim' }, '「系統無法驗證」通常代表缺少中繼憑證；若是內部憑證機構或自簽憑證，則屬正常，但訪客的裝置必須信任它。')] : []),
    h('h2', {}, '自動申請的憑證（ACME）'),
    ...(d.acme ? [d.staging && h('div', { class: 'note' }, '預設設定目前使用測試環境，憑證不受瀏覽器信任。確認流程正常後，請到「系統設定」的自動憑證關閉測試環境。'),
      h('p', { class: 'dim' }, '大約用掉三分之二的有效期時自動更換；憑證機構要求提前更換時也會自動處理。'),
      table([['網域', x => x.host, 'wide'], ['用途', x => x.users.join('、')], ['ACME 設定', x => x.profile || '預設'], ['狀態', x => tag(certStates[x.state]), 'nw'], ['核發機構', x => x.issuer], ['到期', x => day(x.not_after), 'nw'], ['預定更換', x => day(x.renew_at), 'nw'],
        ['說明', x => x.error && h('div', {}, x.error, x.next_try && h('div', { class: 'dim' }, '下次重試 ' + when(x.next_try))), 'wide'],
        ['', x => isAdmin() && h('button', { class: 'small', disabled: x.state === 'busy', onclick: () => run(async () => { await api('certs/retry', { host: x.host }); await render(); }, '已開始申請') }, x.state === 'valid' ? '立即更新' : '立即重試')]], d.certs, '尚未有網址使用自動憑證'),
      h('div', { class: 'head' }, h('div', {}, h('h2', {}, 'ACME 設定'), h('p', { class: 'dim' }, '可以建立多份，讓不同網址使用不同的憑證機構或帳號。「預設」在「系統設定」的自動憑證修改。')), h('div', { class: 'actions' }, isAdmin() && h('button', { onclick: () => profile() }, '新增 ACME 設定'))),
      table([['名稱', x => x.name, 'name'], ['憑證機構', x => caName(x.url)], ['聯絡信箱', x => x.email], ['EAB', x => x.eab_kid ? '已設定' : '沒有'], ['金鑰', x => x.key_type === 'rsa2048' ? 'RSA 2048' : 'ECDSA'], ['備用', x => x.backup ? '預設的憑證機構' : '沒有'], ['使用中的網址', x => users('acme', x.id) || '沒有', 'wide'],
        ['', x => isAdmin() && h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => profile(x) }, '編輯'), del('certs/profiles/delete', x, '刪除後需要重新填寫才能使用。'))]], d.profiles, '目前只有預設設定'),
      !d.backup && !d.staging && h('p', { class: 'dim' }, '預設設定只有一個憑證機構。要加上備用機構，請到「系統設定」的自動憑證加入憑證機構。')]
      : [h('div', { class: 'note' }, h('span', {}, '自動憑證沒有啟用。要使用時，請到', h('a', { href: '#settings/acme' }, '系統設定'), '開啟。上傳的憑證不受影響。'))])];
}

const feedKinds = { dns: '加密 DNS 名單', ip: 'IP 名單', cve: 'CVE 清單', rules: '過濾規則', apps: '應用特徵', geo: '國家與 ASN' };
/** 動態名單與 CVE 頁。 */
async function feeds(bg) {
  const d = await api('feeds', undefined, bg);
  return [head('動態名單與 CVE', '更新失敗時會沿用上一份有效內容。', isAdmin() && h('button', { onclick: () => run(() => api('feeds/refresh', {}), '已排入更新；一小時內更新過的來源會略過') }, '立即更新')),
    table([['名稱', s => s.name], ['類型', s => feedKinds[s.kind], 'nw'], ['筆數', s => s.entries.toLocaleString(), 'num'], ['上次更新', s => s.updated ? when(s.updated) : '尚未更新', 'nw'],
      ['目前使用', s => [new URL(s.url).host, ' ', h('span', { class: 'tag' + (s.backup ? ' bad' : '') }, s.backup ? '備用' : '主要')]], ['備用來源', s => s.backups ? s.backups + ' 個' : '沒有', 'nw'],
      ['狀態', s => s.error ? h('span', { class: 'error' }, s.error) : s.updated ? '正常' : '等待下載', 'wide']], d.sources, '尚未設定任何來源'),
    h('h2', {}, `與你的產品有關、且已遭利用的漏洞（${d.cves.length}）`),
    h('p', { class: 'dim' }, '有過濾規則只能降低風險，仍應儘快更新產品。'),
    table([['CVE', c => h('a', { href: 'https://nvd.nist.gov/vuln/detail/' + c.cveID, target: '_blank', rel: 'noreferrer noopener' }, c.cveID), 'nw'], ['產品', c => c.vendorProject + ' ' + c.product], ['說明', c => c.vulnerabilityName, 'wide'],
      ['收錄日', c => c.dateAdded, 'nw'], ['勒索軟體使用', c => c.knownRansomwareCampaignUse === 'Known' ? '已知' : '未知', 'nw'],
      ['過濾規則', c => c.rules?.length ? '自訂規則 ' + c.rules.join('、') : c.crs ? 'OWASP CRS' : h('span', { class: 'tag bad' }, '尚無')]], d.cves, '沒有符合的漏洞；請確認「系統設定」的動態名單已填寫使用中的產品')];
}

/** 攻擊封包樣本頁。 */
async function samples(bg) {
  const [d, scan] = await Promise.all([api('samples', undefined, bg), api('scan', undefined, bg)]);
  return [head('攻擊封包樣本', '標準 pcap 格式，可用 Wireshark 開啟。每個封包只保留前 256 位元組。'),
    ...scanPanel(scan, { api, run, render, table, tile, size, when, tag }), h('h2', {}, '樣本檔案'),
    table([['檔案', f => h('a', { href: '/api/samples/' + f.name, download: f.name }, f.name)], ['大小', f => size(f.size), 'num'], ['最後寫入', f => when(f.time), 'nw']], d, '目前沒有樣本；有流量被判定為攻擊時會自動保留')];
}

/** 堡壘機頁。 */
async function bastion(bg) {
  const d = await api('bastion', undefined, bg);
  return [head('堡壘機', '第一次連線時，請核對主機金鑰指紋。'), h('p', {}, h('code', {}, d.fingerprint)),
    h('h2', {}, `進行中的連線（${d.sessions.length}）`),
    table([['人員', s => s.user], ['目標', s => s.target], ['方式', s => ({ ssh: 'SSH', rdp: 'RDP' })[s.kind] || '轉送', 'nw'], ['來源', s => s.source], ['開始', s => when(s.started), 'nw'],
      ['', s => isAdmin() && h('button', { class: 'small danger', onclick: () => run(async () => { await api('bastion/kill', { id: s.id }); await render(); }, '已中斷連線') }, '中斷')]], d.sessions, '目前沒有人連線'),
    h('h2', {}, '目標主機'), table([['名稱', t => t.name], ['位址', t => t.address], ['協定', t => t.protocol.toUpperCase()], ['操作記錄', t => t.recorded ? '全程記錄' : '僅連線紀錄']], d.targets, '尚未設定目標')];
}

/** 錄影頁。 */
async function recordings(bg) {
  const d = await api('recordings', undefined, bg);
  return [head('操作記錄', 'SSH 與 RDP 連線的完整過程，可能包含使用者輸入的密碼。檢視與下載都會記入稽核。'),
    table([['檔案', f => f.name, 'wide'], ['類型', f => f.name.endsWith('.guac') ? 'RDP' : 'SSH', 'nw'], ['大小', f => size(f.size), 'num'], ['最後寫入', f => when(f.time), 'nw'],
      ['', f => h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => run(() => f.name.endsWith('.guac') ? playRDP(f.name) : showSSH(f.name)) }, '檢視'),
        h('a', { href: '/api/recordings/' + f.name, download: f.name }, '下載'))]], d, '目前沒有操作記錄')];
}

/** 下載一份操作記錄的內容。 */
async function fetchRecording(name) {
  const r = await fetch('/api/recordings/' + name);
  if (!r.ok) throw new Error('無法讀取操作記錄');
  return r.blob();
}

/** 開啟檢視視窗；關閉時執行 closed。 */
function viewer(title, closed, ...kids) {
  const dlg = h('dialog', { class: 'player', 'aria-label': title }, h('div', { class: 'head' }, h('h1', {}, title), h('button', { onclick: () => dlg.close() }, '關閉')), kids);
  dlg.addEventListener('close', () => { closed?.(); dlg.remove(); });
  document.body.append(dlg); dlg.showModal();
  return dlg;
}

/** 把秒數格式化成 分:秒。 */
const clock = s => Math.floor(s / 60) + ':' + pad(Math.floor(s % 60));
/** 去除終端機控制碼，只留下可閱讀的文字。 */
const plain = s => s.replace(/\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]/g, '').replace(/\r\n?/g, '\n').replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '');

/** 以文字檢視 SSH 記錄：每次按 Enter 整理成一行輸入，接著是畫面輸出。 */
async function showSSH(name) {
  const log = h('div', { class: 'log tall' }), rows = (await (await fetchRecording(name)).text()).split('\n').slice(1).filter(Boolean);
  let typed = '', out = '', at = 0;
  /** 把累積的畫面輸出寫成一段。 */
  const flush = () => { if (plain(out).trim()) log.append(h('div', {}, h('time', {}, clock(at)), plain(out).trim())); out = ''; };
  for (const row of rows) {
    let t, kind, data;
    try { [t, kind, data] = JSON.parse(row); } catch { continue; } // 進行中的記錄，最後一行可能還沒寫完
    if (kind === 'o') { if (!out) at = t; out += data; if (out.length > 4000) flush(); }
    if (kind !== 'i') continue;
    for (const c of data) {
      if (c === '\r' || c === '\n') { flush(); if (plain(typed)) log.append(h('div', {}, h('time', {}, clock(t)), h('b', {}, '輸入 ' + plain(typed)))); typed = ''; }
      else if (c === '\x7f' || c === '\b') typed = typed.slice(0, -1);
      else typed += c;
    }
  }
  flush();
  viewer('SSH 操作記錄', null, h('p', { class: 'dim' }, name), log);
}

/** 從 RDP 記錄取出鍵盤輸入；停頓 5 秒或按下 Enter 就換行，方便閱讀。 */
function typedKeys(Guacamole, text) {
  const keys = new Guacamole.KeyEventInterpreter(+(/4\.sync,\d+\.(\d+)/.exec(text)?.[1] || 0)), lines = [];
  for (const m of text.matchAll(/(?<=^|;)3\.key,\d+\.(\d+),1\.([01]),\d+\.(\d+)(?=;)/g)) keys.handleKeyEvent([m[1], m[2], m[3]]);
  for (const e of keys.getEvents()) {
    if (!e.pressed) continue;
    const { name, value } = e.definition, word = name === 'Enter' || value == null ? `[${name}]` : value, last = lines.at(-1);
    if (last && !last.done && e.timestamp - last.end < 5000) { last.text += word; last.end = e.timestamp; last.done = name === 'Enter'; }
    else lines.push({ t: e.timestamp, end: e.timestamp, text: word, done: name === 'Enter' });
  }
  return lines;
}

// guacamole-common-js 1.6.0 重播時會複製大小為 0 的圖層，瀏覽器會因此中斷重播。
// 畫一張空圖本來就沒有作用，所以直接略過。
const drawImage = CanvasRenderingContext2D.prototype.drawImage;
CanvasRenderingContext2D.prototype.drawImage = function (img, ...rest) {
  if (img instanceof HTMLCanvasElement && !(img.width && img.height)) return;
  drawImage.call(this, img, ...rest);
};

/** 重播 RDP 記錄，並列出鍵盤輸入。 */
async function playRDP(name) {
  const blob = await fetchRecording(name), { default: Guacamole } = await import('/shared/guacamole-common.min.js');
  const rec = new Guacamole.SessionRecording(blob), display = rec.getDisplay();
  const box = h('div', { class: 'screen' }, display.getElement()), log = h('div', { class: 'log' }, '沒有鍵盤輸入');
  const time = h('span', { class: 'nw' }, '0:00'), bar = h('input', { type: 'range', min: 0, max: 0, value: 0, 'aria-label': '播放位置' });
  const btn = h('button', { onclick: () => rec.isPlaying() ? rec.pause() : rec.play() }, '播放');
  /** 依視窗大小縮放畫面。 */
  const fit = () => { if (display.getWidth()) display.scale(Math.min(box.clientWidth / display.getWidth(), box.clientHeight / display.getHeight())); };
  /** 更新播放時間。 */
  const label = ms => { time.textContent = `${clock(ms / 1000)} / ${clock(rec.getDuration() / 1000)}`; };
  display.onresize = fit;
  rec.onprogress = d => { bar.max = d; label(rec.getPosition()); };
  rec.onload = () => rec.seek(0, fit);
  rec.onplay = () => { btn.textContent = '暫停'; };
  rec.onpause = () => { btn.textContent = '播放'; };
  rec.onseek = ms => { bar.value = ms; label(ms); fit(); };
  const keys = typedKeys(Guacamole, await blob.text());
  if (keys.length) log.replaceChildren(...keys.map(l => h('div', {}, h('time', {}, clock(l.t / 1000)), l.text)));
  bar.addEventListener('change', () => { rec.pause(); rec.seek(+bar.value); });
  viewer('RDP 操作記錄', () => { rec.pause(); rec.abort(); }, h('p', { class: 'dim' }, name), box, h('div', { class: 'actions' }, btn, bar, time), h('h2', {}, '鍵盤輸入'), log);
  rec.connect();
}

/** 強制 DNS 區塊：範圍、例外與嘗試繞過的裝置。st 是防火牆規則的狀態，d 是 DNS 過濾的狀態。 */
function forceDNS(st, d) {
  const p = section('dns'), list = (...ls) => ls.flatMap(l => l || []).join('、');
  /** 編輯範圍與例外。 */
  const open = () => edit('強制 DNS 的範圍與例外', [['if_in', '內部網路介面（建議，同時涵蓋 IPv4 與 IPv6；請勿選擇對外介面）', 'pick', st.interfaces], ['src', '內部網段', 'list', '已選介面時可留空'],
    ['exempt_src', '不受管制的裝置', 'list', '例如內部自己的 DNS 伺服器'], ['exempt_dst', '允許直接查詢的 DNS 伺服器', 'list', '例如另一個網段的 AD 網域控制站']], p, v => Object.assign(p, v));
  const v4only = !p.if_in?.length && p.src?.length && !p.src.some(x => x.includes(':'));
  return [h('div', { class: 'head' }, h('h2', {}, '強制 DNS'), isAdmin() && h('div', { class: 'actions' }, h('button', { onclick: open }, '修改範圍與例外'), policyActions(st))),
    h('p', { class: 'dim' }, '內部裝置不論設定哪個 DNS，查詢都由這裡回答；改用外部的加密 DNS（DoT、DoQ、DoH）會被拒絕。套用後需在 60 秒內確認。'),
    !st.gateway && h('div', { class: 'note' }, '目前不是閘道模式，流量不經過這台主機，無法強制。請先把 scrub.mode 設為 gateway。'),
    v4only && h('div', { class: 'note' }, '目前只填了 IPv4 網段，裝置改走 IPv6 就能繞過。請改選內部網路介面，或補上 IPv6 網段。'),
    h('div', { class: 'panel' }, toggle(p, 'enabled', '啟用強制 DNS'),
      h('p', {}, '範圍：' + (list((p.if_in || []).map(x => '介面 ' + x), p.src) || '尚未設定')), h('p', {}, '例外：' + (list(p.exempt_src, (p.exempt_dst || []).map(x => '伺服器 ' + x)) || '沒有'))),
    p.enabled && !(me.features.apps && me.features.inspect) && h('p', { class: 'dim' }, '已封鎖名單內的加密 DNS。要連自行架設、不在名單內的也擋下，請再啟用應用程式控制與 SSL 解密檢查；VPN 可在應用程式控制封鎖。'),
    h('div', { class: 'tiles' }, tile('已導向本機', d.count.redirected.toLocaleString(), '原本要查外部 DNS 的連線'), tile('已拒絕', d.count.blocked.toLocaleString(), '改用加密 DNS 的封包'), tile('封鎖的加密 DNS 網域', d.forced.toLocaleString(), '寫入 AdGuard Home 的規則')),
    ...(isAdmin() ? [h('h2', {}, '最近一小時嘗試繞過的裝置'), table([['裝置', x => x.addr], ['被拒絕的封包', x => x.packets.toLocaleString(), 'num']], d.attempts, '目前沒有')] : [])];
}

/** DNS 過濾頁。 */
async function dns(bg) {
  const [st, d] = await Promise.all([me.features.policy ? loadPolicy(bg) : null, api('dns', undefined, bg)]), post = (path, body, done) => run(async () => { await api(path, body); await render(); }, done);
  if (d.service && d.service.phase !== 'running') return [head('DNS 過濾', '封鎖廣告、惡意與釣魚網站，並記錄每台裝置查詢過的網域。'), ...serviceCard(d.service)];
  const pct = d.queries ? (d.blocked / d.queries * 100).toFixed(1) + '%' : '';
  return [head('DNS 過濾', `AdGuard Home ${d.version}，${!d.running ? 'DNS 服務沒有執行' : d.protection ? '過濾中' : '暫停中，查詢不會被過濾'}`,
    isAdmin() && (d.protection ? h('button', { onclick: () => post('dns/protection', { enabled: false, minutes: 10 }, '已暫停 10 分鐘，時間到會自動恢復') }, '暫停 10 分鐘')
      : h('button', { class: 'primary', onclick: () => post('dns/protection', { enabled: true, minutes: 0 }, '已恢復過濾') }, '恢復過濾'))),
    h('div', { class: 'tiles' }, tile('查詢', d.queries.toLocaleString(), '統計期間內'), tile('已封鎖', d.blocked.toLocaleString(), pct), tile('惡意網站', d.malicious.toLocaleString(), ''), tile('平均處理時間', d.avg_ms.toFixed(1) + ' ms', '')),
    ...serviceCard(d.service),
    ...(st ? forceDNS(st, d) : []),
    h('h2', {}, `封鎖網域（${d.domains.length}）`), h('p', { class: 'dim' }, `包含所有子網域。${d.other_rules ? `另有 ${d.other_rules} 條進階規則，請到「DNS 設定」查看。` : ''}`),
    isAdmin() && h('form', { class: 'panel form', onsubmit: e => { e.preventDefault(); const allow = e.submitter?.value === 'allow'; post('dns/block', { domain: new FormData(e.target).get('domain'), action: allow ? 'allow' : 'block' }, allow ? '已放行' : '已封鎖'); } },
      h('label', {}, '網域', h('input', { name: 'domain', required: true, placeholder: 'bad.example.com' })), h('button', { class: 'primary', value: 'block' }, '封鎖'), h('button', { value: 'allow' }, '一律放行')),
    table([['網域', x => x, 'wide'], ['', x => isAdmin() && h('button', { class: 'small', onclick: () => post('dns/block', { domain: x, action: '' }, '已移除') }, '移除')]], d.domains, '尚未封鎖任何網域'),
    h('h2', {}, `放行網域（${d.allowed.length}）`), h('p', { class: 'dim' }, '名單誤擋時使用，優先於所有名單。'),
    table([['網域', x => x, 'wide'], ['', x => isAdmin() && h('button', { class: 'small', onclick: () => post('dns/block', { domain: x, action: '' }, '已移除') }, '移除')]], d.allowed, '尚未放行任何網域'),
    h('h2', {}, '最常被封鎖的網域'), table([['網域', x => x.name, 'wide'], ['次數', x => x.count.toLocaleString(), 'num']], d.top_blocked, '目前沒有資料'),
    h('h2', {}, '查詢最多的用戶端'), table([['用戶端', x => x.name], ['次數', x => x.count.toLocaleString(), 'num']], d.top_clients, '目前沒有資料'),
    h('h2', {}, '過濾名單'), table([['名稱', x => x.name], ['來源', x => x.url, 'wide'], ['規則數', x => x.rules_count.toLocaleString(), 'num'], ['狀態', x => x.enabled ? '啟用' : '停用', 'nw']], d.filters, '尚未設定名單')];
}

let dnsSearch = '', dnsBlocked = false;
/** DNS 查詢紀錄頁。 */
async function dnsQueries(bg) {
  const d = await api('dns/queries?' + new URLSearchParams({ search: dnsSearch, blocked: dnsBlocked ? 1 : 0 }), undefined, bg);
  return [head('DNS 查詢紀錄', '最近 200 筆，可用來找出哪台裝置在查詢可疑網域。'),
    h('form', { class: 'panel form', onsubmit: e => { e.preventDefault(); const f = new FormData(e.target); dnsSearch = f.get('q').trim(); dnsBlocked = f.has('b'); document.activeElement.blur(); render(); } },
      h('label', {}, '網域或用戶端', h('input', { name: 'q', value: dnsSearch })), h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'b', checked: dnsBlocked }), '只看已封鎖'), h('button', {}, '搜尋')),
    table([['時間', q => when(q.time), 'nw'], ['用戶端', q => q.client, 'nw'], ['網域', q => q.name, 'wide'], ['類型', q => q.type, 'nw'], ['結果', q => q.blocked ? h('span', { class: 'tag bad' }, '已封鎖') : '放行', 'nw'], ['規則', q => q.rule, 'wide'],
      ['', q => h('button', { class: 'small', onclick: () => run(async () => { await api('dns/block', { domain: q.name, action: q.blocked ? 'allow' : 'block' }); await render(); }, q.blocked ? `已放行 ${q.name}` : `已封鎖 ${q.name}`) }, q.blocked ? '放行' : '封鎖')]], d, '沒有符合的紀錄')];
}

/** 事件頁。 */
const events = async bg => [head('事件', '保留最近 500 則，完整內容請看系統日誌。'), eventTable(await api('events', undefined, bg))];

const actions = { 'service.start': '服務啟動', 'service.stop': '服務停止', 'admin.login': '登入管理介面', 'admin.block': '要求封鎖', 'access.set': '修改登入限制', 'access.ban': '封鎖登入來源', 'access.unban': '解除登入封鎖', 'block.add': '加入封鎖', 'block.remove': '解除封鎖',
  'engine.try': '切換清洗引擎', 'engine.confirm': '確認清洗引擎', 'engine.revert': '復原清洗引擎', 'engine.expired': '逾時復原清洗引擎', 'qos.set': '修改 QoS 設定', 'policy.try': '套用規則', 'policy.confirm': '確認規則', 'policy.revert': '復原規則', 'policy.expired': '逾時復原規則', 'sdwan.try': '套用多線路設定', 'sdwan.confirm': '確認多線路設定', 'sdwan.revert': '復原多線路設定', 'sdwan.expired': '逾時復原多線路設定', 'feeds.refresh': '更新名單', 'bastion.login': '登入堡壘機',
  'session.open.ssh': '開始 SSH 連線', 'session.open.rdp': '開始 RDP 連線', 'session.open.forward': '開始轉送', 'dns.pause': '暫停 DNS 過濾', 'dns.resume': '恢復 DNS 過濾', 'dns.block': '封鎖網域', 'dns.unblock': '解除封鎖網域', 'dhcp.save': '修改 DHCP 設定', 'dhcp.held': 'DHCP 設定有風險，等待確認（尚未套用）', 'dhcp.force': '確認風險並套用 DHCP 設定', 'dhcp.lease.delete': '刪除 DHCP 租約', 'session.close': '連線結束', 'session.kill': '強制中斷', 'recording.download': '調閱操作記錄', 'sample.download': '下載封包樣本', 'report.create': '產生報表', 'report.download': '下載報表', 'web.sites': '修改網站設定', 'cert.retry': '要求申請憑證', 'cert.upload': '上傳憑證', 'cert.delete': '刪除憑證', 'acme.save': '修改 ACME 設定', 'acme.delete': '刪除 ACME 設定', 'case.update': '更新案件', 'case.settings': '修改案件流程', 'case.mute': '新增忽略規則', 'case.unmute': '刪除忽略規則', 'host.isolate': '隔離主機', 'host.release': '解除隔離', 'host.kill': '結束主機程序', 'host.token': '產生註冊碼', 'host.remove': '移除主機', 'host.settings': '修改主機偵測設定', 'notify.save': '修改通知通道', 'notify.delete': '刪除通知通道', 'notify.limits': '修改通知閥值', 'notify.test': '測試通知', 'vuln.scan': '開始弱點掃描', 'vuln.cancel': '中止弱點掃描', 'vuln.schedule': '修改弱點掃描排程', 'vuln.accept': '變更弱點接受狀態', 'vuln.forget': '移除設備紀錄', 'vuln.refresh': '更新漏洞資料', 'vuln.export': '匯出弱點清單', 'audit.damaged': '稽核檔損壞' };
Object.assign(actions, { 'settings.apply': '修改系統設定', 'settings.confirm': '確認系統設定', 'settings.revert': '換回系統設定', 'settings.expired': '自動換回系統設定', 'settings.dismiss': '關閉設定提醒', 'settings.peer': '讀取目標主機的公鑰或指紋', 'user.add': '新增管理帳號', 'user.update': '修改管理帳號', 'user.delete': '刪除管理帳號', 'user.password': '修改自己的密碼', 'sample.scan': '掃描封包樣本', 'accel.test': '測試 GPU' });
mods.settings = '系統設定'; mods.accel = 'GPU 加速';
mods.netguard = '網路防護';
actions['netguard.set'] = '修改網路防護設定';
mods.host = '主機維護';
Object.assign(actions, { 'host.schedule': '修改更新與重啟排程', 'host.update.start': '要求更新', 'host.update': '更新完成', 'host.update.failed': '更新失敗', 'host.kernel': '新核心等待確認', 'host.reboot.approve': '確認重新開機', 'host.reboot.cancel': '取消重新開機', 'host.reboot': '主機重新開機', 'host.reboot.held': '暫停重新開機', 'host.reboot.failed': '重新開機失敗', 'host.booted': '主機開機完成',
  'host.lock.request': '要求關閉主機登入', 'host.lock': '關閉主機登入', 'host.lock.boot': '開機選單沒有鎖定', 'host.lock.repaired': '再次關閉主機登入', 'host.lock.failed': '關閉主機登入失敗', 'host.unlock': '恢復主機登入', 'host.code': '更換救援碼', 'host.console': '登入主機操作畫面', 'host.console.denied': '主機操作畫面登入失敗', 'host.protect': '補回防護規則', 'host.state': '主機維護設定異常',
  'host.network': '修改主機網路', 'host.identity': '修改主機名稱、時區與校時', 'host.net.try': '修改網路設定', 'host.net.applied': '套用網路設定', 'host.net.confirm': '確認網路設定', 'host.net.revert': '換回網路設定', 'host.net.reverted': '已換回網路設定', 'host.net': '換回網路設定', 'host.listen': '修改管理介面位址', 'host.reset': '重設管理員密碼', 'host.access': '解除登入限制', 'host.policy': '清除防火牆規則', 'host.restart': '重新啟動防護服務', 'host.restore': '換回先前版本', 'host.poweroff': '主機關機' });
/** 把動作代碼轉成中文。 */
const actionText = a => a.endsWith('.failed') ? (actions[a.slice(0, -7)] || a) + '（失敗）' : actions[a] || a;
/** 稽核頁。 */
async function auditPage(bg) {
  const d = await api('audit?limit=200', undefined, bg);
  return [head('稽核', '每筆紀錄都與前一筆相連，中間遭到修改會被驗證出來。', isAdmin() && h('button', { onclick: () => run(async () => {
    const r = await api('audit/verify', {}); toast(r.valid ? `驗證通過，共 ${r.count} 筆` : `驗證失敗：${r.error}`);
  }) }, '驗證完整性')),
    table([['編號', r => r.seq, 'num'], ['時間', r => when(r.time), 'nw'], ['人員', r => r.actor], ['動作', r => actionText(r.action), 'nw'], ['對象', r => r.object], ['來源', r => r.source], ['說明', r => r.detail?.length > 300 ? r.detail.slice(0, 300) + '…' : r.detail, 'wide']], d, '目前沒有紀錄')];
}

Object.assign(actions, dnsActions);
const { dnsSettingsPage, serviceCard } = dnsPages({ api, run, render, table, head, tag, when, isAdmin, edit, ask });
const { dhcpPage } = dhcpPages({ api, run, render, table, head, tile, tag, when, isAdmin, edit, ask, toast });
// 頁面清單：[網址, 名稱, 函式, 需要的功能, 是否限管理員；'duty' 代表值班人員也可以使用]
const logs = logPages({ api, run, render, table, head, tile, tag, when, short, pad, isAdmin, svg, countryName, kinds, mods, me: () => me });
const xdr = xdrPages({ api, run, render, table, head, tile, tag, when, isAdmin, originOf, kinds, edit, toast, me: () => me });
const vulns = vulnPages({ api, run, render, table, head, tile, tag, when, ask, viewer, edit });
const wan = wanPages({ api, run, render, table, head, tag, when, isAdmin, edit, showPending, rowButtons, loadApps, appName, me: () => me });
const conf = settingsPages({ api, run, render, table, head, tag, edit, ask, toast, showLogin, hold: on => { paused = on; clearTimeout(timer); }, refresh: async () => { me = await api('session'); await render(); }, me: () => me });
const network = networkPages({ api, run, render, table, head, tag, tile, edit, viewer, restarting: conf.restarting });
const groups = [['監控', [['overview', '流量總覽', overview], ['analysis', '日誌分析', logs.analysisPage, 'analysis'], ['reports', '報表', logs.reportsPage, 'analysis'], ['events', '事件', events]]],
  ['事件應變', [['cases', '事件案件', xdr.casesPage, 'cases', 'duty'], ['hosts', '主機', xdr.hostsPage, 'edr', 'duty'], ['notify', '告警通知', xdr.notifyPage, 'notify', true]]],
  ['對外網路', [['sdwan', '多線路（SD-WAN）', wan.wanPage, 'sdwan'], ['qos', 'QoS 頻寬分配', qosPage({ api, run, render, table, head, tile, isAdmin }), 'qos']]],
  ['防禦', [['engine', '清洗引擎', enginePage, 'engine'], ['netguard', 'DoS 與網路防護', netguardPage({ api, run, render, table, head, tile, tag, short, isAdmin, edit }), 'netguard'], ['blocks', '封鎖與可疑來源', blocks], ['firewall', '防火牆規則（ACL）', firewall, 'policy'], ['geo', '國家與 ASN', geoPage, 'geo'], ['objects', '位址群組與服務', objects, 'policy'], ['nat', '轉發與 NAT', nat, 'policy'], ['apps', '應用程式控制', appsPage, 'apps'], ['app-flows', '連線辨識紀錄', appFlows, 'apps', true], ['inspect', 'SSL 解密檢查', inspectPage, 'inspect'], ['feeds', '動態名單與 CVE', feeds, 'feeds'], ['samples', '攻擊封包樣本', samples, 'samples', true]]],
  ['網站防護', [['web', '網站與 WAF', webPage, 'web'], ['web-attacks', '攻擊紀錄', webAttacks, 'web', true], ['certs', 'HTTPS 憑證', certsPage, 'certs']]],
  ['弱點掃描', [['vuln', '弱點', vulns.findingsPage, 'vulns', true], ['vuln-hosts', '設備', vulns.hostsPage, 'vulns', true], ['vuln-scan', '掃描與排程', vulns.scanPage, 'vulns', true]]],
  ['內部網路', [['dhcp', 'DHCP', dhcpPage, 'dhcp'], ['dns', 'DNS 過濾', dns, 'dns'], ['dns-queries', 'DNS 查詢紀錄', dnsQueries, 'dns', true], ['dns-settings', 'DNS 設定', dnsSettingsPage, 'dns', true]]],
  ['堡壘機', [['bastion', '連線與目標', bastion, 'bastion'], ['recordings', '操作記錄', recordings, 'bastion', true]]],
  ['紀錄', [['syslog', 'Syslog', logs.syslogPage, 'syslog'], ['audit', '稽核', auditPage]]],
  ['系統', [['settings', '系統設定', conf.settingsPage, 'settings', true], ['users', '管理帳號', conf.usersPage, 'settings', true], ['access', '登入限制', accessPage({ api, run, render, table, head, tile, when, originOf, me: () => me }), '', true],
    ['network', '主機與網路', network.page, 'host', true],
    ['host', '主機維護', hostPage({ api, run, render, table, head, tile, tag, when, ask, edit, viewer, me: () => me }), 'host', true]]]];

/** 列出目前使用者看得到的頁面。 */
const visible = () => groups.map(([g, ps]) => [g, ps.filter(p => (!p[3] || me.features[p[3]]) && (!p[4] || isAdmin() || (p[4] === 'duty' && me.role === 'analyst')))]).filter(g => g[1].length);

let seq = 0;
/** 依網址重新繪製目前頁面。較晚發出的請求會取代較早的結果。 */
async function render(bg) {
  if (!me || paused) return;
  const mine = ++seq, pages = visible().flatMap(g => g[1]);
  const cur = pages.find(p => p[0] === location.hash.slice(1).split('/')[0]) || pages[0];
  $('nav').replaceChildren(...visible().flatMap(([g, ps]) => [h('h3', {}, g), ...ps.map(p => h('a', { href: '#' + p[0], 'aria-current': p === cur ? 'page' : null }, p[1]))]));
  clearTimeout(timer);
  if (isAdmin() && me.features.settings) api('settings/state', undefined, true).then(st => { if (me) conf.banner($('notice'), st); }, () => {});
  if (isAdmin() && me.features.host) api('host/network/state', undefined, true).then(st => { if (me) network.banner($('net-notice'), st); }, () => {});
  try {
    const out = await cur[2](bg);
    if (mine !== seq || !me) return;
    if (!bg || !busy()) $('page').replaceChildren(...out.filter(Boolean));
  } catch (e) {
    if (mine !== seq || !me) return;
    if (!bg) $('page').replaceChildren(h('div', { class: 'empty' }, e.message));
  }
  if (mine === seq && me) timer = setTimeout(() => render(true), 5000);
}

/** 使用者正在輸入、選取文字或編輯規則時，不要用自動更新打斷。 */
const busy = () => document.querySelector('dialog') || draft?.dirty || wan.dirty() || conf.dirty() || /INPUT|SELECT|TEXTAREA/.test(document.activeElement?.tagName) || String(getSelection()) !== '';

/** 顯示登入畫面並清除畫面上的資料。 */
function showLogin() {
  me = null; draft = null; catalog = null; geoData = null; logs.reset(); wan.reset(); conf.reset(); paused = false; $('notice').replaceChildren(); $('net-notice').replaceChildren();
  clearTimeout(timer); clearInterval(countdown);
  document.querySelectorAll('dialog').forEach(d => d.remove());
  $('page').replaceChildren(); $('banner').replaceChildren();
  $('app').hidden = true; $('login').hidden = false;
  $('login-form').elements.user.focus();
}

/** 載入登入者資訊並進入主畫面。 */
async function start() {
  try { me = await api('session'); } catch { showLogin(); return; }
  $('login').hidden = true; $('app').hidden = false;
  $('node').textContent = me.node + ' · ' + me.version;
  $('who').textContent = `${me.user}（${{ admin: '管理員', analyst: '值班人員' }[me.role] || '檢視者'}）`;
  render();
}

loginForm(api, start);
$('logout').addEventListener('click', () => run(async () => { await api('logout', {}); showLogin(); }));
$('passwd').addEventListener('click', conf.ownPassword);
addEventListener('hashchange', () => { $('banner').replaceChildren(); clearInterval(countdown); logs.reset(); render(); });
start();
