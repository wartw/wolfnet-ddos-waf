// RDP 網頁入口。畫面與輸入由 Apache Guacamole 的 guacamole-common-js 處理。
import { $, h, client, loginForm } from '/shared/ui.js';
import Guacamole from '/shared/guacamole-common.min.js';

let desk = null; // 進行中的遠端桌面
const api = client(() => { desk?.disconnect(); show('login'); });

/** 只顯示指定的畫面。 */
function show(id) { for (const x of ['login', 'home', 'desk']) $(x).hidden = x !== id; }

/** 載入目標清單；note 是要顯示的訊息，例如連線失敗的原因。 */
async function home(note) {
  let me;
  try { me = await api('me'); } catch { show('login'); return; }
  const msg = h('p', { class: 'error', role: 'alert' }, note || '');
  $('home').replaceChildren(
    h('div', { class: 'head' }, h('div', {}, h('h1', {}, '選擇遠端桌面'), h('p', { class: 'dim' }, `${me.user}，連線期間的畫面${me.record_keys ? '、鍵盤' : ''}與滑鼠操作都會記錄。`)),
      h('button', { onclick: async () => { await api('logout', {}).catch(() => {}); show('login'); } }, '登出')),
    msg, h('div', { class: 'targets' }, me.targets.map(t => h('form', { class: 'panel', onsubmit: async e => {
      e.preventDefault();
      const f = e.target, b = f.querySelector('button');
      b.disabled = true; msg.textContent = '';
      try { await open(t, f.login?.value || '', f.password?.value || ''); } catch (err) { msg.textContent = err.message; b.disabled = false; }
    } }, h('h2', {}, t.name), t.ask_login && [h('label', {}, '目標主機帳號', h('input', { name: 'login', required: true, autocomplete: 'off' })),
      h('label', {}, '目標主機密碼', h('input', { name: 'password', type: 'password', required: true, autocomplete: 'off' }))], h('button', { class: 'primary' }, '連線'))),
    !me.targets.length && h('div', { class: 'empty' }, '目前沒有可使用的遠端桌面，請聯絡管理員')));
  show('home');
}

/** 開啟遠端桌面。帳密只在請求內容中傳送，網址只帶一次性的憑據。 */
async function open(t, login, password) {
  show('desk');
  const box = $('screen'), dpi = Math.round(96 * Math.min(2, devicePixelRatio || 1)), k = dpi / 96;
  /** 計算適合目前視窗的解析度。 */
  const want = () => [Math.round(box.clientWidth * k), Math.round(box.clientHeight * k)];
  const [width, height] = want();
  let ticket;
  try { ({ ticket } = await api('rdp', { target: t.name, login, password, width, height, dpi })); } catch (e) { show('home'); throw e; }
  const tunnel = new Guacamole.WebSocketTunnel('/api/rdp/' + ticket), g = new Guacamole.Client(tunnel), display = g.getDisplay();
  let reason = '', closed = false;
  $('desk-name').textContent = t.name;
  $('desk-note').textContent = '連線中';
  box.replaceChildren(display.getElement());

  /** 依視窗大小縮放畫面。 */
  const fit = () => { if (display.getWidth()) display.scale(Math.min(box.clientWidth / display.getWidth(), box.clientHeight / display.getHeight())); };
  display.onresize = fit;
  let wait;
  const resized = new ResizeObserver(() => { fit(); clearTimeout(wait); wait = setTimeout(() => { const [w, hh] = want(); if (w && hh) g.sendSize(w, hh); }, 400); });

  const mouse = new Guacamole.Mouse(display.getElement());
  mouse.onEach(['mousedown', 'mouseup', 'mousemove'], e => g.sendMouseState(e.state, true));
  const touch = new Guacamole.Mouse.Touchscreen(display.getElement());
  touch.onEach(['mousedown', 'mouseup', 'mousemove'], e => g.sendMouseState(e.state, true));
  const sink = new Guacamole.InputSink(); // 接收輸入法組字後的文字
  box.append(sink.getElement());
  const kb = new Guacamole.Keyboard(sink.getElement());
  kb.onkeydown = s => g.sendKeyEvent(1, s);
  kb.onkeyup = s => g.sendKeyEvent(0, s);
  /** 離開視窗時放開所有按鍵；點擊畫面時保持鍵盤焦點。 */
  const blur = () => kb.reset(), focus = e => { e?.preventDefault(); sink.focus(); }; // 避免點擊畫面時失去鍵盤焦點
  addEventListener('blur', blur); box.addEventListener('mousedown', focus);

  if (t.clipboard) {
    g.onclipboard = (stream, type) => {
      if (type !== 'text/plain') return;
      let text = ''; const r = new Guacamole.StringReader(stream);
      r.ontext = x => text += x; r.onend = () => navigator.clipboard.writeText(text).catch(() => {});
    };
    addEventListener('focus', paste);
  }
  /** 把本機剪貼簿的文字送到遠端。 */
  async function paste() {
    const text = await navigator.clipboard.readText().catch(() => '');
    if (!text) return;
    const w = new Guacamole.StringWriter(g.createClipboardStream('text/plain')); w.sendText(text); w.sendEnd();
  }

  /** 收尾：解除事件、還原畫面。 */
  const finish = () => {
    if (closed) return;
    closed = true; desk = null;
    clearTimeout(wait); resized.disconnect(); kb.reset();
    removeEventListener('blur', blur); removeEventListener('focus', paste); box.removeEventListener('mousedown', focus);
    box.replaceChildren();
    if (document.fullscreenElement) document.exitFullscreen();
    if ($('login').hidden) home(reason);
  };
  g.onerror = s => { reason = messages[s.code] || `連線中斷（代碼 ${s.code}）`; finish(); };
  g.onstatechange = s => {
    if (s === Guacamole.Client.State.CONNECTED) { $('desk-note').textContent = '錄影中'; resized.observe(box); focus(); }
    if (s === Guacamole.Client.State.DISCONNECTED) finish();
  };
  tunnel.onstatechange = s => { if (s === Guacamole.Tunnel.State.CLOSED) finish(); };
  desk = g; desk.cad = () => { for (const p of [1, 0]) for (const s of [0xFFE3, 0xFFE9, 0xFFFF]) g.sendKeyEvent(p, s); focus(); };
  g.connect('');
}

const messages = { 0x0201: '堡壘機忙碌中，請稍後再試', 0x0203: '目標主機發生錯誤', 0x0207: '無法連線到目標主機，可能是主機離線或憑證指紋不符', 0x0208: '目標主機拒絕連線',
  0x0209: '帳號已在別處登入', 0x020A: '目標主機閒置過久，已中斷', 0x020B: '目標主機已結束連線', 0x0301: '目標主機的帳號或密碼不正確', 0x0303: '目標主機拒絕此帳號' };

$('leave').addEventListener('click', () => desk?.disconnect());
$('cad').addEventListener('click', () => desk?.cad());
$('full').addEventListener('click', () => $('desk').requestFullscreen().catch(() => {}));
loginForm(api, () => home());
home();
