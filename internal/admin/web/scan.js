// 攻擊封包樣本頁的掃描區：搜尋攻擊特徵，並顯示目前由 GPU 或 CPU 執行。

import { h } from '/shared/ui.js';

// 使用者輸入到一半的內容；畫面每 5 秒會重畫，因此要另外保存。
const input = { builtin: true, text: '', hex: false, nocase: true };

const modes = { auto: '自動', prefer: '優先使用 GPU', off: '停用 GPU' };

/** 以 MB 或 GB 顯示每秒速度。 */
const speed = v => v >= 1e9 ? (v / 1e9).toFixed(1) + ' GB/s' : Math.round(v / 1e6) + ' MB/s';

/** 排行清單，例如「192.0.2.1（12）」。 */
const ranking = list => list.map(x => `${x.key}（${x.packets.toLocaleString()}）`).join('、');

/** 顯示運算裝置與測試結果。 */
function device(a, { api, run, render, tile, when }) {
  const using = { gpu: 'GPU', cpu: 'CPU' }[a.using] || '尚未測試';
  return [h('div', { class: 'head' }, h('h2', {}, '運算裝置'), h('div', { class: 'actions' },
    a.mode !== 'off' && h('button', { onclick: e => {
      e.target.disabled = true;
      run(async () => { try { await api('accel/test', {}); } finally { await render(); } });
    } }, '重新測試 GPU'))),
  h('div', { class: 'tiles' },
    tile('大量掃描使用', using, a.reason || '第一次掃描較多資料時自動測試'),
    tile('GPU', a.gpu_rate ? speed(a.gpu_rate) : '無', a.device ? a.device.name : ''),
    tile('CPU', a.cpu_rate ? speed(a.cpu_rate) : '尚未測試', `使用 ${a.workers} 個執行緒，其餘留給清洗`),
    tile('模式', modes[a.mode], a.tested.startsWith('0001') ? '' : '上次測試 ' + when(a.tested)))];
}

/** 輸入表單。 */
function form(st, { api, run, render }) {
  /** 建立核取方塊並記住選擇。 */
  const check = (key, label) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: input[key], onchange: e => { input[key] = e.target.checked; } }), label);
  return h('form', { class: 'panel choices', onsubmit: e => {
    e.preventDefault();
    const queries = input.text.split('\n').map(s => s.trim()).filter(Boolean).map(text => ({ name: '', text, hex: input.hex, nocase: input.nocase }));
    run(async () => { await api('scan', { builtin: input.builtin, queries }); document.activeElement?.blur(); await render(); });
  } }, check('builtin', '內建攻擊特徵（反射放大、常見漏洞攻擊與殭屍網路）'),
  h('label', {}, '自訂內容，每行一個，至少 4 個位元組', (() => {
    const t = h('textarea', { rows: 3, spellcheck: 'false', oninput: e => { input.text = e.target.value; } });
    t.value = input.text;
    return t;
  })()),
  check('nocase', '不分英文大小寫'), check('hex', '自訂內容是十六進位，例如 17 00 03 2a'),
  h('div', { class: 'actions' }, h('button', { class: 'primary', disabled: st.running }, st.running ? '掃描中' : '開始掃描'),
    st.running && h('button', { type: 'button', onclick: () => run(async () => { await api('scan/stop', {}); await render(); }) }, '取消')));
}

/** 掃描進度與結果。 */
function result(st, { table, size, when, tag }) {
  if (st.started.startsWith('0001')) return [];
  if (st.running) return [h('p', { class: 'dim' }, `已掃描 ${size(st.done)} / ${size(st.total)}，${st.seconds.toFixed(0)} 秒`)];
  return [st.error && h('div', { class: 'note' }, st.error),
    h('p', { class: 'dim' }, `${when(st.started)} 掃描 ${st.packets.toLocaleString()} 個封包（${size(st.done)}），費時 ${st.seconds.toFixed(2)} 秒，由 ${st.gpu ? 'GPU' : 'CPU'} 執行。`),
    table([['特徵', f => h('span', {}, f.name, f.custom ? [' ', tag(['自訂', ''])] : null), 'name'], ['封包', f => f.packets.toLocaleString(), 'num'],
      ['來源數', f => f.sources.toLocaleString() + (f.capped ? ' 以上' : ''), 'num'], ['主要來源', f => ranking(f.top.slice(0, 5)), 'wide'], ['目的連接埠', f => ranking(f.ports.slice(0, 5)), 'wide'],
      ['時間', f => when(f.first) + ' 至 ' + when(f.last)], ['範例', f => h('div', {}, h('code', {}, f.snippet), h('div', { class: 'dim' }, `${f.file} 第 ${f.number} 個封包`)), 'wide']],
    st.findings, '沒有找到符合的封包')];
}

/** 組合整個掃描區。ui 是主程式提供的畫面工具。 */
export const scanPanel = ({ scan, accel }, ui) => [
  h('h2', {}, '掃描攻擊特徵'), h('p', { class: 'dim' }, 'UDP 攻擊的來源位址可能是偽造的，封鎖前請先確認。'), form(scan, ui), ...result(scan, ui), ...device(accel, ui)];
