// QoS 頁面：查看每條線路的分配結果，並設定使用人數、冗餘與內網介面。

import { h } from '/shared/ui.js';

/** 把 Mbps 顯示成容易閱讀的文字。 */
const mbps = v => v >= 1000 ? +(v / 1000).toFixed(2) + ' Gbps' : v >= 10 ? Math.round(v) + ' Mbps' : +v.toFixed(v >= 1 ? 1 : 2) + ' Mbps';

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function qosPage(ui) {
  const { api, run, render, table, head, tile, isAdmin } = ui;

  /** 一個方向的用量長條與分配說明。 */
  function lane(name, d) {
    if (!d.line) return h('div', { class: 'lane' }, h('div', { class: 'top' }, h('strong', {}, name), h('span', { class: 'dim' }, '沒有填寫 Mbps，不管理這個方向')));
    const pct = Math.min(100, Math.round(d.used / d.total * 100));
    return h('div', { class: 'lane' },
      h('div', { class: 'top' }, h('strong', {}, name), h('span', {}, `${mbps(d.used)}／${mbps(d.total)}`)),
      h('progress', { max: 100, value: pct, 'aria-label': `${name}使用率` }),
      h('div', { class: 'dim' }, `${d.active} 人使用中，每人保底 ${mbps(d.guarantee)}，最多可用到 ${mbps(d.ceil)}`),
      d.reduced && h('div', { class: 'dim' }, `線路延遲升高，已從 ${mbps(d.line * 0.95)} 暫時調降，恢復後會自動調回`));
  }

  /** 依畫面上目前填寫的內容試算每人分到的頻寬；人數分到各線路後，每人的數字與總頻寬除以總人數相同。 */
  function estimate(d, users, reserve, cap) {
    if (!d.down && !d.up) return '';
    if (!(users > 0)) return '沒有填寫人數時，會依實際上線的人數計算保底。';
    const pool = k => d[k] * 0.95 * (1 - reserve / 100);
    const each = (k, max) => Math.min(pool(k) / users, max || Infinity);
    const down = each('down', cap[0]), up = each('up', cap[1]);
    return `試算：${users} 人全部同時滿載時，每人至少下載 ${mbps(down)}、上傳 ${mbps(up)}，另外保留 ${reserve}% 冗餘。平常有人沒在用時，可以用到更多。` +
      (down < 2 ? '下載偏低，看影片可能會卡，建議增加線路頻寬。' : '');
  }

  /** 設定表單。 */
  function form(d) {
    const s = d.settings, note = h('p', { class: 'dim full', role: 'status' });
    // 沒有設定過時，預先勾選已啟用且不是對外的介面。
    const names = d.interfaces.filter(i => !i.name.startsWith('scrubdqos'));
    const chosen = s.lans.length ? s.lans : names.filter(i => i.up && !i.default && !d.wans.includes(i.name)).map(i => i.name);
    const num = (name, label, value, min, max, step) => h('label', {}, label, h('input', { name, type: 'number', value, min, max, step: step || 1, required: true }));
    const f = h('form', { class: 'panel form', onsubmit: e => {
      e.preventDefault();
      const v = new FormData(f);
      run(async () => {
        await api('qos', { enabled: v.has('enabled'), auto_tune: v.has('auto_tune'), lans: v.getAll('lan'), users: +v.get('users'), reserve: +v.get('reserve'), user_down: +v.get('user_down'), user_up: +v.get('user_up') });
        document.activeElement?.blur(); await render();
      }, 'QoS 設定已套用');
    }, oninput: () => update() },
      h('label', { class: 'check full' }, h('input', { type: 'checkbox', name: 'enabled', checked: s.enabled }), '啟用 QoS'),
      num('users', '使用人數（0 代表自動估算）', s.users, 0, 100000), num('reserve', '冗餘比例（%）', s.reserve, 5, 50),
      num('user_down', '每人下載上限 Mbps（0 代表不限）', s.user_down, 0, 400000, 'any'), num('user_up', '每人上傳上限 Mbps（0 代表不限）', s.user_up, 0, 400000, 'any'),
      note,
      h('fieldset', { class: 'picker' }, h('legend', {}, '內網介面'), h('p', { class: 'dim' }, '使用者所在的介面，可以選多個。內網之間的流量不受影響。'),
        names.filter(i => !d.wans.includes(i.name)).map(i => h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'lan', value: i.name, checked: chosen.includes(i.name) }), i.name,
          h('span', { class: 'dim' }, [i.default && '對外', !i.up && '未啟用'].filter(Boolean).join('，'))))),
      h('label', { class: 'check full' }, h('input', { type: 'checkbox', name: 'auto_tune', checked: s.auto_tune }), '線路延遲升高時自動調降總速率'),
      h('button', { class: 'primary' }, '套用'));
    /** 重新試算。 */
    function update() {
      const v = new FormData(f);
      note.textContent = estimate(d, +v.get('users'), +v.get('reserve'), [+v.get('user_down'), +v.get('user_up')]);
    }
    update();
    return f;
  }

  return async bg => {
    const d = await api('qos', undefined, bg), on = d.settings.enabled;
    const out = [head('QoS 頻寬分配', '依每條線路的 Mbps 與使用人數自動分配。每人有保底，線路有空時可以借用，不會被限死。')];
    if (d.fault) out.push(h('div', { class: 'note' }, 'QoS 沒有生效，流量照常通過：' + d.fault));
    if (!d.lines) out.push(h('div', { class: 'note' }, '還沒有設定線路。', h('a', { href: '#sdwan' }, '前往多線路')));
    else if (d.missing.length) out.push(h('div', { class: 'note' }, `還沒有填寫上下行 Mbps 的線路：${d.missing.join('、')}`, h('a', { href: '#sdwan' }, '前往多線路')));
    for (const f of on ? d.flows : []) {
      out.push(h('h2', {}, f.names.join('、')), h('div', { class: 'panel lanes' }, lane('下載', f.down), lane('上傳', f.up),
        h('p', { class: 'dim' }, [`最近上線 ${f.known} 人`, f.rtt ? `線路延遲 ${Math.round(f.rtt)} 毫秒` : '沒有延遲資料，暫時不會自動調降',
          f.names.length > 1 && '共用同一條實體線路，頻寬合併計算'].filter(Boolean).join('；'))));
      if (f.users?.length) out.push(table([['使用者（IP）', u => u.addr, 'nw'], ['下載', u => mbps(u.down), 'num'], ['上傳', u => mbps(u.up), 'num']], f.users.slice(0, 10)));
    }
    if (!on) out.push(h('div', { class: 'tiles' }, tile('目前狀態', '未啟用', '所有流量不分配頻寬')));
    if (isAdmin()) out.push(h('h2', {}, '設定'), form(d));
    return out;
  };
}
