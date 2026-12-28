// 主機與網路頁：主機名稱、時區、校時，以及每張網卡的 IP、閘道與 DNS。
// 網路設定套用後必須確認，否則由主機維護服務自動換回，不依賴這個頁面或主程式。

import { h } from '/shared/ui.js';

const modes = { dhcp: 'DHCP 自動取得', static: '固定 IP', none: '不由作業系統設定' };
const kinds = { device: '網卡', vlan: 'VLAN', bond: '網卡綁定', bridge: '橋接' };

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function networkPages(ui) {
  const { api, run, render, table, head, tag, tile, edit, viewer } = ui;

  /** 修改主機名稱、時區與校時伺服器。 */
  function identity(d) {
    const zones = d.zones.includes(d.zone) ? d.zones : [d.zone, ...d.zones];
    edit('主機名稱、時區與校時', [['hostname', '主機名稱', 'text', 'gateway1'], ['zone', '時區', 'select', zones.map(z => [z, z])],
      ['ntp', '校時伺服器（留空使用作業系統預設）', 'words', 'time.stdtime.gov.tw'], ['code', '動態驗證碼', 'text']], d, async v => {
      const r = await api('host/identity', v);
      if (r.restart) setTimeout(() => ui.restarting(), 300); // 等這個視窗關閉
    }, '套用');
  }

  /** 修改一張網卡的位址。 */
  function iface(d, i) {
    edit(`設定 ${i.iface}`, [['mode', '連線方式', 'select', Object.entries(modes)], ['addrs', 'IP 與網段（固定 IP 時）', 'words', '192.168.1.1/24'], ['gateways', '閘道（內部網路請留空）', 'words', '192.168.1.254'],
      ['dns', 'DNS（可留空）', 'words', '1.1.1.1'], ['code', '動態驗證碼', 'text']], { ...i, mode: i.lines.length ? 'none' : i.mode }, async v => {
      if (v.mode !== 'static') { v.addrs = []; v.gateways = []; }
      if (v.mode === 'none') v.dns = [];
      if (v.mode === 'static' && v.addrs.some(a => !a.includes('/'))) return 'IP 後面要加上網段長度，例如 192.168.1.1/24';
      await api('host/network', { iface: i.iface, ...v });
      const now = [...i.addrs, ...i.auto].some(a => a.split('/')[0] === d.via), to = v.addrs[0]?.split('/')[0];
      const url = to && `https://${to.includes(':') ? `[${to}]` : to}${location.port ? ':' + location.port : ''}/`;
      setTimeout(() => viewer('正在套用網路設定', () => render(), h('p', {}, '請在 5 分鐘內按「確認保留」，沒有確認會自動換回原本的設定。'),
        now && h('p', {}, '你目前就是經由這張網卡連入，連線可能中斷。', url && !i.addrs.includes(v.addrs[0]) ? ['請開啟 ', h('a', { href: url }, url), ' 重新登入並確認。瀏覽器可能會因為網址改變而再次提醒憑證。'] : v.mode === 'dhcp' ? '請到 DHCP 伺服器或主機螢幕查看新的 IP，再重新登入並確認。' : '')), 300);
    }, '套用');
  }

  /** 在每一頁上方顯示等待確認的網路設定，或上一次沒有保留的原因。 */
  function banner(box, st) {
    const out = [];
    if (st?.pending) {
      const left = Math.max(0, Math.round((new Date(st.deadline) - Date.now()) / 1000));
      out.push(h('div', { class: 'note' }, h('strong', {}, st.applied ? `${st.iface} 的網路設定已套用。請在 ${Math.floor(left / 60)} 分 ${left % 60} 秒內確認，否則自動換回原本的設定。` : `正在套用 ${st.iface} 的網路設定…`),
        st.applied && h('div', { class: 'actions' },
          h('button', { class: 'primary', onclick: () => run(async () => { await api('host/network/confirm', {}); ui.restarting(); }) }, '確認保留'),
          h('button', { onclick: () => run(async () => { await api('host/network/revert', {}); await render(); }, '正在換回原本的設定') }, '立即換回'))));
    }
    if (st?.notice) {
      out.push(h('div', { class: 'note' }, h('span', {}, st.notice), h('button', { onclick: () => run(async () => { await api('host/network/dismiss', {}); await render(); }) }, '知道了')));
    }
    box.replaceChildren(...out);
  }

  /** 頁面內容。 */
  async function page(bg) {
    const [d, n] = await Promise.all([api('host/identity', undefined, bg), api('host/network', undefined, bg)]);
    const list = a => a.length ? a.map(x => h('div', { class: 'addr' }, x)) : '';
    return [head('主機與網路', '主機名稱、時區、校時，以及每張網卡的 IP。', h('button', { onclick: () => identity(d) }, '修改名稱、時區與校時')),
      h('div', { class: 'tiles' }, tile('主機名稱', d.hostname), tile('時區', d.zone),
        tile('校時', d.synced ? '已校時' : '尚未校時', !d.service ? '主機沒有安裝校時服務' : d.ntp.length ? d.ntp.join('、') : '作業系統預設的伺服器')),
      !d.synced && h('div', { class: 'note' }, '主機還沒有完成校時。誤差超過 30 秒時，動態驗證碼會無法登入。請確認主機能連到校時伺服器。'),
      h('h2', {}, '網路介面'),
      !n.manager && h('div', { class: 'note' }, '不認得這台主機的網路管理程式，只能查看，不能修改。'),
      table([['介面', i => [h('strong', {}, i.iface), h('div', { class: 'dim' }, kinds[i.kind])], 'nw'], ['線路', i => tag(i.link ? ['已連線', 'good'] : ['沒有連線', '']), 'nw'],
        ['連線方式', i => i.master ? `屬於 ${i.master}` : i.lines.length ? `由多線路設定：${i.lines.join('、')}` : modes[i.mode], 'any'],
        ['IP', i => list([...i.addrs, ...i.auto])], ['閘道', i => list(i.gateways)], ['DNS', i => list(i.dns)],
        ['', i => !i.master && !i.lines.length && h('button', { class: 'small', disabled: !n.manager || n.pending, onclick: () => iface(n, i) }, '設定'), 'nw']], n.ifaces, '找不到網路介面'),
      h('p', { class: 'dim' }, '接內部網路的網卡請設為固定 IP，不填閘道。要讓「多線路」撥接 PPPoE 或自行設定位址的對外網卡，請先改為「不由作業系統設定」。')];
  }

  return { page, banner };
}
