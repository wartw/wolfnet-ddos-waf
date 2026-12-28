// 網路防護頁面：DoS 與基本防護的狀態、MSS 自動調整、迴圈與 NAT 修正，以及門檻設定。

import { h } from '/shared/ui.js';

const acts = { block: '阻擋', watch: '只觀察', off: '關閉' };
const whys = { iface: '介面 MTU', path: '實測路徑', manual: '手動指定' };

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function netguardPage(ui) {
  const { api, run, render, table, head, tile, tag, short, isAdmin, edit } = ui;

  /** 儲存設定；change 只修改需要變更的欄位，其他欄位維持目前的值。 */
  const put = async change => {
    const s = structuredClone((await api('netguard')).settings);
    s.actions ||= {}; s.services ||= []; s.wans ||= []; s.mss.manual ||= {};
    change(s);
    await api('netguard', s);
  };
  /** 儲存後重新顯示頁面；失敗時顯示原因並恢復畫面。 */
  const save = (change, done) => run(async () => { try { await put(change); } finally { document.activeElement?.blur(); await render(); } }, done);

  /** 選擇一項防護的動作。 */
  const picker = it => isAdmin() ? h('select', { 'aria-label': `${it.name}的動作`, onchange: e => save(s => { s.actions[it.id] = e.target.value; }, `已更改「${it.name}」`) },
    Object.entries(acts).map(([k, v]) => h('option', { value: k, selected: it.action === k }, v))) : tag([acts[it.action], '']);

  /** 數字欄位。 */
  const num = (name, label, value, min, max) => h('label', {}, label, h('input', { name, type: 'number', value, min, max, required: true }));

  /** 門檻設定表單。 */
  function limits(s) {
    const f = h('form', { class: 'panel form', onsubmit: e => {
      e.preventDefault();
      const v = new FormData(f);
      save(x => { for (const k of ['icmp_rate', 'frag_rate', 'scan_ports', 'target_cps']) x[k] = +v.get(k); }, '門檻已套用');
    } },
      num('icmp_rate', '單一來源每秒 ping 數', s.icmp_rate, 1, 1000000), num('frag_rate', '單一來源每秒分段封包', s.frag_rate, 10, 10000000),
      num('scan_ports', '單一來源每分鐘嘗試的連接埠數', s.scan_ports, 5, 10000), num('target_cps', '單一服務每秒新連線（所有來源合計）', s.target_cps, 100, 10000000),
      h('button', { class: 'primary' }, '套用'));
    return f;
  }

  /** 新增或修改一筆服務上限。i 為 -1 時新增。 */
  const service = (r, i) => edit(i < 0 ? '新增服務上限' : '修改服務上限', [['name', '名稱', 'text'], ['proto', '協定', 'select', [['tcp', 'TCP'], ['udp', 'UDP'], ['tcp+udp', 'TCP 與 UDP']]],
    ['ports', '連接埠', 'text', '22,3389'], ['per_source', '單一來源每分鐘新連線', 'port', '留空代表不限'], ['total', '所有來源合計每秒新連線', 'port', '留空代表不限'], ['enabled', '啟用', 'check']], r,
  v => put(s => { if (i < 0) s.services.push(v); else s.services[i] = v; }), true);

  /** 手動指定介面的 MTU；留空代表恢復自動。 */
  const manual = (i, cur) => edit(`${i.name} 的 MTU`, [['mtu', '指定 MTU', 'port', '留空代表自動']], { mtu: cur },
    v => put(s => { if (v.mtu) s.mss.manual[i.name] = v.mtu; else delete s.mss.manual[i.name]; }), true);

  return async bg => {
    const d = await api('netguard', undefined, bg), s = d.settings, clamp = Object.fromEntries(d.clamps.map(c => [c.iface, c]));
    const hits = d.items.reduce((n, i) => n + i.packets, 0), manuals = s.mss.manual || {};
    const out = [head('DoS 與網路防護', '自動偵測對外線路與內部網段，不必設定就會生效。允許名單內的來源不受流量門檻限制。')];
    if (d.fault) out.push(h('div', { class: 'note' }, '防護規則沒有更新，系統會自動重試：' + d.fault));
    if (d.dry_run) out.push(h('div', { class: 'note' }, '目前是觀察模式，以下項目只計數、不阻擋。確認無誤後，把設定檔的 scrub.dry_run 改為 false。'));
    if (d.no_loop) out.push(h('div', { class: 'note' }, '路由超過 1024 條，暫時不判斷迴圈。'));
    const wans = d.ifaces.filter(i => i.wan);
    if (!wans.length) out.push(h('div', { class: 'note' }, '找不到對外線路（沒有預設路由），只檢查與方向無關的項目。'));
    out.push(h('div', { class: 'tiles' }, tile('觸發防護', short(hits), '個封包，本次啟動以來'), tile('對外線路', wans.map(i => i.name).join('、') || '沒有'),
      ...(d.gateway ? [tile('已調整 MSS', short(d.mss_hits), '個連線封包'), tile('自動修正內部回連', short(d.hairpin), '個連線')] : [])));
    out.push(h('h2', {}, '防護項目'), table([['項目', i => i.name, 'nw'], ['說明', i => i.desc, 'wide'], ['觸發', i => i.packets.toLocaleString(), 'num'],
      ...(isAdmin() ? [['最近一小時主要來源', i => (i.sources || []).slice(0, 3).map(x => h('div', {}, `${x.addr}（${short(x.packets)}）`))]] : []), ['動作', picker]], d.items));
    if (isAdmin()) out.push(h('h2', {}, '門檻'), limits(s));
    out.push(h('div', { class: 'head' }, h('h2', {}, '服務連線上限'), isAdmin() && h('div', { class: 'actions' }, h('button', { onclick: () => service({ name: '', proto: 'tcp', ports: '', per_source: 60, total: 0, enabled: true }, -1) }, '新增'))),
      table([['名稱', r => r.name || '未命名'], ['協定', r => r.proto.toUpperCase(), 'nw'], ['連接埠', r => r.ports], ['單一來源', r => r.per_source ? `每分鐘 ${r.per_source}` : '不限', 'nw'], ['合計', r => r.total ? `每秒 ${r.total}` : '不限', 'nw'],
        ['狀態', r => tag(r.enabled ? ['啟用', 'good'] : ['停用', ''])], ...(isAdmin() ? [['', (r, i) => h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => service(r, i) }, '修改'),
          h('button', { class: 'small danger', onclick: () => save(x => { x.services.splice(i, 1); }, '已刪除') }, '刪除'))]] : [])], s.services, '沒有設定服務上限'));
    out.push(h('h2', {}, 'MSS 自動調整'), h('p', { class: 'dim' }, '避免 PPPoE、通道等線路上的 TCP 連線卡住。依介面 MTU 調整，並每 30 分鐘實測對外路徑；量測會對 1.1.1.1、8.8.8.8、9.9.9.9 送出 ping。'));
    if (isAdmin()) {
      /** 建立開關。 */
      const sw = (k, label) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: s.mss[k], onchange: e => { const on = e.target.checked; save(x => { x.mss[k] = on; }, 'MSS 設定已套用'); } }), label);
      out.push(h('div', { class: 'panel' }, sw('enabled', '自動調整 MSS'), sw('probe', '定期實測對外路徑的大小')));
    }
    out.push(table([['介面', i => i.name, 'nw'], ['用途', i => i.wan ? '對外' : '內部', 'nw'], ['介面 MTU', i => i.mtu, 'num'], ['實測路徑', i => i.path || (i.wan ? '尚無結果' : ''), 'num'],
      ['MSS（IPv4／IPv6）', i => clamp[i.name] ? `${clamp[i.name].mss4}／${clamp[i.name].mss6}` : '不需調整', 'nw'], ['依據', i => clamp[i.name] ? whys[clamp[i.name].why] : '', 'nw'],
      ...(isAdmin() ? [['', i => h('button', { class: 'small', onclick: () => manual(i, manuals[i.name]) }, '指定')]] : [])], d.ifaces, '沒有網路介面'));
    out.push(h('h2', {}, '核心設定檢查'), table([['設定', c => h('code', {}, c.key)], ['說明', c => c.desc, 'wide'], ['建議', c => c.want, 'nw'], ['目前', c => c.have || '讀不到', 'nw'],
      ['結果', c => c.ok ? h('span', { class: 'tag good' }, '正常') : h('span', { class: 'tag mid' }, '建議調整')]], d.checks));
    return out;
  };
}
