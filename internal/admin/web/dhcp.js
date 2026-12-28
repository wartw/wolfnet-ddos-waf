// DHCP 頁：開關、各介面的發放設定、固定 IP 與租約。裝置名稱由裝置自報，一律以文字節點顯示。

import { h } from '/shared/ui.js';

/** 建立 DHCP 頁。x 是 app.js 提供的共用工具。 */
export function dhcpPages(x) {
  const { api, run, render, table, head, tile, tag, when, isAdmin, edit, ask, toast } = x;

  /** 送出設定；伺服器要求確認時先列出風險，使用者同意後才套用。 */
  async function save(d, config, done) {
    const r = await api('dhcp', { rev: d.rev, config, force: false });
    if (!r.confirm.length) { toast(done); return; }
    ask('請先確認', h('ul', {}, r.confirm.map(t => h('li', {}, t))), '仍要套用', async () => {
      await api('dhcp', { rev: d.rev, config, force: true });
      toast(done); await render();
    });
  }

  /** 以新的內容取代第 i 份介面設定；next 為 null 時刪除，沒有 i 時新增。 */
  const replace = (d, i, next) => {
    const list = d.config.scopes || [];
    return { ...d.config, scopes: i == null ? [...list, next] : next ? list.map((s, n) => n === i ? next : s) : list.filter((_, n) => n !== i) };
  };

  /** 解析「代碼 類型 內容」格式的自訂選項；格式錯誤時回傳文字。 */
  function parseOptions(lines) {
    const out = [];
    for (const l of lines) {
      const m = l.match(/^(\d+)\s+(ip|text|hex)\s+(.+)$/);
      if (!m) return `自訂選項「${l}」的格式應為：66 text 10.0.0.5`;
      out.push({ code: +m[1], type: m[2], value: m[3] });
    }
    return out;
  }

  /** 解析「MAC IP 名稱」格式的固定 IP；格式錯誤時回傳文字。 */
  function parseFixed(lines) {
    const out = [];
    for (const l of lines) {
      const [mac, ip, name = '', more] = l.split(/[\s,]+/);
      if (!ip || more) return `固定 IP「${l}」的格式應為：aa:bb:cc:dd:ee:ff 10.0.0.20 printer`;
      out.push({ mac, ip, name });
    }
    return out;
  }

  /** 依介面的網段建議一段位址範圍：從第 100 個開始，較小的網段取後半。 */
  function suggest(prefix) {
    const [ip, bits] = prefix.split('/'), size = 2 ** (32 - bits);
    const n = ip.split('.').reduce((a, b) => a * 256 + +b, 0), base = n - n % size;
    const text = v => [24, 16, 8, 0].map(s => Math.floor(v / 2 ** s) % 256).join('.');
    return size >= 256 ? [text(base + 100), text(base + 249)] : [text(base + size / 2), text(base + size - 2)];
  }

  /** 開啟介面設定視窗；沒有指定編號時為新增。 */
  function open(d, i) {
    const list = d.config.scopes || [], used = list.map(s => s.interface);
    const free = d.interfaces.filter(f => f.prefixes.length && !used.includes(f.name));
    if (i == null && !free.length) { toast('沒有可以新增的介面。介面必須先在系統設定好 IPv4 位址。'); return; }
    // 預先選擇對內的介面，避免不小心在對外介面發放。
    const first = free.find(f => !f.default) || free[0];
    const [start, end] = i == null ? suggest(first.prefixes[0]) : [];
    const s = i == null ? { enabled: true, interface: first.name, start, end, lease_minutes: 720 } : list[i];
    const names = i == null ? free : [d.interfaces.find(f => f.name === s.interface) || { name: s.interface, prefixes: [] }];
    edit(i == null ? '新增介面' : '編輯介面', [
      ['interface', '網路介面', 'select', names.map(f => [f.name, [f.name, f.prefixes.join('、'), f.default && '對外'].filter(Boolean).join('，')])],
      ['start', '起始 IP', 'text'], ['end', '結束 IP', 'text'], ['lease_minutes', '租約時間（分鐘）', 'port'],
      ['router', '閘道', 'text', '留空為本機'], ['dns', 'DNS 伺服器', 'words', '留空為本機（建議）'],
      ['domain', '網域名稱', 'text', '選填，例如 lan'], ['ntp', 'NTP 伺服器', 'words', '選填'],
      ['enabled', '啟用', 'check'], ['known_only', '只發給固定 IP 清單內的裝置', 'check'],
      ['reservations', '固定 IP，每行一台：MAC、IP、名稱', 'lines', 'aa:bb:cc:dd:ee:ff 10.0.0.20 printer'],
      ['options', '自訂選項，每行一個：代碼、類型（ip、text、hex）、內容', 'lines', '66 text 10.0.0.5']],
    { ...s, reservations: (s.reservations || []).map(r => `${r.mac} ${r.ip} ${r.name}`.trim()), options: (s.options || []).map(o => `${o.code} ${o.type} ${o.value}`) }, async v => {
      const reservations = parseFixed(v.reservations), options = parseOptions(v.options);
      if (typeof reservations === 'string') return reservations;
      if (typeof options === 'string') return options;
      const next = { ...v, reservations, options };
      if (!next.router) delete next.router;
      await save(d, replace(d, i, next), '已儲存');
    }, true);
    if (i != null) return;
    // 換介面時一併換成該網段的建議範圍。
    const [pick, from, to] = document.querySelector('dialog:last-of-type').querySelectorAll('select, input');
    pick.addEventListener('change', () => { [from.value, to.value] = suggest(names.find(f => f.name === pick.value).prefixes[0]); });
  }

  /** 把租約加入固定 IP。 */
  const pin = (d, l) => run(async () => {
    const i = d.config.scopes.findIndex(s => s.interface === l.interface), s = d.config.scopes[i];
    await save(d, replace(d, i, { ...s, reservations: [...(s.reservations || []), { mac: l.mac, ip: l.ip, name: l.name }] }), '已設為固定 IP');
    await render();
  });

  /** DHCP 頁。 */
  async function dhcpPage(bg) {
    const d = await api('dhcp', undefined, bg), on = d.config.enabled, scopes = d.config.scopes || [];
    const states = Object.fromEntries(d.states.map(s => [s.interface, s])), now = Date.now();
    const active = l => new Date(l.expires) > now;
    /** 判斷租約是否已是固定 IP。 */
    const fixed = l => scopes.find(s => s.interface === l.interface)?.reservations?.some(r => r.mac === l.mac);
    /** 一個介面的執行狀態。 */
    const state = s => {
      const x = states[s.interface];
      if (!on || !s.enabled) return tag(['停用', '']);
      if (!x?.running) return [tag(['無法服務', 'bad']), h('div', { class: 'dim' }, x?.error || '啟動中')];
      return tag(['發放中', 'good']);
    };
    const toggle = () => {
      if (on) ask('關閉 DHCP', '關閉後不再發放 IP。已連線的裝置在租約到期前仍可使用，之後會斷線，除非網路上有其他 DHCP 伺服器。', '關閉', async () => { await save(d, { ...d.config, enabled: false }, '已關閉 DHCP'); await render(); });
      else run(async () => { toast('正在檢查網路上是否已有其他 DHCP 伺服器，約需 4 秒'); await save(d, { ...d.config, enabled: true }, '已開啟 DHCP'); await render(); });
    };
    const notes = d.states.flatMap(s => [
      s.dns_down && `${s.interface}：本機的 53 埠沒有 DNS 服務，裝置拿到 IP 後無法開啟網站。請啟動 AdGuard Home，或在介面設定改用其他 DNS。`,
      ...s.rivals.map(r => `${s.interface}：發現另一台 DHCP 伺服器 ${r.ip}（${r.mac}），最後出現 ${when(r.last)}。它可能造成 IP 衝突，或把裝置導向別處。`)]).filter(Boolean);
    return [head('DHCP', on ? '開啟中。內部裝置會自動取得 IP、閘道與 DNS。' : '目前關閉，不會發放任何 IP。',
      isAdmin() && h('button', { class: on ? '' : 'primary', onclick: toggle }, on ? '關閉 DHCP' : '開啟 DHCP'), isAdmin() && h('button', { onclick: () => open(d) }, '新增介面')),
      ...notes.map(t => h('div', { class: 'note' }, t)),
      on && h('div', { class: 'tiles' }, tile('使用中的裝置', d.leases.filter(active).length.toLocaleString(), ''),
        d.states.filter(s => s.running).map(s => tile(s.interface, `${s.used.toLocaleString()} / ${s.total.toLocaleString()}`, '已發放／可自動發放'))),
      h('h2', {}, '介面'),
      table([['介面', s => s.interface, 'nw'], ['狀態', state], ['範圍', s => `${s.start} 至 ${s.end}`], ['閘道', s => s.router || '本機', 'nw'], ['DNS', s => s.dns?.length ? s.dns.join('、') : '本機'],
        ['固定 IP', s => (s.reservations || []).length + ' 台' + (s.known_only ? '，只發給這些裝置' : '')],
        ['', (s, i) => isAdmin() && h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => open(d, i) }, '編輯'),
          h('button', { class: 'small danger', onclick: () => ask('刪除介面設定', `刪除 ${s.interface} 的發放設定與固定 IP 清單。`, '刪除', async () => { await save(d, replace(d, i, null), '已刪除'); await render(); }) }, '刪除'))]], scopes, '尚未設定。按「新增介面」選擇內部網路的介面'),
      h('h2', {}, `裝置（${d.leases.length}）`), h('p', { class: 'dim' }, '名稱由裝置自行提供，可以偽造，請以 MAC 位址為準。手機的隨機 MAC 位址會被視為不同裝置。'),
      table([['IP', l => l.ip, 'nw'], ['名稱', l => l.name, 'name'], ['MAC', l => h('code', {}, l.mac), 'nw'], ['介面', l => l.interface, 'nw'],
        ['狀態', l => [active(l) ? tag(['使用中', 'good']) : tag(['已到期', '']), fixed(l) && [' ', tag(['固定', ''])]], 'nw'], ['首次出現', l => when(l.first), 'nw'], ['到期', l => when(l.expires), 'nw'],
        ['', l => isAdmin() && h('div', { class: 'actions' }, !fixed(l) && scopes.some(s => s.interface === l.interface) && h('button', { class: 'small', onclick: () => pin(d, l) }, '設為固定'),
          h('button', { class: 'small', onclick: () => ask('刪除租約', `刪除後 ${l.ip} 可能會發給其他裝置。只在這台裝置已不再使用時刪除。`, '刪除', async () => { await api('dhcp/leases/delete', { interface: l.interface, mac: l.mac }); await render(); }) }, '刪除'))]],
        d.leases, '目前沒有裝置')];
  }
  return { dhcpPage };
}
