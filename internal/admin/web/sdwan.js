// 多線路（SD-WAN）頁面。編輯內容先放在草稿，按下套用後才一次送到伺服器。

import { h } from '/shared/ui.js';

const types = { system: '沿用系統設定', static: '固定 IP', dhcp: 'DHCP 自動取得', pppoe: 'PPPoE 撥號' };
const modes = { failover: ['主備援', '依順序使用第一條正常的線路'], balance: ['負載平衡', '依速率或權重分散到所有正常的線路'], quality: ['自動選最佳', '持續量測，自動使用延遲、抖動與丟包最低的線路'] };
const sticks = [['source', '同一台主機走同一條（相容性最好）'], ['pair', '同一組來源與目的走同一條'], ['session', '每條連線各自分配（最平均，部分網站可能要重新登入）']];
const protos = [['any', '全部'], ['tcp', 'TCP'], ['udp', 'UDP'], ['tcp+udp', 'TCP 與 UDP'], ['icmp', 'ICMP']];
const maxLines = 16;

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function wanPages(ui) {
  const { api, run, render, table, head, tag, when, isAdmin, edit, showPending, rowButtons, loadApps, appName, me } = ui;
  let draft = null; // { data, dirty }

  /** 標記為已編輯並重新繪製。 */
  const touch = () => { draft.dirty = true; render(); };
  /** 顯示速率；沒有填寫時留白。 */
  const mbps = n => n >= 100 ? Math.round(n) : +n.toFixed(1);
  /** 依編號取得線路名稱。 */
  const lineName = id => draft.data.lines.find(l => l.id === id)?.name || `編號 ${id}`;
  /** 說明一種選路方式。 */
  const useText = s => modes[s.mode][0] + '：' + (s.lines.length ? s.lines.map(lineName).join(' → ') : '所有線路');
  /** 檢查目標轉成文字，格式為 1.1.1.1 或 tcp:1.1.1.1:443；IPv6 加連接埠時使用方括號。 */
  const targetText = t => t.type === 'ping' ? t.addr : `tcp:${t.addr.includes(':') ? `[${t.addr}]` : t.addr}:${t.port}`;
  /** 解析檢查目標；格式不對時丟出說明。 */
  function targets(list) {
    return list.map(x => {
      if (!x.startsWith('tcp:')) return { type: 'ping', addr: x, port: 0 };
      const m = /^tcp:(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(x);
      if (!m) throw new Error(`檢查目標「${x}」的格式不對，請寫成 tcp:1.1.1.1:443`);
      return { type: 'tcp', addr: m[1] || m[2], port: +m[3] };
    });
  }
  /** 解析數字欄位；空白代表 0。 */
  function number(name, text) {
    const n = text === '' ? 0 : Number(text);
    if (!Number.isFinite(n) || n < 0) throw new Error(`${name}請填寫數字`);
    return n;
  }
  /** 解析整數欄位。 */
  function whole(name, text) {
    const n = number(name, String(text));
    if (!Number.isInteger(n)) throw new Error(`${name}請填寫整數`);
    return n;
  }

  /** 選路方式的編輯欄位。 */
  const strategyFields = () => [['mode', '選路方式', 'select', Object.entries(modes).map(([v, [n, d]]) => [v, `${n}：${d}`])], ['stick', '負載平衡的分配方式', 'select', sticks],
    ['max_latency_ms', '延遲超過多少毫秒就暫停使用', 'text', '留空代表不限制'], ['max_jitter_ms', '抖動超過多少毫秒就暫停使用', 'text', '留空代表不限制'], ['max_loss_pct', '丟包超過多少 % 就暫停使用', 'text', '留空代表不限制'],
    ['lines', '使用的線路，依勾選先後決定優先順序；都不選代表使用全部', 'order', draft.data.lines.map(l => [l.id, l.name])]];
  /** 把編輯視窗的內容轉成選路設定。 */
  const strategy = v => ({ mode: v.mode, lines: v.lines, stick: v.stick, max_latency_ms: whole('延遲', v.max_latency_ms), max_jitter_ms: whole('抖動', v.max_jitter_ms), max_loss_pct: whole('丟包', v.max_loss_pct) });

  /** 開啟線路編輯視窗。l 沒有編號時為新增。 */
  function openLine(l, st) {
    const p = draft.data, fresh = !l.id, used = new Set(p.lines.filter(x => x !== l).map(x => x.iface));
    const pppoe = l.type === 'pppoe';
    /** 可選的網卡；目前的選擇即使已不存在也要列出。 */
    const cards = st.interfaces.filter(i => pppoe || !used.has(i.name)).map(i => [i.name, i.name + (i.addrs.length ? `（${i.addrs[0]}）` : '')]);
    const now = pppoe ? l.parent : l.iface;
    if (now && !cards.some(c => c[0] === now)) cards.push([now, now + '（目前不存在）']);
    const fields = [['name', '名稱', 'text', '例如：中華電信'], [pppoe ? 'parent' : 'iface', pppoe ? '撥號使用的網卡' : '網路介面', 'select', cards], ['enabled', '啟用', 'check'],
      ...(l.type === 'static' ? [['addresses', 'IP 與網段長度', 'words', '203.0.113.10/24；可填多個'], ['gateway4', 'IPv4 閘道', 'text', '203.0.113.1'], ['gateway6', 'IPv6 閘道', 'text', '沒有 IPv6 時留空']] : []),
      ...(l.type === 'system' ? [['gateway4', 'IPv4 閘道', 'text', '留空代表自動偵測'], ['gateway6', 'IPv6 閘道', 'text', '留空代表自動偵測']] : []),
      ...(pppoe ? [['user', '帳號', 'text'], ['password', '密碼', 'secret', fresh ? '' : '留空代表不變更'], ...(fresh ? [['count', '同時撥幾條', 'text', '電信業者允許多撥時才填 2 以上']] : [])] : []),
      ['down_mbps', pppoe ? '實體線路下載 Mbps' : '下載 Mbps', 'text', '例如 500'], ['up_mbps', pppoe ? '實體線路上傳 Mbps' : '上傳 Mbps', 'text', '例如 250'],
      ['weight', '負載平衡權重（1 到 100）', 'text', '留空代表依下載速率分配'], ['nat4', '把內部主機轉換成線路的 IPv4 位址（NAT）', 'check'], ['nat6', '把內部主機轉換成線路的 IPv6 位址（NAT66）', 'check'],
      ['targets', '專用的檢查目標', 'words', '留空代表使用共用目標']];
    const value = { ...l, targets: (l.targets || []).map(targetText), count: '1' };
    edit(`${fresh ? '新增' : '編輯'}線路：${types[l.type]}`, fields, value, v => {
      const x = { ...l, name: v.name, enabled: v.enabled, nat4: v.nat4, nat6: v.nat6, down_mbps: number('下載速率', v.down_mbps), up_mbps: number('上傳速率', v.up_mbps),
        weight: whole('權重', v.weight), targets: targets(v.targets), addresses: v.addresses || null, gateway4: v.gateway4 || '', gateway6: v.gateway6 || '' };
      if (!x.name) return '請填寫名稱。';
      if (x.targets.length > 4) return '檢查目標最多 4 個。';
      const n = pppoe && fresh ? whole('撥號數量', v.count || '1') : 1;
      if (n < 1 || p.lines.length + (fresh ? n : 0) > maxLines) return `線路最多 ${maxLines} 條。`;
      if (pppoe) {
        x.parent = v.parent; x.user = v.user; x.password = v.password || l.password || '';
        if (fresh && !v.password) return '請填寫密碼。';
      } else x.iface = v.iface;
      if (!(pppoe ? x.parent : x.iface)) return '請選擇網路介面。';
      const added = [];
      for (let i = 1; i <= n; i++) {
        const y = structuredClone(x);
        if (n > 1) y.name = `${x.name}-${i}`;
        if (p.lines.some(o => o !== l && o.name === y.name)) return `名稱「${y.name}」已經使用。`;
        if (fresh) {
          const ids = new Set([...p.lines, ...added].map(o => o.id));
          for (y.id = 1; ids.has(y.id);) y.id++;
        }
        if (pppoe) y.iface = 'wan' + y.id;
        added.push(y);
      }
      if (fresh) p.lines.push(...added); else p.lines[p.lines.indexOf(l)] = added[0];
      // 速率屬於整條實體線路，共用同一張網卡的 PPPoE 線路一起更新。
      if (pppoe) for (const o of p.lines) if (o.type === 'pppoe' && o.parent === x.parent) { o.down_mbps = x.down_mbps; o.up_mbps = x.up_mbps; }
      draft.dirty = true;
    }, '完成');
  }

  /** 選擇連線方式後新增線路。 */
  const addLine = st => edit('新增線路', [['type', '連線方式', 'select', Object.entries(types)]], { type: 'dhcp' }, v => {
    // 等目前的視窗關閉後再開啟下一個。
    setTimeout(() => openLine({ id: 0, name: '', type: v.type, iface: '', parent: '', user: '', password: '', addresses: null, enabled: true, gateway4: '', gateway6: '', down_mbps: 0, up_mbps: 0, weight: 0, nat4: true, nat6: false, targets: [] }, st));
  }, '下一步');

  /** 開啟選路規則編輯視窗；沒有指定編號時為新增。 */
  async function openRule(i, st) {
    const p = draft.data, old = p.rules[i], byApp = me().features.apps;
    if (byApp) await loadApps();
    const cur = old || { name: '', enabled: true, if_in: [], src: [], dst: [], proto: 'any', ports: '', apps: [], domains: [], strict: false, use: { mode: 'failover', lines: [], stick: 'source', max_latency_ms: 0, max_jitter_ms: 0, max_loss_pct: 0 } };
    const wans = new Set(p.lines.map(l => l.iface));
    edit(old ? '編輯選路規則' : '新增選路規則', [['name', '名稱', 'text'], ['enabled', '啟用', 'check'], ['src', '來源網段', 'list', '留空代表不限'], ['dst', '目的網段', 'list', '留空代表不限'],
      ['proto', '協定', 'select', protos], ['ports', '目的連接埠', 'text', '80,443,8000-8100'], ...strategyFields(), ['strict', '指定的線路全部中斷時丟棄，不改走其他線路', 'check'],
      ...(byApp ? [['domains', '網域（含子網域）', 'words', 'example.com'], ['apps', '應用', 'apps']] : []),
      ['if_in', '進入介面', 'pick', st.interfaces.map(x => x.name).filter(n => !wans.has(n))]], { ...cur, ...cur.use }, v => {
      const r = { name: v.name, enabled: v.enabled, if_in: v.if_in, src: v.src, dst: v.dst, proto: v.proto, ports: v.ports, apps: v.apps || cur.apps, domains: v.domains || cur.domains, strict: v.strict, use: strategy(v) };
      if (old) p.rules[i] = r; else p.rules.push(r);
      draft.dirty = true;
    }, '完成');
  }

  /** 修改預設選路。 */
  const openDefault = () => edit('預設選路', strategyFields(), draft.data.default, v => { draft.data.default = strategy(v); draft.dirty = true; }, '完成');

  /** 修改健康檢查。 */
  const openCheck = () => {
    const c = draft.data.check;
    edit('健康檢查與切換條件', [['targets', '檢查目標（最多 4 個）', 'words', '1.1.1.1, tcp:1.1.1.1:443'], ['interval_ms', '檢查間隔（毫秒）', 'text'], ['timeout_ms', '等待回應（毫秒）', 'text'], ['fail', '連續失敗幾次判定中斷', 'text'], ['recover', '連續成功幾次判定恢復', 'text'],
      ['margin_pct', '自動選最佳：至少要好多少 % 才切換', 'text'], ['hold_sec', '自動選最佳：持續較好多少秒才切換', 'text']], { ...c, targets: c.targets.map(targetText), margin_pct: String(c.margin_pct) }, v => {
      draft.data.check = { targets: targets(v.targets), interval_ms: whole('檢查間隔', v.interval_ms), timeout_ms: whole('等待時間', v.timeout_ms), fail: whole('失敗次數', v.fail), recover: whole('成功次數', v.recover), margin_pct: whole('切換比例', v.margin_pct), hold_sec: whole('持續時間', v.hold_sec) };
      draft.dirty = true;
    }, '完成');
  };

  /** 刪除線路，並移除選路設定中對它的引用。 */
  function removeLine(l) {
    const p = draft.data, hit = [p.default, ...p.rules.map(r => r.use)].filter(s => s.lines.includes(l.id));
    if (hit.some(s => s.lines.length === 1)) { run(() => { throw new Error(`有選路設定只使用「${l.name}」，請先修改那些設定。`); }); return; }
    for (const s of hit) s.lines = s.lines.filter(id => id !== l.id);
    p.lines.splice(p.lines.indexOf(l), 1);
    touch();
  }

  /** 顯示一條線路的狀態與原因。 */
  function state(l, s) {
    if (!l.enabled) return tag(['停用', '']);
    if (!s) return tag(['尚未套用', '']);
    const w = s.wan;
    const text = { up: ['正常', 'good'], down: ['中斷', 'bad'], off: w ? { up: ['已連線', 'good'], error: ['未連線', 'bad'], connecting: ['連線中', 'mid'] }[w.state] : ['未監測', ''] }[s.state];
    const why = w?.state === 'error' ? w.error : w?.state === 'connecting' ? '正在連線' : s.reason;
    return h('div', {}, tag(text), s.primary && ' ', s.primary && tag(['預設出口', 'good']), why && h('div', { class: 'dim' }, why));
  }

  /** 多線路頁。 */
  async function wanPage(bg) {
    const st = await api('sdwan', undefined, bg);
    showPending(st, 'sdwan', '多線路設定已套用');
    // 編輯視窗開啟時不換掉草稿，否則視窗會存到舊的內容。
    if (!draft || !draft.dirty && !document.querySelector('dialog')) draft = { data: structuredClone(st.config), dirty: false };
    const p = draft.data, admin = isAdmin(), stats = new Map(st.lines.map(s => [s.id, s]));
    if (p.rules.some(r => r.apps.length) && me().features.apps) await loadApps(bg);
    const actions = admin ? [draft.dirty && h('button', { onclick: () => { draft = null; render(); } }, '捨棄編輯'),
      h('button', { class: 'primary', disabled: !draft.dirty || st.pending, onclick: () => run(async () => { await api('sdwan', p); draft = null; await render(); }) }, '套用變更')] : [];
    /** 編輯中的順序可能已改變，因此不顯示統計。 */
    const live = (list, i) => draft.dirty || !list ? '' : list[i] ?? '';
    /** 速率欄：目前流量與線路速率。 */
    const speed = (l, s, k, max) => (s && s.state !== 'off' ? mbps(s[k]) : '—') + (l[max] ? ` / ${l[max]}` : '');
    const where = r => [...(r.if_in.length ? ['介面 ' + r.if_in.join('、')] : []), ...r.src].join('、') || '不限';
    const what = r => [...r.dst, ...r.apps.map(a => me().features.apps ? appName(a) : a), ...r.domains, ...(r.proto !== 'any' || r.ports ? [protos.find(x => x[0] === r.proto)[1] + (r.ports ? ' ' + r.ports : '')] : [])].join('、') || '不限';
    const c = p.check;
    return [head('多線路（SD-WAN）', '管理對外線路，斷線自動切換，並依規則或品質選擇線路。套用後需在 60 秒內確認。', actions),
      ...st.warnings.map(w => h('div', { class: 'note' }, w)),
      h('div', { class: 'panel' }, h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: p.enabled, disabled: !admin, onchange: e => { p.enabled = e.target.checked; touch(); } }), '啟用多線路選路與自動切換'),
        h('p', { class: 'dim' }, '關閉時線路仍會連線，但不檢查、不切換，流量依作業系統的路由送出。')),
      h('div', { class: 'head' }, h('h2', {}, '線路'), admin && h('button', { disabled: p.lines.length >= maxLines, onclick: () => addLine(st) }, '新增線路')),
      table([['線路', l => h('div', {}, l.name, h('div', { class: 'dim' }, types[l.type])), 'name'], ['狀態', l => state(l, stats.get(l.id))],
        ['介面', l => l.type === 'pppoe' ? `${l.iface}（${l.parent}）` : l.iface, 'nw'],
        ['位址', l => { const s = stats.get(l.id); return (s?.addrs.length ? s.addrs : s?.wan?.addresses || []).slice(0, 3).join('、'); }],
        ['延遲 ms', l => { const q = stats.get(l.id)?.quality; return q?.samples ? q.latency_ms.toFixed(1) : '—'; }, 'num'],
        ['抖動 ms', l => { const q = stats.get(l.id)?.quality; return q?.samples ? q.jitter_ms.toFixed(1) : '—'; }, 'num'],
        ['丟包', l => { const q = stats.get(l.id)?.quality; return q?.samples ? q.loss_pct.toFixed(0) + '%' : '—'; }, 'num'],
        ['下載 Mbps', l => speed(l, stats.get(l.id), 'down', 'down_mbps'), 'num'], ['上傳 Mbps', l => speed(l, stats.get(l.id), 'up', 'up_mbps'), 'num'],
        ['', (l, i) => rowButtons(p.lines, i, () => openLine(l, st), null, touch, () => removeLine(l))]], p.lines, '尚未設定線路。請至少加入兩條不同實體線路，才能互相備援。'),
      h('p', { class: 'dim' }, '選路設定沒有指定線路時，由上往下的順序就是優先順序。'),
      h('h2', {}, '預設選路'), h('div', { class: 'panel' }, h('strong', {}, useText(p.default)), h('p', { class: 'dim' }, modes[p.default.mode][1] + (live(st.current, st.current.length - 1) ? `。目前使用：${live(st.current, st.current.length - 1)}` : '')),
        admin && h('button', { class: 'small', onclick: openDefault }, '修改')),
      h('div', { class: 'head' }, h('h2', {}, '選路規則'), admin && h('button', { disabled: !p.lines.length, onclick: () => run(() => openRule(null, st)) }, '新增規則')),
      table([['順序', (_, i) => i + 1, 'num'], ['名稱', r => r.name || '未命名', 'name'], ['來源', where, 'wide'], ['目的與服務', what, 'wide'], ['走哪條線路', r => useText(r.use) + (r.strict ? '，中斷時丟棄' : '')],
        ['目前使用', (_, i) => live(st.current, i)], ['命中', (_, i) => live(st.hits, i).toLocaleString(), 'num'], ['狀態', r => r.enabled ? '啟用' : '停用', 'nw'],
        ['', (_, i) => rowButtons(p.rules, i, () => run(() => openRule(i, st)), null, touch)]], p.rules, '沒有選路規則，所有流量都使用預設選路'),
      h('p', { class: 'dim' }, '由上往下比對，先符合的先生效，只影響新連線。從外部連入的連線固定由原線路回覆。應用與網域規則要先辨識過目的地，因此第一次連線會走預設選路。'),
      h('h2', {}, '健康檢查與切換條件'), h('div', { class: 'panel' }, h('p', {}, `每 ${c.interval_ms / 1000} 秒檢查 ${c.targets.map(targetText).join('、')}；連續失敗 ${c.fail} 次判定中斷，連續成功 ${c.recover} 次判定恢復。`),
        h('p', { class: 'dim' }, `「自動選最佳」只在另一條線路至少好 ${c.margin_pct}%，並持續 ${c.hold_sec} 秒時切換，避免來回跳動。`), admin && h('button', { class: 'small', onclick: openCheck }, '修改'))];
  }

  return { wanPage, dirty: () => !!draft?.dirty, reset: () => { draft = null; } };
}
