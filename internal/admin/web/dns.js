// DNS 過濾的操作：開關、更新、上游、名單、規則、裝置與紀錄。AdGuard Home 的操作都在這裡，不必開啟它自己的網頁。

import { h } from '/shared/ui.js';

const phases = { off: ['未啟用', ''], downloading: ['下載中', ''], starting: ['啟動中', ''], running: ['執行中', 'good'], updating: ['更新中', ''], failed: ['沒有正常執行', 'bad'] };
const modes = [['load_balance', '依速度分配（建議）'], ['parallel', '同時詢問全部，採用最快的回答'], ['fastest_addr', '挑選連線最快的位址']];
const hours = [[1, '每小時'], [12, '每 12 小時'], [24, '每天'], [72, '每 3 天'], [168, '每週']];

/** 稽核頁顯示的動作名稱。 */
export const dnsActions = { 'dns.service': '開關 DNS 過濾', 'dns.update': '更新 AdGuard Home', 'dns.domain': '封鎖或放行網域', 'dns.upstream': '修改上游 DNS', 'dns.list': '修改 DNS 名單', 'dns.rules': '修改 DNS 進階規則', 'dns.rewrite': '修改自訂解析', 'dns.services': '修改封鎖服務', 'dns.protect': '修改 DNS 保護', 'dns.device': '修改 DNS 裝置設定', 'dns.history': '修改 DNS 查詢紀錄' };

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function dnsPages(ui) {
  const { api, run, render, table, head, tag, when, isAdmin, edit, ask } = ui;
  /** 送出變更後重新繪製。 */
  const post = (path, body, done) => run(async () => { await api('dns/' + path, body); await render(); }, done);

  /** 執行狀態與更新。s 為 null 代表使用者自行安裝，不由這裡管理。 */
  function serviceCard(s) {
    if (!s) return [];
    const last = s.last, newer = s.latest && s.latest !== s.current;
    const on = () => post('service', { enabled: true }, '已啟用，第一次需要下載，請稍候');
    const off = () => ask('停用 DNS 過濾', '停用後，使用這台主機當 DNS 的裝置會無法上網。請先確認裝置已改用其他 DNS（使用本系統的 DHCP 時，請先修改 DHCP 的 DNS 設定）。', '停用', async () => { await api('dns/service', { enabled: false }); await render(); });
    return [h('div', { class: 'panel' },
      h('p', {}, tag(phases[s.phase] || [s.phase, '']), ' ', s.enabled ? `AdGuard Home ${s.current || ''}` : 'DNS 過濾由附帶的 AdGuard Home 執行，啟用時會自動下載並設定。只回答內部網路的查詢，需要的連接埠會自動放行。'),
      s.error && h('p', { class: 'error' }, s.error),
      s.enabled && s.listen.length === 0 && h('div', { class: 'note' }, '目前沒有找到內部網路介面，內部裝置還查不到 DNS。請確認內網介面已設定 IP。'),
      s.enabled && s.listen.length > 0 && h('p', { class: 'dim' }, '回答查詢的位址：' + s.listen.join('、')),
      s.enabled && h('p', { class: 'dim' }, [newer ? (s.bad === s.latest ? `新版 ${s.latest} 無法正常執行，已繼續使用目前的版本` : `有新版 ${s.latest}` + (s.auto_update ? '，將在凌晨自動更新' : '')) : s.latest && '已是最新版',
        s.checked > '2000' && `上次檢查 ${when(s.checked)}`, s.check_error && `檢查更新失敗：${s.check_error}`].filter(Boolean).join('；')),
      last && h('p', { class: last.error ? 'error' : 'dim' }, last.error ? `${when(last.time)} 更新到 ${last.to} 失敗，已繼續使用 ${last.from}：${last.error}` : `${when(last.time)} 已從 ${last.from} 更新到 ${last.to}`),
      isAdmin() && h('div', { class: 'actions' },
        s.enabled ? h('button', { onclick: off }, '停用') : h('button', { class: 'primary', onclick: on }, '啟用 DNS 過濾'),
        s.enabled && h('button', { disabled: s.phase !== 'running', onclick: () => post('update', {}, '正在檢查並更新，DNS 可能中斷一兩秒') }, newer ? `更新到 ${s.latest}` : '檢查更新')),
      isAdmin() && s.enabled && h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: s.auto_update, onchange: e => post('service', { auto_update: e.target.checked }, '已儲存') }), '自動更新（新版推出一天後，在凌晨更新；失敗時退回原本的版本）'))];
  }

  /** 段落標題與操作按鈕。 */
  const part = (title, desc, ...buttons) => [h('div', { class: 'head' }, h('h2', {}, title), h('div', { class: 'actions' }, buttons)), desc && h('p', { class: 'dim' }, desc)];
  const small = (text, onclick) => h('button', { class: 'small', onclick }, text);

  /** 上游 DNS。 */
  function upstream(d) {
    const u = d.dns, lines = [['upstream_dns', '上游 DNS，每行一個', 'lines', 'https://dns.example/dns-query'], ['fallback_dns', '備用 DNS：上游都沒有回應時使用', 'lines'], ['bootstrap_dns', '啟動用 DNS：用來查出上游網址的 IP，只能填 IP', 'lines']];
    const open = () => edit('上游 DNS', [...lines, ['upstream_mode', '選用方式', 'select', modes], ['ratelimit', '每台裝置每秒最多查詢次數', 'port'],
      ['dnssec_enabled', '驗證回答是否遭到竄改（DNSSEC）', 'check'], ['cache_enabled', '快取回答', 'check'], ['cache_optimistic', '快取過期時先回答舊的結果，再於背景更新', 'check'], ['disable_ipv6', '不回答 IPv6 位址（AAAA）', 'check']],
      u, async v => { await api('dns/upstream', v); }, true);
    const test = () => run(async () => {
      const r = await api('dns/upstream/test', u);
      ask('上游測試結果', h('ul', {}, Object.entries(r).map(([k, v]) => h('li', {}, `${k}：${v || '正常'}`))), '關閉', () => {});
    });
    return [...part('上游 DNS', '儲存前會實際測試，全部連不上時不會儲存。', h('button', { onclick: test }, '測試'), h('button', { onclick: open }, '修改')),
      h('div', { class: 'panel' }, h('p', {}, '上游：' + u.upstream_dns.join('、')), h('p', {}, '備用：' + (u.fallback_dns?.join('、') || '沒有')),
        h('p', { class: 'dim' }, [modes.find(m => m[0] === u.upstream_mode)?.[1], u.dnssec_enabled ? '驗證 DNSSEC' : '沒有驗證 DNSSEC', `每台裝置每秒最多 ${u.ratelimit} 次`, u.disable_ipv6 && '不回答 IPv6'].filter(Boolean).join('；')))];
  }

  /** 過濾與放行名單。 */
  function lists(d) {
    const add = allow => edit(allow ? '新增放行名單' : '新增過濾名單', [['name', '名稱', 'text'], ['url', '網址', 'text', 'https://']], {}, async v => { await api('dns/lists', { action: 'add', allow, ...v }); }, '新增');
    const rows = (d.block || []).map(x => ({ ...x, allow: false })).concat((d.allow || []).map(x => ({ ...x, allow: true })));
    const key = x => ({ name: x.name, url: x.url, allow: x.allow });
    return [...part('名單', '放行名單的網域優先於過濾名單。', h('button', { onclick: () => add(false) }, '新增過濾名單'), h('button', { onclick: () => add(true) }, '新增放行名單'), h('button', { onclick: () => post('lists', { action: 'refresh' }, '名單已更新') }, '立即更新')),
      h('div', { class: 'panel form' }, h('label', {}, '名單自動更新', h('select', { onchange: e => post('lists', { action: 'hours', hours: +e.target.value }, '已儲存') }, hours.map(([v, t]) => h('option', { value: v, selected: v === d.hours }, t))))),
      table([['名稱', x => x.name], ['用途', x => x.allow ? '放行' : '過濾', 'nw'], ['來源', x => x.url, 'wide'], ['規則數', x => x.rules_count.toLocaleString(), 'num'], ['更新', x => x.last_updated ? when(x.last_updated) : '', 'nw'],
        ['啟用', x => h('input', { type: 'checkbox', 'aria-label': '啟用 ' + x.name, checked: x.enabled, onchange: e => post('lists', { action: 'set', ...key(x), enabled: e.target.checked }, '已儲存') })],
        ['', x => small('移除', () => ask('移除名單', `確定移除「${x.name}」？`, '移除', async () => { await api('dns/lists', { action: 'remove', ...key(x) }); await render(); }))]], rows, '尚未設定名單')];
  }

  /** 封鎖的服務與整體保護。 */
  function protect(d) {
    const names = ids => ids.map(i => d.catalog.find(c => c.id === i)?.name || i), box = (k, text) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: d.protect[k], onchange: e => post('protect', { ...d.protect, [k]: e.target.checked }, '已儲存') }), text);
    const open = () => edit('封鎖服務', [['names', '勾選後，所有裝置都無法使用', 'pick', d.catalog.map(c => c.name)]], { names: names(d.services) }, async v => { await api('dns/services', { ids: v.names.map(n => d.catalog.find(c => c.name === n)?.id || n) }); }, true);
    return [...part('保護與服務封鎖', '', h('button', { onclick: open }, '選擇要封鎖的服務')),
      h('div', { class: 'panel' }, box('safebrowsing', '封鎖惡意與釣魚網站'), box('parental', '封鎖成人網站'), box('safesearch', '搜尋引擎強制使用安全搜尋'),
        h('p', {}, '封鎖的服務：' + (names(d.services).join('、') || '沒有')), h('p', { class: 'dim' }, '惡意與成人網站會把網域的部分雜湊值送到 AdGuard 查詢，對方看不到完整網域。'))];
  }

  /** 有個別設定的裝置。 */
  function devices(d) {
    const open = x => edit(x ? '修改裝置' : '新增裝置', [['name', '名稱', 'text'], ['ids', 'IP、網段或 MAC，每行一個', 'lines'], ['own', '不使用整體設定，改用以下四項', 'check'], ['filter', '套用過濾名單', 'check'], ['safebrowsing', '封鎖惡意網站', 'check'], ['parental', '封鎖成人網站', 'check'], ['safesearch', '安全搜尋', 'check'],
      ['own_services', '使用自己的封鎖服務清單', 'check'], ['names', '這台裝置封鎖的服務', 'pick', d.catalog.map(c => c.name)]],
      { filter: true, safebrowsing: true, ...x, names: (x?.services || []).map(i => d.catalog.find(c => c.id === i)?.name || i) },
      async ({ names, ...v }) => { await api('dns/devices', { old: x?.name || '', device: { ...v, services: names.map(n => d.catalog.find(c => c.name === n)?.id || n) } }); }, true);
    return [...part('裝置個別設定', '沒有列出的裝置都使用整體設定。', h('button', { onclick: () => open() }, '新增裝置')),
      table([['名稱', x => x.name], ['位址', x => x.ids.join('、'), 'wide'], ['設定', x => [x.own ? (x.filter ? '個別保護設定' : '不過濾') : '整體設定', x.own_services && `封鎖 ${x.services.length} 項服務`].filter(Boolean).join('；')],
        ['', x => h('div', { class: 'actions' }, small('修改', () => open(x)), small('移除', () => post('devices', { old: x.name, remove: true }, '已移除')))]], d.devices, '尚未設定')];
  }

  /** 自訂解析、進階規則與紀錄。 */
  function others(d) {
    const rewrite = () => edit('新增自訂解析', [['domain', '網域（*. 開頭代表所有子網域）', 'text', 'nas.example.com'], ['answer', '回答的 IP 或網域', 'text', '192.168.1.10']], {}, async v => { await api('dns/rewrites', v); }, '新增');
    const rules = () => edit('進階規則', [['rules', '每行一條，使用 AdGuard 的語法', 'lines', '||ads.example.com^$client=192.168.1.5']], d, async v => { await api('dns/rules', v); }, true);
    const y = d.history, log = () => edit('查詢紀錄', [['enabled', '記錄每次查詢', 'check'], ['days', '保存天數（1 到 90）', 'port'], ['anonymize', '隱藏裝置位址的末段（無法再依裝置追查）', 'check']], y, async v => { await api('dns/history', v); }, true);
    return [...part('自訂解析', '指定網域固定回答的位址，例如內部的 NAS 或印表機。', h('button', { onclick: rewrite }, '新增')),
      table([['網域', x => x.domain, 'wide'], ['回答', x => x.answer], ['', x => small('移除', () => post('rewrites', { ...x, remove: true }, '已移除'))]], d.rewrites, '尚未設定'),
      ...part('進階規則', '封鎖或放行單一網域請在「DNS 過濾」頁操作，不必寫規則。', h('button', { onclick: rules }, '修改')),
      h('div', { class: 'panel' }, d.rules.length ? h('pre', {}, d.rules.slice(0, 20).join('\n') + (d.rules.length > 20 ? `\n…共 ${d.rules.length} 條` : '')) : h('p', { class: 'dim' }, '沒有進階規則')),
      ...part('查詢紀錄', '', h('button', { onclick: log }, '修改'), h('button', { onclick: () => ask('刪除查詢紀錄', '刪除後無法復原。', '刪除全部紀錄', async () => { await api('dns/history', { clear: true }); await render(); }) }, '刪除全部紀錄')),
      h('div', { class: 'panel' }, h('p', {}, y.enabled ? `記錄中，保存 ${y.days} 天${y.anonymize ? '，裝置位址已部分隱藏' : ''}` : '沒有記錄'))];
  }

  /** DNS 設定頁。 */
  async function dnsSettingsPage(bg) {
    const d = await api('dns/settings', undefined, bg), out = [head('DNS 設定', '上游、名單與裝置的詳細設定。變更立即生效。')];
    if (!d.dns) return [...out, ...serviceCard(d.service)];
    return [...out, ...upstream(d), ...lists(d), ...protect(d), ...devices(d), ...others(d)];
  }
  return { dnsSettingsPage, serviceCard };
}
