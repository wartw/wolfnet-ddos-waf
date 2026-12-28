// 弱點掃描頁面。設備回傳的名稱與版本不可信任，因此只用文字節點，不使用 innerHTML。

import { h } from '/shared/ui.js';

const levels = { critical: ['緊急', 'bad'], high: ['高', 'bad'], medium: ['中', 'mid'], low: ['低', ''] };
const states = { running: ['進行中', ''], done: ['完成', 'good'], cancelled: ['已中止', ''], interrupted: ['服務停止而中斷', ''] };
const every = [['off', '不定期掃描'], ['daily', '每天'], ['weekly', '每週'], ['monthly', '每月']];
const weekdays = ['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六'];

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function vulnPages(ui) {
  const { api, run, render, table, head, tile, tag, when, ask, viewer, edit } = ui;
  const filter = { level: '', status: 'open', host: '' };   // 弱點清單的篩選條件

  /** 連接埠的顯示方式。 */
  const port = f => `${f.port}/${f.proto}`;
  /** 設備位址，附上設備自稱的名稱。 */
  const where = r => h('span', {}, r.host || r.addr, r.name && h('span', { class: 'dim' }, ' ' + r.name), r.offline && h('span', { class: 'dim' }, '（離線）'));
  /** 漏洞編號連結。編號已由伺服器檢查格式。 */
  const cve = id => h('a', { href: 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(id), target: '_blank', rel: 'noopener noreferrer' }, id);

  /** 掃描進度與漏洞資料狀態的提示。 */
  function notes(d) {
    const out = [];
    if (d.running) {
      const r = d.running;
      out.push(h('div', { class: 'note' }, `${r.full ? '完整' : '快速'}掃描進行中：${r.done} / ${r.total} 個位址，${r.hosts} 台設備有回應`,
        h('button', { class: 'small', onclick: () => ask('中止掃描', '已經掃描完成的設備會保留結果。', '中止', async () => { await api('vulns/cancel', {}); await render(); }) }, '中止')));
    }
    if (d.db.busy) out.push(h('div', { class: 'note' }, `正在更新漏洞資料（${d.db.busy}）。完成後會自動重新比對，不必重新掃描。`));
    else if (!d.db.entries) out.push(h('div', { class: 'note' }, '漏洞資料尚未下載，目前只能找出危險設定，無法比對 CVE。' + (d.db.error ? `原因：${d.db.error}` : '')));
    return out;
  }

  /** 顯示一項弱點的詳細資料。 */
  const detail = key => run(async () => {
    const f = await api('vulns/finding?' + new URLSearchParams({ key }));
    const dlg = viewer(f.title, null,
      h('p', {}, tag(levels[f.level]), ` ${f.host} 連接埠 ${port(f)}，第一次發現 ${when(f.first)}`), h('p', {}, f.detail), h('p', {}, h('strong', {}, '建議：'), f.advice),
      f.accepted && h('p', { class: 'dim' }, `${f.accepted.by} 已接受到 ${when(f.accepted.until)}：${f.accepted.reason}`),
      h('div', { class: 'actions' }, f.accepted
        ? h('button', { onclick: () => run(async () => { await api('vulns/accept', { key, reason: '', days: 0 }); dlg.close(); await render(); }, '已恢復提醒') }, '恢復提醒')
        : h('button', { onclick: () => { dlg.close(); accept(f); } }, '標記為接受')),
      f.cves.length > 0 && h('h2', {}, f.total > f.cves.length ? `漏洞（列出最重要的 ${f.cves.length} 個，共 ${f.total} 個）` : `漏洞（${f.total} 個）`),
      f.cves.length > 0 && table([['依 CISA 已遭利用清單與 CVSS 分數排序', c => h('div', {}, cve(c.cve), c.score ? ` CVSS ${c.score.toFixed(1)} ` : ' 尚未評分 ', c.kev && tag(['已遭利用', 'bad']), c.cond && tag(['需特定條件', '']),
        h('p', { class: 'dim' }, c.summary)), 'wide']], f.cves));
  });

  /** 接受一項弱點。 */
  const accept = f => edit('接受弱點', [['reason', '原因', 'text', '例如：已由防火牆限制只有管理網段能連入'], ['days', '期限', 'select', [['30', '30 天'], ['90', '90 天'], ['180', '180 天'], ['365', '一年']]]],
    { reason: '', days: '90' }, async v => { await api('vulns/accept', { key: f.key, reason: v.reason, days: +v.days }); }, true);

  /** 弱點清單。 */
  async function findingsPage(bg) {
    const d = await api('vulns', undefined, bg), c = d.counts;
    const rows = d.findings.filter(f => (!filter.level || f.level === filter.level) && (filter.status === 'all' || (filter.status === 'open') === !f.accepted) && (!filter.host || (f.host + ' ' + f.name).includes(filter.host)));
    /** 建立篩選用的下拉選單。 */
    const pick = (k, label, opts) => h('label', {}, label, h('select', { onchange: e => { filter[k] = e.target.value; e.target.blur(); render(); } }, opts.map(([v, t]) => h('option', { value: v, selected: filter[k] === v }, t))));
    return [head('弱點', '依設備回報的版本比對已知漏洞，並檢查危險設定。只讀取資訊，不會實際攻擊。', h('a', { class: 'btn', href: '/api/vulns/export.csv', download: true }, '下載 CSV'), h('a', { class: 'btn', href: '#vuln-scan' }, '開始掃描')),
      ...notes(d),
      h('div', { class: 'tiles' }, ...Object.keys(levels).map(l => tile(levels[l][0] + '風險', (c[l] || 0).toLocaleString(), '尚未處理')), tile('設備', d.hosts.length.toLocaleString(), `${d.hosts.filter(x => x.offline).length} 台離線`)),
      h('div', { class: 'panel form' }, pick('level', '等級', [['', '全部'], ...Object.entries(levels).map(([k, v]) => [k, v[0]])]), pick('status', '狀態', [['open', '尚未處理'], ['accepted', '已接受'], ['all', '全部']]),
        h('label', {}, '設備', h('input', { value: filter.host, placeholder: '位址或名稱', onchange: e => { filter.host = e.target.value.trim(); e.target.blur(); render(); } }))),
      table([['等級', f => tag(levels[f.level]), 'nw'], ['設備', where], ['連接埠', port, 'nw'],
        ['弱點', f => h('span', {}, f.title, f.cves.some(x => x.kev) && h('span', {}, ' ', tag(['已遭利用', 'bad']))), 'wide'],
        ['依據', f => f.confirmed ? '連線確認' : '版本推定', 'nw'], ['第一次發現', f => when(f.first), 'nw'], ['', f => h('button', { class: 'small', onclick: () => detail(f.key) }, '詳細')]],
      rows, d.history.length ? '沒有符合條件的弱點' : '還沒有掃描過。請到「掃描與排程」開始第一次掃描。')];
  }

  /** 設備清單。 */
  async function hostsPage(bg) {
    const d = await api('vulns', undefined, bg), n = {};
    for (const f of d.findings) if (!f.accepted) (n[f.host] ||= []).push(f.level);
    return [head('設備', '掃描到的設備、開放的服務與辨識出的軟體版本。'), ...notes(d),
      table([['設備', where], ['系統', x => x.device, 'wide'], ['開放的服務', x => h('div', {}, x.services.map(s => h('div', {}, h('code', {}, port(s)), ` ${s.name} `,
        h('span', { class: 'dim' }, s.products.map(p => `${p.name} ${p.version}`.trim()).join('、'))))), 'wide'],
        ['最嚴重', x => n[x.addr] && tag(levels[Object.keys(levels).find(l => n[x.addr].includes(l))]), 'nw'], ['弱點', x => (n[x.addr] || []).length, 'num'], ['最後掃描', x => when(x.scanned), 'nw'],
        ['', x => h('div', { class: 'actions' }, h('button', { class: 'small', disabled: !!d.running, onclick: () => start([x.addr + (x.addr.includes(':') ? '/128' : '/32')], true) }, '完整掃描'),
          x.offline && h('button', { class: 'small danger', onclick: () => ask('移除設備', `${x.addr} 的紀錄會被刪除；再次掃描到時會重新出現。`, '移除', async () => { await api('vulns/forget', { addr: x.addr }); await render(); }) }, '移除'))]],
      d.hosts, '還沒有掃描到任何設備')];
  }

  /** 送出掃描要求。 */
  const start = (targets, full) => run(async () => { await api('vulns/scan', { targets, full }); await render(); }, '已開始掃描');

  /** 掃描、排程與紀錄。 */
  async function scanPage(bg) {
    const d = await api('vulns', undefined, bg), s = d.schedule;
    const plan = s.every === 'off' ? '目前沒有定期掃描。' : `${{ daily: '每天', weekly: '每' + weekdays[s.weekday].replace('星期', '週'), monthly: `每月 ${s.day} 日` }[s.every]} ${String(s.hour).padStart(2, '0')}:00 ${s.full ? '完整' : '快速'}掃描，下一次 ${when(d.next)}。`;
    return [head('掃描與排程', '只能掃描設定檔 vuln_scan.targets 登記的網段。'), ...notes(d),
      h('form', { class: 'panel form', onsubmit: e => {
        e.preventDefault();
        const f = new FormData(e.target), one = f.get('one').trim();
        document.activeElement.blur();
        start(one ? [one.includes('/') ? one : one + (one.includes(':') ? '/128' : '/32')] : f.get('target') ? [f.get('target')] : d.targets, f.get('full') === '1');
      } }, h('label', {}, '範圍', h('select', { name: 'target' }, h('option', { value: '' }, '所有登記的網段'), d.targets.map(t => h('option', { value: t }, t)))),
        h('label', {}, '或指定位址', h('input', { name: 'one', placeholder: '例如 192.168.1.10' })),
        h('label', {}, '方式', h('select', { name: 'full' }, h('option', { value: '0' }, '快速（常見連接埠）'), h('option', { value: '1' }, '完整（所有連接埠，最多 256 個位址）'))),
        h('button', { class: 'primary', disabled: !!d.running }, '開始掃描')),
      h('h2', {}, '定期掃描'), h('div', { class: 'panel head' }, h('span', {}, plan), h('button', { onclick: () => edit('定期掃描', [['every', '頻率', 'select', every], ['weekday', '每週的哪一天', 'select', weekdays.map((x, i) => [String(i), x])],
        ['day', '每月的哪一日', 'select', Array.from({ length: 28 }, (_, i) => [String(i + 1), `${i + 1} 日`])], ['hour', '時間', 'select', Array.from({ length: 24 }, (_, i) => [String(i), `${String(i).padStart(2, '0')}:00`])], ['full', '掃描所有連接埠（較慢）', 'check']],
      { every: s.every, weekday: String(s.weekday), day: String(s.day), hour: String(s.hour), full: s.full },
      async v => { await api('vulns/schedule', { every: v.every, weekday: +v.weekday, day: +v.day, hour: +v.hour, full: v.full }); }, true) }, '修改')),
      h('h2', {}, '漏洞資料'), h('div', { class: 'panel head' }, h('span', {}, d.db.entries ? `${d.db.entries.toLocaleString()} 筆與可辨識產品有關的漏洞，${when(d.db.updated)} 由 ${d.db.from} 更新。每天自動更新並重新比對。` : '尚未下載。', d.db.error && h('span', { class: 'error' }, ` 上次更新失敗：${d.db.error}`)),
        h('button', { disabled: !!d.db.busy, onclick: () => run(async () => { await api('vulns/refresh', {}); await render(); }, '已開始更新') }, '立即更新')),
      h('h2', {}, '掃描紀錄'), table([['開始', r => when(r.started), 'nw'], ['執行者', r => r.by, 'nw'], ['範圍', r => r.targets.join('、'), 'wide'], ['方式', r => r.full ? '完整' : '快速', 'nw'], ['狀態', r => tag(states[r.status]), 'nw'],
        ['花費', r => r.ended ? `${Math.max(1, Math.round((new Date(r.ended) - new Date(r.started)) / 1000))} 秒` : '', 'nw'], ['設備', r => r.hosts, 'num'], ['新弱點', r => r.new, 'num'], ['已消失', r => r.fixed, 'num']], d.history, '還沒有掃描過')];
  }

  return { findingsPage, hostsPage, scanPage };
}
