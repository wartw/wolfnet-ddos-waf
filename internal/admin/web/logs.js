// 日誌分析、報表與 Syslog 頁面。內容可能包含攻擊者送來的文字，因此同樣只用文字節點，不使用 innerHTML。

import { h } from '/shared/ui.js';

const levels = { critical: ['緊急', 'bad'], high: ['高', 'bad'], medium: ['中', 'mid'], low: ['低', ''], info: ['提示', ''], ok: ['正常', 'good'] };
const severities = ['緊急', '警報', '嚴重', '錯誤', '警告', '注意', '資訊', '除錯'];
const pageNames = { audit: '稽核', engine: '清洗引擎', overview: '流量總覽', blocks: '封鎖與可疑來源', firewall: '防火牆規則', web: '網站與 WAF', events: '事件', syslog: 'Syslog', vuln: '弱點掃描' };

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function logPages(ui) {
  const { api, run, render, table, head, tile, tag, when, short, pad, isAdmin, svg, countryName, kinds, mods, me } = ui;
  let opened = null;                                   // 開啟中的報表編號
  const query = { q: '', sender: '', severity: '7' };  // Syslog 搜尋條件
  let found = null;                                    // Syslog 搜尋結果

  const bytes = n => short(n, 'B');
  const num = n => n.toLocaleString();
  const kindList = m => Object.entries(m).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${kinds[k] || k} ${num(v)}`).join('、');
  /** 報表期間以伺服器的日期為準，直接取用文字，避免瀏覽器位於其他時區時差一天。結束時間不含在內，因此顯示前一天。 */
  const period = r => {
    const a = r.from.slice(0, 10), b = new Date(Date.parse(r.to.slice(0, 10)) - 864e5).toISOString().slice(0, 10);
    return a === b ? a : `${a} 至 ${b}`;
  };

  /** 與前一期比較的說明。 */
  function change(now, was) {
    if (was == null) return '';
    if (!was) return now ? '前期為 0' : '與前期相同';
    const d = Math.round((now - was) / was * 100);
    return d ? `較前期 ${d > 0 ? '+' : ''}${d}%` : '與前期相同';
  }

  /** 繪製趨勢圖。series 為 [欄位, 名稱, 樣式]；bars 為 true 時畫成長條，否則為折線。沒有資料的時段不畫成零。 */
  function trend(r, series, unit, bars, label) {
    const ps = r.series.map(p => ({ ...p, t: new Date(p.time) }));
    const W = Math.max(320, document.getElementById('page').clientWidth - 34), H = 200, L = 70, R = 12, T = 12, B = 26;
    const raw = Math.max(bars ? 2 : 1, ...ps.flatMap(p => series.map(s => p[s[0]])));
    const mag = 10 ** Math.floor(Math.log10(raw)), top = [1, 2, 4, 5, 10].map(m => m * mag).find(v => v >= raw);
    const slot = (W - L - R) / ps.length;
    const x = i => L + (i + 0.5) * slot, y = v => T + (1 - v / top) * (H - T - B);
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': label });
    /** 加入座標軸文字。 */
    const text = (px, py, anchor, str) => { const t = svg('text', { x: px, y: py, 'text-anchor': anchor }); t.textContent = str; s.append(t); };
    for (const k of [0, 0.5, 1]) {
      s.append(svg('line', { class: k ? 'gridline' : 'axis', x1: L, x2: W - R, y1: y(top * k), y2: y(top * k) }));
      text(L - 8, y(top * k) + 4, 'end', short(top * k, unit));
    }
    const daily = r.step === 'day', step = Math.ceil(ps.length / Math.max(3, Math.floor((W - L) / 90)));
    /** 時段的名稱。 */
    const name = p => daily ? p.time.slice(5, 10).replace('-', '/') : (ps.length > 24 ? `${p.t.getMonth() + 1}/${p.t.getDate()} ` : '') + `${pad(p.t.getHours())}:${pad(p.t.getMinutes())}`;
    ps.forEach((p, i) => { if (i % step === 0) text(x(i), H - 6, 'middle', name(p)); });
    if (bars) {
      const w = Math.min(24, Math.max(1, slot - 2)), k = series[0][0];
      ps.forEach((p, i) => {
        if (!p[k]) return;
        const l = x(i) - w / 2, t = Math.min(y(p[k]), y(0) - 1), c = Math.min(4, w / 2, y(0) - t);
        s.append(svg('path', { class: 'bar', d: `M${l} ${y(0)}V${t + c}Q${l} ${t} ${l + c} ${t}H${l + w - c}Q${l + w} ${t} ${l + w} ${t + c}V${y(0)}Z` }));
      });
    } else {
      for (const [k, , cls] of series) {
        const on = i => ps[i]?.seconds > 0;
        s.append(svg('path', { class: cls, d: ps.map((p, i) => !on(i) ? '' : on(i - 1) ? `L${x(i)} ${y(p[k])}` : `M${x(i)} ${y(p[k])}h0.1`).join('') }));
      }
    }
    const cross = svg('line', { class: 'cross', y1: T, y2: H - B, visibility: 'hidden' });
    s.append(cross);
    const tip = h('div', { class: 'tip', hidden: true });
    s.addEventListener('pointermove', e => {
      const box = s.getBoundingClientRect(), i = Math.min(ps.length - 1, Math.max(0, Math.floor(((e.clientX - box.left) / box.width * W - L) / slot))), p = ps[i];
      cross.setAttribute('x1', x(i)); cross.setAttribute('x2', x(i)); cross.setAttribute('visibility', 'visible');
      tip.hidden = false;
      tip.replaceChildren(h('div', { class: 'dim' }, name(p)), ...(p.seconds || p.attacks ? series.map(q => h('div', {}, `${q[1]} ${short(p[q[0]], unit)}`)) : [h('div', {}, '沒有資料')]));
      const left = x(i) / W * box.width;
      tip.style.left = (left > box.width / 2 ? left - tip.offsetWidth - 4 : left + 28) + 'px'; tip.style.top = '30px';
    });
    s.addEventListener('pointerleave', () => { tip.hidden = true; cross.setAttribute('visibility', 'hidden'); });
    return h('div', { class: 'chart small panel' }, series.length > 1 && h('div', { class: 'legend' }, series.map((q, i) => h('span', {}, h('i', { class: 'l' + (i + 1) }), q[1]))), s, tip);
  }

  /** 一項分析結果。 */
  const finding = f => h('section', { class: 'finding ' + f.level }, h('h3', {}, tag(levels[f.level]), f.title), h('p', {}, f.detail),
    f.items?.length > 0 && h('ul', {}, f.items.map(i => h('li', {}, i))),
    h('p', {}, h('strong', {}, '建議：'), f.advice, pageNames[f.page] && h('a', { href: '#' + f.page }, `前往${pageNames[f.page]}`)));

  /** 報表內容；即時分析與存檔的報表共用。 */
  function body(r) {
    const t = r.totals, p = r.previous, geo = me().features.geo;
    const out = [h('div', { class: 'tiles' },
      tile('整體風險', levels[r.level][0], r.count ? `${r.count} 項需要處理` : '沒有需要處理的項目'),
      tile('攻擊事件', num(t.attacks), change(t.attacks, p?.attacks)), tile('攻擊來源', num(t.sources), change(t.sources, p?.sources)),
      tile('封鎖次數', num(t.bans), change(t.bans, p?.bans)), tile('入向流量', bytes(t.traffic.in_bytes), change(t.traffic.in_bytes, p?.traffic.in_bytes)),
      tile('丟棄流量', bytes(t.traffic.drop_bytes), change(t.traffic.drop_bytes, p?.traffic.drop_bytes)))];
    out.push(h('h2', {}, '分析結果與建議'), ...(r.findings.length ? r.findings.map(finding) : [h('div', { class: 'panel' }, '沒有發現需要處理的狀況。')]));
    const every = r.step === 'day' ? '每日' : '每小時';
    out.push(h('h2', {}, `流量趨勢（${every}平均）`), trend(r, [['in_bps', '入向流量', 'p1'], ['drop_bps', '已丟棄', 'p2']], 'bps', false, '流量趨勢'),
      h('h2', {}, `攻擊事件（${every}）`), trend(r, [['attacks', '攻擊事件', 'bar']], '', true, '攻擊事件趨勢'));
    if (Object.keys(r.kinds).length) out.push(h('h2', {}, '事件類型'), h('p', {}, kindList(r.kinds)));
    out.push(h('h2', {}, '攻擊來源'), table([['來源', s => s.prefix, 'nw'],
      ...(geo ? [['國家與 ASN', s => [s.country && countryName(s.country), s.asn && `AS${s.asn} ${s.as_name}`].filter(Boolean).join('，')]] : []),
      ['類型', s => kindList(s.kinds), 'wide'], ['事件', s => num(s.total), 'num'], ['封鎖', s => num(s.bans), 'num'], ['最後出現', s => when(s.last), 'nw']], r.sources, '沒有攻擊來源'));
    if (r.countries.length) out.push(h('h2', {}, '攻擊來源國家'), table([['國家', c => countryName(c.name), 'wide'], ['來源', c => num(c.extra), 'num'], ['事件', c => num(c.count), 'num']], r.countries));
    if (r.asns.length) out.push(h('h2', {}, '攻擊來源 ASN'), table([['業者', c => c.name, 'wide'], ['來源', c => num(c.extra), 'num'], ['事件', c => num(c.count), 'num']], r.asns));
    if (r.rules.length) out.push(h('h2', {}, '觸發的規則'), table([['類型', x => kinds[x.kind] || x.kind, 'nw'], ['規則', x => `${x.id} ${x.name === x.id ? '' : x.name}`, 'wide'], ['次數', x => num(x.count), 'num'], ['當下擋下', x => num(x.blocked), 'num']], r.rules));
    if (r.targets.length) out.push(h('h2', {}, '受攻擊的對象'), table([['對象', x => x.name, 'wide'], ['次數', x => num(x.count), 'num'], ['當下擋下', x => num(x.blocked), 'num']], r.targets));
    if (r.logins.length) out.push(h('h2', {}, '成功登入'), table([['帳號', x => x.user], ['位置', x => x.host || (x.module === 'admin' ? '管理介面' : '堡壘機')], ['來源', x => x.source.replace(/\/(32|128)$/, ''), 'nw'], ['次數', x => num(x.count), 'num'], ['最後一次', x => when(x.last), 'nw']], r.logins));
    if (r.notes?.length) out.push(h('h2', {}, 'AD 重要事件'), table([['最後一次', x => when(x.last), 'nw'], ['主機', x => x.host, 'nw'], ['事件', x => x.name], ['內容', x => x.text, 'wide'], ['次數', x => num(x.count), 'num']], r.notes));
    if (r.senders.length) out.push(h('h2', {}, '送出日誌的設備'), table([['設備', x => x.name, 'wide'], ['筆數', x => num(x.count), 'num'], ['錯誤', x => num(x.errors), 'num'], ['最後一次', x => when(x.last), 'nw']], r.senders));
    if (r.modules.length) out.push(h('h2', {}, '系統事件'), table([['模組', x => mods[x.name] || x.name, 'wide'], ['注意與警示', x => num(x.count), 'num'], ['其中警示', x => num(x.extra), 'num']], r.modules));
    return out;
  }

  /** 日誌分析頁：最近 24 小時。 */
  async function analysisPage(bg) {
    const r = await api('analysis', undefined, bg);
    return [head('日誌分析', `最近 24 小時，每 10 分鐘自動分析一次。上次分析 ${when(r.created)}。`,
      isAdmin() && h('button', { onclick: () => run(async () => { await api('analysis/run', {}); await render(); }, '分析完成') }, '立即分析')), ...body(r)];
  }

  /** 下載報表的連結。 */
  const downloads = id => h('div', { class: 'actions' }, [['pdf', 'PDF'], ['html', 'HTML'], ['csv', '來源 CSV'], ['json', 'JSON']].map(([f, t]) =>
    h('a', { class: 'btn', href: `/api/reports/${id}/${f}`, download: true }, t)));

  /** 報表頁：清單、產生與檢視。 */
  async function reportsPage(bg) {
    if (opened) {
      const r = await api('reports/' + opened, undefined, bg);
      return [head(`${r.title} ${period(r)}`, `產生時間 ${when(r.created)}，資料完整度 ${Math.floor(r.coverage * 100)}%。`,
        h('button', { onclick: () => { opened = null; render(); } }, '回報表清單'), downloads(r.id)), ...body(r)];
    }
    const { reports: list, today } = await api('reports', undefined, bg);
    return [head('報表', '每日、每週（週一起算）與每月報表會自動產生，也可以指定期間。'),
      isAdmin() && h('form', { class: 'panel form', onsubmit: e => {
        e.preventDefault();
        const f = new FormData(e.target);
        run(async () => { const m = await api('reports', { from: f.get('from'), to: f.get('to') }); document.activeElement.blur(); opened = m.id; await render(); }, '報表已產生');
      } }, h('label', {}, '開始日期', h('input', { type: 'date', name: 'from', required: true, max: today, value: today })),
        h('label', {}, '結束日期', h('input', { type: 'date', name: 'to', required: true, max: today, value: today })), h('button', { class: 'primary' }, '產生報表')),
      table([['報表', r => r.title, 'nw'], ['期間', r => period(r), 'nw'], ['風險', r => tag(levels[r.level]), 'nw'], ['需要處理', r => num(r.count), 'num'], ['產生時間', r => when(r.created), 'nw'],
        ['', r => h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => { opened = r.id; render(); } }, '檢視'))], ['下載', r => downloads(r.id)]],
      list, '還沒有報表。第一份每日報表會在明天凌晨產生。')];
  }

  /** Syslog 頁：接收狀態、設備與搜尋。 */
  async function syslogPage(bg) {
    const d = await api('syslog', undefined, bg);
    const mode = !d.score ? '只用於分析與報表，不會自動封鎖。' : d.trust_udp ? '辨識出的攻擊會用於自動封鎖。' : '經由 TCP 或 TLS 送來的攻擊紀錄會用於自動封鎖；UDP 的來源可以偽造，只用於分析與報表。';
    const out = [head('Syslog', `監聽 ${d.listen.join('、')}。${mode}`), h('div', { class: 'tiles' }, tile('收到', num(d.received), '本次啟動以來'), tile('設備', num(d.senders.length), ''),
      tile('拒絕', num(d.refused), '不在允許清單'), tile('捨棄', num(d.dropped), '來不及處理'))];
    if (d.fingerprint) out.push(h('p', { class: 'dim' }, h('a', { href: '/api/syslog/server.crt', download: 'scrubd-syslog.crt' }, '下載 TLS 憑證'), `，安裝到送出日誌的設備。指紋 ${d.fingerprint}`));
    out.push(h('h2', {}, '送出日誌的設備'), table([['名稱', s => s.name, 'wide'], ['位址', s => s.from, 'nw'], ['傳輸', s => s.proto.toUpperCase(), 'nw'], ['筆數', s => num(s.count), 'num'], ['資安事件', s => num(s.hits), 'num'], ['最後收到', s => when(s.last), 'nw']],
      d.senders, '還沒有收到任何日誌。請確認設備的設定，以及它的位址有列在「系統設定」的 Syslog 接收。'));
    if (!isAdmin()) return out;
    out.push(h('h2', {}, '搜尋日誌'), h('form', { class: 'panel form', onsubmit: e => {
      e.preventDefault();
      const f = new FormData(e.target);
      for (const k of Object.keys(query)) query[k] = f.get(k).trim();
      run(async () => { found = await api('syslog/search?' + new URLSearchParams(query)); document.activeElement.blur(); await render(); });
    } }, h('label', {}, '內容包含', h('input', { name: 'q', value: query.q, maxlength: 200 })), h('label', {}, '設備名稱或位址', h('input', { name: 'sender', value: query.sender })),
      h('label', {}, '嚴重程度', h('select', { name: 'severity' }, severities.map((s, i) => h('option', { value: i, selected: String(i) === query.severity }, i === 7 ? '全部' : s + (i ? '以上' : ''))))),
      h('button', { class: 'primary' }, '搜尋')));
    if (found) {
      if (found.partial) out.push(h('p', { class: 'dim' }, '只列出最新的部分，請縮小條件以找到更早的日誌。'));
      out.push(table([['時間', m => when(m.time), 'nw'], ['設備', m => m.host || m.from, 'nw'], ['程式', m => m.app, 'nw'], ['程度', m => severities[m.severity], 'nw'], ['內容', m => m.text, 'wide']], found.messages, '沒有符合的日誌'));
    }
    return out;
  }

  return { analysisPage, reportsPage, syslogPage, reset: () => { opened = null; found = null; } };
}
