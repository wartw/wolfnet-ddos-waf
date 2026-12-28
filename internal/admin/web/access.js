// 登入限制頁面：設定可以登入管理介面的來源，並查看與解除登入失敗造成的封鎖。

import { h } from '/shared/ui.js';

/** 封鎖時間的選項：[分鐘, 名稱]。 */
const spans = [[10, '10 分鐘'], [60, '1 小時'], [360, '6 小時'], [1440, '1 天'], [10080, '7 天'], [43200, '30 天'], [525600, '365 天']];

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function accessPage(ui) {
  const { api, run, render, table, head, tile, when, originOf, me } = ui;

  /** 名單轉成文字，每行一筆：IP 或網段，空一格後是備註。 */
  const toText = list => list.map(e => (e.prefix.replace(e.prefix.includes(':') ? /\/128$/ : /\/32$/, '') + ' ' + e.note).trim()).join('\n');
  /** 文字轉回名單；內容由伺服器檢查。 */
  const toList = text => text.split('\n').map(l => l.trim()).filter(Boolean).map(l => {
    const [prefix, ...note] = l.split(/\s+/);
    return { prefix, note: note.join(' ') };
  });

  /** 設定表單。 */
  function form(d) {
    const s = d.settings;
    const area = (name, label, list, hint) => h('label', { class: 'full' }, label, h('textarea', { name, rows: Math.max(3, Math.min(10, list.length + 1)), spellcheck: false, placeholder: '203.0.113.10 公司\n198.51.100.0/24 機房' }, toText(list)), h('span', { class: 'dim' }, hint));
    const num = (name, label, value, min, max) => h('label', {}, label, h('input', { name, type: 'number', value, min, max, required: true }));
    // 目前的值不在選項內時也要列出，否則儲存會悄悄改掉它。
    const pick = (name, label, value) => h('label', {}, label, h('select', { name }, (spans.some(x => x[0] === value) ? spans : [[value, `${value} 分鐘`], ...spans]).map(([v, t]) => h('option', { value: v, selected: v === value }, t))));
    const f = h('form', { class: 'panel form', onsubmit: e => {
      e.preventDefault();
      const v = new FormData(f);
      run(async () => {
        await api('access', { allow: toList(v.get('allow')), trusted: toList(v.get('trusted')), max_failures: +v.get('max_failures'), window: +v.get('window'), ban: +v.get('ban'), ban_max: +v.get('ban_max') });
        document.activeElement?.blur(); await render();
      }, '登入限制已套用');
    } },
      area('allow', '允許登入的來源', s.allow, '每行一個 IP 或網段，後面可以加備註。留空代表不限制。'),
      !d.local && h('div', { class: 'full' }, h('button', { type: 'button', class: 'small', onclick: () => {
        const t = f.elements.allow;
        if (!toList(t.value).some(e => e.prefix === d.you)) t.value = (t.value.trim() + '\n' + d.you + ' ' + me().user).trim();
        t.focus();
      } }, `加入我目前的 IP（${d.you}）`)),
      num('max_failures', '失敗幾次就封鎖', s.max_failures, 3, 20), num('window', '在幾分鐘內', s.window, 1, 1440),
      pick('ban', '第一次封鎖時間', s.ban), pick('ban_max', '再犯加倍，最長', s.ban_max),
      area('trusted', '不自動封鎖的來源', s.trusted, '多人共用的辦公室 IP 可以填在這裡。連續失敗仍會暫停登入，但不會被封鎖。這份名單不代表允許登入。'),
      h('button', { class: 'primary' }, '套用'));
    return f;
  }

  return async bg => {
    const d = await api('access', undefined, bg), geo = me().features.geo, n = d.settings.allow.length;
    const origin = key => geo ? [['國家與 ASN', x => originOf(d, x[key])]] : [];
    return [head('登入限制', '限制誰可以連到管理介面，並自動封鎖反覆登入失敗的來源。觀察模式下也會生效。'),
      d.local_only && h('div', { class: 'note' }, '設定檔損壞，目前只允許從本機連入。請確認下方內容後重新套用。'),
      d.proxied && h('div', { class: 'note' }, '你正經由本機的代理連入，系統看不到真正的來源。限制來源後，經由代理的連線都會被拒絕。'),
      h('div', { class: 'tiles' }, tile('可登入的來源', d.local_only ? '只限本機' : n ? `${n} 筆` : '不限制', n || d.local_only ? '其他來源在連線時就會中斷' : '任何能連到這個介面的人都能嘗試登入'),
        tile('封鎖中', d.bans.length.toLocaleString(), '因為登入失敗過多'), tile('你目前的 IP', h('span', { class: 'addr' }, d.you), d.local ? '從本機或 SSH 轉送連入，不受限制' : '')),
      h('h2', {}, '設定'), form(d),
      h('p', { class: 'dim' }, '萬一被擋在外面，可以用 SSH 登入這台主機，再以 SSH 轉送開啟管理介面；已關閉主機登入時，請在主機螢幕的操作畫面解除。'),
      h('h2', {}, `封鎖中（${d.bans.length}）`), table([['來源', b => b.prefix, 'nw'], ...origin('prefix'), ['開始', b => when(b.since), 'nw'], ['到期', b => when(b.until), 'nw'], ['累計封鎖', b => b.count + ' 次', 'num'], ['期間又嘗試', b => b.denied.toLocaleString() + ' 次', 'num'],
        ['', b => h('button', { class: 'small', onclick: () => run(async () => { await api('access/unban', { prefix: b.prefix }); await render(); }, '已解除封鎖') }, '解除')]], d.bans, '目前沒有封鎖任何來源'),
      (n > 0 || d.denied.length > 0) && h('h2', {}, '不在允許名單而被拒絕'),
      (n > 0 || d.denied.length > 0) && table([['來源', x => x.addr, 'nw'], ...origin('addr'), ['次數', x => x.count.toLocaleString(), 'num'], ['最後一次', x => when(x.last), 'nw']], d.denied, '目前沒有')];
  };
}
