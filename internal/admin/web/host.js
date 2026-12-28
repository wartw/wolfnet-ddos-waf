// 主機維護頁：自動更新、定時重新開機、核心更新的二次確認，以及關閉主機的所有登入。

import { h } from '/shared/ui.js';

const week = ['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六'];
const kinds = { packages: '套件與核心', self: '本系統' };

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function hostPage(ui) {
  const { api, run, render, table, head, tile, when, ask, edit, viewer, me } = ui;
  const none = s => !s || s.startsWith('0001-');
  /** 去掉「相同版本的更新」標記。 */
  const version = k => k.replace('+rebuild', '（同版本更新）');

  /** 取得某個時刻在主機時區的 [年-月-日, 時:分]。主機與瀏覽器的時區可能不同，因此以主機為準。 */
  function hostTime(d, at) {
    const m = d.now.match(/([+-])(\d\d):(\d\d)$/), off = m ? (m[1] === '-' ? -1 : 1) * (+m[2] * 60 + +m[3]) : 0;
    return new Date(at.getTime() + off * 60000).toISOString().slice(0, 16).split('T');
  }
  /** 以主機時區顯示時間。 */
  const show = (d, s) => none(s) ? '' : hostTime(d, new Date(s)).join(' ');
  /** 主機時區的標示，例如 +08:00。 */
  const offset = d => d.now.match(/([+-]\d\d:\d\d|Z)$/)[0].replace('Z', '+00:00');

  /** 設定表單：自動更新與定時重新開機。 */
  function form(d) {
    const s = d.settings, r = s.reboot;
    const select = (name, label, value, list) => h('label', {}, label, h('select', { name }, list.map(([v, t]) => h('option', { value: v, selected: v === value }, t))));
    const time = (name, label, value) => h('label', {}, label, h('input', { name, type: 'time', value, required: true }));
    const f = h('form', { class: 'panel form', onsubmit: e => {
      e.preventDefault();
      const v = new FormData(f);
      run(async () => {
        await api('host/settings', { auto_update: v.get('auto') === '1', update_time: v.get('update_time'), reboot: { mode: v.get('mode'), weekday: +v.get('weekday'), day: +v.get('day'), time: v.get('time') } });
        document.activeElement?.blur(); await render();
      }, '已儲存');
    } },
      select('auto', '自動更新套件與核心', s.auto_update ? '1' : '0', [['1', '每天自動更新'], ['0', '不自動更新']]), time('update_time', '更新時間', s.update_time),
      select('mode', '定時重新開機', r.mode, [['off', '不使用'], ['daily', '每天'], ['weekly', '每週'], ['monthly', '每月']]),
      select('weekday', '星期', r.weekday, week.map((t, i) => [i, t])), select('day', '日期', r.day, Array.from({ length: 28 }, (_, i) => [i + 1, `${i + 1} 日`])), time('time', '重新開機時間', r.time),
      h('button', { class: 'primary' }, '儲存'));
    /** 只顯示目前週期需要的欄位。 */
    const sync = () => {
      const m = f.elements.mode.value;
      f.elements.weekday.parentElement.hidden = m !== 'weekly';
      f.elements.day.parentElement.hidden = m !== 'monthly';
      f.elements.time.parentElement.hidden = m === 'off';
    };
    f.elements.mode.addEventListener('change', sync); sync();
    return f;
  }

  /** 第二次確認：說明影響，並要求動態碼。 */
  function confirmReboot(d) {
    const next = none(d.next_reboot) ? new Date(Date.now() + 3600e3) : new Date(d.next_reboot), [day, hm] = hostTime(d, next);
    const fields = [['when', '時間', 'select', [['now', '立刻重新開機'], ['at', '在指定時間']]], ['day', '日期（指定時間時）', 'text', '2026-01-31'], ['hm', `時刻（主機時區 ${offset(d)}）`, 'text', '04:30']];
    if (d.missing?.length) fields.push(['force', `我知道新核心缺少這些使用中的模組，相關功能可能失效：${d.missing.join('、')}`, 'check']);
    fields.push(['code', '動態驗證碼', 'text']);
    edit(d.pending ? `確認換用新核心 ${version(d.pending)} 並重新開機` : '確認重新開機', fields, { when: none(d.next_reboot) ? 'now' : 'at', day, hm }, async v => {
      let at;
      if (v.when === 'at') {
        at = new Date(`${v.day}T${v.hm}:00${offset(d)}`);
        if (isNaN(at) || at < new Date()) return '時間不正確，或已經過去';
      }
      await api('host/reboot', { code: v.code, kernel: d.pending, force: !!v.force, ...(at ? { at: at.toISOString() } : {}) });
      await render();
    }, '確認重新開機');
  }

  /** 顯示救援碼；只有這一次機會。 */
  const showCode = code => viewer('救援碼', () => render(), h('p', {}, '忘記管理員密碼、或管理介面無法使用時，在主機螢幕上要靠它登入救援功能。請立刻抄下並離線保管，關閉後不會再顯示。'),
    h('textarea', { readonly: true, rows: 2 }, code));

  /** 關閉主機登入前的說明與確認。 */
  function lock(d) {
    ask('關閉主機的所有登入', h('div', {},
      h('p', {}, '關閉後，這台主機只剩下這個管理介面，以及主機螢幕上的操作畫面與救援模式。'),
      h('ul', {}, ['root 與所有一般帳號都無法登入，SSH、主機螢幕、序列埠與遠端桌面都會停用。', '目前已登入的人會立刻被中斷，執行中的程式也會停止。', '開機選單不能再修改開機參數。',
        '之後要升級或移除本系統，也只能從這裡或主機螢幕操作。', d.people.length ? `會受影響的帳號：${d.people.join('、')}` : ''].filter(Boolean).map(t => h('li', {}, t))),
      h('p', {}, '要恢復時，必須在主機螢幕前用管理員帳號或救援碼登入。請先確認你能實際接觸到主機，或能使用它的遠端主控台（IPMI、虛擬機主控台）。')), '繼續', () => {
      edit('最後確認', [['hostname', `輸入主機名稱 ${d.hostname}`, 'text'], ['code', '動態驗證碼', 'text']], {}, async v => { showCode((await api('host/lock', v)).code); }, '關閉主機登入');
    });
  }

  /** 登入管制區塊。 */
  function access(d) {
    if (!none(d.locked)) return [h('p', {}, `已於 ${show(d, d.locked)} 關閉主機的所有登入。只能使用這個管理介面，以及主機螢幕上的操作畫面與救援模式。`),
      h('button', { onclick: () => edit('更換救援碼', [['code', '動態驗證碼', 'text']], {}, async v => { showCode((await api('host/code', v)).code); }, '更換') }, '更換救援碼')];
    const ready = d.checks.every(c => c.ok);
    return [h('div', { class: 'note' }, h('span', {}, '主機仍可登入。關閉後，root 與所有帳號都不能再登入這台主機。'), h('button', { class: 'primary', disabled: !ready, onclick: () => lock(d) }, '關閉主機登入')),
      table([['檢查', c => c.text, 'wide'], ['結果', c => h('span', { class: 'tag ' + (c.ok ? 'good' : 'bad') }, c.ok ? '通過' : '未通過'), 'nw']], d.checks, ''),
      !ready && h('p', { class: 'dim' }, '請先到「系統設定」把管理介面的位址改為管理用 IP 或 ":9443"，在「登入限制」只允許你的 IP，再用瀏覽器直接連到主機的 IP。')];
  }

  return async bg => {
    const d = await api('host', undefined, bg), r = d.result, a = d.approval, post = (path, body, done) => run(async () => { await api(path, body); await render(); }, done);
    const state = d.updating ? '更新中' : r?.error ? '失敗' : r ? '正常' : '尚未執行';
    return [head('主機維護', '自動更新作業系統與核心、安排重新開機，並管制主機登入。',
      h('button', { disabled: !!d.updating || !d.supported, onclick: () => post('host/update', { self: false }, '已開始更新') }, '立即更新套件與核心')),
      (d.warnings || []).map(w => h('div', { class: 'note' }, w)),
      d.fatal && h('div', { class: 'note' }, `請勿重新開機：${d.fatal}（${version(d.pending)}）。`),
      a ? h('div', { class: 'note' }, h('span', {}, `已確認在 ${show(d, a.at)} 重新開機${a.kernel ? '，並換用核心 ' + version(a.kernel) : ''}（${a.by}）。`), h('button', { onclick: () => post('host/reboot/cancel', {}, '已取消') }, '取消'))
        : d.pending && h('div', { class: 'note' }, h('span', {}, `新核心 ${version(d.pending)} 已安裝，確認後才會重新開機換用。在確認之前，定時重新開機也會暫停。`), h('button', { class: 'primary', disabled: !!d.fatal || !!d.updating, onclick: () => confirmReboot(d) }, '確認並重新開機')),
      h('div', { class: 'tiles' }, tile('最近更新', state, r ? `${kinds[r.kind]}，${show(d, r.start)}` : ''), tile('下次自動更新', show(d, d.next_update) || '不自動更新', '主機時間 ' + show(d, d.now) + ' ' + d.zone),
        tile('下次定時重新開機', show(d, d.next_reboot) || '沒有排定', '上次開機 ' + show(d, d.boot)), tile('核心', h('span', { class: 'addr' }, d.kernel), d.os)),
      r?.error && h('div', { class: 'note' }, h('span', {}, '最近一次更新失敗：' + r.error)),
      r?.release && h('div', { class: 'note' }, h('span', {}, `本系統有新版 ${r.release}。升級會先備份，新版無法執行時自動換回；期間防護會短暫中斷。`), h('button', { disabled: !!d.updating, onclick: () =>
        edit(`升級到 ${r.release}`, [['code', '動態驗證碼', 'text']], {}, async v => { await api('host/update', { self: true, code: v.code }); await render(); }, '升級') }, '升級')),
      h('h2', {}, '排程'), form(d),
      h('p', { class: 'dim' }, '時間以主機的時區為準。更新只安裝同一個作業系統版本的套件，不會移除套件，也不會升級到下一個大版本。' + (me().features.dns ? 'AdGuard Home 另外更新，狀態在「DNS 設定」。' : '')),
      h('h2', {}, '主機登入'), ...access(d),
      h('div', { class: 'head' }, h('h2', {}, '最近一次更新的內容'), h('div', { class: 'actions' },
        !d.pending && !a && h('button', { class: 'small', disabled: !!d.updating, onclick: () => confirmReboot(d) }, '重新開機'),
        h('button', { class: 'small', onclick: () => run(async () => { viewer('更新紀錄', null, h('div', { class: 'log' }, (await api('host/log')).text || '目前沒有紀錄')); }) }, '完整紀錄'))),
      d.stale?.length > 0 && h('p', { class: 'dim' }, `這些服務仍在使用更新前的程式庫，重新開機後才會換新：${d.stale.join('、')}`),
      r?.held?.length > 0 && h('p', { class: 'dim' }, `發行版暫緩提供或需要另外處理，因此沒有更新：${r.held.join('、')}`),
      r?.changes?.length > 0 ? h('details', { open: r.changes.length <= 10 }, h('summary', {}, `共 ${r.changes.length} 項變更`), table([['變更', x => x, 'wide']], r.changes)) : h('p', { class: 'dim' }, '沒有變更')];
  };
}
