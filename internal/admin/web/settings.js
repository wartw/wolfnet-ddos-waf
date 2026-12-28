// 系統設定與管理帳號頁面。欄位說明由伺服器提供，這裡只負責依種類顯示輸入方式。
// 機密內容只能寫入，伺服器不會送回來。

import { h } from '/shared/ui.js';

/** 時間單位：[秒數, 名稱, 設定檔的寫法, 每單位換算的倍數]。由大到小排列。 */
const units = [[86400, '天', 'h', 24], [3600, '小時', 'h', 1], [60, '分鐘', 'm', 1], [1, '秒', 's', 1], [0.001, '毫秒', 'ms', 1]];
/** 把 1h30m 之類的時間換算成秒。 */
const seconds = s => [...(s || '').matchAll(/([\d.]+)(ms|h|m|s)/g)].reduce((t, [, n, u]) => t + n * { h: 3600, m: 60, s: 1, ms: 0.001 }[u], 0);

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function settingsPages(ui) {
  const { api, run, render, table, head, tag, edit, toast, hold, showLogin, me } = ui;
  let data = null;         // 伺服器目前的設定與欄位說明
  let edits = {};          // 尚未套用的修改：欄位位置 → 新的值

  /** 欄位目前的值；有尚未套用的修改時以修改為準。 */
  const value = key => key in edits ? edits[key] : data.values[key];
  /** 記錄一項修改；改回原本的值時視為沒有修改。 */
  const change = (key, v) => { if (JSON.stringify(v) === JSON.stringify(data.values[key])) delete edits[key]; else edits[key] = v; };

  /** 送出前的整理：多筆資料中沒有更換的憑證與金鑰只是狀態說明，不送回伺服器。 */
  const outgoing = () => Object.fromEntries(Object.entries(edits).map(([k, v]) => [k, !Array.isArray(v) ? v
    : v.map(x => x && typeof x === 'object' ? Object.fromEntries(Object.entries(x).filter(([, y]) => !(y && typeof y === 'object' && 'set' in y))) : x)]));

  /** 選擇檔案後把內容放進輸入框。 */
  const chooser = (box, label) => h('input', { type: 'file', 'aria-label': '選擇檔案：' + label, onchange: async e => {
    const f = e.target.files[0];
    if (!f) return;
    if (f.size > 1 << 20) { toast('檔案不可超過 1 MB'); return; }
    box.value = await f.text(); box.dispatchEvent(new Event('input'));
  } });

  /** 依欄位種類建立輸入元件。get 取得目前的值，set 在使用者修改時呼叫。 */
  function control(f, get, set) {
    const v = get(), hint = f.help && h('span', { class: 'dim' }, f.help);
    const labelled = (el, full) => h('label', { class: full ? 'full' : 'field' }, f.label, el, hint);
    switch (f.type) {
      case 'bool': return h('div', { class: 'full' }, h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!v, onchange: e => set(e.target.checked) }), f.label), hint);
      case 'int': return labelled(h('input', { type: 'number', step: 'any', min: f.min ?? 0, max: f.max, value: v, oninput: e => set(e.target.value === '' ? '' : +e.target.value) }));
      case 'text': return labelled(h('input', { value: v || '', autocomplete: 'off', spellcheck: false, oninput: e => set(e.target.value.trim()) }));
      case 'select': return labelled(h('select', { onchange: e => set(e.target.value) }, [...(f.options.some(o => o.value === v) ? [] : [{ value: '', label: '請選擇' }]), ...f.options].map(o => h('option', { value: o.value, selected: o.value === v }, o.label))));
      case 'duration': {
        const s = seconds(v), u = units.find(x => s && Number.isInteger(+(s / x[0]).toFixed(6))) || units[3];
        const n = h('input', { type: 'number', min: 1, step: 1, value: s ? Math.round(s / u[0]) : '' });
        const pick = h('select', { 'aria-label': f.label + '的單位' }, units.map((x, i) => h('option', { value: i, selected: x === u }, x[1])));
        const sync = () => { const x = units[pick.value]; set(n.value ? n.value * x[3] + x[2] : ''); };
        n.addEventListener('input', sync); pick.addEventListener('change', sync);
        return labelled(h('span', { class: 'pair' }, n, pick));
      }
      case 'list': case 'nets':
        return labelled(h('textarea', { rows: Math.max(2, Math.min(10, (v || []).length + 1)), spellcheck: false, oninput: e => set(e.target.value.split('\n').map(x => x.trim()).filter(Boolean)) }, (v || []).join('\n')), true);
      case 'multi': case 'ifaces': {
        const opts = f.type === 'multi' ? f.options : [...new Set([...data.interfaces, ...(v || [])])].map(x => ({ value: x, label: x + (data.interfaces.includes(x) ? '' : '（目前不存在）') }));
        const on = new Set(v || []);
        return h('fieldset', { class: 'picker' }, h('legend', {}, f.label), h('div', { class: 'grid' }, opts.map(o => h('label', { class: 'check' },
          h('input', { type: 'checkbox', checked: on.has(o.value), onchange: e => { if (e.target.checked) on.add(o.value); else on.delete(o.value); set(opts.map(x => x.value).filter(x => on.has(x))); } }), o.label))), hint);
      }
      case 'objects': return rows(f, get, set);
    }
    return stored(f, get, set);
  }

  /** 憑證、金鑰、密碼與動態碼：顯示有沒有設定，並提供更換與移除。 */
  function stored(f, get, set) {
    const now = get(), was = !now || 'set' in now ? now || { set: false } : null; // 有 set 代表是伺服器送來的狀態，否則是尚未套用的內容
    const state = h('span', { class: 'dim' }, was ? (was.set ? '已設定' + (was.info ? '：' + was.info : '') : '沒有設定') : now?.clear ? '套用後移除' : '套用後更換');
    /** 記錄輸入內容並更新說明。 */
    const put = v => { set(v); state.textContent = v.clear ? '套用後移除' : '套用後更換'; };
    const clear = (was ? was.set : false) && h('button', { type: 'button', class: 'small', onclick: () => put({ clear: true }) }, '移除');
    if (f.type === 'totp') {
      return h('div', { class: 'full stored' }, h('strong', {}, f.label), state, h('button', { type: 'button', class: 'small', onclick: () => { set({ new: true }); state.textContent = '套用後產生新的密鑰，並顯示一次'; } }, was?.set ? '重新產生' : '產生'), clear);
    }
    const area = (part, label) => {
      const box = f.type === 'password' || f.type === 'secret' && !f.lines
        ? h('input', { type: 'password', autocomplete: 'new-password', 'aria-label': label }) : h('textarea', { rows: 3, spellcheck: false, autocomplete: 'off', 'aria-label': label });
      box.value = now?.[part] || '';
      box.addEventListener('input', () => { inputs[part] = box.value; put({ ...inputs }); });
      return h('div', { class: 'full' }, f.type === 'cert' && h('span', {}, label), box, box.tagName === 'TEXTAREA' && chooser(box, label));
    };
    const inputs = was || now?.clear ? {} : { ...now };
    return h('div', { class: 'full stored' }, h('strong', {}, f.label), state, clear,
      h('details', { class: 'full', open: !was && !now?.clear }, h('summary', {}, was?.set ? '更換' : '設定'), f.type === 'cert' ? [area('cert', '憑證（PEM，包含中繼憑證）'), area('key', '私鑰（PEM）')] : area('text', f.label)),
      f.help && h('span', { class: 'dim full' }, f.help));
  }

  /** 多筆資料：表格加上編輯視窗。 */
  function rows(f, get, set) {
    const box = h('div', { class: 'full' }), list = () => get() || [];
    const plain = f.item.filter(i => ['text', 'select', 'list', 'duration'].includes(i.type)).slice(0, 3);
    const text = (i, v) => i.type === 'select' ? i.options.find(o => o.value === v)?.label || '' : Array.isArray(v) ? v.length > 3 ? `${v.slice(0, 3).join('、')} 等 ${v.length} 項` : v.join('、') : String(v ?? '').slice(0, 80);
    /** 重新繪製表格。 */
    const draw = () => box.replaceChildren(h('div', { class: 'head' }, h('h3', {}, f.label), h('button', { type: 'button', class: 'small', onclick: () => open() }, '新增')), ...(f.help ? [h('p', { class: 'dim' }, f.help)] : []),
      table([...plain.map(i => [i.label, x => text(i, x[i.key]), 'any']), ['', (_, n) => h('div', { class: 'actions' }, h('button', { type: 'button', class: 'small', onclick: () => open(n) }, '編輯'),
        f.key === 'acme.cas' && h('button', { type: 'button', class: 'small', disabled: n === 0, 'aria-label': '往上移', onclick: () => { const l = [...list()]; [l[n - 1], l[n]] = [l[n], l[n - 1]]; set(l); draw(); } }, '↑'),
        h('button', { type: 'button', class: 'small danger', onclick: () => { set(list().filter((_, i) => i !== n)); draw(); } }, '刪除'))]], list(), '尚未設定'));
    /** 開啟編輯視窗；沒有指定編號時為新增。 */
    const open = n => {
      const row = n == null ? Object.fromEntries(f.item.filter(i => i.type === 'select').map(i => [i.key, i.options[0].value])) : { ...list()[n] };
      const err = h('p', { class: 'error', role: 'alert' }), form = h('div', { class: 'form top' });
      /** 只顯示目前連線方式用得到的欄位。 */
      const paint = () => form.replaceChildren(...f.item.filter(i => !i.only || i.only.split(',').includes(row.protocol)).map(i => {
        const el = control(i, () => row[i.key], v => { row[i.key] = v; if (i.key === 'protocol') paint(); });
        const kind = { host_key: 'ssh', cert_fingerprint: 'rdp' }[i.key];
        return kind ? h('div', { class: 'full' }, el, peer(kind, row, i, paint)) : el;
      }));
      paint();
      const dlg = h('dialog', { 'aria-label': f.label }, h('h1', {}, (n == null ? '新增' : '編輯') + f.label), h('form', { onsubmit: e => {
        e.preventDefault();
        const id = f.item[0], name = row[id.key];
        if (!name) { err.textContent = `請填寫${id.label}`; return; }
        if (list().some((x, i) => i !== n && x[id.key] === name)) { err.textContent = `${id.label}已經有人使用`; return; }
        set(n == null ? [...list(), row] : list().map((x, i) => i === n ? row : x)); draw(); dlg.close();
      } }, form, err, h('div', { class: 'actions' }, h('button', { class: 'primary' }, '完成'), h('button', { type: 'button', onclick: () => dlg.close() }, '取消'))));
      show(dlg);
    };
    draw();
    return box;
  }

  /** 從目標主機讀取公鑰或憑證指紋的按鈕。 */
  function peer(kind, row, i, paint) {
    return h('div', { class: 'actions' }, h('button', { type: 'button', class: 'small', onclick: () => run(async () => {
      const r = await api('settings/peer', { kind, address: row.address || '' });
      row[i.key] = r.value; paint();
      toast(kind === 'ssh' ? `已讀取，請到目標主機核對指紋：${r.check}` : `已讀取，請到目標主機核對 SHA-1 指紋：${r.check}`);
    }) }, '從目標主機讀取'), h('span', { class: 'dim' }, '讀取後請到目標主機核對指紋'));
  }

  /** 顯示視窗，關閉時移除。 */
  function show(dlg) {
    dlg.addEventListener('close', () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  }

  /** 顯示剛產生的動態碼密鑰。關閉後無法再查看。 */
  const showTOTP = list => new Promise(done => {
    if (!list?.length) { done(); return; }
    const dlg = h('dialog', { 'aria-label': '動態驗證碼' }, h('h1', {}, '用驗證器掃描動態驗證碼'), h('p', {}, '只會顯示這一次，請確認已匯入 Google Authenticator 之類的驗證器再關閉。'),
      list.map(t => h('div', { class: 'totp' }, t.qr && h('img', { src: t.qr, alt: t.user + ' 的 QR 碼' }), h('div', {}, h('strong', {}, t.user), h('p', { class: 'dim' }, '無法掃描時，手動輸入這組密鑰：'), h('code', {}, t.secret)))),
      h('div', { class: 'actions' }, h('button', { class: 'primary', onclick: () => dlg.close() }, '已匯入，關閉')));
    dlg.addEventListener('cancel', e => e.preventDefault()); // 避免誤按 Esc 就再也看不到
    dlg.addEventListener('close', () => done());
    show(dlg);
  });

  /** 等待服務重新啟動。新的程序沒有原本的登入狀態，收到 401 就代表已經就緒。 */
  async function restarting(listen) {
    hold(true);
    const dlg = h('dialog', { 'aria-label': '重新啟動' }, h('h1', {}, '正在重新啟動服務'));
    const text = h('p', { role: 'status' }, '通常在 10 到 60 秒內完成，完成後會回到登入畫面。');
    dlg.append(text); dlg.addEventListener('cancel', e => e.preventDefault()); show(dlg);
    if (listen) {
      const at = listen.lastIndexOf(':'), host = listen.slice(0, at), all = !host || host === '0.0.0.0' || host === '[::]';
      const url = `https://${all ? location.hostname : host}:${listen.slice(at + 1)}/`;
      text.replaceChildren('管理介面的位址已改變。約 30 秒後請開啟 ', h('a', { href: url }, url), ' 重新登入並確認；5 分鐘內沒有確認會自動換回原本的位址。經由 SSH 轉送連入時，請一併修改轉送的連接埠。');
      return;
    }
    const end = Date.now() + 180000;
    while (Date.now() < end) {
      await new Promise(r => setTimeout(r, 1500));
      try { if ((await fetch('/api/session', { headers: { 'X-Background': '1' } })).status === 401) { hold(false); showLogin(); return; } } catch { /* 服務還沒準備好 */ }
    }
    text.textContent = '服務還沒有回應。新設定若無法使用，系統會自動換回原本的設定；請稍後重新整理這個頁面。';
  }

  /** 顯示變更內容與影響，確認後套用。 */
  async function review() {
    const { plan, password } = await api('settings/preview', { rev: data.rev, values: outgoing() });
    const err = h('p', { class: 'error', role: 'alert' });
    const pw = password && h('input', { type: 'password', autocomplete: 'current-password', required: true });
    const dlg = h('dialog', { 'aria-label': '確認變更' }, h('h1', {}, '確認變更'), h('form', { onsubmit: async e => {
      e.preventDefault();
      const b = dlg.querySelector('button.primary');
      b.disabled = true;
      try {
        const r = await api('settings/apply', { rev: data.rev, values: outgoing(), password: pw ? pw.value : '' });
        edits = {}; if (r.plan.restart) hold(true);
        dlg.close();
        await showTOTP(r.totp);
        if (r.plan.restart) restarting(r.plan.listen); else { toast('已套用'); await ui.refresh(); }
      } catch (x) { err.textContent = x.message; b.disabled = false; }
    } }, table([['設定', x => x.label], ['原本', x => x.from, 'wide'], ['改為', x => x.to, 'wide']], plan.changes, ''),
    h('p', {}, plan.restart ? '套用時服務會重新啟動，約 10 到 60 秒無法使用管理介面，經過這台主機的連線可能短暫中斷。' : '立即生效，不需要重新啟動服務。'),
    plan.confirm && h('div', { class: 'note' }, '這次的變更可能影響連線。重新啟動後，請在 5 分鐘內重新登入並按「確認保留」，否則會自動換回原本的設定。'),
    pw && h('label', {}, '這次包含敏感設定，請輸入你的密碼', pw), err,
    h('div', { class: 'actions' }, h('button', { class: 'primary' }, '套用'), h('button', { type: 'button', onclick: () => dlg.close() }, '返回修改'))));
    show(dlg);
  }

  /** 系統設定頁。網址 #settings/區塊 可以直接開啟指定的區塊。 */
  async function settingsPage(bg) {
    const next = await api('settings', undefined, bg), dirty = Object.keys(edits).length > 0;
    if (!data || !dirty) data = next;
    const cur = data.sections.find(s => s.id === location.hash.split('/')[1]) || data.sections[0];
    const count = h('span', {}), apply = h('button', { class: 'primary', onclick: () => run(review) }, '檢查並套用');
    const drop = h('button', { onclick: () => { edits = {}; render(); } }, '捨棄修改');
    const tabs = h('div', { class: 'tabs', role: 'navigation', 'aria-label': '設定區塊' });
    const waiting = data.state.pending;
    /** 更新變更數量與區塊標示。 */
    const sync = () => {
      const n = Object.keys(edits).length;
      count.textContent = n ? `有 ${n} 項變更尚未套用` : '';
      apply.disabled = !n || waiting || !data.writable; drop.hidden = !n;
      tabs.replaceChildren(...data.sections.map(s => h('a', { href: '#settings/' + s.id, 'aria-current': s === cur ? 'page' : null }, s.title, s.switch && h('span', { class: 'dim' }, value(s.switch) ? '開' : '關'), s.fields.some(f => f.key in edits) && h('strong', { title: '有尚未套用的變更' }, '•'))));
    };
    const body = h('div', { class: 'form top' });
    /** 繪製目前的區塊；功能關閉時收合其餘欄位。 */
    const paint = () => {
      const make = f => control(f, () => value(f.key), v => { change(f.key, v); sync(); if (f.key === cur.switch) paint(); });
      const off = cur.switch && !value(cur.switch), more = cur.fields.filter(f => f.more);
      body.replaceChildren(...cur.fields.filter(f => !f.more && (!off || f.key === cur.switch)).map(make),
        ...(more.length && !off ? [h('details', { class: 'full' }, h('summary', {}, '進階設定'), h('div', { class: 'form top' }, more.map(make)))] : []));
    };
    paint(); sync();
    return [head('系統設定', '所有設定都在這裡修改，不需要登入主機。', count, drop, apply),
      !data.writable && h('div', { class: 'note' }, '服務沒有寫入設定檔的權限，暫時無法修改。請重新執行安裝程式，更新系統服務。'),
      dirty && next.rev !== data.rev && h('div', { class: 'note' }, '設定已被其他人修改，請捨棄修改後再試一次。'),
      tabs, h('div', { class: 'panel section' }, h('h2', {}, cur.title), cur.help && h('p', { class: 'dim' }, cur.help), body)];
  }

  /** 在每一頁上方顯示等待確認的設定，或自動復原的說明。 */
  function banner(box, st) {
    const out = [];
    if (st?.pending) {
      const left = Math.max(0, Math.round((new Date(st.deadline) - Date.now()) / 1000));
      out.push(h('div', { class: 'note' }, h('strong', {}, `新設定已套用（${st.items.join('、')}）。請在 ${Math.floor(left / 60)} 分 ${left % 60} 秒內確認，否則自動換回原本的設定。`), h('div', { class: 'actions' },
        h('button', { class: 'primary', onclick: () => run(async () => { await api('settings/confirm', {}); await ui.refresh(); }, '已保留新設定') }, '確認保留'),
        h('button', { onclick: () => ui.ask('換回原本的設定', '服務會重新啟動，並使用修改前的設定。', '換回', async () => { await api('settings/revert', {}); restarting(); }) }, '換回原本的設定'))));
    }
    if (st?.notice) {
      out.push(h('div', { class: 'note' }, h('span', {}, h('strong', {}, '已換回原本的設定。'), ` ${st.notice.reason}。沒有保留的變更：${st.notice.items.join('、')}`),
        h('button', { onclick: () => run(async () => { await api('settings/dismiss', {}); await ui.refresh(); }) }, '知道了')));
    }
    box.replaceChildren(...out);
  }

  const roles = { admin: ['管理員', 'good'], analyst: ['值班人員', ''], viewer: ['檢視者', ''] };
  const roleOptions = [['viewer', '檢視者：只能查看'], ['analyst', '值班人員：可以處理事件案件與隔離主機'], ['admin', '管理員：可以修改所有設定']];

  /** 管理帳號頁。 */
  async function usersPage(bg) {
    const list = await api('users', undefined, bg);
    /** 新增或修改帳號。 */
    const open = u => {
      let fresh;
      edit(u ? `修改帳號 ${u.name}` : '新增帳號', [...(u ? [] : [['name', '帳號（小寫英文、數字與連字號）', 'text']]), ...(u?.you ? [] : [['role', '角色', 'select', roleOptions]]),
        ['password', u ? '新密碼（留空代表不變）' : '密碼（至少 12 個字元）', 'secret'], ...(u ? [['totp', '重新產生動態驗證碼（換手機或遺失時使用）', 'check']] : []), ['yours', '請輸入你自己的密碼以確認', 'secret']],
      { role: u?.role || 'viewer' }, async v => { fresh = await api('users', { new: !u, name: u?.name, role: u?.role, ...v }); showTOTP(fresh.totp); }, true);
    };
    /** 刪除帳號。 */
    const remove = u => edit(`刪除帳號 ${u.name}`, [['yours', '刪除後立即登出，無法復原。請輸入你自己的密碼', 'secret']], {}, async v => { await api('users/delete', { name: u.name, ...v }); toast('已刪除'); }, '刪除');
    return [head('管理帳號', '可以登入管理介面的人。修改密碼、角色或動態驗證碼後，那個人必須重新登入。', h('button', { class: 'primary', onclick: () => open() }, '新增帳號')),
      table([['帳號', u => u.name + (u.you ? '（你）' : ''), 'name'], ['角色', u => tag(roles[u.role]), 'nw'], ['', u => h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => open(u) }, '修改'), !u.you && h('button', { class: 'small danger', onclick: () => remove(u) }, '刪除'))]], list, '沒有帳號'),
      h('p', { class: 'dim' }, '不能刪除自己，也不能改變自己的角色，避免所有人都無法管理。堡壘機的人員在「系統設定」的堡壘機區塊修改。')];
  }

  /** 修改自己的密碼。 */
  const ownPassword = () => edit('修改我的密碼', [['old', '目前的密碼', 'secret'], ['new', '新密碼（至少 12 個字元）', 'secret'], ['again', '再輸入一次新密碼', 'secret']], {}, async v => {
    if (v.new !== v.again) return '兩次輸入的新密碼不同';
    await api('me/password', { old: v.old, new: v.new }); toast('密碼已修改');
  }, true);

  return { settingsPage, usersPage, ownPassword, banner, restarting, dirty: () => me()?.role === 'admin' && Object.keys(edits).length > 0, reset: () => { data = null; edits = {}; } };
}
