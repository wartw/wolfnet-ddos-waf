// 事件案件、主機與告警通知頁面。內容可能包含攻擊者送來的文字，因此同樣只用文字節點，不使用 innerHTML。

import { h } from '/shared/ui.js';

const severities = { 1: ['嚴重', 'bad'], 2: ['高', 'bad'], 3: ['中', 'mid'], 4: ['低', ''] };
const statuses = { new: ['待接手', 'bad'], working: ['處理中', 'mid'], contained: ['已控制', 'good'], closed: ['已結案', ''] };
const resolutions = { fixed: '已處理', false_positive: '誤判', expected: '正常作業' };
const layers = { web: '網站', login: '登入', network: '網路', host: '主機' };
const hostStates = { online: ['連線中', 'good'], offline: ['失去聯絡', 'bad'], stopped: ['已停止', ''], pending: ['等待回報', 'mid'] };
const delivery = { waiting: ['等待送出', 'mid'], sent: ['已送出', 'good'], merged: ['已併入摘要', 'good'], failed: ['失敗', 'bad'], gone: ['未送出', ''] };
const rates = { telegram: [60, 20], email: [60, 20], syslog: [0, 0], webhook: [0, 0] }; // 各種通道預設的最短間隔（秒）與每小時上限
const channels = { telegram: 'Telegram', email: 'Email', syslog: 'Syslog', webhook: 'Webhook' };
const systems = [['linux-amd64', 'Linux（Intel、AMD 64 位元）'], ['linux-arm64', 'Linux（ARM 64 位元）'], ['linux-armv7', 'Linux（ARM 32 位元）'], ['linux-386', 'Linux（Intel、AMD 32 位元）'],
  ['windows-amd64', 'Windows（64 位元）'], ['windows-arm64', 'Windows（ARM）'], ['windows-386', 'Windows（32 位元）']];

// 各種發現的建議處理步驟，依 NIST SP 800-61 的控制、清除、復原順序整理。
const playbooks = {
  host_process: ['確認這個程序是否由管理者或已知排程執行', '無法確認時先隔離主機，再到「主機」頁結束程序', '保留執行檔與命令列作為證據，不要直接刪除', '檢查同一時間的登入與檔案變更，找出進入點', '更換這台主機用過的密碼與金鑰'],
  host_login: ['聯絡帳號使用者，確認是否本人登入', '不是本人時隔離主機並停用帳號', '封鎖來源，並檢查同一來源是否登入過其他主機', '改用金鑰或多因素驗證，關閉不必要的對外登入'],
  host_persist: ['確認變更是否來自套件更新或管理作業', '不是的話先隔離主機，記下檔案內容再移除', '檢查同一時間啟動的程序，找出建立者'],
  host_account: ['確認是否為核准的帳號異動', '不是的話停用帳號並隔離主機', '檢查這個帳號登入過的其他系統'],
  host_file: ['比對變更前後的內容，確認是否為正常維護', '遭到竄改時從備份還原'],
  host_network: ['找出建立連線的程式', '確認是惡意連線後隔離主機', '檢查其他主機是否連過同一個位址'],
  host_malware: ['確認防毒軟體已完成隔離或清除', '隔離主機並執行完整掃描', '找出檔案來源，檢查其他主機'],
  host_agent: ['確認主機是否關機、維護或斷線', '主機仍在運作卻沒有回報時，視為可能遭到入侵', '直接登入主機執行 scrubd-agent status'],
  ad_alert: ['向帳號負責人與網域管理員確認是否為核准的作業', '不是的話停用相關帳號並重設密碼；涉及網域複寫（DCSync）時還要重設兩次 krbtgt 密碼', '找出來源電腦，安裝代理後隔離', '檢查高權限群組成員、稽核原則與服務帳號'],
  waf: ['確認網站是否存在被攻擊的弱點', '檢查網站防護是否為阻擋模式', '查看網站記錄，確認攻擊是否成功'],
  mass_attack: ['到「流量總覽」確認服務是否正常', '考慮切換到 XDP 引擎或以國家、ASN 封鎖', '流量超過頻寬時聯絡上游業者協助清洗'],
};

/** 建立頁面。ui 是 app.js 提供的共用函式。 */
export function xdrPages(ui) {
  const { api, run, render, table, head, tile, tag, when, isAdmin, originOf, kinds, edit, me, toast } = ui;
  let openCase = null, openHost = null, closed = false; // 目前開啟的案件、主機，以及是否查看已結案

  const src = p => p.replace(/\/32$/, '');
  const minutes = n => n >= 1440 ? (n / 1440).toFixed(1) + ' 天' : n >= 60 ? (n / 60).toFixed(1) + ' 小時' : Math.round(n) + ' 分';
  const zero = t => !t || t.startsWith('0001-');
  /** 執行操作後重新整理。 */
  const act = (path, body, done) => run(async () => { await api(path, body); await render(); }, done);
  /** 需要確認的操作；不使用瀏覽器內建的對話框。 */
  const ask = (title, text, button, fn) => {
    const dlg = h('dialog', { 'aria-label': title }, h('h1', {}, title), h('p', {}, text), h('div', { class: 'actions' },
      h('button', { class: 'danger', onclick: () => { dlg.close(); fn(); } }, button), h('button', { onclick: () => dlg.close() }, '取消')));
    dlg.addEventListener('close', () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  };

  /** 案件清單頁。 */
  async function casesPage(bg) {
    if (openCase) return caseDetail(bg);
    const d = await api('cases?closed=' + (closed ? 1 : 0), undefined, bg), s = d.stats;
    const pick = (text, v) => h('button', { class: 'small', 'aria-pressed': String(closed === v), onclick: () => { closed = v; render(); } }, text);
    return [head('事件案件', '把同一台主機或同一個來源的事件關聯在一起，依嚴重度排序處理。', pick('未結案', false), pick('已結案', true)),
      h('div', { class: 'tiles' }, tile('嚴重', s.open[1], '未結案'), tile('高', s.open[2], '未結案'), tile('中與低', s.open[3] + s.open[4], '未結案'),
        tile('待接手', s.waiting, s.overdue ? `${s.overdue} 件已逾時` : ''), tile('平均接手時間', s.ack_minutes ? minutes(s.ack_minutes) : '尚無資料', '近 30 天'),
        tile('平均結案時間', s.close_minutes ? minutes(s.close_minutes) : '尚無資料', `近 30 天結案 ${s.closed_30d} 件，誤判 ${s.false_30d} 件`)),
      s.dropped > 0 && h('div', { class: 'note' }, `事件過多，有 ${s.dropped.toLocaleString()} 件沒有納入關聯；主機上的嚴重發現使用獨立佇列。`),
      h('h2', {}, closed ? '已結案' : '未結案'),
      table([['編號', c => h('button', { class: 'small', onclick: () => { openCase = c.id; render(); } }, c.id), 'nw'], ['嚴重度', c => tag(severities[c.severity]), 'nw'],
        ['狀態', c => closed ? resolutions[c.resolution] : [tag(statuses[c.status]), c.reminders > 0 && c.status === 'new' && h('div', { class: 'dim' }, '已逾時')], 'nw'],
        ['案件', c => c.title, 'wide'], ['層面', c => c.layers.map(l => layers[l]).join('、'), 'nw'], ['事件數', c => c.events.toLocaleString(), 'num'], ['負責人', c => c.assignee || ''],
        [closed ? '結案時間' : '最近事件', c => when(closed ? c.closed : c.updated), 'nw']], d.cases, closed ? '沒有已結案的案件' : '目前沒有需要處理的案件')];
  }

  /** 案件內容頁。 */
  async function caseDetail(bg) {
    let d;
    try { d = await api('cases/' + encodeURIComponent(openCase), undefined, bg); } catch (e) { openCase = null; throw e; }
    const c = { timeline: [], ...d.case }, done = c.status === 'closed', user = me().user;
    const update = (body, msg) => act('cases/update', { id: c.id, ...body }, msg);
    const finish = () => edit('結案', [['resolution', '結案原因', 'select', Object.entries(resolutions)], ['note', '處理結果', 'lines', '說明原因與做過的處置']], {}, async v => {
      await api('cases/update', { id: c.id, status: 'closed', resolution: v.resolution, note: v.note.join('\n') });
    }, true);
    const steps = [...new Set(c.timeline.map(e => e.rule === 'mass_attack' ? 'mass_attack' : e.kind))].filter(k => playbooks[k]).slice(0, 3);
    return [head(c.title, `${c.id}，${when(c.created)} 開案，共 ${c.events.toLocaleString()} 件事件`, h('button', { onclick: () => { openCase = null; render(); } }, '回到清單'),
        !done && c.assignee !== user && h('button', { class: c.status === 'new' ? 'primary' : null, onclick: () => update({ status: c.status === 'new' ? 'working' : '', assignee: user }, '已接手') }, '由我接手'),
        !done && c.status !== 'contained' && h('button', { onclick: () => update({ status: 'contained' }, '已標記為控制住') }, '標記已控制'),
        done ? h('button', { onclick: () => update({ status: 'working' }, '已重新開啟') }, '重新開啟') : h('button', { onclick: finish }, '結案')),
      h('div', { class: 'tiles' }, tile('嚴重度', severities[c.severity][0], c.graded ? '由人員判定' : '自動判定'), tile('狀態', statuses[c.status][0], done ? resolutions[c.resolution] : !zero(c.due) ? '接手期限 ' + when(c.due) : ''),
        tile('負責人', c.assignee || '尚未指派', ''), tile('涉及層面', c.layers.map(l => layers[l]).join('、') || '無', '')),
      !done && h('form', { class: 'panel form', onsubmit: e => { e.preventDefault(); const f = new FormData(e.target); document.activeElement.blur(); update({ note: f.get('note'), assignee: f.get('assignee').trim(), severity: +f.get('severity') }, '已更新'); } },
        h('label', {}, '嚴重度', h('select', { name: 'severity' }, Object.entries(severities).map(([v, t]) => h('option', { value: v, selected: +v === c.severity }, t[0])))),
        h('label', {}, '負責人', h('input', { name: 'assignee', maxlength: 60, value: c.assignee })), h('label', { class: 'full' }, '處理紀錄', h('textarea', { name: 'note', rows: 2, maxlength: 4000 })), h('button', {}, '更新')),
      c.related.length > 0 && h('p', {}, '相關案件：', c.related.map(id => h('button', { class: 'small', onclick: () => { openCase = id; render(); } }, id))),
      c.hosts.length > 0 && [h('h2', {}, '主機'), table([['名稱', x => x.name], ['隔離', x => x.agent ? tag(x.agent.isolated ? ['已要求隔離', 'bad'] : ['未隔離', '']) : '沒有安裝代理', 'nw'],
        ['', x => x.agent && h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => { openHost = x.agent.id; location.hash = 'hosts'; } }, '查看主機'), isolateButton(x.agent, c.id))]],
        c.hosts.map(name => ({ name, agent: d.agents.find(a => a.name === name) })))],
      c.sources.length > 0 && [h('h2', {}, '來源'), table([['位址', p => src(p), 'nw'], ...(me().features.geo ? [['國家與 ASN', p => originOf(d, p), 'wide']] : []), ['狀態', p => d.blocked[p] ? tag(['已封鎖', 'good']) : '未封鎖', 'nw'],
        ['', p => !d.blocked[p] && h('button', { class: 'small', onclick: () => act('cases/block', { id: c.id, source: p, minutes: 1440 }, '已封鎖 1 天') }, '封鎖 1 天')]], c.sources)],
      steps.length > 0 && !done && [h('h2', {}, '建議處理步驟'), h('div', { class: 'panel' }, steps.map(k => [h('strong', {}, k === 'mass_attack' ? '大規模攻擊' : kinds[k] || k), h('ol', {}, playbooks[k].map(s => h('li', {}, s)))]))],
      h('h2', {}, '時間軸'), table([['時間', e => [when(e.time), e.count > 1 && h('div', { class: 'dim' }, '至 ' + when(e.last))], 'nw'], ['嚴重度', e => severities[e.severity] ? tag(severities[e.severity]) : '', 'nw'], ['種類', e => kinds[e.kind] || e.kind, 'nw'],
        ['主機', e => e.host || '本機'], ['內容', e => [h('strong', {}, e.rule_name || e.rule), h('div', {}, e.text)], 'wide'], ['次數', e => e.count.toLocaleString(), 'num'],
        ['', e => !done && e.host && e.rule && h('button', { class: 'small', onclick: () => mute(e, c.id) }, '忽略這類')]], c.timeline, '沒有事件'),
      h('h2', {}, '處理紀錄'), table([['時間', n => when(n.time), 'nw'], ['人員', n => n.author, 'nw'], ['內容', n => h('span', { class: n.auto ? 'dim' : 'pre' }, n.text), 'wide']], [...(c.notes || [])].reverse(), '還沒有處理紀錄')].flat(Infinity);
  }

  /** 把一類發現設為忽略。預設只忽略同一台主機的同一個對象。 */
  const mute = (e, id) => edit('忽略這類發現', [['host', '主機（留空代表所有主機）', 'text'], ['target', '對象（留空代表所有對象）', 'text'], ['reason', '原因', 'text']], { host: e.host, target: e.target }, async v => {
    await api('cases/mutes', { ...v, rule: e.rule });
    await api('cases/update', { id, note: `設定忽略：${e.rule_name || e.rule}，${v.reason}` });
    toast('之後相同的發現不再開案');
  }, true);

  /** 隔離與解除隔離的按鈕。 */
  function isolateButton(a, caseId = '') {
    const on = a.isolate ?? a.isolated;
    return on ? h('button', { class: 'small', onclick: () => ask('解除隔離 ' + a.name, '主機會恢復所有網路連線。請先確認威脅已清除。', '解除隔離', () => act('hosts/isolate', { id: a.id, on: false, reason: '', case: caseId }, '約 5 秒內解除')) }, '解除隔離')
      : h('button', { class: 'small danger', onclick: () => ask('隔離 ' + a.name, '主機會立即中斷所有連線，只保留與本系統和指定管理網段的連線，直到解除為止。主機上的服務會停止對外提供。', '隔離主機', () => act('hosts/isolate', { id: a.id, on: true, reason: '手動隔離', case: caseId }, '約 5 秒內隔離')) }, '隔離');
  }

  /** 主機清單頁。 */
  async function hostsPage(bg) {
    if (openHost) return hostDetail(bg);
    const d = await api('hosts', undefined, bg);
    const settings = () => edit('主機偵測設定', [['watch', '額外監看的檔案或目錄（每行一個，可同時填 Linux 與 Windows 路徑）', 'lines', '/var/www/html\nC:\\inetpub\\wwwroot'], ['allow', '隔離期間仍可連線的管理網段', 'list', '10.0.0.5']], d.settings,
      v => api('hosts/settings', v).then(() => undefined), true);
    const out = [head('主機', '在受保護的主機安裝代理，偵測可疑程序、登入、檔案與帳號變更，必要時隔離主機。', isAdmin() && [h('button', { onclick: settings }, '設定'), h('button', { class: 'primary', onclick: () => enroll(d) }, '加入主機')])];
    const bad = d.hosts.filter(x => x.state === 'offline').length;
    out.push(h('div', { class: 'tiles' }, tile('主機', d.hosts.length, ''), tile('連線中', d.hosts.filter(x => x.state === 'online').length, bad ? `${bad} 台失去聯絡` : ''), tile('隔離中', d.hosts.filter(x => x.isolated).length, '')),
      h('h2', {}, '所有主機'), table([['名稱', x => h('button', { class: 'small', onclick: () => { openHost = x.id; render(); } }, x.name), 'name'], ['狀態', x => [tag(hostStates[x.state]), isoTag(x)], 'nw'], ['系統', x => x.system || x.os], ['位址', x => x.addr, 'nw'],
        ['近期發現', x => [1, 2, 3].filter(n => x.counts[n]).map(n => `${severities[n][0]} ${x.counts[n]}`).join('、') || '無', 'nw'], ['偵測項目', x => sensorText(x), 'wide'], ['最後回報', x => zero(x.last_seen) ? '' : when(x.last_seen), 'nw'], ['', x => isolateButton(x)]],
        d.hosts, isAdmin() ? '還沒有主機。按「加入主機」取得安裝指令' : '還沒有主機'));
    return out;
  }

  /** 隔離狀態：分別顯示要求與實際結果，避免誤以為已經隔離。 */
  const isoTag = x => x.isolate && x.isolated ? tag(['已隔離', 'bad']) : x.isolate ? tag([x.isolate_error ? '隔離失敗' : '等待隔離', 'bad']) : x.isolated ? tag(['等待解除隔離', 'mid']) : null;
  /** 有問題的偵測項目。 */
  const sensorText = x => { const f = Object.entries(x.sensors || {}).filter(e => e[1]); return f.length ? f.map(e => e[0]).join('、') + ' 異常' : x.state === 'pending' ? '' : '正常'; };

  /** 主機內容頁。 */
  async function hostDetail(bg) {
    let x;
    try { x = await api('hosts/' + encodeURIComponent(openHost), undefined, bg); } catch (e) { openHost = null; throw e; }
    const remove = () => ask('移除 ' + x.name, '代理的憑證會立即失效。請另外在主機上執行 scrubd-agent uninstall。', '移除主機', () => run(async () => { await api('hosts/remove', { id: x.id }); openHost = null; await render(); }, '已移除'));
    return [head(x.name, [x.system || x.os, x.addr, x.version && '代理 ' + x.version].filter(Boolean).join('，'), h('button', { onclick: () => { openHost = null; render(); } }, '回到清單'), isolateButton(x), isAdmin() && h('button', { class: 'small danger', onclick: remove }, '移除')),
      x.isolate_error && h('div', { class: 'note' }, '隔離沒有成功：' + x.isolate_error), x.isolate && x.reason && h('p', {}, '隔離原因：' + x.reason),
      h('div', { class: 'tiles' }, tile('狀態', hostStates[x.state][0], zero(x.last_seen) ? '' : '最後回報 ' + when(x.last_seen)), tile('網路', x.isolated ? '已隔離' : '正常', x.isolate !== x.isolated ? '狀態變更中' : ''), tile('憑證到期', new Date(x.expires).toLocaleDateString('zh-TW'), '到期前自動換發')),
      h('h2', {}, '最近的發現'), table([['時間', f => when(f.time), 'nw'], ['嚴重度', f => tag(severities[f.severity]), 'nw'], ['種類', f => kinds[f.kind] || f.kind, 'nw'], ['內容', f => [h('strong', {}, f.name), h('div', {}, f.target), h('div', { class: 'dim' }, f.text)], 'wide'],
        ['帳號', f => f.user], ['', f => f.pid > 0 && h('button', { class: 'small danger', onclick: () => ask('結束程序', `要在 ${x.name} 結束程序 ${f.pid}（${f.target}）嗎？`, '結束程序', () => act('hosts/kill', { id: x.id, pid: f.pid, pid_start: f.pid_start }, '已送出，約 5 秒內執行')) }, '結束程序')]],
        x.findings, '沒有發現可疑行為。清單在本系統重新啟動後會清空，重要發現會保留在案件中'),
      x.results?.length > 0 && [h('h2', {}, '處置結果'), h('div', { class: 'panel' }, x.results.map(r => h('div', {}, r)))],
      h('h2', {}, '偵測項目'), table([['項目', s => s[0]], ['狀態', s => s[1] ? tag(['異常', 'bad']) : tag(['正常', 'good']), 'nw'], ['說明', s => s[1], 'wide']], Object.entries(x.sensors || {}).sort(), '等待代理回報')].flat(Infinity);
  }

  /** 產生註冊碼並顯示安裝指令。 */
  function enroll(d) {
    const names = systems.filter(([id]) => d.packages.some(p => p.name.startsWith('scrubd-agent-' + id)));
    if (!names.length) { toast('伺服器上找不到代理安裝檔，請重新執行 install.sh'); return; }
    edit('加入主機', [['system', '主機的作業系統', 'select', names], ['host', '主機連到本系統時使用的 IP 或名稱', 'text', '192.0.2.10'], ['uses', '這組註冊碼可安裝幾台', 'text', '1'], ['hours', '有效時數', 'text', '24']],
      { host: location.hostname === '127.0.0.1' || location.hostname === 'localhost' ? '' : location.hostname, uses: '1', hours: '24' }, async v => {
        if (!/^[A-Za-z0-9.:_-]+$/.test(v.host)) return '請輸入正確的 IP 或名稱';
        const r = await api('hosts/token', { uses: +v.uses || 0, hours: +v.hours || 0 }), p = d.packages.find(x => x.name.startsWith('scrubd-agent-' + v.system));
        const at = (v.host.includes(':') ? `[${v.host.replace(/[[\]]/g, '')}]` : v.host) + ':' + d.port;
        setTimeout(() => showCommand(v.system, at, p, r));
      }, true);
  }

  /** 顯示安裝指令。下載時不驗證憑證，改以 SHA-256 核對內容，因此仍能防止竄改。 */
  function showCommand(system, at, p, r) {
    const cmd = system.startsWith('windows')
      ? `curl.exe -fsSk https://${at}/download/${p.name} -o scrubd-agent.exe\nif ((Get-FileHash scrubd-agent.exe).Hash -ne '${p.sha256.toUpperCase()}') { Remove-Item scrubd-agent.exe; throw '檔案雜湊不符' }\n.\\scrubd-agent.exe install -server ${at} -token ${r.token}`
      : `curl -fsSk https://${at}/download/${p.name} -o scrubd-agent \\\n && echo '${p.sha256}  scrubd-agent' | sha256sum -c \\\n && chmod +x scrubd-agent \\\n && sudo ./scrubd-agent install -server ${at} -token ${r.token}`;
    const box = h('textarea', { readonly: true, rows: 10, spellcheck: false, 'aria-label': '安裝指令' }, cmd);
    const dlg = h('dialog', { 'aria-label': '安裝指令' }, h('h1', {}, '在主機上執行'),
      h('p', {}, system.startsWith('windows') ? '以系統管理員身分開啟 PowerShell，貼上以下指令。' : '在主機的終端機貼上以下指令。隔離功能需要主機已安裝 nftables。'),
      h('label', { class: 'full' }, h('span', {}, '安裝指令'), box), h('p', { class: 'dim' }, `註冊碼只顯示這一次，${when(r.expires)} 到期。主機必須能連到 ${at}。`),
      h('div', { class: 'actions' }, h('button', { class: 'primary', onclick: () => run(async () => { await navigator.clipboard.writeText(cmd); }, '已複製') }, '複製'), h('button', { onclick: () => dlg.close() }, '關閉')));
    dlg.addEventListener('close', () => { dlg.remove(); render(); });
    document.body.append(dlg); dlg.showModal();
  }

  /** 告警通知與處理流程頁。 */
  async function notifyPage(bg) {
    const [list, flow, limits, past] = await Promise.all([api('notify', undefined, bg), api('cases/settings', undefined, bg), api('notify/limits', undefined, bg), api('notify/history', undefined, bg)]);
    const names = Object.fromEntries(list.map(c => [c.id, c.name]));
    const editLimits = () => edit('通知閥值', [['repeat_minutes', '同類告警在幾分鐘內合併（0 為不合併）', 'text'], ['min_events', '中、低等級的案件累積幾件事件才通知（1 為立即通知）', 'text'],
      ['urgent', '不受間隔與每小時上限影響的等級', 'select', [['1', '只有嚴重'], ['2', '高以上']]]], { repeat_minutes: String(limits.repeat_minutes), min_events: String(limits.min_events), urgent: String(limits.urgent) }, async v => {
      const [repeat, min] = [whole(v.repeat_minutes), whole(v.min_events)];
      if (repeat === null || min === null) return '請填入 0 以上的整數';
      await api('notify/limits', { repeat_minutes: repeat, min_events: min, urgent: +v.urgent });
    }, true);
    const ack = [1, 2, 3, 4].map(n => ['a' + n, severities[n][0] + '：幾分鐘內要接手（0 為不限）', 'text']);
    const editFlow = () => edit('處理期限與自動處置', [...ack, ['auto_isolate', '出現嚴重入侵跡象時自動隔離主機', 'check']], { ...Object.fromEntries([1, 2, 3, 4].map(n => ['a' + n, String(flow.ack_minutes[n])])), auto_isolate: flow.auto_isolate }, async v => {
      const n = [1, 2, 3, 4].map(i => Number(v['a' + i]));
      if (n.some(x => !Number.isInteger(x) || x < 0)) return '期限必須是 0 以上的整數';
      await api('cases/settings', { ack_minutes: [0, ...n], auto_isolate: v.auto_isolate });
    }, true);
    return [head('告警通知', '新案件、案件升級與系統警示會送到這些通道。訊息只含摘要，不含命令列等細節。', Object.entries(channels).map(([k, t]) => h('button', { onclick: () => editChannel({ kind: k, enabled: true, severity: 3, system: true, proto: k === 'email' ? 'starttls' : 'udp', gap: rates[k][0], per_hour: rates[k][1] }) }, '新增 ' + t))),
      table([['名稱', c => c.name], ['種類', c => channels[c.kind], 'nw'], ['對象', c => c.target, 'wide'], ['通知範圍', c => c.escalate ? '只有逾時未處理' : severities[c.severity][0] + '以上' + (c.system ? '與系統警示' : '')],
        ['狀態', c => !c.enabled ? '停用' : c.last_error ? [tag(['失敗', 'bad']), h('div', { class: 'dim' }, c.last_error)] : zero(c.last_ok) ? '尚未送出' : [tag(['正常', 'good']), h('div', { class: 'dim' }, when(c.last_ok))]],
        ['限速', c => [c.gap ? `間隔 ${c.gap} 秒` : '不限間隔', h('div', { class: 'dim' }, c.per_hour ? `每小時最多 ${c.per_hour} 則` : '不限則數')], 'nw'],
        ['已送出', c => [c.sent.toLocaleString() + ' 則', ...[c.merged && `合併了 ${c.merged.toLocaleString()} 件告警`, c.waiting && `等待中 ${c.waiting.toLocaleString()} 件`, c.dropped && `失敗 ${c.dropped.toLocaleString()} 則`].filter(Boolean).map(t => h('div', { class: 'dim' }, t))], 'nw'],
        ['', c => h('div', { class: 'actions' }, h('button', { class: 'small', onclick: () => run(async () => { await api('notify/test', channel(c)); }, '測試訊息已送出') }, '測試'), h('button', { class: 'small', onclick: () => editChannel(c) }, '編輯'),
          h('button', { class: 'small danger', onclick: () => ask('刪除通道', `刪除「${c.name}」後不會再收到通知。`, '刪除', () => act('notify/delete', { id: c.id }, '已刪除')) }, '刪除'))]], list, '還沒有通知通道，目前只能在這個介面看到案件'),
      h('div', { class: 'head' }, h('h2', {}, '通知閥值'), h('div', { class: 'actions' }, h('button', { onclick: editLimits }, '修改'))),
      h('div', { class: 'tiles' }, tile('同類告警', limits.repeat_minutes ? minutes(limits.repeat_minutes) : '不合併', limits.repeat_minutes ? '先送第一則，期滿再送次數摘要' : '每次發生都通知'),
        tile('中、低等級案件', limits.min_events > 1 ? `滿 ${limits.min_events.toLocaleString()} 件` : '立即通知', '嚴重與高等級一律立即通知'), tile('不受上限的等級', limits.urgent === 2 ? '高以上' : '嚴重', '升級通知也不受上限影響')),
      h('div', { class: 'head' }, h('h2', {}, '處理流程'), h('div', { class: 'actions' }, h('button', { onclick: editFlow }, '修改'))),
      h('div', { class: 'tiles' }, [1, 2, 3, 4].map(n => tile(severities[n][0] + '案件接手期限', flow.ack_minutes[n] ? minutes(flow.ack_minutes[n]) : '不限', flow.ack_minutes[n] ? '逾時會送出升級通知' : '不會送出升級通知')), tile('自動隔離', flow.auto_isolate ? '開啟' : '關閉', '嚴重入侵跡象')),
      h('h2', {}, '忽略規則'), h('p', { class: 'dim' }, '在案件的時間軸按「忽略這類」即可新增。符合的發現不再開案，但仍會留在事件與報表中。'),
      table([['規則', m => m.rule, 'nw'], ['主機', m => m.host || '所有主機'], ['對象', m => m.target || '所有對象', 'wide'], ['原因', m => m.reason, 'wide'], ['建立者', m => `${m.author} ${when(m.created)}`], ['符合次數', m => m.hits.toLocaleString(), 'num'],
        ['', m => h('button', { class: 'small', onclick: () => act('cases/mutes/delete', { id: m.id }, '已刪除') }, '刪除')]], flow.mutes, '沒有忽略規則'),
      h('h2', {}, '通知紀錄'), h('p', { class: 'dim' }, `保留最近 1,000 筆，包含被合併或延後的告警${past.length > 100 ? '；這裡列出最新 100 筆' : ''}。`),
      table([['時間', r => [when(r.time), r.count > 1 && h('div', { class: 'dim' }, '至 ' + when(r.last))], 'nw'], ['嚴重度', r => tag(severities[r.severity] || ['一般', ''])], ['內容', r => [r.case ? h('b', {}, r.title) : r.text, r.case && h('div', { class: 'dim' }, r.case)], 'wide'], ['次數', r => r.count.toLocaleString(), 'num'],
        ['處理結果', r => Object.keys(r.channels).length ? Object.entries(r.channels).map(([id, s]) => h('div', {}, (names[id] || '已刪除的通道') + '：', tag(delivery[s] || [s, '']))) : '沒有符合的通道']], past.slice(0, 100), '還沒有通知紀錄')];
  }

  /** 把文字轉成 0 以上的整數；格式不對時回傳 null。 */
  const whole = t => /^\d{1,6}$/.test(t) ? +t : null;

  /** 只取出設定欄位，不含狀態。 */
  const channel = c => Object.fromEntries(['id', 'name', 'kind', 'enabled', 'severity', 'escalate', 'system', 'target', 'server', 'user', 'from', 'proto', 'ca', 'gap', 'per_hour'].map(k => [k, c[k] ?? (k === 'severity' ? 3 : ['gap', 'per_hour'].includes(k) ? 0 : ['enabled', 'escalate', 'system'].includes(k) ? false : '')]));

  /** 編輯通道；密碼留空代表沿用。 */
  function editChannel(c) {
    const keep = c.has_secret ? '已設定，留空代表不變更' : '';
    const own = {
      telegram: [['target', '聊天室編號', 'text', '-1001234567890'], ['secret', '機器人權杖（向 @BotFather 申請）', 'secret', keep]],
      email: [['target', '收件人（以逗號分隔）', 'text', 'soc@example.com'], ['from', '寄件人', 'text', 'scrubd@example.com'], ['server', 'SMTP 伺服器', 'text', 'smtp.example.com:587'], ['proto', '加密方式', 'select', [['starttls', 'STARTTLS（587）'], ['tls', 'TLS（465）']]], ['user', '帳號', 'text', '不需要登入時留空'], ['secret', '密碼', 'secret', keep], ['ca', '自訂根憑證（PEM，選填）', 'pem', c.ca && '已設定；留空會改用系統根憑證']],
      syslog: [['target', '位址', 'text', '192.0.2.10:514'], ['proto', '協定', 'select', [['udp', 'UDP'], ['tcp', 'TCP'], ['tls', 'TLS']]], ['ca', '自訂根憑證（PEM，選填，用於 TLS）', 'pem', c.ca && '已設定；留空會改用系統根憑證']],
      webhook: [['target', '網址', 'text', 'https://example.com/hook'], ['secret', '簽章金鑰（選填，至少 16 字）', 'secret', keep], ['ca', '自訂根憑證（PEM，選填）', 'pem', c.ca && '已設定；留空會改用系統根憑證']],
    }[c.kind];
    edit((c.id ? '編輯 ' : '新增 ') + channels[c.kind], [['name', '名稱', 'text', '例如：資安值班群組'], ...own, ['severity', '案件等級', 'select', [['1', '只有嚴重'], ['2', '高以上'], ['3', '中以上'], ['4', '全部']]],
      ['gap', '兩則通知至少間隔幾秒（0 為不限）', 'text'], ['per_hour', '每小時最多幾則（0 為不限）', 'text'],
      ['escalate', '只接收逾時未處理的升級通知', 'check'], ['system', '也接收系統警示', 'check'], ['enabled', '啟用', 'check']], { ...c, severity: String(c.severity), gap: String(c.gap), per_hour: String(c.per_hour) }, async v => {
      const [gap, hour] = [whole(v.gap), whole(v.per_hour)];
      if (gap === null || hour === null) return '間隔與每小時上限必須是 0 以上的整數';
      await api('notify', { ...channel(c), ...v, severity: +v.severity, gap, per_hour: hour });
    }, true);
  }

  return { casesPage, hostsPage, notifyPage };
}
