// 機器人驗證區塊：顯示在「網站與 WAF」頁，每個網站各自設定。

import { h } from '/shared/ui.js';

/** 各模式的名稱與標籤顏色。 */
const modes = { off: ['關閉', ''], observe: ['觀察', ''], auto: ['自動', 'good'], always: ['全部驗證', 'good'] };

/** 建立區塊。d 是網站設定與統計，save 儲存整份網站清單。 */
export function botSection(ui, d, save) {
  const { edit, table, tag, isAdmin } = ui;
  const stats = Object.fromEntries(d.site_stats.map(s => [s.name, s]));
  const count = (s, k) => (stats[s.name]?.bot[k] || 0).toLocaleString();

  /** 開啟單一網站的設定視窗。 */
  const open = i => {
    const b = d.sites[i].bot;
    edit(`機器人驗證：${d.sites[i].name}`, [
      ['mode', '模式', 'select', [['off', '關閉'], ['observe', '觀察：只統計，不影響訪客'], ['auto', '自動：可疑或流量突增時才驗證'], ['always', '全部驗證：所有訪客都先完成運算']]],
      ['level', '運算難度', 'select', [[1, '低：適合手機訪客較多的網站'], [2, '中（建議）'], [3, '高：遭受攻擊時使用']]],
      ['ttl_minutes', '通過後的有效時間（分鐘）', 'port'], ['budget', '每次通過可用的請求數，用完要重新運算', 'port'],
      ['surge_rps', '未驗證的請求每秒超過此數時，暫時驗證所有訪客；0 為不使用', 'port'],
      ['allow_crawlers', '放行經過查證的搜尋引擎', 'check'], ['block_ai', '直接擋下自報身分的 AI 爬蟲', 'check'],
      ['roaming', '訪客換了網路位址仍可沿用（防護較弱）', 'check'],
      ['exempt_paths', '不需驗證的路徑，每行一個，例如 API 與付款通知', 'lines', '/api/webhook'], ['exempt_sources', '不需驗證的來源，每行一個 IP 或網段', 'lines', '203.0.113.10']],
    b, async v => {
      const bot = { ...v, level: +v.level, exempt_sources: v.exempt_sources.map(x => x.includes('/') ? x : x + (x.includes(':') ? '/128' : '/32')) };
      await save(d.sites.map((s, n) => n === i ? { ...s, bot } : s));
    }, true);
  };

  return [h('h2', {}, '機器人驗證'),
    h('p', { class: 'dim' }, '要求瀏覽器先完成一段需要記憶體的運算，並檢查自動化工具的痕跡。運算提高大量存取的成本，但擋不住願意付出成本、使用真實瀏覽器的程式。請先用「觀察」確認數量，並把 API 與付款通知加入不需驗證的路徑。'),
    table([['網站', s => s.name, 'name'], ['模式', s => [tag(modes[s.bot.mode]), stats[s.name]?.surge && s.bot.mode !== 'off' && tag(['流量突增中', 'bad'])], 'nw'],
      ['要求驗證', s => count(s, 'challenged'), 'num'], ['通過', s => count(s, 'passed'), 'num'], ['答案無效', s => count(s, 'failed'), 'num'], ['擋下的機器人', s => count(s, 'blocked'), 'num'],
      ['', (s, i) => isAdmin() && h('button', { class: 'small', onclick: () => open(i) }, '設定')]], d.sites, '尚未建立網站')];
}
