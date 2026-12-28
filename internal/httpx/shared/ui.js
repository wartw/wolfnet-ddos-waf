// 管理介面與 RDP 入口共用的畫面工具。所有資料都以文字節點放進畫面，不使用 innerHTML，
// 因為內容可能包含攻擊者送來的文字。

/** 依 id 取得元素。 */
export const $ = id => document.getElementById(id);

/** 建立元素。props 中 on 開頭的是事件，其餘設為屬性。 */
export function h(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === false || v == null) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'class') e.className = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...kids.flat(Infinity).filter(x => x != null && x !== false));
  return e;
}

/** 建立呼叫 API 的函式；登入失效時執行 expired。background 為 true 時不會延長登入時間。 */
export const client = expired => async (path, body, background) => {
  const opt = { headers: {} };
  if (background) opt.headers['X-Background'] = '1';
  if (body !== undefined) {
    opt.method = 'POST';
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const r = await fetch('/api/' + path, opt);
  const data = await r.json().catch(() => ({ error: '伺服器回應無法解析' }));
  if (r.status === 401 && path !== 'login') expired();
  if (!r.ok) throw new Error(data.error || '操作失敗');
  return data;
};

/** 接上登入表單：送出帳號、密碼與動態碼，成功後執行 done。 */
export function loginForm(api, done) {
  $('login-form').addEventListener('submit', async e => {
    e.preventDefault();
    const f = e.target, btn = f.querySelector('button');
    $('login-error').textContent = '';
    btn.disabled = true;
    try {
      await api('login', { user: f.user.value, password: f.password.value, code: f.code.value });
      f.reset(); await done();
    } catch (err) { $('login-error').textContent = err.message; f.code.value = ''; } finally { btn.disabled = false; }
  });
}
