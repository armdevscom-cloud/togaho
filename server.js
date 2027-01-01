async function sha256(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text)));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function todayAdminKey() {
  return `${new Date().toISOString().slice(0, 10)}TGHAdmin`;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function htmlPage(body) {
  return new Response(body, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

async function isBanned(env, values) {
  const nowIso = new Date().toISOString();
  for (const raw of values) {
    const val = String(raw || "").trim();
    if (!val) continue;
    const row = await env.DB
      .prepare("SELECT target_value, banned_until FROM banned_users WHERE target_value = ? AND banned_until > ? LIMIT 1")
      .bind(val, nowIso)
      .first();
    if (row) return row;
  }
  return null;
}

async function getSessionUser(env, request) {
  const token = (request.headers.get("x-token") || "").trim();
  if (!token) return null;
  const nowIso = new Date().toISOString();
  const sess = await env.DB
    .prepare("SELECT username FROM sessions WHERE token = ? AND expires_at > ?")
    .bind(token, nowIso)
    .first();
  if (!sess) return null;
  return env.DB
    .prepare("SELECT id, username, role, avatar_url, bio, created_at FROM users WHERE username = ?")
    .bind(sess.username)
    .first();
}

const APP_HTML = `<!doctype html>
<html lang="zh-TW">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no" />
  <title>TOGAHO (D1)</title>
  <style>
    *{box-sizing:border-box;margin:0;padding:0}
    body{font-family:-apple-system,sans-serif;background:#000;color:#fff;height:100vh;display:flex;justify-content:center;overflow:hidden}
    .app{width:100%;max-width:480px;height:100vh;background:#121214;position:relative;display:flex;flex-direction:column}
    .top{height:52px;padding:0 16px;display:flex;align-items:center;justify-content:space-between;background:#000;border-bottom:1px solid #222;z-index:20}
    .brand{color:#ff3b5c;font-weight:700;font-size:18px}
    .badge{font-size:12px;padding:4px 10px;border-radius:999px;background:#24242c;color:#f39c12}
    .view{flex:1;overflow-y:auto;padding:16px 16px 84px}
    .card{background:#1c1c22;border:1px solid #2c2c35;border-radius:14px;padding:16px;margin-bottom:14px}
    input,textarea{width:100%;padding:11px 12px;margin-top:8px;background:#111115;border:1px solid #333;border-radius:10px;color:#fff;font-size:14px}
    textarea{min-height:84px;resize:vertical}
    .row{display:flex;gap:8px;margin-top:10px}
    .row>*{flex:1}
    button{border:none;border-radius:10px;padding:11px 12px;font-weight:700;cursor:pointer;font-size:14px}
    .btn{background:#ff3b5c;color:#fff}
    .btn-dark{background:#30303a;color:#fff}
    .btn-gold{background:#f39c12;color:#000}
    .btn-danger{background:#d63031;color:#fff}
    .feed{scroll-snap-type:y mandatory;padding:0 0 72px}
    .reel{min-height:calc(100vh - 124px);scroll-snap-align:start;position:relative;display:flex;flex-direction:column;justify-content:flex-end;background:#09090c;border-bottom:1px solid #222;padding:18px 76px 24px 16px}
    .media{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;border:none}
    .grad{position:absolute;inset:0;background:linear-gradient(to top,rgba(0,0,0,.86),transparent 55%);pointer-events:none}
    .meta{position:relative;z-index:2}
    .author{font-weight:700;font-size:16px;margin-bottom:6px;display:flex;align-items:center;gap:8px}
    .avatar-sm{width:28px;height:28px;border-radius:50%;object-fit:cover;border:1px solid #fff}
    .avatar-lg{width:76px;height:76px;border-radius:50%;object-fit:cover;border:2px solid #ff3b5c}
    .text{font-size:14px;line-height:1.45}
    .actions{position:absolute;right:14px;bottom:28px;z-index:3;display:flex;flex-direction:column;gap:12px;align-items:center}
    .pill{background:rgba(255,255,255,.16);color:#fff;border-radius:999px;padding:9px 12px;font-size:12px;backdrop-filter:blur(6px)}
    .drawer{position:fixed;inset:0;background:rgba(0,0,0,.78);display:flex;align-items:flex-end;justify-content:center;z-index:50}
    .drawer-box{width:100%;max-width:480px;background:#1c1c22;border-radius:18px 18px 0 0;padding:18px;max-height:75vh;display:flex;flex-direction:column}
    .cmt-list{flex:1;overflow-y:auto;margin:10px 0;font-size:13px}
    .cmt{padding:6px 0;border-bottom:1px solid #2b2b34}
    .nav{position:absolute;bottom:0;left:0;right:0;height:62px;background:#000;border-top:1px solid #222;display:flex;justify-content:space-around;align-items:center;z-index:30}
    .nav button{background:none;color:#8c8c98;font-size:12px;padding:6px 8px}
    .nav button.active{color:#ff3b5c}
    .muted{color:#8e8e9a;font-size:12px}
    .hidden{display:none!important}
  </style>
</head>
<body>
  <div class="app">
    <div class="top">
      <div class="brand">TOGAHO</div>
      <div id="badge" class="badge">未登入</div>
    </div>

    <div id="authView" class="view">
      <div class="card">
        <h3>登入 / 註冊</h3>
        <input id="uInput" placeholder="帳號" />
        <input id="pInput" type="password" placeholder="密碼" />
        <div class="row">
          <button class="btn" onclick="doLogin()">登入</button>
          <button class="btn-dark" onclick="doRegister()">註冊</button>
        </div>
      </div>
      <div class="card">
        <h4 style="color:#f39c12">每日 Admin Key</h4>
        <p class="muted" style="margin-top:4px">格式：YYYY-MM-DD + TGHAdmin</p>
        <input id="keyInput" placeholder="點要求 Key 或手動輸入" />
        <div class="row">
          <button class="btn-dark" onclick="reqKey()">要求 Key</button>
          <button class="btn-gold" onclick="upgradeAdmin()">驗證升級</button>
        </div>
      </div>
    </div>

    <div id="feedView" class="view feed hidden"></div>

    <div id="postView" class="view hidden">
      <div class="card">
        <h3>發布短片 / 貼文</h3>
        <textarea id="postContent" placeholder="寫點內容..."></textarea>
        <input id="postImg" placeholder="圖片網址（選填）" />
        <input id="postYt" placeholder="YouTube / Shorts 網址（選填）" />
        <button class="btn" style="width:100%;margin-top:12px" onclick="createPost()">立即發布</button>
      </div>
    </div>

    <div id="profileView" class="view hidden">
      <div class="card">
        <div style="display:flex;align-items:center;gap:14px;margin-bottom:12px">
          <img id="pfPreview" class="avatar-lg" src="https://picsum.photos/200" />
          <div>
            <h3 id="pfName">@user</h3>
            <div id="pfRole" class="muted">身分：user</div>
          </div>
        </div>
        <label class="muted">頭像網址（http / https）</label>
        <input id="pfAvatar" placeholder="https://..." />
        <label class="muted" style="display:block;margin-top:8px">個人簡介（最多 160 字）</label>
        <textarea id="pfBio" placeholder="寫下你的簡介..."></textarea>
        <button class="btn" style="width:100%;margin-top:10px" onclick="saveProfile()">儲存頭像與簡介</button>
      </div>
      <div class="card">
        <h4>我的貼文</h4>
        <div id="pfPosts" class="muted" style="margin-top:8px"></div>
      </div>
    </div>

    <div id="adminView" class="view hidden">
      <div class="card">
        <h3 style="color:#f39c12">Admin 控制台</h3>
        <input id="banUser" placeholder="封鎖帳號或 IP" />
        <input id="banHours" type="number" value="24" placeholder="時數" />
        <div class="row">
          <button class="btn-danger" onclick="banAccount()">封鎖</button>
          <button class="btn-dark" onclick="loadAdmin()">重新整理</button>
        </div>
      </div>
      <div class="card">
        <h4>封鎖名單</h4>
        <div id="banList" class="muted" style="margin-top:8px"></div>
      </div>
      <div class="card">
        <h4>貼文管理</h4>
        <div id="adminPosts" style="margin-top:8px"></div>
      </div>
    </div>

    <div id="cmtDrawer" class="drawer hidden">
      <div class="drawer-box">
        <h4>留言區</h4>
        <div id="cmtList" class="cmt-list"></div>
        <div class="row" style="margin-top:0">
          <input id="cmtInput" placeholder="輸入留言..." style="margin-top:0" />
          <button class="btn" style="flex:0 0 76px" onclick="sendComment()">送出</button>
        </div>
        <button class="btn-dark" style="margin-top:10px" onclick="closeComments()">關閉</button>
      </div>
    </div>

    <div id="navBar" class="nav hidden">
      <button id="tabFeed" class="active" onclick="switchTab('feed')">動態</button>
      <button id="tabPost" onclick="switchTab('post')">發文</button>
      <button id="tabProfile" onclick="switchTab('profile')">我的</button>
      <button id="tabAdmin" onclick="switchTab('admin')">Admin</button>
      <button onclick="logout()">登出</button>
    </div>
  </div>

  <script>
    let token = localStorage.getItem("tgh_token") || "";
    let me = localStorage.getItem("tgh_user") || "";
    let role = localStorage.getItem("tgh_role") || "user";
    let activePostId = null;

    function headers(extra = {}) {
      const h = { "Content-Type": "application/json", ...extra };
      if (token) h["x-token"] = token;
      return h;
    }

    function getYtId(url) {
      if (!url) return "";
      const m = url.match(/(?:youtu\\.be\\/|v=|embed\\/|shorts\\/)([A-Za-z0-9_-]{11})/);
      return m ? m[1] : "";
    }

    async function api(path, opts = {}) {
      const res = await fetch(path, { ...opts, headers: headers(opts.headers || {}) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "請求失敗");
      return data;
    }

    async function doRegister() {
      const username = document.getElementById("uInput").value.trim();
      const password = document.getElementById("pInput").value.trim();
      try {
        const d = await api("/api/register", { method: "POST", body: JSON.stringify({ username, password }) });
        alert("註冊成功 (" + d.role + ")，請登入");
      } catch (e) { alert(e.message); }
    }

    async function doLogin() {
      const username = document.getElementById("uInput").value.trim();
      const password = document.getElementById("pInput").value.trim();
      try {
        const d = await api("/api/login", { method: "POST", body: JSON.stringify({ username, password }) });
        token = d.token; me = d.username; role = d.role;
        localStorage.setItem("tgh_token", token);
        localStorage.setItem("tgh_user", me);
        localStorage.setItem("tgh_role", role);
        render();
      } catch (e) { alert(e.message); }
    }

    function reqKey() {
      document.getElementById("keyInput").value = new Date().toISOString().slice(0, 10) + "TGHAdmin";
    }

    async function upgradeAdmin() {
      const username = document.getElementById("uInput").value.trim() || me;
      const key = document.getElementById("keyInput").value.trim();
      try {
        const d = await api("/api/admin/key", { method: "POST", body: JSON.stringify({ username, key }) });
        role = d.role; me = d.username;
        localStorage.setItem("tgh_user", me);
        localStorage.setItem("tgh_role", role);
        alert("已升級為 Admin，請登入或重新整理");
      } catch (e) { alert(e.message); }
    }

    function logout() {
      token = ""; me = ""; role = "user";
      localStorage.removeItem("tgh_token");
      localStorage.removeItem("tgh_user");
      localStorage.removeItem("tgh_role");
      render();
    }

    function switchTab(tab) {
      ["feedView", "postView", "profileView", "adminView"].forEach(id => document.getElementById(id).classList.add("hidden"));
      ["tabFeed", "tabPost", "tabProfile", "tabAdmin"].forEach(id => document.getElementById(id).classList.remove("active"));
      if (tab === "feed") { document.getElementById("feedView").classList.remove("hidden"); document.getElementById("tabFeed").classList.add("active"); loadFeed(); }
      if (tab === "post") { document.getElementById("postView").classList.remove("hidden"); document.getElementById("tabPost").classList.add("active"); }
      if (tab === "profile") { document.getElementById("profileView").classList.remove("hidden"); document.getElementById("tabProfile").classList.add("active"); loadProfile(); }
      if (tab === "admin") {
        if (role !== "admin") return alert("需要 Admin 權限");
        document.getElementById("adminView").classList.remove("hidden");
        document.getElementById("tabAdmin").classList.add("active");
        loadAdmin();
      }
    }

    async function loadProfile() {
      try {
        const d = await api("/api/profile?username=" + encodeURIComponent(me));
        const av = d.user.avatar_url || "https://picsum.photos/200";
        document.getElementById("pfPreview").src = av;
        document.getElementById("pfAvatar").value = av;
        document.getElementById("pfBio").value = d.user.bio || "";
        document.getElementById("pfName").textContent = "@" + d.user.username;
        document.getElementById("pfRole").textContent = "身分：" + d.user.role;
        document.getElementById("pfPosts").innerHTML = d.posts.length
          ? d.posts.map(p => '<div class="cmt">' + (p.content || "(無文字)") + '</div>').join("")
          : "尚無貼文";
      } catch (e) { alert(e.message); }
    }

    async function saveProfile() {
      const avatar_url = document.getElementById("pfAvatar").value.trim();
      const bio = document.getElementById("pfBio").value.trim();
      try {
        const d = await api("/api/profile", { method: "POST", body: JSON.stringify({ avatar_url, bio }) });
        alert(d.message);
        loadProfile();
      } catch (e) { alert(e.message); }
    }

    async function createPost() {
      const content = document.getElementById("postContent").value.trim();
      const image_url = document.getElementById("postImg").value.trim();
      const youtube_url = document.getElementById("postYt").value.trim();
      try {
        await api("/api/posts", { method: "POST", body: JSON.stringify({ content, image_url, youtube_url }) });
        document.getElementById("postContent").value = "";
        document.getElementById("postImg").value = "";
        document.getElementById("postYt").value = "";
        switchTab("feed");
      } catch (e) { alert(e.message); }
    }

    async function loadFeed() {
      const posts = await api("/api/posts");
      const el = document.getElementById("feedView");
      if (!posts.length) { el.innerHTML = '<div class="card muted">目前沒有貼文</div>'; return; }
      el.innerHTML = posts.map(p => {
        const yt = getYtId(p.youtube_url);
        const media = yt
          ? '<iframe class="media" src="https://www.youtube.com/embed/' + yt + '" allowfullscreen></iframe>'
          : (p.image_url ? '<img class="media" src="' + p.image_url + '" />' : '');
        const av = p.avatar_url || "https://picsum.photos/200";
        return '<div class="reel">' + media + '<div class="grad"></div><div class="meta"><div class="author"><img class="avatar-sm" src="' + av + '" />@' + p.username + '</div><div class="text">' + (p.content || "") + '</div></div><div class="actions"><button class="pill" onclick="toggleLike(' + p.id + ')">' + (p.is_liked ? "❤️" : "🤍") + ' ' + p.like_count + '</button><button class="pill" onclick="openComments(' + p.id + ')">💬 ' + p.comment_count + '</button>' + (role === "admin" ? '<button class="pill" style="background:#d63031" onclick="delPost(' + p.id + ')">🗑</button>' : '') + '</div></div>';
      }).join("");
    }

    async function toggleLike(postId) {
      try { await api("/api/like", { method: "POST", body: JSON.stringify({ postId }) }); loadFeed(); } catch (e) { alert(e.message); }
    }

    async function openComments(postId) {
      activePostId = postId;
      document.getElementById("cmtDrawer").classList.remove("hidden");
      const rows = await api("/api/comments?postId=" + postId);
      document.getElementById("cmtList").innerHTML = rows.length
        ? rows.map(c => '<div class="cmt"><b>@' + c.username + ':</b> ' + c.content + '</div>').join("")
        : '<div class="muted">尚無留言</div>';
    }

    function closeComments() { document.getElementById("cmtDrawer").classList.add("hidden"); }

    async function sendComment() {
      const content = document.getElementById("cmtInput").value.trim();
      if (!content || !activePostId) return;
      try {
        await api("/api/comments", { method: "POST", body: JSON.stringify({ postId: activePostId, content }) });
        document.getElementById("cmtInput").value = "";
        openComments(activePostId);
        loadFeed();
      } catch (e) { alert(e.message); }
    }

    async function loadAdmin() {
      const bans = await api("/api/admin/bans");
      document.getElementById("banList").innerHTML = bans.length
        ? bans.map(b => '<div class="row" style="align-items:center"><span>' + b.target_value + '（至 ' + b.banned_until + '）</span><button class="btn-dark" style="flex:0 0 70px" onclick="unban(\'' + b.target_value + '\')">解封</button></div>').join("")
        : "目前無封鎖紀錄";
      const posts = await api("/api/posts");
      document.getElementById("adminPosts").innerHTML = posts.map(p => '<div class="row" style="align-items:center;border-bottom:1px solid #2b2b34;padding-bottom:6px"><span style="font-size:13px">@' + p.username + ': ' + (p.content || "").slice(0, 24) + '</span><button class="btn-danger" style="flex:0 0 64px;padding:6px" onclick="delPost(' + p.id + ')">刪除</button></div>').join("");
    }

    async function banAccount() {
      const targetValue = document.getElementById("banUser").value.trim();
      const hours = Number(document.getElementById("banHours").value || 24);
      try { await api("/api/admin/ban", { method: "POST", body: JSON.stringify({ targetValue, hours, blockPosts: true }) }); document.getElementById("banUser").value = ""; loadAdmin(); } catch (e) { alert(e.message); }
    }

    async function unban(targetValue) {
      try { await api("/api/admin/unban", { method: "POST", body: JSON.stringify({ targetValue }) }); loadAdmin(); } catch (e) { alert(e.message); }
    }

    async function delPost(postId) {
      try { await api("/api/admin/delete-post", { method: "POST", body: JSON.stringify({ postId }) }); loadFeed(); if (!document.getElementById("adminView").classList.contains("hidden")) loadAdmin(); } catch (e) { alert(e.message); }
    }

    function render() {
      const badge = document.getElementById("badge");
      if (!token) {
        badge.textContent = "未登入";
        document.getElementById("authView").classList.remove("hidden");
        document.getElementById("navBar").classList.add("hidden");
        ["feedView", "postView", "profileView", "adminView"].forEach(id => document.getElementById(id).classList.add("hidden"));
        return;
      }
      badge.textContent = "@" + me + " (" + role + ")";
      document.getElementById("authView").classList.add("hidden");
      document.getElementById("navBar").classList.remove("hidden");
      switchTab("feed");
    }

    render();
  </script>
</body>
</html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const ip = request.headers.get("cf-connecting-ip") || "0.0.0.0";

    if (!env?.DB) {
      return json({ error: "未綁定 D1 (env.DB)" }, 500);
    }

    if (url.pathname === "/" && request.method === "GET") {
      return htmlPage(APP_HTML);
    }

    const banned = await isBanned(env, [ip]);
    if (banned && url.pathname.startsWith("/api/")) {
      return json({ error: "IP 已被封鎖", until: banned.banned_until }, 403);
    }

    if (url.pathname === "/api/register" && request.method === "POST") {
      const { username, password } = await request.json();
      const u = String(username || "").trim();
      const p = String(password || "").trim();
      if (!u || !p) return json({ error: "請輸入帳號與密碼" }, 400);
      const exists = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(u).first();
      if (exists) return json({ error: "帳號已被註冊" }, 400);
      const cntRow = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM users").first();
      const role = (cntRow?.cnt === 0 || u === "admin") ? "admin" : "user";
      await env.DB
        .prepare("INSERT INTO users (username, password_hash, role, avatar_url, bio) VALUES (?, ?, ?, ?, ?)")
        .bind(u, await sha256(p), role, "https://picsum.photos/200", "這人很懶，什麼都沒有留下...")
        .run();
      return json({ message: "註冊成功", role });
    }

    if (url.pathname === "/api/login" && request.method === "POST") {
      const { username, password } = await request.json();
      const u = String(username || "").trim();
      const userBan = await isBanned(env, [u, ip]);
      if (userBan) return json({ error: "帳號或 IP 已被封鎖", until: userBan.banned_until }, 403);
      const user = await env.DB
        .prepare("SELECT id, username, role, avatar_url, bio FROM users WHERE username = ? AND password_hash = ?")
        .bind(u, await sha256(String(password || "")))
        .first();
      if (!user) return json({ error: "帳號或密碼錯誤" }, 401);
      const token = crypto.randomUUID().replace(/-/g, "");
      const expiresAt = new Date(Date.now() + 7 * 86400 * 1000).toISOString();
      await env.DB
        .prepare("INSERT INTO sessions (token, username, expires_at) VALUES (?, ?, ?)")
        .bind(token, user.username, expiresAt)
        .run();
      return json({ message: "登入成功", token, username: user.username, role: user.role });
    }

    if (url.pathname === "/api/admin/key" && request.method === "POST") {
      const { username, key } = await request.json();
      const u = String(username || "").trim();
      if (!u || String(key || "").trim() !== todayAdminKey()) {
        return json({ error: "Admin Key 錯誤或已過期" }, 400);
      }
      const existing = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(u).first();
      if (!existing) return json({ error: "請先註冊該帳號" }, 404);
      await env.DB.prepare("UPDATE users SET role = 'admin' WHERE username = ?").bind(u).run();
      return json({ message: "已升級為 Admin", username: u, role: "admin" });
    }

    if (url.pathname === "/api/profile" && request.method === "GET") {
      const targetUser = (url.searchParams.get("username") || "").trim();
      const sessionUser = await getSessionUser(env, request);
      const username = targetUser || sessionUser?.username || "";
      if (!username) return json({ error: "缺少帳號" }, 400);
      const user = await env.DB
        .prepare("SELECT id, username, role, avatar_url, bio, created_at FROM users WHERE username = ?")
        .bind(username)
        .first();
      if (!user) return json({ error: "找不到使用者" }, 404);
      const { results: posts } = await env.DB
        .prepare("SELECT * FROM posts WHERE username = ? AND is_blocked = 0 ORDER BY id DESC")
        .bind(username)
        .all();
      return json({ user, posts: posts || [] });
    }

    if ((url.pathname === "/api/profile" || url.pathname === "/api/profile/update") && (request.method === "POST" || request.method === "PUT")) {
      const user = await getSessionUser(env, request);
      if (!user) return json({ error: "請先登入" }, 401);
      const body = await request.json().catch(() => ({}));
      const rawAvatar = String(body.avatar_url ?? "").trim();
      const rawBio = String(body.bio ?? "").trim();
      const nextAvatar = rawAvatar
        ? (/^https?:\/\//i.test(rawAvatar) ? rawAvatar : user.avatar_url || "https://picsum.photos/200")
        : (user.avatar_url || "https://picsum.photos/200");
      const nextBio = rawBio.slice(0, 160);
      await env.DB
        .prepare("UPDATE users SET avatar_url = ?, bio = ? WHERE username = ?")
        .bind(nextAvatar, nextBio, user.username)
        .run();
      const updated = await env.DB
        .prepare("SELECT id, username, role, avatar_url, bio, created_at FROM users WHERE username = ?")
        .bind(user.username)
        .first();
      return json({ message: "個人資料已更新", user: updated });
    }

    if (url.pathname === "/api/posts" && request.method === "GET") {
      const user = await getSessionUser(env, request);
      const viewer = user?.username || "";
      const { results } = await env.DB
        .prepare(`
          SELECT p.*, u.avatar_url,
            (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS like_count,
            (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id AND l.username = ?) AS is_liked,
            (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
          FROM posts p
          LEFT JOIN users u ON p.username = u.username
          WHERE p.is_blocked = 0
          ORDER BY p.id DESC
        `)
        .bind(viewer)
        .all();
      return json(results || []);
    }

    if (url.pathname === "/api/posts" && request.method === "POST") {
      const user = await getSessionUser(env, request);
      if (!user) return json({ error: "請先登入" }, 401);
      const bannedUser = await isBanned(env, [user.username, ip]);
      if (bannedUser) return json({ error: "帳號已被封鎖" }, 403);
      const { content, image_url, youtube_url } = await request.json();
      await env.DB
        .prepare("INSERT INTO posts (username, content, image_url, youtube_url) VALUES (?, ?, ?, ?)")
        .bind(user.username, content || "", image_url || null, youtube_url || null)
        .run();
      return json({ message: "發布成功" });
    }

    if (url.pathname === "/api/like" && request.method === "POST") {
      const user = await getSessionUser(env, request);
      if (!user) return json({ error: "請先登入" }, 401);
      const { postId } = await request.json();
      const existing = await env.DB
        .prepare("SELECT id FROM likes WHERE post_id = ? AND username = ?")
        .bind(Number(postId), user.username)
        .first();
      if (existing) {
        await env.DB.prepare("DELETE FROM likes WHERE id = ?").bind(existing.id).run();
        return json({ liked: false });
      }
      await env.DB.prepare("INSERT INTO likes (post_id, username) VALUES (?, ?)").bind(Number(postId), user.username).run();
      return json({ liked: true });
    }

    if (url.pathname === "/api/comments" && request.method === "GET") {
      const postId = Number(url.searchParams.get("postId") || 0);
      const { results } = await env.DB
        .prepare("SELECT c.*, u.avatar_url FROM comments c LEFT JOIN users u ON c.username = u.username WHERE c.post_id = ? ORDER BY c.id DESC")
        .bind(postId)
        .all();
      return json(results || []);
    }

    if (url.pathname === "/api/comments" && request.method === "POST") {
      const user = await getSessionUser(env, request);
      if (!user) return json({ error: "請先登入" }, 401);
      const { postId, content } = await request.json();
      if (!content) return json({ error: "請輸入留言" }, 400);
      await env.DB.prepare("INSERT INTO comments (post_id, username, content) VALUES (?, ?, ?)").bind(Number(postId), user.username, String(content).trim()).run();
      return json({ message: "留言成功" });
    }

    if (url.pathname === "/api/admin/bans" && request.method === "GET") {
      const user = await getSessionUser(env, request);
      if (!user || user.role !== "admin") return json({ error: "需要 Admin 權限" }, 403);
      const { results } = await env.DB
        .prepare("SELECT * FROM banned_users WHERE banned_until > ? ORDER BY id DESC")
        .bind(new Date().toISOString())
        .all();
      return json(results || []);
    }

    if (url.pathname === "/api/admin/ban" && request.method === "POST") {
      const user = await getSessionUser(env, request);
      if (!user || user.role !== "admin") return json({ error: "需要 Admin 權限" }, 403);
      const { targetValue, hours = 24, blockPosts = false } = await request.json();
      const val = String(targetValue || "").trim();
      if (!val) return json({ error: "請提供帳號或 IP" }, 400);
      const until = new Date(Date.now() + Math.max(1, Number(hours)) * 3600 * 1000).toISOString();
      await env.DB.prepare("INSERT INTO banned_users (target_value, banned_until) VALUES (?, ?)").bind(val, until).run();
      if (blockPosts) {
        await env.DB.prepare("UPDATE posts SET is_blocked = 1 WHERE username = ?").bind(val).run();
      }
      return json({ message: "已封鎖", targetValue: val, until });
    }

    if (url.pathname === "/api/admin/unban" && request.method === "POST") {
      const user = await getSessionUser(env, request);
      if (!user || user.role !== "admin") return json({ error: "需要 Admin 權限" }, 403);
      const { targetValue } = await request.json();
      await env.DB.prepare("DELETE FROM banned_users WHERE target_value = ?").bind(String(targetValue || "").trim()).run();
      return json({ message: "已解封" });
    }

    if (url.pathname === "/api/admin/delete-post" && request.method === "POST") {
      const user = await getSessionUser(env, request);
      if (!user || user.role !== "admin") return json({ error: "需要 Admin 權限" }, 403);
      const { postId } = await request.json();
      const id = Number(postId);
      await env.DB.prepare("DELETE FROM comments WHERE post_id = ?").bind(id).run();
      await env.DB.prepare("DELETE FROM likes WHERE post_id = ?").bind(id).run();
      await env.DB.prepare("DELETE FROM posts WHERE id = ?").bind(id).run();
      return json({ message: "已刪除", deletedId: id });
    }

    return json({ error: "Not Found" }, 404);
  },
};
