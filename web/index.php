<?php
declare(strict_types=1);

/**
 * RustDoc Studio (index.php)
 * - Rust製 Mongoライク NoSQL DBMS (api/rustdb.cgi) 用の管理コンソール & 初期セットアップ
 * - パスワード認証 (bcrypt) + CSRF保護により、公開サーバー上でも安全にAPIキーとコレクションを管理
 */

session_name('RUSTDOC_STUDIO_SESS');
session_set_cookie_params([
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

const DATA_DIR_REL = '/db_data';
const AUTH_FILE_REL = '/db_data/auth.json';
const CGI_DIR_REL = '/api';
const CGI_BIN_REL = '/api/rustdb.cgi';

function dataDirPath(): string { return __DIR__ . DATA_DIR_REL; }
function authFilePath(): string { return __DIR__ . AUTH_FILE_REL; }

function ensurePermissionsAndProtection(): void
{
    $cgiDir = __DIR__ . CGI_DIR_REL;
    $cgiBin = __DIR__ . CGI_BIN_REL;
    if (is_dir($cgiDir)) {
        @chmod($cgiDir, 0755);
    }
    if (is_file($cgiBin) && !is_executable($cgiBin)) {
        @chmod($cgiBin, 0755);
    }

    $dataDir = dataDirPath();
    if (!is_dir($dataDir)) {
        @mkdir($dataDir, 0700, true);
    }
    @chmod($dataDir, 0700);

    $colDir = $dataDir . '/collections';
    if (!is_dir($colDir)) {
        @mkdir($colDir, 0700, true);
    }
    @chmod($colDir, 0700);

    $htPath = $dataDir . '/.htaccess';
    if (!is_file($htPath)) {
        $ht = "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n";
        @file_put_contents($htPath, $ht);
        @chmod($htPath, 0644);
    }
}

function loadAuthData(): ?array
{
    $p = authFilePath();
    if (!is_file($p)) {
        return null;
    }
    $raw = @file_get_contents($p);
    if ($raw === false) {
        return null;
    }
    $d = json_decode($raw, true);
    return is_array($d) ? $d : null;
}

function saveAuthData(array $data): void
{
    ensurePermissionsAndProtection();
    $p = authFilePath();
    $tmp = $p . '.tmp';
    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if (@file_put_contents($tmp, $json) === false) {
        throw new RuntimeException('db_data/auth.json の書き込みに失敗しました。ディレクトリ権限を確認してください。');
    }
    @chmod($tmp, 0600);
    @rename($tmp, $p);
    @chmod($p, 0600);
}

function generateApiKey(string $prefix): string
{
    return $prefix . '_' . bin2hex(random_bytes(20));
}

function csrfToken(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(24));
    }
    return (string) $_SESSION['csrf_token'];
}

function verifyCsrf(string $supplied): bool
{
    $expected = (string) ($_SESSION['csrf_token'] ?? '');
    return $expected !== '' && hash_equals($expected, $supplied);
}

ensurePermissionsAndProtection();
$authData = loadAuthData();
$isInitialized = ($authData !== null && !empty($authData['password_hash']) && !empty($authData['admin_key']));
$isLoggedIn = $isInitialized && !empty($_SESSION['rustdoc_admin_logged_in']);

// ============================================================================
// Studio Management AJAX Endpoints (?studio_api=...)
// ============================================================================

if (isset($_GET['studio_api'])) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');

    $act = (string) $_GET['studio_api'];
    $raw = (string) file_get_contents('php://input');
    $body = json_decode($raw, true);
    if (!is_array($body)) {
        $body = [];
    }

    try {
        if ($act === 'setup') {
            if ($isInitialized) {
                throw new RuntimeException('すでに初期セットアップ済みです。');
            }
            if (!verifyCsrf((string) ($body['csrf'] ?? ''))) {
                throw new RuntimeException('CSRFトークンが無効です。ページを再読み込みしてください。');
            }
            $pw = (string) ($body['password'] ?? '');
            if (strlen($pw) < 8) {
                throw new RuntimeException('管理パスワードは8文字以上で設定してください。');
            }
            $newAuth = [
                'password_hash' => password_hash($pw, PASSWORD_BCRYPT),
                'admin_key' => generateApiKey('rk_admin'),
                'readonly_key' => generateApiKey('rk_ro'),
                'allow_public_read' => false,
                'cors_origin' => '*',
                'created_at' => date('c'),
            ];
            saveAuthData($newAuth);
            session_regenerate_id(true);
            $_SESSION['rustdoc_admin_logged_in'] = true;

            echo json_encode(['ok' => true], JSON_UNESCAPED_UNICODE);
            exit;
        }

        if ($act === 'login') {
            if (!$isInitialized) {
                throw new RuntimeException('まだ初期セットアップが完了していません。');
            }
            if (!verifyCsrf((string) ($body['csrf'] ?? ''))) {
                throw new RuntimeException('CSRFトークンが無効です。ページを再読み込みしてください。');
            }
            $pw = (string) ($body['password'] ?? '');
            if (!password_verify($pw, (string) $authData['password_hash'])) {
                usleep(250_000);
                throw new RuntimeException('パスワードが正しくありません。');
            }
            session_regenerate_id(true);
            $_SESSION['rustdoc_admin_logged_in'] = true;
            echo json_encode(['ok' => true], JSON_UNESCAPED_UNICODE);
            exit;
        }

        if ($act === 'logout') {
            $_SESSION = [];
            session_destroy();
            echo json_encode(['ok' => true], JSON_UNESCAPED_UNICODE);
            exit;
        }

        if (!$isLoggedIn) {
            http_response_code(401);
            echo json_encode(['ok' => false, 'error' => 'ログインが必要です。'], JSON_UNESCAPED_UNICODE);
            exit;
        }

        if ($act === 'update_security') {
            if (!verifyCsrf((string) ($body['csrf'] ?? ''))) {
                throw new RuntimeException('CSRFトークンが無効です。');
            }
            if (!empty($body['rotate_admin'])) {
                $authData['admin_key'] = generateApiKey('rk_admin');
            }
            if (!empty($body['rotate_readonly'])) {
                $authData['readonly_key'] = generateApiKey('rk_ro');
            }
            if (isset($body['allow_public_read'])) {
                $authData['allow_public_read'] = (bool) $body['allow_public_read'];
            }
            if (isset($body['cors_origin'])) {
                $co = trim((string) $body['cors_origin']);
                $authData['cors_origin'] = ($co === '') ? '*' : $co;
            }
            saveAuthData($authData);
            echo json_encode([
                'ok' => true,
                'admin_key' => $authData['admin_key'],
                'readonly_key' => $authData['readonly_key'],
                'allow_public_read' => (bool) $authData['allow_public_read'],
                'cors_origin' => (string) $authData['cors_origin'],
            ], JSON_UNESCAPED_UNICODE);
            exit;
        }

        throw new InvalidArgumentException("Unknown action: {$act}");
    } catch (Throwable $e) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => $e->getMessage()], JSON_UNESCAPED_UNICODE);
        exit;
    }
}

$csrf = csrfToken();
$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (($_SERVER['SERVER_PORT'] ?? '') === '443')
    || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
$scheme = $https ? 'https' : 'http';
$host = $_SERVER['HTTP_HOST'] ?? 'example.com';
$baseDir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/index.php')), '/');
$publicCgiEndpoint = "{$scheme}://{$host}{$baseDir}/api/rustdb.cgi";
?>
<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>RustDoc Studio — Rust製 Mongoライク NoSQL DBMS</title>
<style>
:root {
    --bg: #0a0f1d;
    --panel: #12192c;
    --panel-2: #19223b;
    --border: #273459;
    --text: #e6ecf8;
    --muted: #95a3c4;
    --accent: #10b981;
    --accent-2: #f97316;
    --blue: #3b82f6;
    --danger: #ef4444;
}
* { box-sizing: border-box; }
body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Hiragino Kaku Gothic ProN", "Noto Sans JP", sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
}
code, pre, textarea, input[type="text"], input[type="password"] {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.auth-wrap {
    max-width: 460px;
    margin: 72px auto;
    padding: 26px 24px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
}
.auth-wrap h1 { margin: 0 0 8px; font-size: 1.28rem; }
.auth-wrap p { margin: 0 0 18px; color: var(--muted); font-size: 0.88rem; }
.field { margin-bottom: 14px; }
.field label { display: block; font-size: 0.82rem; color: var(--muted); margin-bottom: 5px; }
input[type="text"], input[type="password"], select {
    width: 100%;
    padding: 9px 11px;
    background: #0c1224;
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    font-size: 0.9rem;
}
button {
    background: var(--accent);
    color: #04130d;
    border: none;
    border-radius: 8px;
    padding: 9px 15px;
    font-weight: 700;
    font-size: 0.88rem;
    cursor: pointer;
    transition: opacity 0.15s;
}
button:hover:not(:disabled) { opacity: 0.9; }
button:disabled { opacity: 0.5; cursor: not-allowed; }
.btn-blue { background: var(--blue); color: #fff; }
.btn-orange { background: var(--accent-2); color: #fff; }
.btn-ghost { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); font-weight: 600; }
.btn-danger { background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.4); font-weight: 600; }
.btn-sm { padding: 5px 10px; font-size: 0.78rem; }

/* Studio Layout */
.topbar {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding: 13px 20px;
    background: var(--panel);
    border-bottom: 1px solid var(--border);
}
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 1.06rem; }
.pill {
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 600;
}
.pill-ok { background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.38); }
.pill-ix { background: rgba(59,130,246,0.18); color: #93c5fd; border: 1px solid rgba(59,130,246,0.4); }
.pill-warn { background: rgba(249,115,22,0.18); color: #fdba74; border: 1px solid rgba(249,115,22,0.4); }

.layout {
    display: grid;
    grid-template-columns: 300px 1fr;
    min-height: calc(100vh - 57px);
}
@media (max-width: 880px) {
    .layout { grid-template-columns: 1fr; }
}
.sidebar {
    background: var(--panel);
    border-right: 1px solid var(--border);
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 14px;
}
.main {
    padding: 18px 22px 48px;
    max-width: 1020px;
}
.col-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 10px 12px;
    margin-bottom: 8px;
}
.col-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-weight: 700;
    font-size: 0.92rem;
}
.col-meta {
    font-size: 0.76rem;
    color: var(--muted);
    margin-top: 3px;
}
.idx-tags {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    margin-top: 7px;
}
.idx-tag {
    font-size: 0.71rem;
    background: #0c1224;
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 1px 6px;
    color: #93c5fd;
    font-family: monospace;
}

.tabs {
    display: flex;
    gap: 8px;
    margin-bottom: 16px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 10px;
}
.tab-btn {
    background: transparent;
    color: var(--muted);
    border: 1px solid transparent;
    padding: 7px 14px;
}
.tab-btn.active {
    background: var(--panel-2);
    color: var(--text);
    border-color: var(--border);
}

.card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px 18px;
    margin-bottom: 16px;
}
.preset-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 11px;
}
textarea {
    width: 100%;
    min-height: 195px;
    background: #0b1020;
    color: #d1fae5;
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 12px;
    font-size: 0.85rem;
    line-height: 1.45;
    resize: vertical;
}
pre {
    margin: 10px 0 0;
    background: #0b1020;
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 13px;
    font-size: 0.83rem;
    overflow-x: auto;
    max-height: 460px;
    color: #e2e8f0;
}
.metrics-strip {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    margin-top: 12px;
    font-size: 0.82rem;
    color: var(--muted);
}
.key-row {
    display: flex;
    gap: 8px;
    align-items: center;
    margin-bottom: 10px;
}
.msg-err { color: #fca5a5; font-size: 0.85rem; margin-top: 8px; }
</style>
</head>
<body>

<?php if (!$isInitialized): ?>
    <div class="auth-wrap">
        <h1>RustDocDB 初期セットアップ</h1>
        <p>共用サーバー上で動く Rust 製 Mongo ライク NoSQL DBMS を初期化します。管理コンソール（この画面）を保護するパスワードを設定してください。</p>
        <div class="field">
            <label>管理コンソール用パスワード（8文字以上）</label>
            <input type="password" id="setupPw" placeholder="パスワードを入力" autocomplete="new-password">
        </div>
        <button style="width:100%" onclick="submitAuth('setup', 'setupPw', 'setupErr')">初期化して API キーを発行する</button>
        <div id="setupErr" class="msg-err"></div>
    </div>
<?php elseif (!$isLoggedIn): ?>
    <div class="auth-wrap">
        <h1>RustDoc Studio ログイン</h1>
        <p>コレクション管理・MQLクエリ実行・APIキー確認を行うには管理パスワードを入力してください。</p>
        <div class="field">
            <label>管理パスワード</label>
            <input type="password" id="loginPw" placeholder="パスワード" onkeydown="if(event.key==='Enter')submitAuth('login','loginPw','loginErr')">
        </div>
        <button style="width:100%" onclick="submitAuth('login', 'loginPw', 'loginErr')">ログイン</button>
        <div id="loginErr" class="msg-err"></div>
    </div>
<?php else: ?>
    <div class="topbar">
        <div class="brand">
            <span>RustDoc Studio</span>
            <span id="engineBadge" class="pill pill-warn">CGIエンジン確認中...</span>
        </div>
        <div style="display:flex; gap:8px; align-items:center;">
            <code style="font-size:0.78rem; color:var(--muted);"><?= htmlspecialchars($publicCgiEndpoint, ENT_QUOTES, 'UTF-8') ?></code>
            <button class="btn-ghost btn-sm" onclick="logoutStudio()">ログアウト</button>
        </div>
    </div>

    <div class="layout">
        <aside class="sidebar">
            <div style="display:flex; justify-content:space-between; align-items:center;">
                <strong style="font-size:0.9rem;">コレクション一覧</strong>
                <button class="btn-ghost btn-sm" onclick="refreshCollections()">更新</button>
            </div>

            <button class="btn-orange" style="width:100%" onclick="seedSampleData()">サンプルRPGデータを投入</button>

            <div id="collectionList">
                <div style="color:var(--muted); font-size:0.83rem;">読み込み中...</div>
            </div>

            <div class="col-card" style="margin-top:auto;">
                <div style="font-size:0.8rem; font-weight:700; margin-bottom:6px;">インデックス追加 (createIndex)</div>
                <div class="field" style="margin-bottom:7px;">
                    <input type="text" id="idxColInput" placeholder="collection (例: players)" style="font-size:0.8rem; padding:6px 8px;">
                </div>
                <div class="field" style="margin-bottom:7px;">
                    <input type="text" id="idxFieldInput" placeholder="field (例: email, stats.level)" style="font-size:0.8rem; padding:6px 8px;">
                </div>
                <label style="font-size:0.78rem; color:var(--muted); display:flex; align-items:center; gap:6px; margin-bottom:8px;">
                    <input type="checkbox" id="idxUniqueCheck"> ユニーク制約 (unique: true)
                </label>
                <button class="btn-blue btn-sm" style="width:100%" onclick="createIndexFromSidebar()">インデックスを作成</button>
            </div>
        </aside>

        <main class="main">
            <div class="tabs">
                <button class="tab-btn active" id="tabBtnQuery" onclick="switchTab('query')">MQL クエリ & 集計コンソール</button>
                <button class="tab-btn" id="tabBtnApi" onclick="switchTab('api')">外部公開設定・APIキー & 接続コード</button>
            </div>

            <!-- Tab 1: MQL Query Runner -->
            <div id="tabPaneQuery">
                <div class="card">
                    <div style="font-size:0.82rem; color:var(--muted); margin-bottom:7px;">ワンクリック MQL テンプレート:</div>
                    <div class="preset-bar">
                        <button class="btn-ghost btn-sm" onclick="loadPreset('find_all')">find (全件)</button>
                        <button class="btn-ghost btn-sm" onclick="loadPreset('find_mql')">find ($gte + ネスト + 配列)</button>
                        <button class="btn-ghost btn-sm" onclick="loadPreset('find_ix')">find (IXSCAN インデックス検索)</button>
                        <button class="btn-ghost btn-sm" onclick="loadPreset('insert_one')">insertOne (自動 _id)</button>
                        <button class="btn-ghost btn-sm" onclick="loadPreset('update_ops')">updateOne ($inc / $addToSet)</button>
                        <button class="btn-ghost btn-sm" onclick="loadPreset('agg_group')">aggregate ($group ギルド集計)</button>
                        <button class="btn-ghost btn-sm" onclick="loadPreset('agg_unwind')">aggregate ($unwind タグ集計)</button>
                        <button class="btn-ghost btn-sm" onclick="loadPreset('delete_one')">deleteOne</button>
                    </div>

                    <textarea id="queryEditor" spellcheck="false"></textarea>

                    <div style="margin-top:10px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
                        <button onclick="executeEditorQuery()">クエリを実行 (api/rustdb.cgi)</button>
                        <span style="font-size:0.79rem; color:var(--muted);">PHPを介さず Apache CGI → Rust 静的バイナリへ直接 JSON POST します</span>
                    </div>

                    <div id="queryMetrics" class="metrics-strip"></div>
                    <pre id="queryResult">ここに実行結果が表示されます（まずは左の「サンプルRPGデータを投入」を押すのがおすすめです）</pre>
                </div>
            </div>

            <!-- Tab 2: API Keys, Public Mode & Client SDK Snippets -->
            <div id="tabPaneApi" style="display:none;">
                <div class="card">
                    <h3 style="margin:0 0 10px; font-size:1rem;">API キー & 外部公開アクセス制御</h3>
                    <p style="margin:0 0 14px; font-size:0.85rem; color:var(--muted);">
                        <code>api/rustdb.cgi</code> は Rust バイナリ内部で定数時間キー検証を行っています。用途に応じて管理者キーと読み取り専用キーを使い分けてください。
                    </p>

                    <div class="field">
                        <label>Admin API Key（全操作：insert / update / delete / createIndex / find）※サーバー間通信・管理用</label>
                        <div class="key-row">
                            <input type="text" id="adminKeyBox" readonly value="<?= htmlspecialchars((string) $authData['admin_key'], ENT_QUOTES, 'UTF-8') ?>">
                            <button class="btn-ghost btn-sm" onclick="copyInput('adminKeyBox')">コピー</button>
                            <button class="btn-danger btn-sm" onclick="updateSecurity({rotate_admin:true})">再発行</button>
                        </div>
                    </div>

                    <div class="field">
                        <label>Read-Only API Key（読み取り専用：find / findOne / count / aggregate）※公開フロントエンド・外部参照用</label>
                        <div class="key-row">
                            <input type="text" id="roKeyBox" readonly value="<?= htmlspecialchars((string) $authData['readonly_key'], ENT_QUOTES, 'UTF-8') ?>">
                            <button class="btn-ghost btn-sm" onclick="copyInput('roKeyBox')">コピー</button>
                            <button class="btn-danger btn-sm" onclick="updateSecurity({rotate_readonly:true})">再発行</button>
                        </div>
                    </div>

                    <div class="field">
                        <label>CORS 許可オリジン (<code>Access-Control-Allow-Origin</code>)</label>
                        <div class="key-row">
                            <input type="text" id="corsBox" value="<?= htmlspecialchars((string) ($authData['cors_origin'] ?? '*'), ENT_QUOTES, 'UTF-8') ?>">
                            <button class="btn-blue btn-sm" onclick="updateSecurity({cors_origin: document.getElementById('corsBox').value})">保存</button>
                        </div>
                    </div>

                    <label style="font-size:0.85rem; display:flex; align-items:center; gap:8px; margin-top:8px;">
                        <input type="checkbox" id="publicReadToggle" <?= !empty($authData['allow_public_read']) ? 'checked' : '' ?> onchange="updateSecurity({allow_public_read: this.checked})">
                        キーなしでの公開読み取り（find / aggregate）を許可する（オープンデータAPIとして完全公開する場合のみON）
                    </label>
                    <div id="secStatus" style="font-size:0.82rem; color:#34d399; margin-top:8px;"></div>
                </div>

                <div class="card">
                    <h3 style="margin:0 0 8px; font-size:1rem;">外部アプリ・フロントエンド・PHP からの接続コード例</h3>
                    <pre id="snippetBox"></pre>
                </div>
            </div>
        </main>
    </div>
<?php endif; ?>

<script>
const CSRF_TOKEN = <?= json_encode($csrf) ?>;

async function submitAuth(mode, inputId, errId) {
    const pw = document.getElementById(inputId).value;
    const errEl = document.getElementById(errId);
    errEl.textContent = '';
    try {
        const res = await fetch('?studio_api=' + mode, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ password: pw, csrf: CSRF_TOKEN })
        });
        const d = await res.json();
        if (!d.ok) {
            errEl.textContent = d.error || 'エラーが発生しました';
            return;
        }
        location.reload();
    } catch (e) {
        errEl.textContent = '通信エラー: ' + e.message;
    }
}

async function logoutStudio() {
    await fetch('?studio_api=logout', { method: 'POST' });
    location.reload();
}

<?php if ($isLoggedIn): ?>
let ADMIN_KEY = <?= json_encode((string) $authData['admin_key']) ?>;
let RO_KEY = <?= json_encode((string) $authData['readonly_key']) ?>;
const CGI_URL = 'api/rustdb.cgi';
const PUBLIC_ENDPOINT = <?= json_encode($publicCgiEndpoint) ?>;

const QUERY_PRESETS = {
    find_all: {
        action: "find",
        collection: "players",
        filter: {},
        sort: { "stats.level": -1 },
        limit: 20
    },
    find_mql: {
        action: "find",
        collection: "players",
        filter: {
            "stats.level": { "$gte": 30 },
            "tags": "mage"
        },
        projection: { "name": 1, "guild": 1, "stats": 1, "tags": 1 },
        sort: { "stats.level": -1 }
    },
    find_ix: {
        action: "findOne",
        collection: "players",
        filter: {
            "email": "chloe@example.jp"
        }
    },
    insert_one: {
        action: "insertOne",
        collection: "players",
        document: {
            "name": "レン",
            "email": "ren_" + Math.floor(Math.random() * 9000 + 1000) + "@example.jp",
            "guild": "Emerald",
            "stats": { "level": 39, "hp": 2450, "gold": 1800 },
            "tags": ["archer", "scout"]
        }
    },
    update_ops: {
        action: "updateOne",
        collection: "players",
        filter: { "email": "bob@example.jp" },
        update: {
            "$inc": { "stats.level": 1, "stats.gold": 500 },
            "$addToSet": { "tags": "elite" }
        }
    },
    agg_group: {
        action: "aggregate",
        collection: "players",
        pipeline: [
            {
                "$group": {
                    "_id": "$guild",
                    "member_count": { "$count": 1 },
                    "avg_level": { "$avg": "$stats.level" },
                    "total_gold": { "$sum": "$stats.gold" },
                    "max_level": { "$max": "$stats.level" }
                }
            },
            { "$sort": { "total_gold": -1 } }
        ]
    },
    agg_unwind: {
        action: "aggregate",
        collection: "players",
        pipeline: [
            { "$unwind": "$tags" },
            {
                "$group": {
                    "_id": "$tags",
                    "players_with_tag": { "$count": 1 },
                    "holders": { "$push": "$name" }
                }
            },
            { "$sort": { "players_with_tag": -1 } }
        ]
    },
    delete_one: {
        action: "deleteOne",
        collection: "players",
        filter: { "guild": "Emerald" }
    }
};

function esc(s) {
    return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function switchTab(tab) {
    document.getElementById('tabPaneQuery').style.display = (tab === 'query') ? 'block' : 'none';
    document.getElementById('tabPaneApi').style.display = (tab === 'api') ? 'block' : 'none';
    document.getElementById('tabBtnQuery').classList.toggle('active', tab === 'query');
    document.getElementById('tabBtnApi').classList.toggle('active', tab === 'api');
    if (tab === 'api') renderSnippets();
}

function loadPreset(key) {
    const p = QUERY_PRESETS[key];
    if (!p) return;
    document.getElementById('queryEditor').value = JSON.stringify(p, null, 2);
}

async function callRustDb(payload) {
    const t0 = performance.now();
    const res = await fetch(CGI_URL, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-API-Key': ADMIN_KEY
        },
        body: JSON.stringify(payload),
        cache: 'no-store'
    });
    const httpMs = performance.now() - t0;
    const text = await res.text();
    let data;
    try {
        data = JSON.parse(text);
    } catch (_) {
        throw new Error(`HTTP ${res.status}: ${text.slice(0, 180)}`);
    }
    return { httpMs, status: res.status, data };
}

async function checkEnginePing() {
    const badge = document.getElementById('engineBadge');
    try {
        const { httpMs, data } = await callRustDb({ action: 'ping' });
        if (data.ok) {
            badge.className = 'pill pill-ok';
            badge.textContent = `${data.result.engine} 稼働中 (往復 ${httpMs.toFixed(1)}ms)`;
        } else {
            badge.className = 'pill pill-warn';
            badge.textContent = 'エラー: ' + (data.error || '');
        }
    } catch (e) {
        badge.className = 'pill pill-warn';
        badge.textContent = 'CGI接続失敗: ' + e.message;
    }
}

async function refreshCollections() {
    const box = document.getElementById('collectionList');
    try {
        const { data } = await callRustDb({ action: 'listCollections' });
        if (!data.ok) {
            box.innerHTML = `<div class="msg-err">${esc(data.error)}</div>`;
            return;
        }
        const cols = data.result.collections || [];
        if (cols.length === 0) {
            box.innerHTML = `<div style="font-size:0.82rem; color:var(--muted);">まだコレクションがありません。「サンプルRPGデータを投入」を押すとすぐ試せます。</div>`;
            return;
        }
        box.innerHTML = cols.map(c => {
            const idxHtml = (c.indexes || []).map(ix =>
                `<span class="idx-tag" title="${ix.unique ? 'UNIQUE' : 'INDEX'}">${esc(ix.field)}${ix.unique ? ' (U)' : ''}</span>`
            ).join('');
            const kb = (c.size_bytes / 1024).toFixed(1);
            return `
                <div class="col-card">
                    <div class="col-head">
                        <span style="cursor:pointer; color:#6ee7b7;" onclick="browseCollection('${esc(c.name)}')">${esc(c.name)}</span>
                        <button class="btn-danger btn-sm" style="padding:2px 7px; font-size:0.7rem;" onclick="dropCol('${esc(c.name)}')">削除</button>
                    </div>
                    <div class="col-meta">${c.count} 件 / ${kb} KB</div>
                    <div class="idx-tags">${idxHtml}</div>
                </div>
            `;
        }).join('');
    } catch (e) {
        box.innerHTML = `<div class="msg-err">${esc(e.message)}</div>`;
    }
}

function browseCollection(colName) {
    switchTab('query');
    document.getElementById('queryEditor').value = JSON.stringify({
        action: 'find',
        collection: colName,
        filter: {},
        limit: 25
    }, null, 2);
    executeEditorQuery();
}

async function dropCol(colName) {
    if (!confirm(`コレクション "${colName}" を削除しますか？`)) return;
    await callRustDb({ action: 'dropCollection', collection: colName });
    refreshCollections();
}

async function createIndexFromSidebar() {
    const col = document.getElementById('idxColInput').value.trim();
    const field = document.getElementById('idxFieldInput').value.trim();
    const unique = document.getElementById('idxUniqueCheck').checked;
    if (!col || !field) {
        alert('コレクション名とフィールド名を入力してください');
        return;
    }
    const { data } = await callRustDb({ action: 'createIndex', collection: col, field, unique });
    if (!data.ok) {
        alert('インデックス作成エラー: ' + data.error);
        return;
    }
    document.getElementById('idxFieldInput').value = '';
    refreshCollections();
}

async function seedSampleData() {
    await callRustDb({ action: 'dropCollection', collection: 'players' });
    await callRustDb({ action: 'dropCollection', collection: 'items' });

    await callRustDb({
        action: 'insertMany',
        collection: 'players',
        documents: [
            { name: 'アリス', email: 'alice@example.jp', guild: 'Crimson', stats: { level: 48, hp: 3100, gold: 2400 }, tags: ['mage', 'leader'] },
            { name: 'ボブ',   email: 'bob@example.jp',   guild: 'Crimson', stats: { level: 29, hp: 4200, gold: 850 },  tags: ['warrior', 'tank'] },
            { name: 'クロエ', email: 'chloe@example.jp', guild: 'Azure',   stats: { level: 55, hp: 2850, gold: 5200 }, tags: ['rogue', 'mage'] },
            { name: 'ダイキ', email: 'daiki@example.jp', guild: 'Azure',   stats: { level: 34, hp: 3600, gold: 1300 }, tags: ['cleric', 'support'] },
            { name: 'エレナ', email: 'elena@example.jp', guild: 'Crimson', stats: { level: 61, hp: 3900, gold: 7400 }, tags: ['mage', 'archmage'] }
        ]
    });
    await callRustDb({ action: 'createIndex', collection: 'players', field: 'email', unique: true });
    await callRustDb({ action: 'createIndex', collection: 'players', field: 'guild', unique: false });

    await callRustDb({
        action: 'insertMany',
        collection: 'items',
        documents: [
            { code: 'SW-01', title: '紅蓮の長剣', rarity: 'SSR', atk: 185, price: 4500 },
            { code: 'ST-02', title: '蒼穹の杖',   rarity: 'SSR', atk: 210, price: 5200 },
            { code: 'PT-01', title: '上級回復薬', rarity: 'R',   atk: 0,   price: 120 }
        ]
    });
    await callRustDb({ action: 'createIndex', collection: 'items', field: 'code', unique: true });

    await refreshCollections();
    loadPreset('find_mql');
    await executeEditorQuery();
}

async function executeEditorQuery() {
    const out = document.getElementById('queryResult');
    const metrics = document.getElementById('queryMetrics');
    let payload;
    try {
        payload = JSON.parse(document.getElementById('queryEditor').value);
    } catch (e) {
        out.textContent = 'JSON構文エラー: ' + e.message;
        return;
    }

    out.textContent = '実行中...';
    try {
        const { httpMs, data } = await callRustDb(payload);
        const planClass = String(data.plan || '').startsWith('IXSCAN') ? 'pill-ix' : 'pill-ok';
        metrics.innerHTML = data.ok
            ? `<span class="pill ${planClass}">Plan: ${esc(data.plan)}</span>
               <span>走査ドキュメント数: <strong>${data.docs_examined}</strong></span>
               <span>Rust 計算時間: <strong>${data.compute_ms} ms</strong></span>
               <span>HTTP 往復合計: <strong>${httpMs.toFixed(1)} ms</strong></span>`
            : `<span class="pill pill-warn">エラー応答</span>`;
        out.textContent = JSON.stringify(data, null, 2);

        if (['insertOne', 'insertMany', 'deleteOne', 'deleteMany', 'createIndex', 'dropIndex', 'dropCollection'].includes(payload.action)) {
            refreshCollections();
        }
    } catch (e) {
        out.textContent = '通信エラー: ' + e.message;
    }
}

async function updateSecurity(patch) {
    const st = document.getElementById('secStatus');
    st.textContent = '更新中...';
    const res = await fetch('?studio_api=update_security', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...patch, csrf: CSRF_TOKEN })
    });
    const d = await res.json();
    if (!d.ok) {
        alert(d.error || '更新エラー');
        st.textContent = '';
        return;
    }
    ADMIN_KEY = d.admin_key;
    RO_KEY = d.readonly_key;
    document.getElementById('adminKeyBox').value = ADMIN_KEY;
    document.getElementById('roKeyBox').value = RO_KEY;
    st.textContent = 'セキュリティ設定を保存しました。';
    renderSnippets();
}

function copyInput(id) {
    const el = document.getElementById(id);
    navigator.clipboard?.writeText(el.value);
}

function renderSnippets() {
    const box = document.getElementById('snippetBox');
    box.textContent =
`// 1. フロントエンド / 外部JSからの検索例 (Read-Only Key 使用)
const res = await fetch("${PUBLIC_ENDPOINT}", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-API-Key": "${RO_KEY}"
  },
  body: JSON.stringify({
    action: "find",
    collection: "players",
    filter: { "stats.level": { "$gte": 30 } },
    sort: { "stats.level": -1 },
    limit: 10
  })
});
const data = await res.json();

# 2. 外部サーバー / CLI (cURL) からの書き込み例 (Admin Key 使用)
curl -X POST "${PUBLIC_ENDPOINT}" \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: ${ADMIN_KEY}" \\
  -d '{"action":"insertOne","collection":"players","document":{"name":"Ken","stats":{"level":42}}}'

// 3. 同一・別サーバーの PHP 8.x からの利用例 (同梱 RustDocClient.php)
require_once __DIR__ . '/RustDocClient.php';
$db = new RustDocClient('${PUBLIC_ENDPOINT}', '${ADMIN_KEY}');
$topPlayers = $db->collection('players')->find(
    ['stats.level' => ['$gte' => 30]],
    ['sort' => ['stats.level' => -1], 'limit' => 10]
);`;
}

loadPreset('find_mql');
checkEnginePing();
refreshCollections();
<?php endif; ?>
</script>
</body>
</html>
