/*
  unlocker -- Shared Sleek Embedded Web UI & Localhost JSON IPC Server
  Used by:
    - macOS native WKWebView GUI (src/gui/macos_gui.mm)
    - Linux GUI (GTK/WebKitGTK or browser-hosted fallback)
    - Cross-platform CLI `unlocker ui --web [path]`
  Binds strictly to 127.0.0.1 with an ephemeral port and per-session random CSRF token.
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#include "../../include/unlocker/engine.hpp"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <shellapi.h>
#  ifdef _MSC_VER
#    pragma comment(lib, "ws2_32.lib")
#    pragma comment(lib, "shell32.lib")
#  endif
#else
#  include <arpa/inet.h>
#  include <netinet/in.h>
#  include <sys/socket.h>
#  include <unistd.h>
#endif

namespace unlocker {
namespace webui {

inline const char* GetHtmlDocument() {
    static const std::string kHtml = std::string(R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Unlocker — Cross-Platform File &amp; MMF Unlocker</title>
<style>
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --surface-2: #f1f5f9;
    --border: #e5e7eb;
    --text: #111827;
    --muted: #6b7280;
    --accent: #10b981;
    --accent-hover: #059669;
    --green: #10b981;
    --amber: #d97706;
    --red: #dc2626;
    --purple: #7c3aed;
    --cyan: #0284c7;
    --radius: 14px;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI Variable", "Segoe UI", Inter, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    font-size: 13.5px;
    line-height: 1.45;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 20px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    -webkit-app-region: drag;
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .logo {
    width: 32px; height: 32px; border-radius: 9px;
    background: linear-gradient(135deg, #3b5bff, #7c3aed 52%, #06b6d4);
    display: flex; align-items: center; justify-content: center;
    font-weight: 800; font-size: 16px; color: #fff;
    box-shadow: 0 4px 12px rgba(59,91,255,0.28);
  }
  .brand h1 { font-size: 16px; font-weight: 700; letter-spacing: -0.2px; }
  .brand small { color: var(--muted); font-size: 11.5px; display: block; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 4px 10px; border-radius: 999px;
    font-size: 11.5px; font-weight: 600;
    background: var(--surface-2); border: 1px solid var(--border); color: var(--muted);
  }
  .pill.ok { color: #059669; border-color: rgba(16,185,129,0.35); background: #ecfdf5; }
  .pill.warn { color: #b45309; border-color: rgba(245,158,11,0.35); background: #fef3c7; }
  .pill.danger { color: #dc2626; border-color: rgba(239,68,68,0.35); background: #fee2e2; }
  .pill.purple { color: #6d28d9; border-color: rgba(139,92,246,0.35); background: #ede9fe; }
  .pill.cyan { color: #0369a1; border-color: rgba(14,165,233,0.35); background: #e0f2fe; }
  main { flex: 1; padding: 18px 20px; display: flex; flex-direction: column; gap: 14px; max-width: 1280px; width: 100%; margin: 0 auto; }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 14px 16px;
    box-shadow: 0 2px 10px rgba(15, 23, 42, 0.04);
  }
  .path-row { display: flex; gap: 8px; align-items: center; }
  input[type="text"] {
    flex: 1; background: var(--bg); color: var(--text);
    border: 1px solid var(--border); border-radius: 8px;
    padding: 9px 12px; font-size: 13.5px; outline: none;
    transition: border-color .15s;
  }
  input[type="text"]:focus { border-color: var(--accent); }
  button {
    cursor: pointer; border: 1px solid var(--border); border-radius: 8px;
    padding: 8px 14px; font-size: 13px; font-weight: 600;
    background: var(--surface-2); color: var(--text);
    transition: all .15s; display: inline-flex; align-items: center; gap: 6px;
  }
  button:hover { border-color: #3b4c6b; background: #222e42; }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button.primary { background: linear-gradient(135deg, #3b5bff, #7c3aed 52%, #06b6d4); border: none; color: #fff; }
  button.primary:hover { filter: brightness(1.06); }
  button.success { background: #10b981; border-color: #10b981; color: #fff; }
  button.success:hover { background: #059669; }
  button.danger { background: #fef2f2; border-color: #fca5a5; color: #dc2626; }
  button.danger:hover { background: #fee2e2; }
  .controls-bar {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 10px; margin-top: 12px;
  }
  .segmented {
    display: inline-flex; background: var(--bg); border: 1px solid var(--border);
    border-radius: 9px; padding: 3px; gap: 3px;
  }
  .segmented button {
    border: none; background: transparent; padding: 6px 12px; border-radius: 6px;
    color: var(--muted); font-size: 12.5px;
  }
  .segmented button.active { background: var(--accent); color: #fff; }
  .options-row { display: flex; flex-wrap: wrap; gap: 14px; align-items: center; color: var(--muted); font-size: 12.5px; }
  .options-row label { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
  .layers {
    display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px;
  }
  .layer-chip {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 9px;
    padding: 9px 11px; display: flex; flex-direction: column; gap: 2px;
    opacity: 0.55; transition: all .2s;
  }
  .layer-chip.ran { opacity: 1; border-color: var(--accent); background: rgba(59,130,246,0.1); }
  .layer-chip.hit { opacity: 1; border-color: var(--green); background: rgba(16,185,129,0.12); }
  .layer-chip strong { font-size: 12px; }
  .layer-chip span { font-size: 11px; color: var(--muted); }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 12.8px; }
  th, td { text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.4px; }
  tr:hover td { background: rgba(255,255,255,0.02); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
  .empty { text-align: center; padding: 34px 16px; color: var(--muted); }
  .warn-box {
    background: rgba(245,158,11,0.1); border: 1px solid rgba(245,158,11,0.35);
    color: #fde68a; border-radius: 9px; padding: 9px 12px; font-size: 12.5px;
    display: none;
  }
  .actions-footer { display: flex; flex-wrap: wrap; gap: 8px; justify-content: space-between; align-items: center; }
  .btn-group { display: flex; flex-wrap: wrap; gap: 8px; }
  pre.log {
    background: var(--bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 10px 12px; max-height: 180px; overflow: auto;
    font-size: 11.8px; color: #93c5fd; display: none;
  }
  .drop-active { outline: 2px dashed var(--accent); outline-offset: -4px; }
  @media (max-width: 820px) { .layers { grid-template-columns: repeat(2, 1fr); } }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo">U</div>
    <div>
      <h1>Unlocker</h1>
      <small id="subtitle">Cross-Platform Multi-Layer File, MMF &amp; Library Unlocker</small>
    </div>
  </div>
  <div style="display:flex;gap:8px;align-items:center;">
    <select id="langSelect" onchange="setLang(this.value)" style="background:var(--surface-2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:4px 8px;font-size:12px;font-weight:600;outline:none;">
      <option value="zh-CN">简体中文</option>
      <option value="zh-TW">繁體中文</option>
      <option value="en">English</option>
      <option value="ja">日本語</option>
      <option value="ko">한국어</option>
      <option value="es">Español</option>
      <option value="de">Deutsch</option>
    </select>
    <span class="pill cyan" id="platformBadge">Platform</span>
    <span class="pill" id="statusBadge">Ready</span>
  </div>
</header>

<main id="dropZone">
  <div class="card">
    <div class="path-row">
      <input type="text" id="targetPath" placeholder="Enter or drop a locked file, folder, mount point, or library path..." />
      <button id="btnBrowse" style="display:none" onclick="browseNative()" data-t="browse">Browse...</button>
      <button class="primary" id="btnScan" onclick="runAction('inspect')" data-t="check">Check Locks</button>
    </div>

    <div class="controls-bar" style="display:none">
      <div class="segmented" id="modeGroup">
        <button data-mode="auto" class="active" onclick="setMode('auto')" data-t="mode_auto">Auto (Multi-Layer)</button>
        <button data-mode="fast" onclick="setMode('fast')" data-t="mode_fast">Fast (Layer 1)</button>
        <button data-mode="deep" onclick="setMode('deep')" data-t="mode_deep">Deep (All + Orphan MMF)</button>
      </div>
      <div class="options-row">
        <label><input type="checkbox" id="optForceUnmap" /> <span data-t="opt_force">Force Unmap (.dll/.so/.dylib)</span></label>
        <label><input type="checkbox" id="optKill" /> <span data-t="opt_kill">Allow Kill Fallback (L5)</span></label>
        <label><input type="checkbox" id="optDryRun" /> <span data-t="opt_dry">Dry Run</span></label>
      </div>
    </div>
  </div>

  <div class="warn-box" id="warnBox"></div>

  <div class="layers" style="display:none">
    <div class="layer-chip" id="L1"><strong data-t="l1">L1 · Fast Probe</strong><span>RM / Same-UID FD</span></div>
    <div class="layer-chip" id="L2"><strong data-t="l2">L2 · Handle Table</strong><span>FDs, CWD, Sections, flock</span></div>
    <div class="layer-chip" id="L3"><strong data-t="l3">L3 · Orphan MMF</strong><span>Full-Process VA / mmap</span></div>
    <div class="layer-chip" id="L4"><strong data-t="l4">L4 · Modules &amp; Svc</strong><span>DLL/.so/.dylib &amp; .sys</span></div>
    <div class="layer-chip" id="L5"><strong data-t="l5">L5 · Escalation</strong><span>Graceful / Force Kill</span></div>
  </div>

  <div class="card" id="resultsCard" style="display:none;flex:1;flex-direction:column;gap:12px;">
    <div class="actions-footer">
      <div class="btn-group">
        <button class="success" id="btnUnlock" onclick="runAction('unlock')" data-t="btn_unlock">Unlock All</button>
        <button class="danger" id="btnDelete" onclick="runAction('delete')" data-t="btn_delete">Unlock &amp; Force Delete</button>
        <button id="btnRename" onclick="promptRename()" data-t="btn_rename">Rename</button>
        <button id="btnMove" onclick="promptMove()" data-t="btn_move">Move</button>
        <button class="danger" id="btnKill" onclick="runAction('kill')" data-t="btn_kill">Kill Holders</button>
      </div>
      <div class="btn-group" style="display:none">
        <div class="segmented" id="viewGroup">
          <button data-view="locks" class="active" onclick="setView('locks')" data-t="view_locks">All Locks</button>
          <button data-view="process" onclick="setView('process')" data-t="view_proc">By Program</button>
          <button data-view="file" onclick="setView('file')" data-t="view_file">By File</button>
        </div>
        <button onclick="toggleJson()" data-t="btn_json">JSON</button>
        <button onclick="copyJson()" data-t="btn_copy">Copy</button>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead id="tableHead">
          <tr>
            <th>PID</th>
            <th data-t="th_proc">Process</th>
            <th data-t="th_kind">Lock Kind</th>
            <th data-t="th_layer">Layer / Accuracy</th>
            <th data-t="th_addr">Handle / Base</th>
            <th data-t="th_detail">Locked Path &amp; Detail</th>
            <th data-t="th_act">Action</th>
          </tr>
        </thead>
        <tbody id="lockRows">
          <tr><td colspan="7" class="empty" data-t="empty_init">Enter a path above or drag &amp; drop a file/folder here, then click Check Locks.</td></tr>
        </tbody>
      </table>
    </div>

    <pre class="log" id="jsonLog" style="display:none"></pre>
  </div>
</main>

<script>
)HTML") + std::string(R"HTML(const UI_I18N = {
  en: {
    sub: "Cross-Platform Multi-Layer File, MMF & Library Unlocker (C++20 Parallel)",
    ph: "Enter or drop a locked file, folder, mount point, or library path...",
    browse: "Browse...", check: "Check Locks",
    mode_auto: "Auto (Multi-Layer)", mode_fast: "Fast (Layer 1)", mode_deep: "Deep (All + Orphan MMF)",
    opt_force: "Force Unmap (.dll/.so/.dylib)", opt_kill: "Allow Kill Fallback (L5)", opt_dry: "Dry Run",
    l1: "L1 · Fast Probe", l2: "L2 · Handle Table", l3: "L3 · Orphan MMF", l4: "L4 · Modules & Svc", l5: "L5 · Escalation",
    btn_unlock: "Unlock All", btn_delete: "Force Delete", btn_rename: "Rename", btn_move: "Move", btn_kill: "Kill Holders",
    view_locks: "All Locks", view_proc: "By Program", view_file: "By File", btn_json: "JSON", btn_copy: "Copy",
    th_proc: "Process", th_kind: "Lock Kind", th_layer: "Layer / Accuracy", th_addr: "Handle / Base", th_detail: "Locked Path & Detail", th_act: "Action",
    empty_init: "Enter a path above and click Check Locks.", empty_none: "No active locks detected on this target.",
    ready: "Ready", working: "Scanning / Working...", copied: "JSON copied", unlock_one: "Unlock", protected: "Protected"
  },
  "zh-CN": {
    sub: "全平台多层文件、孤立 MMF 与动态库解锁工具 (C++20 协程并行)",
    ph: "输入或拖放被占用的文件、文件夹、挂载点或动态库路径...",
    browse: "浏览...", check: "检查占用",
    mode_auto: "智能模式 (多层)", mode_fast: "快速模式 (Layer 1)", mode_deep: "深度模式 (全层 + 孤立 MMF)",
    opt_force: "强制卸载常驻动态库", opt_kill: "允许结束进程兜底 (L5)", opt_dry: "仅模拟",
    l1: "L1 · 快速探针", l2: "L2 · 句柄表", l3: "L3 · 孤立 MMF", l4: "L4 · 动态库/服务", l5: "L5 · 进程兜底",
    btn_unlock: "全部解锁", btn_delete: "解锁并强删", btn_rename: "重命名", btn_move: "移动", btn_kill: "结束占用进程",
    view_locks: "全部明细", view_proc: "按占用程序", view_file: "按被占用文件", btn_json: "JSON", btn_copy: "复制",
    th_proc: "占用程序", th_kind: "占用类型", th_layer: "层级 / 精度", th_addr: "句柄 / 基址", th_detail: "被占用路径与详情", th_act: "操作",
    empty_init: "请输入路径后点击“检查占用”。", empty_none: "未检测到任何程序占用此目标。",
    ready: "就绪", working: "并行扫描/执行中...", copied: "JSON 已复制", unlock_one: "解锁", protected: "受保护"
  },
  "zh-TW": {
    sub: "全平台多層檔案、孤立 MMF 與動態庫解鎖工具 (C++20 協程平行)",
    ph: "輸入或拖曳被鎖定的檔案、資料夾、掛載點或動態庫路徑...",
    browse: "瀏覽...", check: "檢查鎖定",
    mode_auto: "智慧模式 (多層)", mode_fast: "快速模式 (Layer 1)", mode_deep: "深度模式 (全層 + 孤立 MMF)",
    opt_force: "強制卸載常駐動態庫", opt_kill: "允許結束處理程序 (L5)", opt_dry: "僅模擬",
    l1: "L1 · 快速探針", l2: "L2 · 控制碼表", l3: "L3 · 孤立 MMF", l4: "L4 · 動態庫/服務", l5: "L5 · 程式兜底",
    btn_unlock: "全部解鎖", btn_delete: "解鎖並強刪", btn_rename: "重新命名", btn_move: "移動", btn_kill: "結束鎖定程式",
    view_locks: "全部明細", view_proc: "依鎖定程式", view_file: "依被鎖檔案", btn_json: "JSON", btn_copy: "複製",
    th_proc: "鎖定程式", th_kind: "鎖定類型", th_layer: "層級 / 精度", th_addr: "控制碼 / 位址", th_detail: "被鎖路徑與詳情", th_act: "操作",
    empty_init: "請輸入路徑後點擊「檢查鎖定」。", empty_none: "未偵測到任何程式鎖定此目標。",
    ready: "就緒", working: "平行掃描/執行中...", copied: "JSON 已複製", unlock_one: "解鎖", protected: "受保護"
  },
  ja: {
    sub: "マルチプラットフォーム ファイル・孤立 MMF・ライブラリ解除ツール (C++20 並列)",
    ph: "ロックされたファイル、フォルダ、マウントポイントのパスを入力...",
    browse: "参照...", check: "ロック確認",
    mode_auto: "自動 (多層)", mode_fast: "高速 (Layer 1)", mode_deep: "詳細 (全層 + 孤立 MMF)",
    opt_force: "固定ライブラリ強制解除", opt_kill: "プロセス終了許可 (L5)", opt_dry: "ドライラン",
    l1: "L1 · 高速検査", l2: "L2 · ハンドル表", l3: "L3 · 孤立 MMF", l4: "L4 · ライブラリ", l5: "L5 · 終了処理",
    btn_unlock: "すべて解除", btn_delete: "強制削除", btn_rename: "名前変更", btn_move: "移動", btn_kill: "プロセス終了",
    view_locks: "すべてのロック", view_proc: "プロセス別", view_file: "ファイル別", btn_json: "JSON", btn_copy: "コピー",
    th_proc: "プロセス", th_kind: "種別", th_layer: "層 / 精度", th_addr: "ハンドル / アドレス", th_detail: "対象パス・詳細", th_act: "操作",
    empty_init: "パスを入力して「ロック確認」をクリックしてください。", empty_none: "アクティブなロックは検出されませんでした。",
    ready: "準備完了", working: "並列スキャン中...", copied: "コピーしました", unlock_one: "解除", protected: "保護対象"
  },
  ko: {
    sub: "크로스 플랫폼 다중 계층 파일·MMF·라이브러리 잠금 해제 도구 (C++20 병렬)",
    ph: "잠긴 파일, 폴더, 마운트 지점 또는 라이브러리 경로 입력...",
    browse: "찾아보기...", check: "잠금 확인",
    mode_auto: "자동 (다중 계층)", mode_fast: "빠름 (Layer 1)", mode_deep: "정밀 (전체 + 고아 MMF)",
    opt_force: "고정 라이브러리 강제 해제", opt_kill: "프로세스 종료 허용 (L5)", opt_dry: "시뮬레이션",
    l1: "L1 · 빠른 탐색", l2: "L2 · 핸들 테이블", l3: "L3 · 고아 MMF", l4: "L4 · 모듈/서비스", l5: "L5 · 종료 처리",
    btn_unlock: "모두 해제", btn_delete: "강제 삭제", btn_rename: "이름 변경", btn_move: "이동", btn_kill: "프로세스 종료",
    view_locks: "전체 잠금", view_proc: "프로그램별", view_file: "파일별", btn_json: "JSON", btn_copy: "복사",
    th_proc: "프로세스", th_kind: "잠금 유형", th_layer: "계층 / 정확도", th_addr: "핸들 / 주소", th_detail: "경로 및 상세", th_act: "작업",
    empty_init: "경로를 입력하고 '잠금 확인'을 클릭하세요.", empty_none: "활성 잠금이 감지되지 않았습니다.",
    ready: "준비됨", working: "병렬 검사 중...", copied: "JSON 복사됨", unlock_one: "해제", protected: "보호됨"
  },
  es: {
    sub: "Desbloqueador Multicapa de Archivos, MMF y Librerías (C++20 Paralelo)",
    ph: "Introduce una ruta de archivo, carpeta, montaje o librería bloqueada...",
    browse: "Examinar...", check: "Revisar bloqueos",
    mode_auto: "Auto (Multicapa)", mode_fast: "Rápido (Capa 1)", mode_deep: "Profundo (Todo + MMF)",
    opt_force: "Forzar desmapeo lib", opt_kill: "Permitir terminar (L5)", opt_dry: "Simular",
    l1: "L1 · Sonda rápida", l2: "L2 · Tabla handles", l3: "L3 · MMF huérfanos", l4: "L4 · Módulos", l5: "L5 · Escalado",
    btn_unlock: "Desbloquear", btn_delete: "Eliminar", btn_rename: "Renombrar", btn_move: "Mover", btn_kill: "Terminar proc.",
    view_locks: "Todos", view_proc: "Por programa", view_file: "Por archivo", btn_json: "JSON", btn_copy: "Copiar",
    th_proc: "Proceso", th_kind: "Tipo", th_layer: "Capa / Precisión", th_addr: "Handle / Base", th_detail: "Ruta y detalle", th_act: "Acción",
    empty_init: "Introduce una ruta y pulsa Revisar bloqueos.", empty_none: "No se detectaron bloqueos activos.",
    ready: "Listo", working: "Escaneando en paralelo...", copied: "JSON copiado", unlock_one: "Desbloquear", protected: "Protegido"
  },
  de: {
    sub: "Plattformübergreifender Mehrschicht-Datei- & MMF-Entsperrer (C++20 Parallel)",
    ph: "Gesperrten Datei-, Ordner-, Mount- oder Bibliothekspfad eingeben...",
    browse: "Durchsuchen...", check: "Sperren prüfen",
    mode_auto: "Auto (Mehrschicht)", mode_fast: "Schnell (Ebene 1)", mode_deep: "Tief (Alle + MMF)",
    opt_force: "Lib zwangs-entmappen", opt_kill: "Prozess-Abbruch (L5)", opt_dry: "Testlauf",
    l1: "L1 · Schnellprüfung", l2: "L2 · Handle-Tabelle", l3: "L3 · Verwaiste MMF", l4: "L4 · Module", l5: "L5 · Eskalation",
    btn_unlock: "Entsperren", btn_delete: "Löschen", btn_rename: "Umbenennen", btn_move: "Verschieben", btn_kill: "Beenden",
    view_locks: "Alle Sperren", view_proc: "Nach Programm", view_file: "Nach Datei", btn_json: "JSON", btn_copy: "Kopieren",
    th_proc: "Prozess", th_kind: "Typ", th_layer: "Ebene / Genauigkeit", th_addr: "Handle / Basis", th_detail: "Pfad & Details", th_act: "Aktion",
    empty_init: "Pfad eingeben und auf Sperren prüfen klicken.", empty_none: "Keine aktiven Sperren gefunden.",
    ready: "Bereit", working: "Paralleler Scan läuft...", copied: "JSON kopiert", unlock_one: "Entsperren", protected: "Geschützt"
  }
};
let currentLang = 'en';
let currentView = 'locks';
let currentMode = 'auto';
let lastReport = null;
const urlParams = new URLSearchParams(window.location.search);
const API_TOKEN = urlParams.get('token') || '';
const IS_WKWEBVIEW = !!(window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.unlocker);

function detectUiLang() {
  const saved = (() => { try { return localStorage.getItem('unlocker_ui_lang'); } catch(_) { return null; } })();
  if (saved && UI_I18N[saved]) return saved;
  const nav = (navigator.language || 'en').toLowerCase();
  if (nav.startsWith('zh-tw') || nav.startsWith('zh-hk') || nav.startsWith('zh-hant')) return 'zh-TW';
  if (nav.startsWith('zh')) return 'zh-CN';
  if (nav.startsWith('ja')) return 'ja';
  if (nav.startsWith('ko')) return 'ko';
  if (nav.startsWith('es')) return 'es';
  if (nav.startsWith('de')) return 'de';
  return 'en';
}
function tr(k) { return (UI_I18N[currentLang] && UI_I18N[currentLang][k]) || UI_I18N.en[k] || k; }
function setLang(l) {
  currentLang = UI_I18N[l] ? l : 'en';
  try { localStorage.setItem('unlocker_ui_lang', currentLang); } catch(_) {}
  document.getElementById('langSelect').value = currentLang;
  document.getElementById('subtitle').textContent = tr('sub');
  document.getElementById('targetPath').placeholder = tr('ph');
  document.querySelectorAll('[data-t]').forEach(el => { el.textContent = tr(el.getAttribute('data-t')); });
  if (lastReport) renderReport(lastReport);
  else setStatus(tr('ready'), '');
}
function setView(v) {
  currentView = v;
  document.querySelectorAll('#viewGroup button').forEach(b => b.classList.toggle('active', b.dataset.view === v));
  if (lastReport) renderReport(lastReport);
}
)HTML") + std::string(R"HTML(
if (IS_WKWEBVIEW) {
  document.getElementById('btnBrowse').style.display = 'inline-flex';
}
setLang(detectUiLang());

function setMode(m) {
  currentMode = m;
  document.querySelectorAll('#modeGroup button').forEach(b => {
    b.classList.toggle('active', b.dataset.mode === m);
  });
}

function setStatus(text, cls) {
  const el = document.getElementById('statusBadge');
  el.textContent = text;
  el.className = 'pill ' + (cls || '');
}

function escapeHtml(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function kindBadge(lock) {
  if (lock.is_orphan_mmf) return '<span class="pill purple">ORPHAN MMF</span>';
  const map = {
    file_handle: ['FILE HANDLE', 'cyan'],
    mmf_section: ['MMF SECTION', 'purple'],
    mmf_view: ['MMF VIEW', 'purple'],
    loaded_module: ['MODULE', 'warn'],
    executable_image: ['EXE', 'danger'],
    current_directory: ['CWD', 'warn'],
    kernel_service: ['SERVICE', 'danger'],
    advisory_lock: ['FLOCK', 'warn'],
    restart_manager: ['RM PROBE', '']
  };
  const pair = map[lock.kind] || [lock.kind, ''];
  return `<span class="pill ${pair[1]}">${escapeHtml(pair[0])}</span>`;
}

function renderReport(data) {
  lastReport = data;
  const rep = data.unlock_report ? data.unlock_report : data;
  if (rep.platform) document.getElementById('platformBadge').textContent = rep.platform.toUpperCase();

  // Warnings
  const warnBox = document.getElementById('warnBox');
  const warns = (rep.warnings || []).slice();
  if (data.error_message) warns.unshift('Operation error: ' + data.error_message);
  if (warns.length) {
    warnBox.style.display = 'block';
    warnBox.innerHTML = warns.map(w => '<div>&#9888; ' + escapeHtml(w) + '</div>').join('');
  } else {
    warnBox.style.display = 'none';
  }

  // Layers
  const mapId = {
    layer1_fast_probe: 'L1',
    layer2_handle_scan: 'L2',
    layer3_memory_map_scan: 'L3',
    layer4_module_service: 'L4',
    layer5_process_kill: 'L5'
  };
  Object.values(mapId).forEach(id => { document.getElementById(id).className = 'layer-chip'; });
  (rep.layers_executed || []).forEach(l => {
    const id = mapId[l];
    if (id) document.getElementById(id).classList.add('ran');
  });
  const locks = rep.discovered_locks || rep.locks || [];
  const rc = document.getElementById('resultsCard');
  if (rc) rc.style.display = locks.length > 0 ? 'flex' : 'none';
  locks.forEach(lock => {
    const id = mapId[lock.discovered_by];
    if (id) document.getElementById(id).classList.add('hit');
  });

  // Status
  if (data.operation) {
    setStatus(`${data.operation.toUpperCase()}: ${data.success ? 'SUCCESS' : 'FAILED'} (${rep.elapsed_ms || 0}ms)`, data.success ? 'ok' : 'danger');
  } else if (rep.by_process) {
    setStatus(`${rep.total_locking_processes} proc · ${rep.total_locked_files} file · ${rep.total_locks} lock (${rep.elapsed_ms || 0}ms)`, rep.is_locked ? 'warn' : 'ok');
  } else {
    const n = locks.length;
    if (rep.target_unlocked) setStatus(`Unlocked (${rep.elapsed_ms || 0}ms)`, 'ok');
    else if (n > 0) setStatus(`${n} lock(s) (${rep.elapsed_ms || 0}ms)`, 'warn');
    else setStatus(`0 locks (${rep.elapsed_ms || 0}ms)`, 'ok');
  }

  // Table (supports All Locks, By Program, and By Locked File)
  const tbody = document.getElementById('lockRows');
  if (currentView === 'process' && rep.by_process) {
    if (!rep.by_process.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty">${escapeHtml(tr('empty_none'))}</td></tr>`;
    } else {
      tbody.innerHTML = rep.by_process.map(p => `
        <tr>
          <td class="mono">${p.pid}</td>
          <td><strong>${escapeHtml(p.process_name)}</strong>${p.is_critical_process ? ' <span class="pill danger">CRITICAL</span>' : ''}</td>
          <td>${p.lock_kinds.map(k => `<span class="pill cyan">${escapeHtml(k)}</span>`).join(' ')}</td>
          <td>${p.lock_count} lock(s)</td>
          <td class="mono">${p.locked_files.length} file(s)</td>
          <td>${p.locked_files.map(f => `<div class="mono">${escapeHtml(f)}</div>`).join('')}</td>
          <td>${p.is_critical_process ? escapeHtml(tr('protected')) : `<button style="padding:4px 9px;font-size:11.5px;" onclick="unlockPid(${p.pid})">${escapeHtml(tr('unlock_one'))}</button>`}</td>
        </tr>`).join('');
    }
  } else if (currentView === 'file' && rep.by_file) {
    if (!rep.by_file.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty">${escapeHtml(tr('empty_none'))}</td></tr>`;
    } else {
      tbody.innerHTML = rep.by_file.map(f => `
        <tr>
          <td class="mono">${escapeHtml(f.holder_pids.join(', '))}</td>
          <td><strong>${escapeHtml(f.holder_names.join(', '))}</strong></td>
          <td>${f.lock_kinds.map(k => `<span class="pill purple">${escapeHtml(k)}</span>`).join(' ')}</td>
          <td>${f.lock_count} lock(s)</td>
          <td>-</td>
          <td class="mono">${escapeHtml(f.file_path)}</td>
          <td>-</td>
        </tr>`).join('');
    }
  } else if (!locks.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty">${escapeHtml(tr('empty_none'))}</td></tr>`;
  } else {
    tbody.innerHTML = locks.map(l => `
      <tr>
        <td class="mono">${l.pid}</td>
        <td>
          <strong>${escapeHtml(l.process_name)}</strong>
          ${l.is_critical_process ? ' <span class="pill danger">CRITICAL</span>' : ''}
          <div style="color:var(--muted);font-size:11px;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(l.process_path)}">${escapeHtml(l.process_path)}</div>
        </td>
        <td>${kindBadge(l)}</td>
        <td>
          <div style="font-size:11.5px;">${escapeHtml(l.discovered_by)}</div>
          <div style="color:var(--muted);font-size:11px;">${escapeHtml(l.match_method)}</div>
        </td>
        <td class="mono">${escapeHtml(l.handle_or_address)}</td>
        <td>
          <div style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(l.locked_path)}">${escapeHtml(l.locked_path)}</div>
          <div style="color:var(--muted);font-size:11.5px;">${escapeHtml(l.detail)}</div>
        </td>
        <td>
          ${l.is_critical_process ? `<span style="color:var(--muted);font-size:11.5px;">${escapeHtml(tr('protected'))}</span>` :
            `<button style="padding:4px 9px;font-size:11.5px;" onclick="unlockPid(${l.pid})">${escapeHtml(tr('unlock_one'))}</button>`}
        </td>
      </tr>
    `).join('');
  }

  document.getElementById('jsonLog').textContent = JSON.stringify(data, null, 2);
}

let pendingResolve = null;
window.__unlockerNativeCallback = function(jsonStr) {
  try {
    const obj = JSON.parse(jsonStr);
    if (obj && obj.__picked_path !== undefined) {
      if (obj.__picked_path) {
        document.getElementById('targetPath').value = obj.__picked_path;
        runAction('inspect');
      }
      return;
    }
    if (obj && obj.__init_path !== undefined) {
      document.getElementById('targetPath').value = obj.__init_path;
      if (obj.__platform) document.getElementById('platformBadge').textContent = obj.__platform.toUpperCase();
      if (obj.__init_path) runAction('inspect');
      return;
    }
    if (pendingResolve) { const r = pendingResolve; pendingResolve = null; r(obj); }
    else renderReport(obj);
  } catch (e) {
    setStatus('Parse error: ' + e.message, 'danger');
  }
};

function browseNative() {
  if (IS_WKWEBVIEW) window.webkit.messageHandlers.unlocker.postMessage({ action: 'browse' });
}

async function callBackend(payload) {
  if (IS_WKWEBVIEW) {
    return new Promise(resolve => {
      pendingResolve = resolve;
      window.webkit.messageHandlers.unlocker.postMessage(payload);
    });
  }
  const resp = await fetch('/api/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Unlocker-Token': API_TOKEN },
    body: JSON.stringify(payload)
  });
  return await resp.json();
}

async function runAction(action, extra = {}) {
  const path = document.getElementById('targetPath').value.trim();
  if (!path) { setStatus('Please enter a target path', 'warn'); return; }
  if ((action === 'delete' || action === 'kill') && !document.getElementById('optDryRun').checked) {
    if (!confirm(`Confirm ${action.toUpperCase()} on:\n${path}?`)) return;
  }
  setStatus('Working...', 'cyan');
  try {
    const data = await callBackend({
      action,
      path,
      mode: currentMode,
      force_unmap: document.getElementById('optForceUnmap').checked,
      allow_kill: document.getElementById('optKill').checked,
      dry_run: document.getElementById('optDryRun').checked,
      ...extra
    });
    renderReport(data);
  } catch (e) {
    setStatus('Error: ' + e.message, 'danger');
  }
}

function unlockPid(pid) { runAction('unlock', { pid }); }
function promptRename() {
  const name = prompt('Enter new file/folder name:');
  if (name && name.trim()) runAction('rename', { dest: name.trim() });
}
function promptMove() {
  const dest = prompt('Enter destination full path:');
  if (dest && dest.trim()) runAction('move', { dest: dest.trim() });
}
function toggleJson() {
  const el = document.getElementById('jsonLog');
  el.style.display = (el.style.display === 'block') ? 'none' : 'block';
}
function copyJson() {
  if (!lastReport) return;
  navigator.clipboard.writeText(JSON.stringify(lastReport, null, 2));
  setStatus('JSON copied', 'ok');
}

// Init from backend / query param
if (!IS_WKWEBVIEW) {
  fetch('/api/init', { headers: { 'X-Unlocker-Token': API_TOKEN } })
    .then(r => r.json())
    .then(info => {
      if (info.platform) document.getElementById('platformBadge').textContent = info.platform.toUpperCase();
      if (info.initial_path) {
        document.getElementById('targetPath').value = info.initial_path;
        runAction('inspect');
      }
    }).catch(() => {});
}
</script>
</body>
</html>)HTML");
    return kHtml.c_str();
}

// Minimal JSON field extractors for the trusted localhost UI IPC payload
inline std::string ExtractJsonString(const std::string& body, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    size_t pos = body.find(needle);
    if (pos == std::string::npos) return {};
    pos = body.find(':', pos + needle.size());
    if (pos == std::string::npos) return {};
    pos = body.find('"', pos + 1);
    if (pos == std::string::npos) return {};
    ++pos;
    std::string out;
    while (pos < body.size() && body[pos] != '"') {
        if (body[pos] == '\\' && pos + 1 < body.size()) {
            char next = body[++pos];
            if (next == 'n') out.push_back('\n');
            else if (next == 'r') out.push_back('\r');
            else if (next == 't') out.push_back('\t');
            else out.push_back(next);
        } else {
            out.push_back(body[pos]);
        }
        ++pos;
    }
    return out;
}

inline bool ExtractJsonBool(const std::string& body, const std::string& key, bool defVal = false) {
    std::string needle = "\"" + key + "\"";
    size_t pos = body.find(needle);
    if (pos == std::string::npos) return defVal;
    pos = body.find(':', pos + needle.size());
    if (pos == std::string::npos) return defVal;
    std::string rest = body.substr(pos + 1, 16);
    if (rest.find("true") != std::string::npos) return true;
    if (rest.find("false") != std::string::npos) return false;
    return defVal;
}

inline uint32_t ExtractJsonUint(const std::string& body, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    size_t pos = body.find(needle);
    if (pos == std::string::npos) return 0;
    pos = body.find(':', pos + needle.size());
    if (pos == std::string::npos) return 0;
    ++pos;
    while (pos < body.size() && (body[pos] == ' ' || body[pos] == '\t')) ++pos;
    uint32_t val = 0;
    while (pos < body.size() && body[pos] >= '0' && body[pos] <= '9') {
        val = val * 10 + static_cast<uint32_t>(body[pos] - '0');
        ++pos;
    }
    return val;
}

inline std::string HandleApiPayload(const std::string& payload) {
    std::string action = ExtractJsonString(payload, "action");
    std::string path   = ExtractJsonString(payload, "path");
    std::string mode   = ExtractJsonString(payload, "mode");
    std::string dest   = ExtractJsonString(payload, "dest");

    UnlockOptions opts;
    if (mode == "fast") opts.scan.mode = UnlockMode::Fast;
    else if (mode == "deep") opts.scan.mode = UnlockMode::Deep;
    else opts.scan.mode = UnlockMode::Auto;

    opts.force_unmap_library = ExtractJsonBool(payload, "force_unmap", false);
    opts.allow_terminate_process = ExtractJsonBool(payload, "allow_kill", false);
    opts.dry_run = ExtractJsonBool(payload, "dry_run", false);

    uint32_t pid = ExtractJsonUint(payload, "pid");
    if (pid > 0) opts.target_pids.push_back(pid);

    if (action == "inspect") {
        return json::ToJson(Inspect(path, opts.scan));
    } else if (action == "scan") {
        return json::ToJson(Scan(path, opts.scan));
    } else if (action == "unlock") {
        return json::ToJson(Unlock(path, opts));
    } else if (action == "delete") {
        return json::ToJson(ForceDelete(path, opts));
    } else if (action == "rename") {
        return json::ToJson(ForceRename(path, dest, opts));
    } else if (action == "move") {
        return json::ToJson(ForceMove(path, dest, opts));
    } else if (action == "kill") {
        return json::ToJson(KillLockingProcesses(path, opts));
    }
    return "{\"error\":\"Unknown action\"}";
}

inline std::string GenerateSessionToken() {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<uint64_t> dis;
    std::ostringstream oss;
    oss << std::hex << dis(gen) << dis(gen);
    return oss.str();
}

inline void OpenUrlInBrowser(const std::string& url) {
#if defined(_WIN32)
    std::string appArg = "--app=\"" + url + "\" --window-size=660,440";
    HINSTANCE hEdge = ::ShellExecuteA(nullptr, "open", "msedge.exe", appArg.c_str(), nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(hEdge) <= 32) {
        ::ShellExecuteA(nullptr, "open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
#elif defined(__APPLE__)
    std::string cmd = "open \"" + url + "\" >/dev/null 2>&1 &";
    int rc = std::system(cmd.c_str()); (void)rc;
#else
    std::string cmd = "xdg-open \"" + url + "\" >/dev/null 2>&1 &";
    int rc = std::system(cmd.c_str()); (void)rc;
#endif
}

inline int RunEmbeddedWebUiServer(const std::string& initialPath, bool openBrowser = true) {
#if defined(_WIN32)
    WSADATA wsa{};
    if (::WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    using SockType = SOCKET;
    const SockType kInvalidSock = INVALID_SOCKET;
    auto closeSock = [](SockType s) { ::closesocket(s); };
#else
    using SockType = int;
    const SockType kInvalidSock = -1;
    auto closeSock = [](SockType s) { ::close(s); };
#endif

    SockType srv = ::socket(AF_INET, SOCK_STREAM, 0);
    if (srv == kInvalidSock) return 1;

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; // ephemeral port

    if (::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closeSock(srv);
        return 1;
    }
    if (::listen(srv, 16) != 0) {
        closeSock(srv);
        return 1;
    }

    socklen_t alen = sizeof(addr);
    ::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen);
    uint16_t port = ntohs(addr.sin_port);
    std::string token = GenerateSessionToken();
    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/?token=" + token;

    std::cout << "Unlocker Web UI listening at: " << url << "\nPress Ctrl+C to stop.\n" << std::flush;
    if (openBrowser) OpenUrlInBrowser(url);

    while (true) {
        SockType client = ::accept(srv, nullptr, nullptr);
        if (client == kInvalidSock) break;

        std::string req;
        char buf[4096];
        int n = ::recv(client, buf, sizeof(buf), 0);
        if (n > 0) {
            req.append(buf, static_cast<size_t>(n));
            size_t hdrEnd = req.find("\r\n\r\n");
            if (hdrEnd != std::string::npos) {
                size_t clPos = req.find("Content-Length:");
                if (clPos == std::string::npos) clPos = req.find("content-length:");
                if (clPos != std::string::npos && clPos < hdrEnd) {
                    size_t need = static_cast<size_t>(std::stoul(req.substr(clPos + 15)));
                    while (req.size() < hdrEnd + 4 + need) {
                        int m = ::recv(client, buf, sizeof(buf), 0);
                        if (m <= 0) break;
                        req.append(buf, static_cast<size_t>(m));
                    }
                }
            }
        }

        std::string respBody;
        std::string contentType = "text/plain";
        std::string status = "200 OK";

        if (req.rfind("GET /", 0) == 0 && req.find("GET /api/") != 0) {
            respBody = GetHtmlDocument();
            contentType = "text/html; charset=utf-8";
        } else {
            bool authOk = (req.find("X-Unlocker-Token: " + token) != std::string::npos) ||
                          (req.find("x-unlocker-token: " + token) != std::string::npos);
            if (!authOk) {
                status = "403 Forbidden";
                respBody = "{\"error\":\"Invalid session token\"}";
                contentType = "application/json";
            } else if (req.rfind("GET /api/init", 0) == 0) {
                contentType = "application/json";
                respBody = "{\"platform\":" + json::Quote(PlatformName()) +
                           ",\"initial_path\":" + json::Quote(initialPath) + "}";
            } else if (req.rfind("POST /api/run", 0) == 0) {
                contentType = "application/json";
                size_t sep = req.find("\r\n\r\n");
                std::string body = (sep != std::string::npos) ? req.substr(sep + 4) : "";
                respBody = HandleApiPayload(body);
            } else {
                status = "404 Not Found";
                respBody = "Not Found";
            }
        }

        std::ostringstream oss;
        oss << "HTTP/1.1 " << status << "\r\n"
            << "Content-Type: " << contentType << "\r\n"
            << "Content-Length: " << respBody.size() << "\r\n"
            << "Cache-Control: no-store\r\n"
            << "Connection: close\r\n\r\n"
            << respBody;
        std::string full = oss.str();
        ::send(client, full.data(), static_cast<int>(full.size()), 0);
        closeSock(client);
    }

    closeSock(srv);
#if defined(_WIN32)
    ::WSACleanup();
#endif
    return 0;
}

} // namespace webui
} // namespace unlocker
