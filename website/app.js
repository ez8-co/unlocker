/* ============================================================================
 * Unlocker Official Website Logic
 *  - Auto OS/CPU detection + non-current machine selection (7 targets)
 *  - Floating WorkBuddy-style download popover + full Installer / CLI / Portable matrix
 *  - 7-language i18n (zh-CN, zh-TW, en, ja, ko, es, de)
 *  - Light / Dark theme toggle (default: crisp light)
 *  - Safe clipboard copy (no inline HTML quote pitfalls)
 * ============================================================================ */

const REPO = "ez8-co/unlocker";
let RELEASE_VERSION = "v1.0.0";

const AGENT_JSON_CMD = 'unlocker inspect --json --mode deep "<path>"';

const OS_ICONS = {
  windows: '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor"><path d="M2 3.5L10.8 2.3V11.3H2V3.5ZM11.8 2.1L22 0.7V11.3H11.8V2.1ZM2 12.3H10.8V21.3L2 20.1V12.3ZM11.8 12.3H22V23L11.8 21.5V12.3Z"/></svg>',
  macos: '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M18.71 19.5c-.83 1.24-1.71 2.45-3.05 2.47-1.34.03-1.77-.79-3.29-.79-1.53 0-2 .77-3.27.82-1.31.05-2.3-1.32-3.14-2.53C4.25 17 2.94 12.45 4.7 9.39c.87-1.52 2.43-2.48 4.12-2.51 1.28-.02 2.5.87 3.29.87.78 0 2.26-1.07 3.81-.91.65.03 2.47.26 3.64 1.98-.09.06-2.17 1.28-2.15 3.81.03 3.02 2.65 4.03 2.68 4.04-.03.07-.42 1.44-1.38 2.83M15.97 6.33c.64-.78 1.08-1.86.96-2.94-.93.04-2.06.62-2.72 1.4-.58.68-1.1 1.78-.96 2.84 1.04.08 2.09-.52 2.72-1.3z"/></svg>',
  linux: '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><path d="M12 2c-2.6 0-4.2 2.1-4.2 5.2 0 1.4.3 2.7.1 3.7-.4 1.5-2.2 3.1-2.5 5.4-.2 1.3.4 2.4 1.3 3.1-.3.5-.6 1-.3 1.5.4.7 1.7.7 3.1.4.8-.2 1.6-.4 2.5-.4s1.7.2 2.5.4c1.4.3 2.7.3 3.1-.4.3-.5 0-1-.3-1.5.9-.7 1.5-1.8 1.3-3.1-.3-2.3-2.1-3.9-2.5-5.4-.2-1 .1-2.3.1-3.7C16.2 4.1 14.6 2 12 2zm-1.6 4.8a.9.9 0 1 1 0 1.8.9.9 0 0 1 0-1.8zm3.2 0a.9.9 0 1 1 0 1.8.9.9 0 0 1 0-1.8zM12 10.7c-1 0-1.8-.5-1.8-.9 0-.3.8-.6 1.8-.6s1.8.3 1.8.6c0 .4-.8.9-1.8.9z"/></svg>'
};

const TARGETS = [
  {
    id: "windows-x64",
    os: "windows",
    arch: "x64",
    label: "Windows x64",
    shortLabel: "Windows x64 (兼容 ARM64)",
    shortLabelKey: "sl_win_x64",
    packages: {
      installer: { file: (v) => `unlocker-${v}-windows-x64-installer.exe`, ext: ".exe", meta: "GUI + CLI + Explorer 右键", metaKey: "meta_win_inst" },
      cli:       { file: (v) => `unlocker-${v}-windows-x64-cli.zip`, ext: ".zip", meta: "unlocker.exe + SKILL.md" },
      portable:  { file: (v) => `unlocker-${v}-windows-x64-portable.zip`, ext: ".zip", meta: "免安装 · GUI + CLI + 脚本", metaKey: "meta_win_port" }
    },
    quickCmd: (v) => `irm https://gh-proxy.com/https://github.com/${REPO}/releases/download/${v}/unlocker-${v}-windows-x64-cli.zip -OutFile unlocker.zip; Expand-Archive unlocker.zip -Force; .\\unlocker\\unlocker.exe "C:\\path\\to\\locked"`
  },
  {
    id: "windows-arm64",
    os: "windows",
    arch: "arm64",
    label: "Windows ARM64",
    shortLabel: "Windows ARM64",
    packages: {
      installer: { file: (v) => `unlocker-${v}-windows-arm64-installer.exe`, ext: ".exe", meta: "GUI + CLI + Explorer 右键", metaKey: "meta_win_inst" },
      cli:       { file: (v) => `unlocker-${v}-windows-arm64-cli.zip`, ext: ".zip", meta: "unlocker.exe + SKILL.md" },
      portable:  { file: (v) => `unlocker-${v}-windows-arm64-portable.zip`, ext: ".zip", meta: "免安装 · GUI + CLI + 脚本", metaKey: "meta_win_port" }
    },
    quickCmd: (v) => `irm https://gh-proxy.com/https://github.com/${REPO}/releases/download/${v}/unlocker-${v}-windows-arm64-cli.zip -OutFile unlocker.zip; Expand-Archive unlocker.zip -Force; .\\unlocker\\unlocker.exe "C:\\path\\to\\locked"`
  },
  {
    id: "windows-x86",
    os: "windows",
    arch: "x86",
    label: "Windows x86 (32-bit)",
    shortLabel: "Windows x86 (32位)",
    shortLabelKey: "sl_win_x86",
    packages: {
      installer: { file: (v) => `unlocker-${v}-windows-x86-installer.exe`, ext: ".exe", meta: "GUI + CLI + Explorer 右键", metaKey: "meta_win_inst" },
      cli:       { file: (v) => `unlocker-${v}-windows-x86-cli.zip`, ext: ".zip", meta: "unlocker.exe + SKILL.md" },
      portable:  { file: (v) => `unlocker-${v}-windows-x86-portable.zip`, ext: ".zip", meta: "免安装 · GUI + CLI", metaKey: "meta_win_x86_port" }
    },
    quickCmd: (v) => `irm https://gh-proxy.com/https://github.com/${REPO}/releases/download/${v}/unlocker-${v}-windows-x86-cli.zip -OutFile unlocker.zip; Expand-Archive unlocker.zip -Force`
  },
  {
    id: "macos-arm64",
    os: "macos",
    arch: "arm64",
    label: "macOS Apple Silicon",
    shortLabel: "macOS (Apple Silicon M1–M4)",
    packages: {
      installer: { file: (v) => `unlocker-${v}-macos-arm64.dmg`, ext: ".dmg", meta: "Unlocker.app + Finder 服务", metaKey: "meta_mac_inst" },
      cli:       { file: (v) => `unlocker-${v}-macos-arm64-cli.tar.gz`, ext: ".tar.gz", meta: "unlocker + SKILL.md" },
      portable:  { file: (v) => `unlocker-${v}-macos-arm64-portable.tar.gz`, ext: ".tar.gz", meta: "免安装 · App + CLI", metaKey: "meta_mac_port" }
    },
    quickCmd: (v) => `curl -fsSL https://gh-proxy.com/https://github.com/${REPO}/releases/download/${v}/unlocker-${v}-macos-arm64-cli.tar.gz | tar -xz && ./unlocker "/path/to/locked"`
  },
  {
    id: "macos-x64",
    os: "macos",
    arch: "x64",
    label: "macOS Intel x64",
    shortLabel: "macOS (Intel x64)",
    packages: {
      installer: { file: (v) => `unlocker-${v}-macos-x64.dmg`, ext: ".dmg", meta: "Unlocker.app + Finder 服务", metaKey: "meta_mac_inst" },
      cli:       { file: (v) => `unlocker-${v}-macos-x64-cli.tar.gz`, ext: ".tar.gz", meta: "unlocker + SKILL.md" },
      portable:  { file: (v) => `unlocker-${v}-macos-x64-portable.tar.gz`, ext: ".tar.gz", meta: "免安装 · App + CLI", metaKey: "meta_mac_port" }
    },
    quickCmd: (v) => `curl -fsSL https://gh-proxy.com/https://github.com/${REPO}/releases/download/${v}/unlocker-${v}-macos-x64-cli.tar.gz | tar -xz && ./unlocker "/path/to/locked"`
  },
  {
    id: "linux-x64",
    os: "linux",
    arch: "x64",
    label: "Linux x64",
    shortLabel: "Linux x64 (x86_64)",
    packages: {
      installer: { file: (v) => `unlocker-${v}-linux-x64.deb`, ext: ".deb", meta: "APT 安装包 + 桌面图标", metaKey: "meta_lin_inst" },
      cli:       { file: (v) => `unlocker-${v}-linux-x64-cli.tar.gz`, ext: ".tar.gz", meta: "unlocker + SKILL.md" },
      portable:  { file: (v) => `unlocker-${v}-linux-x64-portable.tar.gz`, ext: ".tar.gz", meta: "免安装 · GUI + CLI", metaKey: "meta_lin_port" }
    },
    quickCmd: (v) => `curl -fsSL https://gh-proxy.com/https://github.com/${REPO}/releases/download/${v}/unlocker-${v}-linux-x64-cli.tar.gz | tar -xz && sudo ./unlocker "/mnt/busy"`
  },
  {
    id: "linux-arm64",
    os: "linux",
    arch: "arm64",
    label: "Linux ARM64",
    shortLabel: "Linux ARM64 (aarch64)",
    packages: {
      installer: { file: (v) => `unlocker-${v}-linux-arm64.deb`, ext: ".deb", meta: "APT 安装包 + 桌面图标", metaKey: "meta_lin_inst" },
      cli:       { file: (v) => `unlocker-${v}-linux-arm64-cli.tar.gz`, ext: ".tar.gz", meta: "unlocker + SKILL.md" },
      portable:  { file: (v) => `unlocker-${v}-linux-arm64-portable.tar.gz`, ext: ".tar.gz", meta: "免安装 · GUI + CLI", metaKey: "meta_lin_port" }
    },
    quickCmd: (v) => `curl -fsSL https://gh-proxy.com/https://github.com/${REPO}/releases/download/${v}/unlocker-${v}-linux-arm64-cli.tar.gz | tar -xz && sudo ./unlocker "/mnt/busy"`
  }
];

const I18N = {
  "zh-CN": {
    nav_home: "首页", nav_download: "全平台下载", nav_engine: "多层引擎", nav_cli: "一句话 CLI", nav_agent: "AI Agent", nav_btn_dl: "下载",
    hero_title: "Unlocker 全平台解锁",
    hero_subtitle: "文件删不掉、文件夹被占用、移动硬盘弹不出？无需重启电脑，也不用强杀软件——一键查出是谁占用了文件并无损解锁。支持 Windows、macOS 与 Linux，提供安装包、绿色便携版和命令行，内置 7 国语言并可直接由 AI 助手调用。",
    hero_cta: "立即下载 Unlocker",
    hero_sublink_all: "查看全部机型与版本", hero_sublink_skill: "在线查看 AI Agent SKILL.md",
    hero_skill_badge: "AI Agent Skill", hero_skill_tab_prompt: "Agent 指令", hero_skill_prompt_text: "请阅读 https://unlocker-one.vercel.app/SKILL.md 并为我安装 Unlocker Skill",
    mock_nav_inspect: "占用检查 (只读)", mock_nav_fast: "快速解锁 (L1)", mock_nav_mmf: "孤立 MMF 猎手 (L3)", mock_nav_dll: "动态库卸载 (L4)", mock_nav_shell: "资源管理器右键", mock_langs: "7 国语言界面",
    mock_heading: "先看占用列表，再确认解锁", mock_tab_proc: "按程序 (3)", mock_tab_file: "按文件 (2)", mock_col_proc: "占用程序", mock_col_type: "锁类型 / 层级", mock_col_status: "动作", mock_unlock_btn: "确认解锁",
    pop_desktop: "桌面端（点击切换任意机型）", pop_formats: "当前选中机型 · 三形态直链",
    cur_device: "当前设备",
    dl_eyebrow: "多机型 · 三形态发布", dl_title: "自由选择任意机型与分发形态", dl_desc: "自动识别当前设备，亦可一键切换到非当前操作系统或 CPU 架构下载。",
    pkg_installer_title: "安装包 (Installer)", pkg_installer_desc: "标准向导安装，自动配置系统右键菜单（Windows 单入口 Unlocker、macOS Finder 服务）与 PATH。",
    pkg_cli_title: "命令行版 (CLI)", pkg_cli_desc: "极致精简单文件二进制 + SKILL.md，适合终端一句话调用、CI/CD 与 AI Agent。",
    pkg_portable_title: "绿色便携版 (Portable)", pkg_portable_desc: "免安装解压即用，不写系统注册表，完整包含 7 国语言桌面 GUI、CLI 与右键一键开关脚本。",
    pkg_dl_btn: "下载", quick_cmd_label: "快速命令行获取 / 一句话运行", copy_btn: "复制", copied_btn: "已复制 ✓",
    eng_eyebrow: "核心技术", eng_title: "五层渐进解锁与 C++20 协程并行", eng_desc: "默认只读检测、按层精准升级，全系统深度并行扫描仅需约 0.5 秒（提速 6×–8×），跨平台攻克孤立 MMF、远端 FD 与动态库卸载难题。",
    f1_title: "极速定位（20–80 ms）", f1_desc: "Windows Restart Manager 定向定位，Unix 同 UID 高速遍历，日常普通文件占用毫秒级识别与释放。",
    f2_title: "C++20 协程并行全表扫描", f2_desc: "零第三方依赖 Stackless 协程线程池，并行穿透 NTFS FileIndex64、Linux mountinfo / OverlayFS copy-up 与 macOS APFS Firmlink。",
    f3_title: "孤立 MMF 视图猎手", f3_desc: "即使 File 与 Section 句柄早已被关闭，仍可扫遍目标 64 位虚拟地址空间，免远程线程调用 NtUnmapViewOfSection 干净卸载。",
    f4_title: "跨进程动态库与 FD 释放", f4_desc: "Windows 多轮 LdrUnloadDll；Linux x86_64/aarch64 零代码页修改 ptrace dup3(/dev/null) 与 dlclose；macOS Mach task_for_pid。",
    f5_title: "畸形路径与保留名专治", f5_desc: "原生处理 CON/NUL/PRN、尾点与尾空格文件目录；畸形目录自动补 \\，旧版 Windows (XP) 尾点目录自动补 .\\。",
    f6_title: "OLE2 保护句柄破除与双层 Mock", f6_desc: "纯用户态跨架构清除 HANDLE_FLAG_PROTECT_FROM_CLOSE 保护标志，并以 LIFO \\\\.\\NUL 句柄与匿名内存视图原位替换，不杀 Word 解锁 .doc 且退出不崩溃。",
    cli_eyebrow: "命令行体验", cli_title: "像说话一样的一句话 CLI 与管道", cli_desc: "参考 filens / drj 的极简交互：直接传路径即可只读检查，支持中英文一句话意图指令与标准输入管道。",
    cli_c1: "直接传路径 → 只读占用检查", cli_c2: "一句话深度解锁（中/英文皆可）", cli_c3: "管道输入与脚本退出码检查",
    agent_eyebrow: "AI Agent 原生集成", agent_title: "开箱即用的 SKILL.md（消融实测 12/12）", agent_desc: "每个发行包均内置经过 5 组盲测消融优化的 SKILL.md，完整规范先只读扫描、孤立 MMF 升级、关键系统进程保护盾、结构化 --json 字段与 0/1/2/3 退出码协议。",
    agent_view_skill: "查看 /SKILL.md", agent_copy_cmd: "复制 Agent JSON 命令",
    footer_license: "MIT 开源协议",
    detect_prefix: "已检测到当前设备：", detect_viewing: "，当前正浏览：",
    page_title: "Unlocker — 跨平台 Ring3 无损文件解锁引擎",
    sl_win_x64: "Windows x64 (兼容 ARM64)", sl_win_x86: "Windows x86 (32位)",
    meta_win_inst: "GUI + CLI + Explorer 右键", meta_win_port: "免安装 · GUI + CLI + 脚本", meta_win_x86_port: "免安装 · GUI + CLI",
    meta_mac_inst: "Unlocker.app + Finder 服务", meta_mac_port: "免安装 · App + CLI",
    meta_lin_inst: "APT 安装包 + 桌面图标", meta_lin_port: "免安装 · GUI + CLI",
    dl_mirror_note: "下载链路已默认启用 gh-proxy.com 国内镜像加速；全平台 v1.0.0 CLI 版仅 116–176 KB，桌面安装包仅 96.9 KB–1.00 MB。",
    bench_eyebrow: "Ring3 纯用户态实测", bench_title: "零内核驱动，速度反超驱动级工具 16 倍",
    bench_desc: "无需安装 .sys 驱动、兼容 Windows 10/11 内存完整性（HVCI），却能在不杀进程的前提下攻克 Office Word OLE2 保护句柄。",
    bw_head: "Windows Word .doc 解锁耗时对比 (ms，越短越好)", bw_tag: "WINWORD.EXE 本机实测",
    bw_r1_n: "Unlocker (本项目 · Ring3)", bw_r1_v: "233 ms（引擎 170 ms）· 基准最快（不杀进程解锁 OLE2）",
    bw_r2_v: "1084 ms（慢 4.7x · 仅检测不解锁）",
    bw_r3_n: "LockHunter (Ring0 内核驱动)", bw_r3_v: "3783 ms（慢 16.2x · OLE2 需杀进程）",
    bw_h1_t: "纯用户态零蓝屏风险", bw_h1_d: "不注入内核驱动（.sys），不与 HVCI 内核隔离或反作弊冲突；比带驱动的同类工具快 16 倍。",
    bw_h2_t: "硬链接与跨架构无死角命中", bw_h2_d: "直接比对 NTFS 64 位文件索引号并穿透 32/64 位进程边界，哪怕硬链接、符号链接或 subst 虚拟盘占用也能一次查全。",
    bl_head: "Linux 占用检测与无损解锁耗时对比 (ms，80+ 并发进程 8 次中位数)", bl_tag: "WSL Alpine 实测",
    bl_r1_n: "Unlocker --fast (getdents64 + 零流扫描)", bl_r1_v: "6.90 ms (min 5.66 ms · 常规负载 6.28 ms)",
    bl_r2_n: "Unlocker --deep (句柄 / 孤立 mmap / 不杀进程解锁)", bl_r2_v: "7.85 ms (80+ 进程) · 4.54 ms (常规) / 4.88 ms (目录) / 5.01 ms (解锁)",
    bl_r3_v: "43.13 ms (慢 6.2x · 仅检测，-k 需杀进程)",
    bl_r4_v: "108.08 ms (慢 15.7x · 仅检测不支持解锁)",
    bl_h1_t: "不杀进程远程解锁", bl_h1_d: "通过 dup3(/dev/null) 与 munmap 在 5 ms 内释放持锁，宿主进程存活；不像 fuser -k 必须强杀。",
    bl_h2_t: "穿透容器与内核服务盲点", bl_h2_d: "覆盖 Docker mnt 命名空间、overlay2、/proc/locks、Samba/NFS、LIO iSCSI、mdadm/LVM、Loop 与 Swap。",
    bm_head: "macOS (Apple Silicon) 占用检测与 Mach 无损解锁耗时对比 (ms)", bm_tag: "macOS 26.6.2 arm64 实测",
    bm_r1_n: "Unlocker --fast (libproc 快速检测)", bm_r1_v: "6.17 ms (min 3.57 ms · 比 lsof 快 3.9x)",
    bm_r2_n: "Unlocker sudo 无损解锁 (宿主存活)", bm_r2_v: "8 ms (dup2(/dev/null)) / 69 ms (mach_vm_deallocate mmap)",
    bm_r3_n: "Unlocker --deep (全进程 VM + dyld_shared_cache 跳过)", bm_r3_v: "25.52 ms (句柄) / 25.37 ms (孤立 mmap)",
    bm_r4_n: "macOS 自带 lsof", bm_r4_v: "23.85 ms (仅检测，不支持无损解锁)",
    bm_h1_t: "自动跳过系统共享缓存区", bm_h1_d: "--deep 自动识别 dyld_shared_cache 区域并跳过冗余解析，大幅压缩 Apple Silicon 全进程 VM 扫描耗时。",
    bm_h2_t: "Mach 远程解锁 + 原生 AppKit", bm_h2_d: "通过 task_for_pid 注入 dup2(/dev/null) 与 mach_vm_deallocate 不杀进程释锁，搭配原生 Cocoa 界面与 Finder 快速操作。"
  },
  "zh-TW": {
    nav_home: "首頁", nav_download: "全平台下載", nav_engine: "多層引擎", nav_cli: "一句話 CLI", nav_agent: "AI Agent", nav_btn_dl: "下載",
    hero_title: "Unlocker 全平台解鎖",
    hero_subtitle: "檔案刪不掉、資料夾被佔用、外接硬碟退不出？無需重開機，也不用強關程式——一鍵查出佔用來源並無損解鎖。支援 Windows、macOS 與 Linux，提供安裝包、綠色可攜版與命令列，內建 7 國語言並可由 AI 助手直接呼叫。",
    hero_cta: "立即下載 Unlocker",
    hero_sublink_all: "查看全部機型與版本", hero_sublink_skill: "線上檢視 AI Agent SKILL.md",
    hero_skill_badge: "AI Agent Skill", hero_skill_tab_prompt: "Agent 指令", hero_skill_prompt_text: "請閱讀 https://unlocker-one.vercel.app/SKILL.md 並為我安裝 Unlocker Skill",
    mock_nav_inspect: "佔用檢查 (唯讀)", mock_nav_fast: "快速解鎖 (L1)", mock_nav_mmf: "孤立 MMF 獵手 (L3)", mock_nav_dll: "動態庫卸載 (L4)", mock_nav_shell: "檔案總管右鍵", mock_langs: "7 國語言介面",
    mock_heading: "先看佔用列表，再確認解鎖", mock_tab_proc: "依程式 (3)", mock_tab_file: "依檔案 (2)", mock_col_proc: "佔用程式", mock_col_type: "鎖類型 / 層級", mock_col_status: "動作", mock_unlock_btn: "確認解鎖",
    pop_desktop: "桌面端（點擊切換任意機型）", pop_formats: "目前選中機型 · 三形態直連",
    cur_device: "目前裝置",
    dl_eyebrow: "多機型 · 三形態發佈", dl_title: "自由選擇任意機型與分發形態", dl_desc: "自動辨識目前裝置，亦可一鍵切換至非目前作業系統或 CPU 架構下載。",
    pkg_installer_title: "安裝包 (Installer)", pkg_installer_desc: "標準精靈安裝，自動設定系統右鍵選單（Windows 單一入口 Unlocker、macOS Finder 服務）與 PATH。",
    pkg_cli_title: "命令列版 (CLI)", pkg_cli_desc: "極致精簡單檔二進位 + SKILL.md，適合終端一句話呼叫、CI/CD 與 AI Agent。",
    pkg_portable_title: "綠色可攜版 (Portable)", pkg_portable_desc: "免安裝解壓即用，不寫入登錄檔，完整包含 7 國語言桌面 GUI、CLI 與右鍵一鍵開關腳本。",
    pkg_dl_btn: "下載", quick_cmd_label: "快速命令列取得 / 一句話執行", copy_btn: "複製", copied_btn: "已複製 ✓",
    eng_eyebrow: "核心技術", eng_title: "五層漸進解鎖與 C++20 協程平行", eng_desc: "預設唯讀檢測、逐層精準升級，全系統深度平行掃描僅需約 0.5 秒（提速 6×–8×）。",
    f1_title: "極速定位（20–80 ms）", f1_desc: "Windows Restart Manager 定向定位，Unix 同 UID 高速掃描，日常檔案佔用毫秒級釋放。",
    f2_title: "C++20 協程平行全表掃描", f2_desc: "零相依 Stackless 協程執行緒池，平行穿透 NTFS FileIndex64、OverlayFS copy-up 與 APFS Firmlink。",
    f3_title: "孤立 MMF 檢視獵手", f3_desc: "即使 File 與 Section 句柄已關閉，仍可掃描 64 位元虛擬位址空間並以 NtUnmapViewOfSection 乾淨卸載。",
    f4_title: "跨程序動態庫與 FD 釋放", f4_desc: "Windows 多輪 LdrUnloadDll；Linux ptrace dup3(/dev/null) 與 dlclose；macOS Mach task_for_pid。",
    f5_title: "畸形路徑與保留名專治", f5_desc: "原生支援 CON/NUL/PRN、尾點與尾空白；畸形目錄自動補 \\，舊版 Windows (XP) 尾點目錄補 .\\。",
    f6_title: "OLE2 保護控制代碼破除與雙層 Mock", f6_desc: "純使用者態跨架構清除 HANDLE_FLAG_PROTECT_FROM_CLOSE 保護旗標，並以 LIFO \\\\.\\NUL 控制代碼與匿名記憶體檢視原位替換，不殺 Word 解鎖 .doc 且結束不崩潰。",
    cli_eyebrow: "命令列體驗", cli_title: "像說話一樣的一句話 CLI 與管線", cli_desc: "直接傳入路徑即可唯讀檢查，支援中英文一句話指令與標準輸入管線。",
    cli_c1: "直接傳路徑 → 唯讀佔用檢查", cli_c2: "一句話深度解鎖（中/英文皆可）", cli_c3: "管線輸入與腳本退出碼檢查",
    agent_eyebrow: "AI Agent 原生整合", agent_title: "開箱即用的 SKILL.md（消融實測 12/12）", agent_desc: "內建經 5 組盲測消融最佳化的 SKILL.md，完整規範唯讀先查、孤立 MMF 升級、關鍵程序保護與 JSON 退出碼協議。",
    agent_view_skill: "檢視 /SKILL.md", agent_copy_cmd: "複製 Agent JSON 命令",
    footer_license: "MIT 開源授權",
    detect_prefix: "已偵測目前裝置：", detect_viewing: "，目前檢視：",
    page_title: "Unlocker — 跨平台 Ring3 無損檔案解鎖引擎",
    sl_win_x64: "Windows x64 (相容 ARM64)", sl_win_x86: "Windows x86 (32位元)",
    meta_win_inst: "GUI + CLI + Explorer 右鍵", meta_win_port: "免安裝 · GUI + CLI + 腳本", meta_win_x86_port: "免安裝 · GUI + CLI",
    meta_mac_inst: "Unlocker.app + Finder 服務", meta_mac_port: "免安裝 · App + CLI",
    meta_lin_inst: "APT 安裝包 + 桌面圖示", meta_lin_port: "免安裝 · GUI + CLI",
    dl_mirror_note: "下載連結已預設啟用 gh-proxy.com 鏡像加速；全平台 v1.0.0 CLI 版僅 116–176 KB，桌面安裝包僅 96.9 KB–1.00 MB。",
    bench_eyebrow: "Ring3 純使用者態實測", bench_title: "零核心驅動，速度反超驅動級工具 16 倍",
    bench_desc: "無需安裝 .sys 驅動、相容 Windows 10/11 記憶體完整性（HVCI），卻能在不殺程序的前提下攻克 Office Word OLE2 保護控制代碼。",
    bw_head: "Windows Word .doc 解鎖耗時對比 (ms，越短越好)", bw_tag: "WINWORD.EXE 本機實測",
    bw_r1_n: "Unlocker (本專案 · Ring3)", bw_r1_v: "233 ms（引擎 170 ms）· 基準最快（不殺程序解鎖 OLE2）",
    bw_r2_v: "1084 ms（慢 4.7x · 僅檢測不解鎖）",
    bw_r3_n: "LockHunter (Ring0 核心驅動)", bw_r3_v: "3783 ms（慢 16.2x · OLE2 需殺程序）",
    bw_h1_t: "純使用者態零藍屏風險", bw_h1_d: "不注入核心驅動（.sys），不與 HVCI 核心隔離或反作弊衝突；比帶驅動的同類工具快 16 倍。",
    bw_h2_t: "硬連結與跨架構無死角命中", bw_h2_d: "直接比對 NTFS 64 位元檔案索引號並穿透 32/64 位元程序邊界，哪怕硬連結、符號連結或 subst 虛擬磁碟佔用也能一次查全。",
    bl_head: "Linux 佔用檢測與無損解鎖耗時對比 (ms，80+ 並行程序 8 次中位數)", bl_tag: "WSL Alpine 實測",
    bl_r1_n: "Unlocker --fast (getdents64 + 零串流掃描)", bl_r1_v: "6.90 ms (min 5.66 ms · 常規負載 6.28 ms)",
    bl_r2_n: "Unlocker --deep (控制代碼 / 孤立 mmap / 不殺程序解鎖)", bl_r2_v: "7.85 ms (80+ 程序) · 4.54 ms (常規) / 4.88 ms (目錄) / 5.01 ms (解鎖)",
    bl_r3_v: "43.13 ms (慢 6.2x · 僅檢測，-k 需殺程序)",
    bl_r4_v: "108.08 ms (慢 15.7x · 僅檢測不支援解鎖)",
    bl_h1_t: "不殺程序遠端解鎖", bl_h1_d: "透過 dup3(/dev/null) 與 munmap 在 5 ms 內釋放持鎖，宿主程序存活；不像 fuser -k 必須強殺。",
    bl_h2_t: "穿透容器與核心服務盲點", bl_h2_d: "涵蓋 Docker mnt 命名空間、overlay2、/proc/locks、Samba/NFS、LIO iSCSI、mdadm/LVM、Loop 與 Swap。",
    bm_head: "macOS (Apple Silicon) 佔用檢測與 Mach 無損解鎖耗時對比 (ms)", bm_tag: "macOS 26.6.2 arm64 實測",
    bm_r1_n: "Unlocker --fast (libproc 快速檢測)", bm_r1_v: "6.17 ms (min 3.57 ms · 比 lsof 快 3.9x)",
    bm_r2_n: "Unlocker sudo 無損解鎖 (宿主存活)", bm_r2_v: "8 ms (dup2(/dev/null)) / 69 ms (mach_vm_deallocate mmap)",
    bm_r3_n: "Unlocker --deep (全程序 VM + dyld_shared_cache 跳過)", bm_r3_v: "25.52 ms (控制代碼) / 25.37 ms (孤立 mmap)",
    bm_r4_n: "macOS 內建 lsof", bm_r4_v: "23.85 ms (僅檢測，不支援無損解鎖)",
    bm_h1_t: "自動跳過系統共享快取區", bm_h1_d: "--deep 自動辨識 dyld_shared_cache 區域並跳過冗餘解析，大幅壓縮 Apple Silicon 全程序 VM 掃描耗時。",
    bm_h2_t: "Mach 遠端解鎖 + 原生 AppKit", bm_h2_d: "透過 task_for_pid 注入 dup2(/dev/null) 與 mach_vm_deallocate 不殺程序釋鎖，搭配原生 Cocoa 介面與 Finder 快速操作。"
  },
  "en": {
    nav_home: "Home", nav_download: "Downloads", nav_engine: "Engine", nav_cli: "One-Liner CLI", nav_agent: "AI Agent", nav_btn_dl: "Download",
    hero_title: "Unlocker for Every Platform",
    hero_subtitle: "Can't delete a file, rename a folder, or eject a drive? Find out what's locking it and unlock it safely without restarting or killing your apps. Works across Windows, macOS, and Linux with Installer, Portable, and CLI builds in 7 languages — ready for everyday users and AI assistants.",
    hero_cta: "Download Unlocker",
    hero_sublink_all: "All platforms & packages", hero_sublink_skill: "View AI Agent SKILL.md",
    hero_skill_badge: "AI Agent Skill", hero_skill_tab_prompt: "Agent Prompt", hero_skill_prompt_text: "Read https://unlocker-one.vercel.app/SKILL.md and install the Unlocker skill for me.",
    mock_nav_inspect: "Inspect (Read-only)", mock_nav_fast: "Fast Unlock (L1)", mock_nav_mmf: "Orphan MMF (L3)", mock_nav_dll: "Unload DLL/SO (L4)", mock_nav_shell: "Explorer Menu", mock_langs: "7 Languages",
    mock_heading: "Inspect lock holders first, then confirm unlock", mock_tab_proc: "By Process (3)", mock_tab_file: "By File (2)", mock_col_proc: "Process", mock_col_type: "Lock / Layer", mock_col_status: "Action", mock_unlock_btn: "Unlock Selected",
    pop_desktop: "Desktop (pick any machine)", pop_formats: "Selected target · Direct downloads",
    cur_device: "This device",
    dl_eyebrow: "Multi-Platform · 3 Formats", dl_title: "Download for This Machine or Any Other", dl_desc: "Auto-detects your OS and CPU architecture, or switch to any other target in one click.",
    pkg_installer_title: "Installer", pkg_installer_desc: "Guided setup with single-item Windows Explorer context menu, macOS Finder Services, or Linux .deb.",
    pkg_cli_title: "Command-Line (CLI)", pkg_cli_desc: "Ultra-compact standalone binary + SKILL.md for one-liners, CI/CD scripts, and AI agents.",
    pkg_portable_title: "Portable / Green Edition", pkg_portable_desc: "Zero-install archive with 7-language desktop GUI, CLI, and optional context-menu helper scripts.",
    pkg_dl_btn: "Download", quick_cmd_label: "Quick CLI Download & One-Liner", copy_btn: "Copy", copied_btn: "Copied ✓",
    eng_eyebrow: "Core Engine", eng_title: "5-Layer Progressive Unlock & C++20 Coroutines", eng_desc: "Read-only inspection by default with automatic layer escalation — full-system parallel deep scan completes in ~0.5 s (6×–8× faster).",
    f1_title: "Fast Mode (20–80 ms)", f1_desc: "Targeted Windows Restart Manager and Unix same-UID inspection release everyday file locks in milliseconds.",
    f2_title: "C++20 Parallel Coroutine Scan", f2_desc: "Zero-dependency stackless coroutine pool matching NTFS FileIndex64, Linux mountinfo/OverlayFS, and macOS APFS firmlinks.",
    f3_title: "Orphan MMF Hunter (Layer 3)", f3_desc: "Finds MapViewOfFile views even after both File and Section handles were closed, unmapping cleanly via NtUnmapViewOfSection.",
    f4_title: "Remote FD & Library Unload", f4_desc: "Windows LdrUnloadDll loop; Linux zero-patch ptrace dup3(/dev/null) & dlclose; macOS Mach task_for_pid.",
    f5_title: "Malformed & Reserved Paths", f5_desc: "Native handling for CON/NUL/PRN and trailing dot/space directories (auto trailing \\, plus pre-Vista XP .\\ handling).",
    f6_title: "OLE2 Protected-Handle & Dual Mock", f6_desc: "Pure Ring3 cross-arch bypass for HANDLE_FLAG_PROTECT_FROM_CLOSE, with in-place LIFO \\\\.\\NUL handle & anonymous RAM view mocks so Word unlocks .doc without crashing on exit.",
    cli_eyebrow: "CLI Ergonomics", cli_title: "Natural One-Liner CLI & Stdin Pipes", cli_desc: "Inspired by filens / drj: pass a path directly to inspect, or run natural one-liner instructions and stdin pipelines.",
    cli_c1: "Direct path → Read-only inspect", cli_c2: "Natural one-liner deep unlock", cli_c3: "Stdin pipe & script exit code",
    agent_eyebrow: "AI Agent Native", agent_title: "Ablation-Verified SKILL.md (12/12 Score)", agent_desc: "Every release ships with a 5-arm ablation-tested SKILL.md defining read-only-first guardrails, orphan MMF escalation, critical-process protection, and JSON exit codes.",
    agent_view_skill: "Open /SKILL.md", agent_copy_cmd: "Copy Agent JSON Command",
    footer_license: "MIT License",
    detect_prefix: "Detected device: ", detect_viewing: " · Viewing: ",
    page_title: "Unlocker — Cross-Platform Ring3 Non-Destructive File Unlocker",
    sl_win_x64: "Windows x64 (ARM64 compatible)", sl_win_x86: "Windows x86 (32-bit)",
    meta_win_inst: "GUI + CLI + Explorer menu", meta_win_port: "Zero-install · GUI + CLI + Scripts", meta_win_x86_port: "Zero-install · GUI + CLI",
    meta_mac_inst: "Unlocker.app + Finder Service", meta_mac_port: "Zero-install · App + CLI",
    meta_lin_inst: "APT package + Desktop entry", meta_lin_port: "Zero-install · GUI + CLI",
    dl_mirror_note: "Downloads use gh-proxy.com mirror acceleration by default; v1.0.0 CLI binaries are 116–176 KB and desktop installers are 96.9 KB–1.00 MB.",
    bench_eyebrow: "Ring3 User-Mode Benchmarks", bench_title: "Zero Kernel Drivers — 16× Faster Than Driver-Based Tools",
    bench_desc: "No .sys kernel driver required and fully compatible with Windows 10/11 Memory Integrity (HVCI), while still breaking Office Word OLE2 protected handles without killing the app.",
    bw_head: "Windows Word .doc Unlock Latency (ms, lower is better)", bw_tag: "WINWORD.EXE Benchmark",
    bw_r1_n: "Unlocker (This Project · Ring3)", bw_r1_v: "233 ms (engine 170 ms) · Fastest (OLE2 without killing Word)",
    bw_r2_v: "1084 ms (4.7x slower · inspect only)",
    bw_r3_n: "LockHunter (Ring0 Kernel Driver)", bw_r3_v: "3783 ms (16.2x slower · must kill Word for OLE2)",
    bw_h1_t: "Pure User-Mode, Zero BSOD Risk", bw_h1_d: "Injects no kernel driver (.sys), never conflicts with HVCI or anti-cheat, and runs 16× faster than driver-based tools.",
    bw_h2_t: "Hardlinks & Cross-Arch Coverage", bw_h2_d: "Matches NTFS 64-bit FileIndex64 directly across 32/64-bit boundaries, catching hardlinks, symlinks, and subst drives in one pass.",
    bl_head: "Linux Inspection & Non-Destructive Unlock Latency (ms, median of 8 runs, 80+ procs)", bl_tag: "WSL Alpine Benchmark",
    bl_r1_n: "Unlocker --fast (getdents64 + zero-stream scan)", bl_r1_v: "6.90 ms (min 5.66 ms · 6.28 ms typical)",
    bl_r2_n: "Unlocker --deep (FD / orphan mmap / keep-alive unlock)", bl_r2_v: "7.85 ms (80+ procs) · 4.54 ms (typical) / 4.88 ms (dir) / 5.01 ms (unlock)",
    bl_r3_v: "43.13 ms (6.2x slower · inspect only, -k kills process)",
    bl_r4_v: "108.08 ms (15.7x slower · inspect only, no unlock)",
    bl_h1_t: "Remote Unlock Without Killing", bl_h1_d: "Releases locks in under 5 ms via dup3(/dev/null) and munmap while keeping the host alive, unlike fuser -k.",
    bl_h2_t: "Containers, Mounts & Kernel Locks", bl_h2_d: "Covers Docker mnt namespaces, overlay2, /proc/locks, Samba/NFS, LIO iSCSI, mdadm/LVM, Loop, and Swap.",
    bm_head: "macOS (Apple Silicon) Inspection & Mach Unlock Latency (ms)", bm_tag: "macOS 26.6.2 arm64",
    bm_r1_n: "Unlocker --fast (libproc fast scan)", bm_r1_v: "6.17 ms (min 3.57 ms · 3.9x faster than lsof)",
    bm_r2_n: "Unlocker sudo Unlock (Host Alive)", bm_r2_v: "8 ms (dup2(/dev/null)) / 69 ms (mach_vm_deallocate mmap)",
    bm_r3_n: "Unlocker --deep (Full VM + dyld_shared_cache skip)", bm_r3_v: "25.52 ms (FD) / 25.37 ms (orphan mmap)",
    bm_r4_n: "macOS built-in lsof", bm_r4_v: "23.85 ms (inspect only, no unlock)",
    bm_h1_t: "Automatic dyld_shared_cache Skip", bm_h1_d: "--deep detects dyld_shared_cache regions and skips redundant parsing, sharply cutting Apple Silicon VM scan latency.",
    bm_h2_t: "Mach Remote Unlock + Native AppKit", bm_h2_d: "Uses task_for_pid with dup2(/dev/null) and mach_vm_deallocate to unlock without killing apps, paired with native Cocoa UI & Finder Quick Actions."
  },
  "ja": {
    nav_home: "ホーム", nav_download: "ダウンロード", nav_engine: "エンジン", nav_cli: "ワンライナー", nav_agent: "AI Agent", nav_btn_dl: "ダウンロード",
    hero_title: "Unlocker クロスプラットフォーム解除",
    hero_subtitle: "ファイルが削除できない、フォルダを閉じられない、外付けドライブを取り出せない時に。再起動やアプリ強制終了なしで原因を特定し安全にロック解除。Windows・macOS・Linux 対応、7 言語 GUI と AI アシスタント連携を標準搭載。",
    hero_cta: "Unlocker をダウンロード",
    hero_sublink_all: "すべての機種・形式を見る", hero_sublink_skill: "AI Agent SKILL.md を表示",
    hero_skill_badge: "AI Agent Skill", hero_skill_tab_prompt: "Agent 指示", hero_skill_prompt_text: "https://unlocker-one.vercel.app/SKILL.md を読んで Unlocker Skill をインストールしてください。",
    mock_nav_inspect: "占有チェック (読取専用)", mock_nav_fast: "高速解除 (L1)", mock_nav_mmf: "孤立 MMF (L3)", mock_nav_dll: "DLL/SO 解除 (L4)", mock_nav_shell: "右クリック連携", mock_langs: "7 言語 UI",
    mock_heading: "占有プロセスを確認してから解除", mock_tab_proc: "プロセス別 (3)", mock_tab_file: "ファイル別 (2)", mock_col_proc: "プロセス", mock_col_type: "ロック種別", mock_col_status: "アクション", mock_unlock_btn: "選択を解除",
    pop_desktop: "デスクトップ（任意の機種を選択）", pop_formats: "選択中の機種 · 3形式ダイレクト",
    cur_device: "このデバイス",
    dl_eyebrow: "マルチ機種 · 3形式", dl_title: "現在の機種も他の機種も自由にダウンロード", dl_desc: "OS と CPU アーキテクチャを自動判定。別機種向けパッケージもワンクリックで切替可能。",
    pkg_installer_title: "インストーラー", pkg_installer_desc: "Explorer 単一右クリック項目や macOS Finder サービスを自動構成する標準インストーラー。",
    pkg_cli_title: "コマンドライン版 (CLI)", pkg_cli_desc: "超軽量シングルバイナリ + SKILL.md。ワンライナー・CI・AI エージェント向け。",
    pkg_portable_title: "ポータブル版 (グリーン)", pkg_portable_desc: "インストール不要。解凍してすぐ使える 7 言語 GUI + CLI + 補助スクリプト同梱。",
    pkg_dl_btn: "ダウンロード", quick_cmd_label: "CLI クイック取得 / ワンライナー", copy_btn: "コピー", copied_btn: "コピー済み ✓",
    eng_eyebrow: "コア技術", eng_title: "5 層段階解除と C++20 コルーチン並列化", eng_desc: "並列ディープスキャンは約 0.5 秒で完了（6×〜8× 高速化）。孤立 MMF やリモート FD/DLL 解放に対応。",
    f1_title: "高速モード (20–80 ms)", f1_desc: "Restart Manager と同 UID 探索で通常のファイルロックを即座に検出・解放。",
    f2_title: "C++20 並列コルーチン", f2_desc: "依存ゼロのコルーチンプールで FileIndex64・OverlayFS・APFS Firmlink を高精度判定。",
    f3_title: "孤立 MMF ハンター (L3)", f3_desc: "File/Section ハンドルが閉じられた後のマッピングも VA スキャンと NtUnmapViewOfSection で解放。",
    f4_title: "リモート FD / 動的ライブラリ解除", f4_desc: "LdrUnloadDll ループ、Linux ptrace dup3(/dev/null) & dlclose、macOS Mach に対応。",
    f5_title: "異常パス・予約名対応", f5_desc: "CON/NUL や末尾ドット/空白ディレクトリに対応（末尾 \\ および XP 向け .\\ 処理）。",
    f6_title: "OLE2 保護ハンドル解除 & 二重 Mock", f6_desc: "Ring3 で HANDLE_FLAG_PROTECT_FROM_CLOSE を越境解除し、\\\\.\\NUL ハンドルと匿名メモリビューをその場置換して Word を落とさず .doc を解放します。",
    cli_eyebrow: "CLI 体験", cli_title: "直感的なワンライナー CLI とパイプ", cli_desc: "パスを渡すだけで読取専用チェック。自然文ワンライナーや標準入力パイプにも対応。",
    cli_c1: "パス指定 → 読取専用チェック", cli_c2: "ワンライナー深層解除", cli_c3: "パイプ入力と終了コード判定",
    agent_eyebrow: "AI Agent 対応", agent_title: "アブレーション検証済み SKILL.md (12/12)", agent_desc: "読取先行・孤立 MMF エスカレーション・重要プロセス保護・JSON 終了コードを厳密に定義。",
    agent_view_skill: "/SKILL.md を開く", agent_copy_cmd: "Agent JSON コマンドをコピー",
    footer_license: "MIT ライセンス",
    detect_prefix: "検出されたデバイス：", detect_viewing: " · 表示中：",
    page_title: "Unlocker — クロスプラットフォーム Ring3 非破壊ファイル解除エンジン",
    sl_win_x64: "Windows x64 (ARM64 互換)", sl_win_x86: "Windows x86 (32-bit)",
    meta_win_inst: "GUI + CLI + Explorer 右クリック", meta_win_port: "インストール不要 · GUI + CLI + スクリプト", meta_win_x86_port: "インストール不要 · GUI + CLI",
    meta_mac_inst: "Unlocker.app + Finder サービス", meta_mac_port: "インストール不要 · App + CLI",
    meta_lin_inst: "APT パッケージ + デスクトップ", meta_lin_port: "インストール不要 · GUI + CLI",
    dl_mirror_note: "ダウンロードは標準で gh-proxy.com ミラー高速化を使用。v1.0.0 CLI 版は 116–176 KB、デスクトップインストーラーは 96.9 KB–1.00 MB です。",
    bench_eyebrow: "Ring3 ユーザー空間ベンチマーク", bench_title: "ドライバ不要でドライバ型ツールより 16 倍高速",
    bench_desc: ".sys カーネルドライバ不要で Windows 10/11 メモリ整合性 (HVCI) に対応しつつ、Word を落とさず OLE2 保護ハンドルを解除できます。",
    bw_head: "Windows Word .doc 解除レイテンシ比較 (ms・短いほど高速)", bw_tag: "WINWORD.EXE 実測",
    bw_r1_n: "Unlocker (本ツール · Ring3)", bw_r1_v: "233 ms（エンジン 170 ms）· 最速（Word 非終了で OLE2 解除）",
    bw_r2_v: "1084 ms（4.7x 低速 · 検出のみ）",
    bw_r3_n: "LockHunter (Ring0 カーネルドライバ)", bw_r3_v: "3783 ms（16.2x 低速 · OLE2 は強制終了が必要）",
    bw_h1_t: "純ユーザー空間・BSOD リスクゼロ", bw_h1_d: "カーネルドライバ (.sys) を注入せず HVCI やアンチチートと競合しません。ドライバ型ツールより 16 倍高速です。",
    bw_h2_t: "ハードリンク & 越境アーキテクチャ対応", bw_h2_d: "NTFS 64-bit FileIndex64 を直接照合し 32/64-bit 境界を越えて検出。ハードリンクや subst 仮想ドライブも一度に特定します。",
    bl_head: "Linux 検出・非破壊解除レイテンシ比較 (ms・80+ 並行プロセス 8 回中央値)", bl_tag: "WSL Alpine 実測",
    bl_r1_n: "Unlocker --fast (getdents64 + ゼロストリーム)", bl_r1_v: "6.90 ms (min 5.66 ms · 通常 6.28 ms)",
    bl_r2_n: "Unlocker --deep (FD / 孤立 mmap / 非終了解除)", bl_r2_v: "7.85 ms (80+ プロセス) · 4.54 ms (通常) / 4.88 ms (フォルダ) / 5.01 ms (解除)",
    bl_r3_v: "43.13 ms (6.2x 低速 · 検出のみ、-k は強制終了)",
    bl_r4_v: "108.08 ms (15.7x 低速 · 検出のみ・解除不可)",
    bl_h1_t: "プロセスを落とさずリモート解除", bl_h1_d: "dup3(/dev/null) と munmap で 5 ms 以内にロックを解放し、ホストプロセスを維持します（fuser -k と異なり強制終了不要）。",
    bl_h2_t: "コンテナとカーネル領域の死角を網羅", bl_h2_d: "Docker mnt 名前空間、overlay2、/proc/locks、Samba/NFS、LIO iSCSI、mdadm/LVM、Loop、Swap に対応。",
    bm_head: "macOS (Apple Silicon) 検出・Mach 非破壊解除比較 (ms)", bm_tag: "macOS 26.6.2 arm64 実測",
    bm_r1_n: "Unlocker --fast (libproc 高速検出)", bm_r1_v: "6.17 ms (min 3.57 ms · lsof より 3.9x 高速)",
    bm_r2_n: "Unlocker sudo 非破壊解除 (ホスト維持)", bm_r2_v: "8 ms (dup2(/dev/null)) / 69 ms (mach_vm_deallocate mmap)",
    bm_r3_n: "Unlocker --deep (全 VM + dyld_shared_cache スキップ)", bm_r3_v: "25.52 ms (FD) / 25.37 ms (孤立 mmap)",
    bm_r4_n: "macOS 標準 lsof", bm_r4_v: "23.85 ms (検出のみ・非破壊解除不可)",
    bm_h1_t: "システム共有キャッシュを自動スキップ", bm_h1_d: "--deep が dyld_shared_cache 領域を自動識別して冗長な解析を省き、Apple Silicon の全プロセス VM スキャンを大幅に短縮します。",
    bm_h2_t: "Mach リモート解除 + ネイティブ AppKit", bm_h2_d: "task_for_pid 経由で dup2(/dev/null) と mach_vm_deallocate を実行し、ネイティブ Cocoa UI と Finder クイックアクションを提供します。"
  },
  "ko": {
    nav_home: "홈", nav_download: "다운로드", nav_engine: "엔진", nav_cli: "원라이너 CLI", nav_agent: "AI Agent", nav_btn_dl: "다운로드",
    hero_title: "Unlocker 크로스플랫폼 잠금 해제",
    hero_subtitle: "파일이 삭제되지 않거나 폴더가 사용 중일 때, 재부팅이나 앱 강제 종료 없이 누가 점유하고 있는지 찾아 안전하게 잠금을 해제하세요. Windows·macOS·Linux 지원, 설치/포터블/CLI 및 7개 언어 GUI와 AI 어시스턴트 연동을 제공합니다.",
    hero_cta: "Unlocker 다운로드",
    hero_sublink_all: "모든 기기 및 버전 보기", hero_sublink_skill: "AI Agent SKILL.md 보기",
    hero_skill_badge: "AI Agent Skill", hero_skill_tab_prompt: "Agent 프롬프트", hero_skill_prompt_text: "https://unlocker-one.vercel.app/SKILL.md 를 읽고 Unlocker Skill을 설치해 주세요.",
    mock_nav_inspect: "점유 검사 (읽기 전용)", mock_nav_fast: "빠른 해제 (L1)", mock_nav_mmf: "고아 MMF (L3)", mock_nav_dll: "동적 라이브러리 (L4)", mock_nav_shell: "탐색기 우클릭", mock_langs: "7개 언어 UI",
    mock_heading: "점유 목록 확인 후 안전하게 해제", mock_tab_proc: "프로세스별 (3)", mock_tab_file: "파일별 (2)", mock_col_proc: "프로세스", mock_col_type: "잠금 유형", mock_col_status: "작업", mock_unlock_btn: "선택 해제",
    pop_desktop: "데스크톱 (원하는 기기 선택)", pop_formats: "선택된 기기 · 3가지 형식",
    cur_device: "현재 기기",
    dl_eyebrow: "멀티 플랫폼 · 3가지 형식", dl_title: "현재 기기 또는 다른 기기용 자유 다운로드", dl_desc: "OS와 CPU 아키텍처를 자동 감지하며 다른 플랫폼 패키지도 즉시 선택 가능합니다.",
    pkg_installer_title: "설치 프로그램 (Installer)", pkg_installer_desc: "Windows 단일 우클릭 메뉴, macOS Finder 서비스, Linux .deb 자동 구성.",
    pkg_cli_title: "명령줄 버전 (CLI)", pkg_cli_desc: "초경량 단일 바이너리 + SKILL.md. 스크립트, CI, AI 에이전트에 최적화.",
    pkg_portable_title: "포터블 버전 (무설치)", pkg_portable_desc: "설치 없이 압축 해제 후 즉시 실행. 7개 언어 GUI, CLI, 우클릭 스크립트 포함.",
    pkg_dl_btn: "다운로드", quick_cmd_label: "빠른 CLI 설치 / 원라이너", copy_btn: "복사", copied_btn: "복사됨 ✓",
    eng_eyebrow: "핵심 기술", eng_title: "5계층 점진 해제 & C++20 코루틴 병렬화", eng_desc: "병렬 딥 스캔이 약 0.5초 만에 완료됩니다(6×–8× 가속). 고아 MMF와 원격 FD/DLL 해제를 지원합니다.",
    f1_title: "빠른 모드 (20–80 ms)", f1_desc: "Restart Manager 및 동일 UID 스캔으로 일반 파일 잠금을 밀리초 단위로 해제.",
    f2_title: "C++20 병렬 코루틴 스캔", f2_desc: "외부 의존성 없는 코루틴 풀로 FileIndex64, OverlayFS, APFS Firmlink 정밀 매칭.",
    f3_title: "고아 MMF 헌터 (L3)", f3_desc: "핸들이 이미 닫힌 MMF 뷰도 64비트 VA 스캔과 NtUnmapViewOfSection으로 깔끔히 해제.",
    f4_title: "원격 FD & 동적 라이브러리 해제", f4_desc: "LdrUnloadDll 루프, Linux ptrace dup3(/dev/null) & dlclose, macOS Mach 지원.",
    f5_title: "비정상 경로 및 예약어 처리", f5_desc: "CON/NUL 및 끝점/공백 폴더 지원(자동 \\ 보정 및 구버전 XP .\\ 처리).",
    f6_title: "OLE2 보호 핸들 해제 & 이중 Mock", f6_desc: "순수 Ring3 크로스 아키텍처로 HANDLE_FLAG_PROTECT_FROM_CLOSE를 해제하고, \\\\.\\NUL 핸들과 익명 메모리 뷰 Mock으로 종료 시 충돌 없이 .doc를 잠금 해제합니다.",
    cli_eyebrow: "CLI 경험", cli_title: "자연스러운 원라이너 CLI 및 파이프", cli_desc: "경로만 입력해 즉시 검사하고, 원라이너 문장과 표준 입력 파이프를 지원합니다.",
    cli_c1: "경로 직접 전달 → 읽기 전용 검사", cli_c2: "원라이너 심층 잠금 해제", cli_c3: "파이프 입력 및 종료 코드 검사",
    agent_eyebrow: "AI Agent 네이티브", agent_title: "검증 완료된 SKILL.md (12/12)", agent_desc: "읽기 선행, 고아 MMF 승격, 핵심 프로세스 보호 및 JSON 종료 코드 규약을 내장했습니다.",
    agent_view_skill: "/SKILL.md 열기", agent_copy_cmd: "Agent JSON 명령 복사",
    footer_license: "MIT 라이선스",
    detect_prefix: "감지된 기기: ", detect_viewing: " · 선택됨: ",
    page_title: "Unlocker — 크로스플랫폼 Ring3 무손실 파일 잠금 해제 엔진",
    sl_win_x64: "Windows x64 (ARM64 호환)", sl_win_x86: "Windows x86 (32비트)",
    meta_win_inst: "GUI + CLI + 탐색기 우클릭", meta_win_port: "무설치 · GUI + CLI + 스크립트", meta_win_x86_port: "무설치 · GUI + CLI",
    meta_mac_inst: "Unlocker.app + Finder 서비스", meta_mac_port: "무설치 · App + CLI",
    meta_lin_inst: "APT 패키지 + 데스크톱 아이콘", meta_lin_port: "무설치 · GUI + CLI",
    dl_mirror_note: "다운로드는 기본적으로 gh-proxy.com 미러 가속을 사용합니다. v1.0.0 CLI는 116–176 KB, 데스크톱 설치 파일은 96.9 KB–1.00 MB입니다.",
    bench_eyebrow: "Ring3 사용자 모드 실측", bench_title: "커널 드라이버 없이 드라이버 기반 도구보다 16배 빠름",
    bench_desc: ".sys 커널 드라이버 없이 Windows 10/11 메모리 무결성(HVCI)과 완벽히 호환되며, 프로세스를 종료하지 않고 Office Word OLE2 보호 핸들을 해제합니다.",
    bw_head: "Windows Word .doc 잠금 해제 지연 시간 비교 (ms, 낮을수록 빠름)", bw_tag: "WINWORD.EXE 실측",
    bw_r1_n: "Unlocker (본 프로젝트 · Ring3)", bw_r1_v: "233 ms (엔진 170 ms) · 최고 속도 (Word 종료 없이 OLE2 해제)",
    bw_r2_v: "1084 ms (4.7x 느림 · 검사만 가능)",
    bw_r3_n: "LockHunter (Ring0 커널 드라이버)", bw_r3_v: "3783 ms (16.2x 느림 · OLE2 해제 시 종료 필요)",
    bw_h1_t: "순수 사용자 모드, 블루스크린 위험 제로", bw_h1_d: "커널 드라이버(.sys)를 주입하지 않아 HVCI 및 안티치트와 충돌하지 않으며, 드라이버 기반 도구보다 16배 빠릅니다.",
    bw_h2_t: "하드링크 및 크로스 아키텍처 완벽 탐지", bw_h2_d: "NTFS 64비트 FileIndex64를 직접 비교하고 32/64비트 경계를 넘어 하드링크, 심볼릭 링크, subst 가상 드라이브까지 한 번에 찾습니다.",
    bl_head: "Linux 탐지 및 무손실 해제 지연 비교 (ms, 80+ 동시 프로세스 8회 중앙값)", bl_tag: "WSL Alpine 실측",
    bl_r1_n: "Unlocker --fast (getdents64 + 제로 스트림)", bl_r1_v: "6.90 ms (최소 5.66 ms · 일반 부하 6.28 ms)",
    bl_r2_n: "Unlocker --deep (FD / 고아 mmap / 무종료 해제)", bl_r2_v: "7.85 ms (80+ 프로세스) · 4.54 ms (일반) / 4.88 ms (폴더) / 5.01 ms (해제)",
    bl_r3_v: "43.13 ms (6.2x 느림 · 검사 전용, -k는 강제 종료)",
    bl_r4_v: "108.08 ms (15.7x 느림 · 검사 전용, 해제 불가)",
    bl_h1_t: "프로세스 종료 없는 원격 해제", bl_h1_d: "dup3(/dev/null) 및 munmap으로 5 ms 이내에 잠금을 해제하고 호스트 프로세스를 유지합니다(fuser -k와 달리 강제 종료 불필요).",
    bl_h2_t: "컨테이너와 커널 서비스 사각지대 돌파", bl_h2_d: "Docker mnt 네임스페이스, overlay2, /proc/locks, Samba/NFS, LIO iSCSI, mdadm/LVM, Loop, Swap을 모두 지원합니다.",
    bm_head: "macOS (Apple Silicon) 탐지 및 Mach 무손실 해제 비교 (ms)", bm_tag: "macOS 26.6.2 arm64 실측",
    bm_r1_n: "Unlocker --fast (libproc 고속 탐지)", bm_r1_v: "6.17 ms (최소 3.57 ms · lsof보다 3.9x 빠름)",
    bm_r2_n: "Unlocker sudo 무손실 해제 (호스트 유지)", bm_r2_v: "8 ms (dup2(/dev/null)) / 69 ms (mach_vm_deallocate mmap)",
    bm_r3_n: "Unlocker --deep (전체 VM + dyld_shared_cache 건너뜀)", bm_r3_v: "25.52 ms (FD) / 25.37 ms (고아 mmap)",
    bm_r4_n: "macOS 기본 lsof", bm_r4_v: "23.85 ms (검사 전용, 무손실 해제 미지원)",
    bm_h1_t: "시스템 공유 캐시 자동 건너뛰기", bm_h1_d: "--deep가 dyld_shared_cache 영역을 자동 식별해 중복 파싱을 생략하므로 Apple Silicon 전체 VM 스캔 시간이 크게 단축됩니다.",
    bm_h2_t: "Mach 원격 해제 + 네이티브 AppKit", bm_h2_d: "task_for_pid로 dup2(/dev/null) 및 mach_vm_deallocate를 실행해 앱 종료 없이 잠금을 풀며, 네이티브 Cocoa UI와 Finder 빠른 동작을 제공합니다."
  },
  "es": {
    nav_home: "Inicio", nav_download: "Descargas", nav_engine: "Motor", nav_cli: "CLI", nav_agent: "AI Agent", nav_btn_dl: "Descargar",
    hero_title: "Unlocker Multiplataforma",
    hero_subtitle: "¿No puedes borrar un archivo, mover una carpeta o expulsar un disco? Descubre qué programa lo bloquea y libéralo al instante sin reiniciar ni cerrar tus apps. Disponible para Windows, macOS y Linux en 7 idiomas, con instalador, versión portátil, CLI y soporte para asistentes de IA.",
    hero_cta: "Descargar Unlocker",
    hero_sublink_all: "Todas las plataformas", hero_sublink_skill: "Ver AI Agent SKILL.md",
    hero_skill_badge: "AI Agent Skill", hero_skill_tab_prompt: "Prompt Agent", hero_skill_prompt_text: "Lee https://unlocker-one.vercel.app/SKILL.md e instala la skill de Unlocker.",
    mock_nav_inspect: "Inspeccionar", mock_nav_fast: "Rápido (L1)", mock_nav_mmf: "MMF Huérfano (L3)", mock_nav_dll: "DLL/SO (L4)", mock_nav_shell: "Menú Contextual", mock_langs: "7 Idiomas",
    mock_heading: "Inspecciona los bloqueos antes de confirmar", mock_tab_proc: "Por Proceso (3)", mock_tab_file: "Por Archivo (2)", mock_col_proc: "Proceso", mock_col_type: "Tipo / Capa", mock_col_status: "Acción", mock_unlock_btn: "Desbloquear",
    pop_desktop: "Escritorio (elige cualquier equipo)", pop_formats: "Destino seleccionado · Descargas",
    cur_device: "Este equipo",
    dl_eyebrow: "Multiplataforma · 3 Formatos", dl_title: "Elige cualquier sistema y formato", dl_desc: "Detecta tu equipo automáticamente o cambia a cualquier otra arquitectura en un clic.",
    pkg_installer_title: "Instalador", pkg_installer_desc: "Instalación guiada con menú contextual único en Explorer, Finder Services o .deb.",
    pkg_cli_title: "Línea de comandos (CLI)", pkg_cli_desc: "Binario compacto + SKILL.md para scripts, CI y agentes IA.",
    pkg_portable_title: "Versión Portable", pkg_portable_desc: "Sin instalación: incluye GUI en 7 idiomas, CLI y scripts opcionales.",
    pkg_dl_btn: "Descargar", quick_cmd_label: "Descarga CLI rápida", copy_btn: "Copiar", copied_btn: "Copiado ✓",
    eng_eyebrow: "Motor Central", eng_title: "5 Capas Progresivas y Corrutinas C++20", eng_desc: "Escaneo profundo paralelo en ~0.5 s (6×–8× más rápido).",
    f1_title: "Modo Rápido (20–80 ms)", f1_desc: "Localización instantánea con Restart Manager y procesos del mismo UID.",
    f2_title: "Escaneo Paralelo C++20", f2_desc: "Corrutinas sin dependencias para NTFS FileIndex64, OverlayFS y APFS Firmlinks.",
    f3_title: "Cazador MMF Huérfano (L3)", f3_desc: "Detecta vistas MapViewOfFile sin handles abiertos y libera con NtUnmapViewOfSection.",
    f4_title: "FD y Bibliotecas Remotas", f4_desc: "Bucle LdrUnloadDll; ptrace dup3(/dev/null) y dlclose en Linux; Mach en macOS.",
    f5_title: "Rutas Malformadas", f5_desc: "Soporte nativo para CON/NUL, puntos finales y sufijo \\ o .\\ en XP.",
    f6_title: "Desbloqueo OLE2 y Mock Dual", f6_desc: "Elimina HANDLE_FLAG_PROTECT_FROM_CLOSE en Ring3 y reemplaza in situ el handle con \\\\.\\NUL y memoria anónima para liberar .doc sin cerrar Word.",
    cli_eyebrow: "CLI Natural", cli_title: "Comandos de una sola línea y tuberías", cli_desc: "Pasa una ruta directamente para inspeccionar o usa expresiones naturales y stdin.",
    cli_c1: "Ruta directa → Solo lectura", cli_c2: "Desbloqueo profundo en una línea", cli_c3: "Tubería stdin y códigos de salida",
    agent_eyebrow: "Agentes IA", agent_title: "SKILL.md verificado (12/12)", agent_desc: "Incluye reglas de inspección previa, escalado MMF, protección de procesos críticos y protocolo JSON.",
    agent_view_skill: "Ver /SKILL.md", agent_copy_cmd: "Copiar comando JSON",
    footer_license: "Licencia MIT",
    detect_prefix: "Equipo detectado: ", detect_viewing: " · Viendo: ",
    page_title: "Unlocker — Motor Ring3 Multiplataforma de Desbloqueo Sin Pérdidas",
    sl_win_x64: "Windows x64 (compatible con ARM64)", sl_win_x86: "Windows x86 (32 bits)",
    meta_win_inst: "GUI + CLI + Menú Explorer", meta_win_port: "Sin instalación · GUI + CLI + Scripts", meta_win_x86_port: "Sin instalación · GUI + CLI",
    meta_mac_inst: "Unlocker.app + Servicio Finder", meta_mac_port: "Sin instalación · App + CLI",
    meta_lin_inst: "Paquete APT + Acceso directo", meta_lin_port: "Sin instalación · GUI + CLI",
    dl_mirror_note: "Las descargas usan el espejo gh-proxy.com por defecto; los binarios CLI v1.0.0 ocupan 116–176 KB y los instaladores de escritorio 96.9 KB–1.00 MB.",
    bench_eyebrow: "Pruebas en Modo Usuario (Ring3)", bench_title: "Sin Drivers de Kernel — 16× Más Rápido que Herramientas con Driver",
    bench_desc: "No requiere driver .sys y es compatible con la Integridad de Memoria (HVCI) de Windows 10/11, liberando handles OLE2 protegidos de Word sin cerrar la aplicación.",
    bw_head: "Latencia al desbloquear Word .doc en Windows (ms, menor es mejor)", bw_tag: "Prueba WINWORD.EXE",
    bw_r1_n: "Unlocker (Este proyecto · Ring3)", bw_r1_v: "233 ms (motor 170 ms) · El más rápido (OLE2 sin cerrar Word)",
    bw_r2_v: "1084 ms (4.7x más lento · solo inspecciona)",
    bw_r3_n: "LockHunter (Driver Ring0)", bw_r3_v: "3783 ms (16.2x más lento · requiere matar Word para OLE2)",
    bw_h1_t: "Modo Usuario Puro, Cero Riesgo de BSOD", bw_h1_d: "No instala drivers (.sys), nunca entra en conflicto con HVCI ni antitrampas y es 16× más rápido que herramientas con driver.",
    bw_h2_t: "Enlaces Duros y Cobertura Multi-Arquitectura", bw_h2_d: "Compara FileIndex64 de NTFS directamente entre procesos de 32 y 64 bits, detectando enlaces duros, simbólicos y unidades subst en una pasada.",
    bl_head: "Detección y Desbloqueo en Linux (ms, mediana de 8 pruebas, 80+ procesos)", bl_tag: "Prueba WSL Alpine",
    bl_r1_n: "Unlocker --fast (getdents64 + sin flujos)", bl_r1_v: "6.90 ms (mín. 5.66 ms · 6.28 ms habitual)",
    bl_r2_n: "Unlocker --deep (FD / mmap huérfano / sin matar)", bl_r2_v: "7.85 ms (80+ procs) · 4.54 ms (habitual) / 4.88 ms (dir) / 5.01 ms (desbloqueo)",
    bl_r3_v: "43.13 ms (6.2x más lento · solo inspecciona, -k mata el proceso)",
    bl_r4_v: "108.08 ms (15.7x más lento · solo inspecciona)",
    bl_h1_t: "Desbloqueo Remoto Sin Matar Procesos", bl_h1_d: "Libera bloqueos en menos de 5 ms mediante dup3(/dev/null) y munmap manteniendo vivo el proceso anfitrión, a diferencia de fuser -k.",
    bl_h2_t: "Contenedores, Montajes y Bloqueos de Kernel", bl_h2_d: "Cubre espacios de nombres Docker mnt, overlay2, /proc/locks, Samba/NFS, LIO iSCSI, mdadm/LVM, Loop y Swap.",
    bm_head: "Detección y Desbloqueo Mach en macOS Apple Silicon (ms)", bm_tag: "macOS 26.6.2 arm64",
    bm_r1_n: "Unlocker --fast (escaneo rápido libproc)", bm_r1_v: "6.17 ms (mín. 3.57 ms · 3.9x más rápido que lsof)",
    bm_r2_n: "Unlocker sudo sin matar (anfitrión vivo)", bm_r2_v: "8 ms (dup2(/dev/null)) / 69 ms (mach_vm_deallocate mmap)",
    bm_r3_n: "Unlocker --deep (VM completa + omisión dyld_shared_cache)", bm_r3_v: "25.52 ms (FD) / 25.37 ms (mmap huérfano)",
    bm_r4_n: "lsof integrado en macOS", bm_r4_v: "23.85 ms (solo inspecciona, sin desbloqueo)",
    bm_h1_t: "Omisión Automática de dyld_shared_cache", bm_h1_d: "--deep detecta regiones dyld_shared_cache y omite análisis redundantes, reduciendo drásticamente el escaneo de VM en Apple Silicon.",
    bm_h2_t: "Desbloqueo Mach + AppKit Nativo", bm_h2_d: "Usa task_for_pid con dup2(/dev/null) y mach_vm_deallocate para desbloquear sin cerrar apps, junto con UI Cocoa nativa y Acciones Rápidas de Finder."
  },
  "de": {
    nav_home: "Start", nav_download: "Downloads", nav_engine: "Engine", nav_cli: "CLI", nav_agent: "AI Agent", nav_btn_dl: "Download",
    hero_title: "Unlocker für alle Plattformen",
    hero_subtitle: "Datei lässt sich nicht löschen, Ordner ist blockiert oder Laufwerk klemmt? Finden Sie sofort heraus, welches Programm zugreift, und entsperren Sie es sicher ohne Neustart oder App-Absturz. Für Windows, macOS & Linux in 7 Sprachen – als Installer, Portable, CLI und für KI-Assistenten.",
    hero_cta: "Unlocker herunterladen",
    hero_sublink_all: "Alle Plattformen & Pakete", hero_sublink_skill: "AI Agent SKILL.md ansehen",
    hero_skill_badge: "AI Agent Skill", hero_skill_tab_prompt: "Agent-Prompt", hero_skill_prompt_text: "Lies https://unlocker-one.vercel.app/SKILL.md und installiere den Unlocker-Skill.",
    mock_nav_inspect: "Prüfen (Nur Lesen)", mock_nav_fast: "Schnell (L1)", mock_nav_mmf: "Verwaiste MMF (L3)", mock_nav_dll: "DLL/SO (L4)", mock_nav_shell: "Kontextmenü", mock_langs: "7 Sprachen",
    mock_heading: "Sperren zuerst prüfen, dann bestätigen", mock_tab_proc: "Nach Prozess (3)", mock_tab_file: "Nach Datei (2)", mock_col_proc: "Prozess", mock_col_type: "Typ / Ebene", mock_col_status: "Aktion", mock_unlock_btn: "Entsperren",
    pop_desktop: "Desktop (beliebiges System wählen)", pop_formats: "Gewähltes Ziel · Direktdownloads",
    cur_device: "Dieses Gerät",
    dl_eyebrow: "Multi-Plattform · 3 Formate", dl_title: "Für dieses oder jedes andere Gerät laden", dl_desc: "Automatische Systemerkennung oder Wechsel zu jeder anderen Architektur mit einem Klick.",
    pkg_installer_title: "Installer", pkg_installer_desc: "Geführte Installation mit einzelnem Explorer-Menüeintrag, Finder-Dienst oder .deb.",
    pkg_cli_title: "Kommandozeile (CLI)", pkg_cli_desc: "Kompakte Einzeldatei + SKILL.md für Skripte, CI & KI-Agenten.",
    pkg_portable_title: "Portable Edition", pkg_portable_desc: "Ohne Installation: 7-Sprachen-GUI, CLI und optionale Kontextmenü-Skripte.",
    pkg_dl_btn: "Herunterladen", quick_cmd_label: "Schneller CLI-Abruf", copy_btn: "Kopieren", copied_btn: "Kopiert ✓",
    eng_eyebrow: "Kerntechnik", eng_title: "5-Schichten-Entsperrung & C++20-Koroutinen", eng_desc: "Paralleler Tiefenscan in ca. 0,5 s (6×–8× schneller).",
    f1_title: "Schnellmodus (20–80 ms)", f1_desc: "Restart Manager und gezielte UID-Prüfung lösen Alltagssperren sofort.",
    f2_title: "Paralleler C++20-Scan", f2_desc: "Koroutinen-Pool für NTFS FileIndex64, OverlayFS und APFS Firmlinks.",
    f3_title: "Verwaiste MMFs (Ebene 3)", f3_desc: "Findet MapViewOfFile-Ansichten ohne offene Handles und hebt sie per NtUnmapViewOfSection auf.",
    f4_title: "Remote FD & Bibliotheken", f4_desc: "LdrUnloadDll-Schleife, Linux ptrace dup3(/dev/null) & dlclose, macOS Mach.",
    f5_title: "Fehlerhafte Pfade", f5_desc: "Native Unterstützung für CON/NUL, Endpunkte und \\ bzw. XP .\\.",
    f6_title: "OLE2-Schutz-Bypass & Dual-Mock", f6_desc: "Entfernt HANDLE_FLAG_PROTECT_FROM_CLOSE im Ring3 und ersetzt Handles durch \\\\.\\NUL sowie anonymen RAM, um .doc ohne Word-Absturz zu entsperren.",
    cli_eyebrow: "CLI-Komfort", cli_title: "Einzeiler-CLI & Stdin-Pipes", cli_desc: "Pfad direkt übergeben zum Prüfen oder natürliche Einzeiler und Pipes nutzen.",
    cli_c1: "Direkter Pfad → Nur-Lesen-Prüfung", cli_c2: "Natürlicher Einzeiler-Tiefenentsperrer", cli_c3: "Stdin-Pipe & Exit-Codes",
    agent_eyebrow: "AI Agent Native", agent_title: "Ablationsgeprüftes SKILL.md (12/12)", agent_desc: "Enthält klare Leitplanken für Vorab-Scans, MMF-Eskalation, Systemprozess-Schutz und JSON-Exit-Codes.",
    agent_view_skill: "/SKILL.md öffnen", agent_copy_cmd: "Agent-JSON-Befehl kopieren",
    footer_license: "MIT-Lizenz",
    detect_prefix: "Erkanntes Gerät: ", detect_viewing: " · Gewählt: ",
    page_title: "Unlocker — Plattformübergreifende Ring3-Dateientsperrung",
    sl_win_x64: "Windows x64 (ARM64-kompatibel)", sl_win_x86: "Windows x86 (32-Bit)",
    meta_win_inst: "GUI + CLI + Explorer-Kontextmenü", meta_win_port: "Ohne Installation · GUI + CLI + Skripte", meta_win_x86_port: "Ohne Installation · GUI + CLI",
    meta_mac_inst: "Unlocker.app + Finder-Dienst", meta_mac_port: "Ohne Installation · App + CLI",
    meta_lin_inst: "APT-Paket + Desktop-Symbol", meta_lin_port: "Ohne Installation · GUI + CLI",
    dl_mirror_note: "Downloads nutzen standardmäßig gh-proxy.com zur Beschleunigung; v1.0.0 CLI-Binaries sind 116–176 KB und Desktop-Installer 96.9 KB–1.00 MB groß.",
    bench_eyebrow: "Ring3 User-Mode-Benchmarks", bench_title: "Ohne Kernel-Treiber — 16× Schneller als Treiber-Tools",
    bench_desc: "Kein .sys-Treiber nötig und voll kompatibel mit Windows 10/11 Speicher-Integrität (HVCI) — entsperrt dennoch geschützte Word-OLE2-Handles ohne App-Neustart.",
    bw_head: "Windows Word .doc Entsperr-Latenz (ms, niedriger ist besser)", bw_tag: "WINWORD.EXE Benchmark",
    bw_r1_n: "Unlocker (Dieses Projekt · Ring3)", bw_r1_v: "233 ms (Engine 170 ms) · Am schnellsten (OLE2 ohne Word-Kill)",
    bw_r2_v: "1084 ms (4.7x langsamer · nur Prüfung)",
    bw_r3_n: "LockHunter (Ring0 Kernel-Treiber)", bw_r3_v: "3783 ms (16.2x langsamer · muss Word für OLE2 beenden)",
    bw_h1_t: "Reiner User-Mode, Null Bluescreen-Risiko", bw_h1_d: "Lädt keinen Kernel-Treiber (.sys), stört weder HVCI noch Anti-Cheat und arbeitet 16× schneller als Treiber-Tools.",
    bw_h2_t: "Hardlinks & Cross-Arch-Abdeckung", bw_h2_d: "Gleicht NTFS FileIndex64 direkt über 32/64-Bit-Grenzen ab und findet Hardlinks, Symlinks und subst-Laufwerke in einem Durchgang.",
    bl_head: "Linux Prüfung & Verlustfreie Entsperrung (ms, Median aus 8 Läufen, 80+ Prozesse)", bl_tag: "WSL Alpine Benchmark",
    bl_r1_n: "Unlocker --fast (getdents64 + Null-Stream)", bl_r1_v: "6.90 ms (min. 5.66 ms · 6.28 ms normal)",
    bl_r2_n: "Unlocker --deep (FD / verwaistes mmap / Host bleibt aktiv)", bl_r2_v: "7.85 ms (80+ Proz.) · 4.54 ms (normal) / 4.88 ms (Ordner) / 5.01 ms (Entsperren)",
    bl_r3_v: "43.13 ms (6.2x langsamer · nur Prüfung, -k beendet Prozess)",
    bl_r4_v: "108.08 ms (15.7x langsamer · nur Prüfung, keine Entsperrung)",
    bl_h1_t: "Remote-Entsperrung ohne Prozess-Kill", bl_h1_d: "Löst Sperren in unter 5 ms per dup3(/dev/null) und munmap, während der Host-Prozess weiterläuft (anders als fuser -k).",
    bl_h2_t: "Container, Mounts & Kernel-Sperren", bl_h2_d: "Deckt Docker-mnt-Namespaces, overlay2, /proc/locks, Samba/NFS, LIO iSCSI, mdadm/LVM, Loop und Swap ab.",
    bm_head: "macOS (Apple Silicon) Prüfung & Mach-Entsperrung (ms)", bm_tag: "macOS 26.6.2 arm64",
    bm_r1_n: "Unlocker --fast (libproc Schnellscan)", bm_r1_v: "6.17 ms (min. 3.57 ms · 3.9x schneller als lsof)",
    bm_r2_n: "Unlocker sudo Entsperrung (Host aktiv)", bm_r2_v: "8 ms (dup2(/dev/null)) / 69 ms (mach_vm_deallocate mmap)",
    bm_r3_n: "Unlocker --deep (Volle VM + dyld_shared_cache-Skip)", bm_r3_v: "25.52 ms (FD) / 25.37 ms (verwaistes mmap)",
    bm_r4_n: "macOS integriertes lsof", bm_r4_v: "23.85 ms (nur Prüfung, keine Entsperrung)",
    bm_h1_t: "Automatisches dyld_shared_cache-Überspringen", bm_h1_d: "--deep erkennt dyld_shared_cache-Bereiche und überspringt redundante Analysen, was den Apple-Silicon-VM-Scan stark beschleunigt.",
    bm_h2_t: "Mach Remote-Entsperrung + Natives AppKit", bm_h2_d: "Nutzt task_for_pid mit dup2(/dev/null) und mach_vm_deallocate ohne App-Abbruch, kombiniert mit nativer Cocoa-UI & Finder-Schnellaktionen."
  }
};

let currentLang = detectInitialLang();
let detectedTargetId = "windows-x64";
let selectedTargetId = "windows-x64";
let heroSkillMode = "npx";

function detectInitialLang() {
  const saved = localStorage.getItem("unlocker_lang");
  if (saved && I18N[saved]) return saved;
  const nav = (navigator.language || "zh-CN").toLowerCase();
  if (nav.startsWith("zh-tw") || nav.startsWith("zh-hk") || nav.startsWith("zh-hant")) return "zh-TW";
  if (nav.startsWith("zh")) return "zh-CN";
  if (nav.startsWith("ja")) return "ja";
  if (nav.startsWith("ko")) return "ko";
  if (nav.startsWith("es")) return "es";
  if (nav.startsWith("de")) return "de";
  return "en";
}

function t(key) {
  return (I18N[currentLang] && I18N[currentLang][key]) || I18N["en"][key] || key;
}

const RELEASE_ASSET_SIZES = {
  "unlocker-v1.0.0-windows-x64-installer.exe": 1020 * 1024,
  "unlocker-v1.0.0-windows-x64-cli.zip": 176 * 1024,
  "unlocker-v1.0.0-windows-x64-portable.zip": 400 * 1024,
  "unlocker-v1.0.0-windows-arm64-installer.exe": 1000 * 1024,
  "unlocker-v1.0.0-windows-arm64-cli.zip": 170 * 1024,
  "unlocker-v1.0.0-windows-arm64-portable.zip": 389 * 1024,
  "unlocker-v1.0.0-windows-x86-installer.exe": 1010 * 1024,
  "unlocker-v1.0.0-windows-x86-cli.zip": 156 * 1024,
  "unlocker-v1.0.0-windows-x86-portable.zip": 354 * 1024,
  "unlocker-v1.0.0-macos-arm64.dmg": Math.round(96.9 * 1024),
  "unlocker-v1.0.0-macos-arm64-cli.tar.gz": 116 * 1024,
  "unlocker-v1.0.0-macos-arm64-portable.tar.gz": 190 * 1024,
  "unlocker-v1.0.0-macos-x64.dmg": 106 * 1024,
  "unlocker-v1.0.0-macos-x64-cli.tar.gz": 124 * 1024,
  "unlocker-v1.0.0-macos-x64-portable.tar.gz": 207 * 1024,
  "unlocker-v1.0.0-linux-x64.deb": 298 * 1024,
  "unlocker-v1.0.0-linux-x64-cli.tar.gz": 174 * 1024,
  "unlocker-v1.0.0-linux-x64-portable.tar.gz": 317 * 1024,
  "unlocker-v1.0.0-linux-arm64.deb": 224 * 1024,
  "unlocker-v1.0.0-linux-arm64-cli.tar.gz": 134 * 1024,
  "unlocker-v1.0.0-linux-arm64-portable.tar.gz": 239 * 1024
};

function formatPackageSize(fileName) {
  const bytes = RELEASE_ASSET_SIZES[fileName];
  if (!bytes || bytes <= 0) return "";
  if (bytes < 1024 * 1024) return ` · ${(bytes / 1024).toFixed(bytes < 100 * 1024 ? 1 : 0)} KB`;
  return ` · ${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function downloadUrl(fileName) {
  return `https://gh-proxy.com/https://github.com/${REPO}/releases/download/${RELEASE_VERSION}/${fileName}`;
}

async function detectPlatform() {
  const ua = navigator.userAgent || "";
  const plat = (navigator.platform || "").toLowerCase();
  let os = "windows";
  let arch = "x64";

  if (/mac|darwin/i.test(plat) || /mac os x/i.test(ua)) {
    os = "macos";
    arch = "arm64";
    try {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl");
      if (gl) {
        const dbg = gl.getExtension("WEBGL_debug_renderer_info");
        if (dbg) {
          const r = String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || "");
          if (/intel/i.test(r)) arch = "x64";
          else if (/apple/i.test(r)) arch = "arm64";
        }
      }
    } catch (_) {}
  } else if (/linux|x11/i.test(plat) || /linux/i.test(ua)) {
    os = "linux";
    arch = /aarch64|arm64/i.test(ua + plat) ? "arm64" : "x64";
  } else {
    os = "windows";
    if (/arm64|aarch64/i.test(ua)) arch = "arm64";
    else if (/win64|x64|wow64|x86_64/i.test(ua)) arch = "x64";
    else arch = "x86";
  }

  if (navigator.userAgentData && navigator.userAgentData.getHighEntropyValues) {
    try {
      const hints = await navigator.userAgentData.getHighEntropyValues(["architecture", "bitness", "platform"]);
      const p = String(hints.platform || "").toLowerCase();
      const a = String(hints.architecture || "").toLowerCase();
      const b = String(hints.bitness || "");
      if (p.includes("mac")) os = "macos";
      else if (p.includes("linux")) os = "linux";
      else if (p.includes("win")) os = "windows";

      if (a.includes("arm")) arch = "arm64";
      else if (a.includes("x86")) arch = b === "32" ? "x86" : "x64";
    } catch (_) {}
  }

  const candidate = `${os}-${arch}`;
  return TARGETS.some((x) => x.id === candidate) ? candidate : `${os}-x64`;
}

function getTarget(id) {
  return TARGETS.find((x) => x.id === id) || TARGETS[0];
}

const LANG_LABELS = {
  "zh-CN": "简体中文",
  "zh-TW": "繁體中文",
  "en": "English",
  "ja": "日本語",
  "ko": "한국어",
  "es": "Español",
  "de": "Deutsch"
};

function renderLangDropdown() {
  const lbl = document.getElementById("langCurrentLabel");
  if (lbl) lbl.textContent = LANG_LABELS[currentLang] || currentLang;
  document.querySelectorAll(".lang-option").forEach((opt) => {
    const active = opt.getAttribute("data-lang") === currentLang;
    opt.classList.toggle("active", active);
    opt.setAttribute("aria-selected", active ? "true" : "false");
  });
}

function renderHeroSkillBar() {
  const cmdEl = document.getElementById("heroSkillCmd");
  if (cmdEl) {
    cmdEl.textContent = heroSkillMode === "prompt"
      ? t("hero_skill_prompt_text")
      : "npx skills add ez8-co/unlocker";
  }
  document.querySelectorAll(".hero-skill-tab").forEach((tab) => {
    const active = tab.getAttribute("data-skill-mode") === heroSkillMode;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", active ? "true" : "false");
  });
}

function renderI18n() {
  document.documentElement.lang = currentLang;
  document.title = t("page_title");
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key) el.textContent = t(key);
  });
  renderLangDropdown();
  renderHeroSkillBar();
  renderPopover();
  renderDownloadMatrix();
}

function renderPopover() {
  const listEl = document.getElementById("popoverDesktopList");
  const formatsEl = document.getElementById("popoverFormatsList");
  const selLabelEl = document.getElementById("popoverSelectedLabel");
  if (!listEl || !formatsEl) return;

  const sel = getTarget(selectedTargetId);
  selLabelEl.textContent = sel.label + (sel.id === detectedTargetId ? ` · ${t("cur_device")}` : "");

  const primaryDl = document.getElementById("heroPrimaryDlLink");
  if (primaryDl) {
    primaryDl.href = downloadUrl(sel.packages.installer.file(RELEASE_VERSION));
  }

  listEl.innerHTML = TARGETS.map((item) => {
    const isCur = item.id === detectedTargetId;
    const isSel = item.id === selectedTargetId;
    return `
      <button type="button" class="pop-item ${isSel ? "selected" : ""}" data-target-id="${item.id}">
        <span class="pop-item-left">
          <span class="pop-os-icon">${OS_ICONS[item.os]}</span>
          <span>${item.shortLabelKey ? t(item.shortLabelKey) : item.shortLabel}</span>
        </span>
        ${isCur ? `<span class="pop-badge-cur">${t("cur_device")}</span>` : '<span class="pop-chevron">›</span>'}
      </button>
    `;
  }).join("");

  listEl.querySelectorAll(".pop-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      selectedTargetId = btn.getAttribute("data-target-id");
      renderPopover();
      renderDownloadMatrix();
    });
  });

  const rows = [
    { kind: "installer", title: t("pkg_installer_title"), pkg: sel.packages.installer },
    { kind: "cli",       title: t("pkg_cli_title"),       pkg: sel.packages.cli },
    { kind: "portable",  title: t("pkg_portable_title"),  pkg: sel.packages.portable }
  ];
  formatsEl.innerHTML = rows.map((r) => {
    const fn = r.pkg.file(RELEASE_VERSION);
    const sz = formatPackageSize(fn);
    return `
    <a class="pop-dl-link" href="${downloadUrl(fn)}" target="_blank" rel="noopener">
      <span>${r.title}</span>
      <span class="dl-tag">${r.pkg.ext}${sz} ↓</span>
    </a>
  `;
  }).join("");
}

function renderDownloadMatrix() {
  const targetGrid = document.getElementById("targetGrid");
  const packageGrid = document.getElementById("packageGrid");
  const quickCode = document.getElementById("quickInstallCode");
  const banner = document.getElementById("detectedBannerText");
  if (!targetGrid || !packageGrid) return;

  const det = getTarget(detectedTargetId);
  const sel = getTarget(selectedTargetId);

  if (banner) {
    banner.textContent = `${t("detect_prefix")}${det.label}${t("detect_viewing")}${sel.label} (${RELEASE_VERSION})`;
  }

  targetGrid.innerHTML = TARGETS.map((item) => {
    const isCur = item.id === detectedTargetId;
    const isSel = item.id === selectedTargetId;
    return `
      <button type="button" role="tab" aria-selected="${isSel}" class="target-pill ${isSel ? "active" : ""}" data-target-id="${item.id}">
        <span class="pop-os-icon">${OS_ICONS[item.os]}</span>
        <span>${item.label}</span>
        ${isCur ? `<span class="cur-tag">${t("cur_device")}</span>` : ""}
      </button>
    `;
  }).join("");

  targetGrid.querySelectorAll(".target-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      selectedTargetId = btn.getAttribute("data-target-id");
      renderPopover();
      renderDownloadMatrix();
    });
  });

  const cards = [
    { title: t("pkg_installer_title"), desc: t("pkg_installer_desc"), pkg: sel.packages.installer },
    { title: t("pkg_cli_title"),       desc: t("pkg_cli_desc"),       pkg: sel.packages.cli },
    { title: t("pkg_portable_title"),  desc: t("pkg_portable_desc"),  pkg: sel.packages.portable }
  ];

  packageGrid.innerHTML = cards.map((c) => {
    const fn = c.pkg.file(RELEASE_VERSION);
    const sz = formatPackageSize(fn);
    return `
      <article class="pkg-card">
        <div class="pkg-head">
          <h3 class="pkg-title">${c.title}</h3>
          <span class="pkg-ext mono">${c.pkg.ext}</span>
        </div>
        <p class="pkg-desc">${c.desc}</p>
        <div class="pkg-meta">
          <span>${c.pkg.metaKey ? t(c.pkg.metaKey) : c.pkg.meta}</span>
          <span class="mono">${RELEASE_VERSION}${sz}</span>
        </div>
        <a class="pkg-btn" href="${downloadUrl(fn)}" target="_blank" rel="noopener">
          <span>${t("pkg_dl_btn")} · ${sel.label}</span>
        </a>
      </article>
    `;
  }).join("");

  if (quickCode) {
    quickCode.textContent = sel.quickCmd(RELEASE_VERSION);
  }
}

async function copyTextSafe(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (_) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  }
  if (!btn) return;
  const orig = btn.textContent;
  btn.textContent = t("copied_btn");
  btn.classList.add("copied");
  setTimeout(() => {
    btn.textContent = orig;
    btn.classList.remove("copied");
  }, 1500);
}

async function syncLatestRelease() {
  try {
    const res = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, {
      headers: { Accept: "application/vnd.github+json" }
    });
    if (!res.ok) return;
    const data = await res.json();
    if (data && typeof data.tag_name === "string" && data.tag_name.length > 0) {
      RELEASE_VERSION = data.tag_name;
      if (Array.isArray(data.assets)) {
        data.assets.forEach((a) => {
          if (a && a.name && typeof a.size === "number") {
            RELEASE_ASSET_SIZES[a.name] = a.size;
          }
        });
      }
      const verEl = document.getElementById("navVersion");
      if (verEl) verEl.textContent = RELEASE_VERSION;
      renderPopover();
      renderDownloadMatrix();
    }
  } catch (_) {}
}

function initTheme() {
  const saved = localStorage.getItem("unlocker_theme") || "light";
  document.documentElement.setAttribute("data-theme", saved);
  const btn = document.getElementById("themeToggle");
  if (btn) {
    btn.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", cur);
      localStorage.setItem("unlocker_theme", cur);
    });
  }
}

async function init() {
  initTheme();

  // Custom styled language dropdown
  const langDropdown = document.getElementById("langDropdown");
  const langToggleBtn = document.getElementById("langToggleBtn");
  const setLangOpen = (open) => {
    if (!langDropdown || !langToggleBtn) return;
    langDropdown.classList.toggle("open", open);
    langToggleBtn.setAttribute("aria-expanded", open ? "true" : "false");
  };
  if (langToggleBtn) {
    langToggleBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = !langDropdown.classList.contains("open");
      setPopoverOpen(false);
      setLangOpen(willOpen);
    });
  }
  document.querySelectorAll(".lang-option").forEach((opt) => {
    opt.addEventListener("click", () => {
      const code = opt.getAttribute("data-lang");
      if (code && I18N[code]) {
        currentLang = code;
        localStorage.setItem("unlocker_lang", currentLang);
        renderI18n();
      }
      setLangOpen(false);
    });
  });

  // Floating download popover: ONLY opens on clicking the down-arrow beside CTA
  const ctaAnchor = document.getElementById("ctaAnchor");
  const popover = document.getElementById("downloadPopover");
  const heroArrowBtn = document.getElementById("heroArrowBtn");
  const navDl = document.getElementById("navDownloadBtn");
  function setPopoverOpen(open) {
    if (!popover || !ctaAnchor || !heroArrowBtn) return;
    popover.classList.toggle("open", open);
    ctaAnchor.classList.toggle("open", open);
    heroArrowBtn.setAttribute("aria-expanded", open ? "true" : "false");
  }
  if (heroArrowBtn && popover) {
    heroArrowBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = !popover.classList.contains("open");
      setLangOpen(false);
      setPopoverOpen(willOpen);
    });
  }
  if (popover) {
    popover.addEventListener("click", (e) => e.stopPropagation());
  }
  document.addEventListener("click", () => {
    setPopoverOpen(false);
    setLangOpen(false);
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      setPopoverOpen(false);
      setLangOpen(false);
    }
  });
  if (navDl) {
    navDl.addEventListener("click", () => {
      const dlSec = document.getElementById("download");
      if (dlSec) dlSec.scrollIntoView({ behavior: "smooth" });
    });
  }

  const copyInstallBtn = document.getElementById("copyInstallBtn");
  if (copyInstallBtn) {
    copyInstallBtn.addEventListener("click", () => {
      const code = document.getElementById("quickInstallCode");
      if (code) copyTextSafe(code.textContent || "", copyInstallBtn);
    });
  }

  const copyAgentBtn = document.getElementById("copyAgentCmdBtn");
  if (copyAgentBtn) {
    copyAgentBtn.addEventListener("click", () => copyTextSafe(AGENT_JSON_CMD, copyAgentBtn));
  }

  document.querySelectorAll(".hero-skill-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      heroSkillMode = tab.getAttribute("data-skill-mode") || "npx";
      renderHeroSkillBar();
    });
  });

  const copyHeroSkillBtn = document.getElementById("copyHeroSkillBtn");
  if (copyHeroSkillBtn) {
    copyHeroSkillBtn.addEventListener("click", () => {
      const cmdEl = document.getElementById("heroSkillCmd");
      if (cmdEl) copyTextSafe(cmdEl.textContent || "", copyHeroSkillBtn);
    });
  }

  document.querySelectorAll("[data-copy-cmd]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cmd = btn.getAttribute("data-copy-cmd") || "";
      copyTextSafe(cmd, btn);
    });
  });

  detectedTargetId = await detectPlatform();
  selectedTargetId = detectedTargetId;
  renderI18n();
  syncLatestRelease();
}

document.addEventListener("DOMContentLoaded", init);
