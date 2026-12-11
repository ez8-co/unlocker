# Unlocker

<p align="left">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

[![license](https://img.shields.io/badge/license-MIT-brightgreen.svg?style=flat)](https://github.com/ez8-co/unlocker/blob/master/LICENSE)
[![Mentioned in Awesome Windows Kernel Security](https://awesome.re/mentioned-badge.svg)](https://github.com/ExpLife0011/awesome-windows-kernel-security-development#windows-system-programming)
[![platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-blue.svg)](#工作原理)
[![Website](https://img.shields.io/badge/Website-unlocker--one.vercel.app-000000.svg?logo=vercel)](https://unlocker-one.vercel.app)

一个 Header-Only、基于 C++20 协程并行加速的全平台 Ring3 文件与动态库解锁库，同时提供 **一句话命令行工具 (CLI)**、**7 国语言原生桌面图形界面 (GUI)**、**Windows 资源管理器单入口右键扩展 (Shell Extension)** 以及 **AI Agent `SKILL.md`**。

> 目标超越经典工具 **Unlocker @ Cedrick Collomb** —— 现已完整支持 **Windows、Linux 与 macOS**。
>
> 🌐 **官方下载站**：[https://unlocker-one.vercel.app](https://unlocker-one.vercel.app)（自动检测当前机型与架构，亦可自由切换非当前机型下载安装包 / 命令行版 / 绿色便携版）

---

## 核心优势

- [x] **[独创] 支持操作畸形 / 非法命名文件与目录**（[Windows 保留名称如 `CON`/`NUL`/`PRN`/`AUX`，或以英文句点 `.`、空格结尾的文件/目录](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file#naming_conventions)；畸形目录自动补 `\`，pre-Vista/XP 下以 `.` 结尾目录自动补 `.\`）
- [x] **[独创] 支持检测并解锁内存映射文件 (MMF) 句柄与映射视图 —— 全面攻克“孤立 MMF 视图”**
  - MS Office 兼容模式（如 MS Office 2007+ 打开的 `*.doc`、`*.xls`、`*.ppt`）
  - Windows 资源管理器文件拷贝缓存
  - **多层孤立 MMF 猎手 (Layer 3)**：即使目标进程在 `MapViewOfFile` 后已将 **`File` 句柄与 `Section` 句柄全部关闭**（或被其他解锁工具提前远程关闭），仍能通过全进程 64 位虚拟地址空间扫描揪出孤立 MMF 视图，并通过免远程线程、跨架构的 `NtUnmapViewOfSection` 干净卸载
- [x] **Windows 快速解锁 / 慢速深度解锁 / 智能多层自动升级 (Auto)**
  - **快速模式 (`--mode fast`)**：Windows Restart Manager (`Rstrtmgr.dll`) + 定向 PID 检查（约 20–80 ms）
  - **深度模式 (`--mode deep`)**：全系统句柄/Section 表 + 全进程虚拟内存孤立 MMF 扫描 + PE 模块与 `.sys` 驱动服务
  - **智能模式 (`--mode auto`，默认)**：逐层执行并在层间进行无损解锁校验（`FileDispositionInfo` 探测），已解锁即提前返回
- [x] **低资源占用与防挂起句柄扫描**
  - 无需创建海量线程即可规避管道句柄阻塞（参考 [Robert Simpson 在 StackOverflow 的方案](http://stackoverflow.com/questions/16127948/hang-on-ntquerysysteminformation-in-winxpx32-but-works-fine-in-win7x64)），叠加 PID 缓存、`ObjectTypeIndex` 缓存与单复用超时工作线程
- [x] **全平台支持 (Windows / Linux / macOS) 与高精度检测**
  - **挂载点、容器与内核服务高准确度识别**：基于 `(st_dev, st_ino)` 与 Windows `FileIndex64` 精准穿透 Linux bind mount、**Docker `mnt` 命名空间**、**OverlayFS copy-up**、`/proc/locks`、**Samba / NFS 共享**、**Kernel LIO iSCSI**、**Loop / Swap / `mdadm` / LVM (`dm-*`)**，以及 macOS **APFS Firmlink** (`/System/Volumes/Data`)、`statfs` 挂载点与 NTFS 硬链接/符号链接
  - **跨进程强制关闭文件描述符 (FD)**：Windows `DUPLICATE_CLOSE_SOURCE`；Linux (`x86_64`/`aarch64`) 零代码页修改 `ptrace` `dup3(/dev/null, fd)` 与 `close(fd)`；macOS (`arm64`/`x86_64`) Mach `task_for_pid` 远程 `dup2`/`close`
  - **跨进程强制卸载动态库 (`.dll`/`.so`/`.dylib`)**：Windows 多轮 `LdrUnloadDll` 引用计数循环；Linux 与 macOS 远程 `dlopen(RTLD_LAZY | RTLD_NOLOAD)` + `dlclose` 循环（支持 `--force-unmap` 强卸兜底）
- [x] 支持操作 UNC / 网络映射驱动器文件（`\Device\Mup`、`\Device\LanmanRedirector`、`\Device\HGFS`、`subst`）
- [x] 支持跨 x64、ARM64 与 x86 模块操作
- [x] 同时兼容 `UNICODE` 与非 `UNICODE` 工程（完全保留 `unlocker::Path` / `File` / `Dir` 经典 API）
- [x] 支持 7 国语言的原生桌面 UI（`简体中文` / `繁體中文` / `English` / `日本語` / `한국어` / `Español` / `Deutsch`；Windows Explorer 右键单入口 `"Unlocker"` 先展示占用列表再由用户确认解锁；macOS `Unlocker.app` + Finder 右键服务；Linux GTK3/WebKit2GTK + 内置 Web UI）
- [x] 支持 `filens`/`drj` 风格一句话命令行调用与标准输入管道（`unlocker "<路径>"`、`unlocker '深度解锁 "<路径>" json'`、`echo 'inspect "<路径>" as json' | unlocker`）+ 经过消融实验验证的 AI Agent [SKILL.md](SKILL.md)
- [x] 提供 **安装包**、**命令行版**、**绿色便携版** 三形态发行包（配套自动识别机型的官网下载站）

---

## 工作原理

### 支持的文件与锁类型
- **普通非可执行文件**：`*.txt`、`*.jpg`、`*.mp3`、`*.zip`、`*.doc` 等
- **可执行文件与动态模块**：
  - `*.exe` / ELF / Mach-O — 运行中的可执行映像
  - `*.dll` / `*.so` / `*.dylib` — 动态链接库 / 共享对象 / COM 组件
  - `*.sys` — Windows 内核驱动服务
- **目录与挂载点**：进程当前工作目录 (CWD)、嵌套子文件占用、bind mount、DMG/外接卷、畸形命名目录

### 全平台解锁矩阵

| 文件 / 占用类型 | 锁定方式 | Windows 解锁方案 | Linux 解锁方案 | macOS 解锁方案 |
| --- | --- | --- | --- | --- |
| `*`（打开的文件） | `CreateFile` / `open` | `DUPLICATE_CLOSE_SOURCE` / `RemoteCloseHandle` | `ptrace` `dup3(/dev/null, fd)` / `close(fd)` | Mach `dup2(/dev/null, fd)` / `close(fd)` |
| `*`（MMF 句柄） | `CreateFileMapping` | `SEC_FILE` 校验 + `DUPLICATE_CLOSE_SOURCE` | — | — |
| `*`（MMF 视图 / **孤立 MMF**） | `MapViewOfFile`（即使已关闭句柄）/ `mmap` | Layer 3 全进程 VA 扫描 + **`NtUnmapViewOfSection`** | `/proc/*/maps` + `ptrace` `munmap` | `PROC_PIDREGIONPATHINFO` + `mach_vm_deallocate` |
| `dll` / `so` / `dylib` | `LoadLibrary` / `dlopen`（支持多重引用） | 多轮 **`LdrUnloadDll`** 循环（+ `--force-unmap`） | `ptrace` **`dlopen(RTLD_NOLOAD)` + `dlclose`** 循环（+ `munmap`） | Mach **`dlopen(RTLD_NOLOAD)` + `dlclose`** 循环（+ `mach_vm_deallocate`） |
| `exe` / 二进制 | `CreateProcess` / `execve` | `WM_CLOSE` → `TerminateProcess` | `SIGTERM` → `SIGKILL` | `SIGTERM` → `SIGKILL` |
| `sys` | `CreateService` / `StartService` | SCM `ControlService(SERVICE_CONTROL_STOP)` | — | — |
| 目录 / 挂载点 / 服务 | CWD / 子文件 / `flock` | 关闭 CWD 与子句柄 + `\\?\`（`\` / XP `.\`） | `/proc/*/cwd` + `mountinfo` + `ns/mnt` + OverlayFS + `/proc/locks` + Samba/NFS/iSCSI/Loop/Swap/`mdadm`/LVM | `PROC_PIDVNODEPATHINFO` + APFS Firmlink + `statfs` |

详细技术调研与内核实现分析请阅读：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

---

## 实测性能对比（Windows / Linux / macOS）

### Windows：Word `.doc`（OLE2 保护句柄）不杀进程解锁实测

| 工具 | 权限层级 | 耗时 | OLE2 无损解锁（不杀 Word 进程） |
| --- | --- | :---: | --- |
| **Unlocker（本项目）** | **纯 Ring3 用户态（零驱动）** | **233 ms**（引擎 **170 ms**） | **支持**（跨架构清除 `HANDLE_FLAG_PROTECT_FROM_CLOSE` + `\\.\NUL` 与匿名内存双层 Mock） |
| Sysinternals Handle64 | Ring3 | 1084 ms（慢 4.7×） | 不支持（仅检测） |
| LockHunter | Ring0 内核驱动 | 3783 ms（慢 16.2×） | 不支持（OLE2 需杀进程） |

![Windows 实测对比](website/assets/benchmark_windows_zh.png)

### Linux：文件句柄、孤立 `mmap` 检测与无损解锁对比 `fuser` / `lsof`（WSL Alpine 实测）

| 场景 | Unlocker (`--fast`) | Unlocker (`--deep`) | `fuser` (PSmisc 23.7) | `lsof` 4.99.4 |
| --- | :---: | :---: | :---: | :---: |
| 文件句柄检测（常规负载，15 次中位数） | **6.28 ms** (`min 3.72 ms`) | **4.54 ms**（最快） | 6.87 ms（仅检测） | 60.84 ms（慢 13.4×） |
| 文件句柄检测（80+ 并发进程，8 次中位数） | **6.90 ms** (`min 5.66 ms`) | **7.85 ms** (`min 6.21 ms`) | 37.29–43.13 ms（慢 5.5–6.2×） | 100.53–108.08 ms（慢 12.8–15.7×） |
| 目录 `cwd` 占用检测（8 次中位数） | **6.24 ms** (`min 3.36 ms`) | **4.88 ms**（最快） | 5.42 ms（仅检测） | — |
| 孤立 `mmap` 检测（FD 已关闭） | — | **4.92 ms** | 5.67 ms（仅检测） | 25.47 ms（慢 5.2×） |
| 无损解锁（不杀进程） | — | **5.01 ms** (File) / **10.83 ms** (`mmap`) | 必须杀进程（`-k SIGKILL`） | 不支持解锁 |

![Linux 实测对比](website/assets/benchmark_linux_zh.png)

### macOS（Apple Silicon `arm64`，macOS 26.6.2）：文件句柄、孤立 `mmap` 与 Mach 无损解锁实测

| 场景 | Unlocker (`--fast`) | Unlocker (`--deep`) | macOS 自带 `lsof` |
| --- | :---: | :---: | :---: |
| 文件句柄检测（8 次中位数） | **6.17 ms**（`min 3.57 ms`，**快 3.9×**） | **25.52 ms**（全进程 VM + `dyld_shared_cache` 跳过） | 23.85 ms（仅检测） |
| 孤立 `mmap` 检测（FD 已关闭） | — | **25.37 ms** | 23.85 ms |
| 无损解锁（`sudo`，不杀进程） | **8 ms**（Mach `task_for_pid` + 远程 `dup2(/dev/null)`） | **69 ms**（`mach_vm_deallocate` 卸载孤立 `mmap`） | 不支持解锁 |

![macOS 实测对比](website/assets/benchmark_macos_zh.png)

---

## 分发形态与官方下载站

每次发布自动产出 **Windows (`x64`/`arm64`/`x86`)**、**macOS (`arm64` Apple Silicon / `x64` Intel)**、**Linux (`x64`/`arm64`)** 三形态包：

1. **安装包 (Installer)**：Windows `.exe` 安装向导（NSIS Unicode，自动集成 Explorer 右键菜单）、macOS `.dmg`（`Unlocker.app` + Finder 快速操作）、Linux `.deb`
2. **命令行版 (CLI)**：超小单文件二进制 + `SKILL.md`，适合脚本、CI 与 AI Agent
3. **绿色版 / 便携版 (Portable)**：免安装 `.zip` / `.tar.gz`，解压即用，内置 GUI + CLI + 右键一键开关脚本

#### `v1.0.0` 全平台下载地址与包大小（`gh-proxy.com` 国内加速）

| 平台与架构 | 安装包 (Installer) | 命令行版 (CLI) | 绿色便携版 (Portable) |
| :--- | :---: | :---: | :---: |
| **Windows x64** | [`.exe` (1020 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x64-installer.exe) | [`.zip` (176 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x64-cli.zip) | [`.zip` (400 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x64-portable.zip) |
| **Windows ARM64** | [`.exe` (1000 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-arm64-installer.exe) | [`.zip` (170 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-arm64-cli.zip) | [`.zip` (389 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-arm64-portable.zip) |
| **Windows x86** | [`.exe` (1010 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x86-installer.exe) | [`.zip` (156 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x86-cli.zip) | [`.zip` (354 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x86-portable.zip) |
| **macOS Apple Silicon** | [`.dmg` (96.9 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-arm64.dmg) | [`.tar.gz` (116 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-arm64-cli.tar.gz) | [`.tar.gz` (190 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-arm64-portable.tar.gz) |
| **macOS Intel x64** | [`.dmg` (106 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-x64.dmg) | [`.tar.gz` (124 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-x64-cli.tar.gz) | [`.tar.gz` (207 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-x64-portable.tar.gz) |
| **Linux x64** | [`.deb` (298 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-x64.deb) | [`.tar.gz` (174 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-x64-cli.tar.gz) | [`.tar.gz` (317 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-x64-portable.tar.gz) |
| **Linux ARM64** | [`.deb` (224 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-arm64.deb) | [`.tar.gz` (134 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-arm64-cli.tar.gz) | [`.tar.gz` (239 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-arm64-portable.tar.gz) |

官方下载页：[https://unlocker-one.vercel.app](https://unlocker-one.vercel.app)（源码位于 [website/](website/)）。

---

## 编译、测试与使用

### 从源码构建与运行测试（CMake + C++20）

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure --verbose
```

测试套件（[tests/test_unlocker.cpp](tests/test_unlocker.cpp)）包含 **128 项断言**，覆盖 6 组单元测试 + 22 组真实跨进程集成测试（Fast 模式、5 重句柄、多进程 `--pid` 过滤、完整/Section-only/孤立 MMF、3 重引用计数 DLL 卸载、CWD 目录锁、嵌套目录树、NTFS 硬链接 `ExactInode` 匹配、只读+隐藏+系统属性删除、尾点/尾空格/`CON`/`NUL` 畸形路径、`--dry-run`、改名/移动、兼容 API、只读 `Inspect`/`InspectBatch` 按程序/文件聚合、**C++20 协程并行加速实测约 8× 提速**、CLI 退出码 `0`/`1`/`2`/`3`，以及一句话 CLI 与标准输入管道实测）。

### 命令行常用示例

```bash
# 一句话调用与管道快捷方式（支持中英文自然表达，参考 filens / drj 风格）
unlocker "C:\path\to\folder_or_file"                 # 直接传路径 -> 只读检查占用
unlocker '深度解锁 "C:\path\to\locked.dat" json'
unlocker 'unlock "C:\path\to\locked.dat" deep as json'
echo 'inspect "C:\path\to\file.dat" as json' | unlocker

# 只读检查占用：列出哪些程序、哪些文件被占用（默认 C++20 协程并行扫描，不修改任何进程）
unlocker inspect "C:\path\to\folder_or_file"
unlocker inspect --json --mode deep "C:\path\to\locked_dir"
unlocker check --exit-on-lock "C:\path\to\file.dat"   # 占用返回退出码 3，空闲返回 0
unlocker inspect "C:\path1" "C:\path2" -j 8           # 多路径并行检查

# 原始句柄级只读扫描
unlocker scan --json --mode deep "C:\path\to\locked.dat"

# 快速解锁（Layer 1，Windows 约 20-80ms）
unlocker unlock --mode fast "C:\path\to\locked.dat"

# 智能多层解锁（Auto：需要时自动升级至 Layer 3 孤立 MMF 扫描）
unlocker unlock --mode auto "C:\path\to\locked.dat"

# 解锁并强制删除 / 重命名 / 移动（原生支持畸形目录与保留名）
unlocker delete "C:\path\to\malformed_dir."
unlocker rename "C:\path\to\locked.txt" "unlocked.txt"
unlocker move "/mnt/busy/file.bin" "/tmp/file.bin"

# 右键菜单集成（Windows 资源管理器 Shell Extension 与 macOS 访达快速操作）
unlocker shell-ext install            # 当前用户（无需 UAC；macOS 下注册 Finder 快速操作）
unlocker shell-ext install --machine  # 所有用户（需管理员 / sudo 权限）
unlocker shell-ext status
unlocker shell-ext uninstall

# macOS 提示：跨进程无损关闭句柄（task_for_pid）需要 sudo 权限；
# 若目标应用启用了 Hardened Runtime 或受 SIP 保护，系统会阻止远程 task_for_pid（此时需改用 --kill 结束进程）。

# 启动桌面 UI（或 --web 启动全平台本地浏览器 UI）
unlocker ui "C:\path\to\locked.dat"
unlocker ui --web "/path/to/locked.dat"
```

### Header-Only C++20 库调用

```cpp
#include "unlocker.hpp"

int main() {
    unlocker::UnlockOptions opts;
    opts.scan.mode = unlocker::UnlockMode::Auto; // L1 快速 -> L2 句柄表 -> L3 孤立 MMF -> L4 模块/服务
    auto report = unlocker::Unlock("C:\\path\\to\\locked.dat", opts);

    if (report.target_unlocked) {
        auto del = unlocker::ForceDelete("C:\\path\\to\\locked.dat", opts);
    }
}
```

原有 Windows v1 接口（`unlocker::Path::Exists(...)`、`file->Unlock()`、`file->ForceDelete()`）继续保持完全兼容。

### AI Agent 接入

直接将 [SKILL.md](SKILL.md) 提供给 Antigravity、Claude Code、Codex、Cursor 或 Gemini CLI 即可安全完成 `scan --json` → 分层 `unlock --json` → 风险确认升级流程。消融实验报告详见 [docs/SKILL_ABLATION.md](docs/SKILL_ABLATION.md)。

---

## 致谢与参考

感谢以下项目与文章（排名不分先后）：

* [vmmap @ twpol](https://github.com/twpol/vmmap)
* [Mixing x64 & x86 code @ Mr.Rewolf's article](http://blog.rewolf.pl/blog/?p=102)
* [Hang on NtQuerySystemInformation @ Robert Simpson (StackOverflow)](http://stackoverflow.com/questions/16127948/hang-on-ntquerysysteminformation-in-winxpx32-but-works-fine-in-win7x64)

## 关于作者

```javascript
  var orca = {
    name  : "Zhang Wei",
    site : "http://ez8.co"
  }
```
