# Unlocker

<p align="left">
  <strong>English</strong> | <a href="README_zh.md">简体中文</a>
</p>

[![license](https://img.shields.io/badge/license-MIT-brightgreen.svg?style=flat)](https://github.com/ez8-co/unlocker/blob/master/LICENSE)
[![Mentioned in Awesome Windows Kernel Security](https://awesome.re/mentioned-badge.svg)](https://github.com/ExpLife0011/awesome-windows-kernel-security-development#windows-system-programming)
[![platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-blue.svg)](#how-it-works)
[![Website](https://img.shields.io/badge/Website-unlocker--one.vercel.app-000000.svg?logo=vercel)](https://unlocker-one.vercel.app)

A header-only C++20, fast, cross-platform Ring3 unlocker library, CLI, 7-language native Desktop GUI, single-item Windows Explorer Shell Extension, and AI Agent skill (`SKILL.md`).

> Aimed to be better than famous tool — **Unlocker @ Cedrick Collomb** — now supporting **Windows, Linux, and macOS**.
>
> 🌐 **Official Download Site**: [https://unlocker-one.vercel.app](https://unlocker-one.vercel.app) (auto-detects OS & CPU arch, supports downloading Installer / CLI / Portable for any platform)

---

## Advantages

- [x] **[UNIQUE] Support operations on unacceptable-name / malformed files & directories** ([reserved names like `CON`/`NUL`/`PRN`/`AUX` or names ending with a period `.` or a space `' '`](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file#naming_conventions), including trailing `\` and pre-Vista/XP `.\` directory handling)
- [x] **[UNIQUE] Support detection & unlocking of memory-mapped files (MMF) — including Orphan MMF Views**
  - MS Office compatible mode (e.g. `*.doc`, `*.xls`, `*.ppt` opened by MS Office 2007+)
  - File copy by Windows Explorer
  - **Multi-Layer Orphan MMF Hunter (Layer 3)**: catches `MapViewOfFile` views even when **both `File` and `Section` handles were already closed** (locally or remotely), unmapping them via threadless cross-arch `NtUnmapViewOfSection`
- [x] **Fast Mode vs Deep Mode & Progressive Auto Multi-Layer Unlock**
  - **Fast Mode (`--mode fast`)**: Windows Restart Manager (`Rstrtmgr.dll`) + targeted PID inspection (~20–80 ms)
  - **Deep Mode (`--mode deep`)**: Full handle/section table + full-process 64-bit virtual address space scan + PE modules & `.sys` services
  - **Auto Mode (`--mode auto`, default)**: Escalates layer-by-layer with non-destructive unlock verification (`FileDispositionInfo` probe) between layers
- [x] **Low resource consumption & deadlock-free handle scan**
  - Hang-up handle check without creating a mount of threads ([Robert Simpson's answer at stackoverflow.com](http://stackoverflow.com/questions/16127948/hang-on-ntquerysysteminformation-in-winxpx32-but-works-fine-in-win7x64)) + cached PIDs, cached `ObjectTypeIndex`, and a single reusable timed worker thread
- [x] **Full Cross-Platform Support (Windows / Linux / macOS)**
  - **High-accuracy detection across mounts, containers & kernel services**: `(st_dev, st_ino)` & Windows `FileIndex64` matching, Linux `mountinfo` / bind mounts / **Docker `mnt` namespaces** / **OverlayFS copy-up** / `/proc/locks` / **Samba & NFS** / **Kernel LIO iSCSI** / **Loop / Swap / `mdadm` / LVM (`dm-*`)**, macOS **APFS firmlinks** (`/System/Volumes/Data`) & `statfs` mount points
  - **Remote FD Close**: Windows `DUPLICATE_CLOSE_SOURCE`; Linux `x86_64`/`aarch64` zero-patch `ptrace` `dup3(/dev/null, fd)` & `close(fd)`; macOS `arm64`/`x86_64` Mach `task_for_pid` remote `dup2`/`close`
  - **Remote Dynamic Library Unload**: Windows multi-pass `LdrUnloadDll` refcount loop; Linux & macOS remote `dlopen(RTLD_LAZY | RTLD_NOLOAD)` + `dlclose` loop (+ opt-in `--force-unmap` fallback)
- [x] Support operating files in UNC / Network drives (`\Device\Mup`, `\Device\LanmanRedirector`, `\Device\HGFS`, `subst`)
- [x] Support operations across x64, ARM64, and x86 modules
- [x] Support both `UNICODE` & non-`UNICODE` projects (backward-compatible `unlocker::Path` / `File` / `Dir` API)
- [x] 7-language Native Desktop UI (`简体中文` / `繁體中文` / `English` / `日本語` / `한국어` / `Español` / `Deutsch` — Windows `unlocker-gui.exe`, macOS `Unlocker.app` + Finder Services, Linux GTK3/WebKit2GTK + Web UI) & single-item Windows Explorer COM Shell Extension (`unlocker_shell_ext.dll`)
- [x] One-liner CLI & stdin pipe support (`unlocker "<path>"`, `unlocker 'unlock "<path>" deep as json'`, `echo 'inspect "<path>" as json' | unlocker`) + built-in AI Agent [SKILL.md](SKILL.md)
- [x] Release packages in 3 formats (**Installer**, **CLI**, **Portable/Green**) & device-detecting download website (`website/` ready for Vercel)

---

## How It Works

### Types of Files
- **Non-executable files**: `*.txt`, `*.jpg`, `*.mp3`, `*.zip`, `*.doc`, etc.
- **Executable & module files**:
  - `*.exe` / ELF / Mach-O — Running executable image
  - `*.dll` / `*.so` / `*.dylib` — Dynamic-Link Library / Shared Object / COM Object
  - `*.sys` — Windows Kernel Driver Service
- **Directories & Mount Points**: Locked by process CWD, nested open files, bind mounts, DMG/USB volumes, or malformed names

### Unlock Matrix

| File / Lock Type | Method / Origin | Windows Solution | Linux Solution | macOS Solution |
| --- | --- | --- | --- | --- |
| `*` (Open File) | `CreateFile` / `open` | `DUPLICATE_CLOSE_SOURCE` / `RemoteCloseHandle` | `ptrace` `dup3(/dev/null, fd)` / `close(fd)` | Mach `dup2(/dev/null, fd)` / `close(fd)` |
| `*` (MMF Handle) | `CreateFileMapping` | `SEC_FILE` verify + `DUPLICATE_CLOSE_SOURCE` | — | — |
| `*` (MMF View / **Orphan MMF**) | `MapViewOfFile` (even after `CloseHandle`) / `mmap` | Layer 3 VA scan + **`NtUnmapViewOfSection`** | `/proc/*/maps` + `ptrace` `munmap` | `PROC_PIDREGIONPATHINFO` + `mach_vm_deallocate` |
| `dll` / `so` / `dylib` | `LoadLibrary` / `dlopen` (refcount >= 1) | Multi-pass **`LdrUnloadDll`** loop (+ `--force-unmap`) | `ptrace` **`dlopen(RTLD_NOLOAD)` + `dlclose`** loop (+ `munmap`) | Mach **`dlopen(RTLD_NOLOAD)` + `dlclose`** loop (+ `mach_vm_deallocate`) |
| `exe` / binary | `CreateProcess` / `execve` | `WM_CLOSE` -> `TerminateProcess` | `SIGTERM` -> `SIGKILL` | `SIGTERM` -> `SIGKILL` |
| `sys` | `CreateService` / `StartService` | SCM `ControlService(SERVICE_CONTROL_STOP)` | — | — |
| Directory / Mount / Service | CWD / nested locks / `flock` | Close CWD & child handles + `\\?\` (`\` / XP `.\`) | `/proc/*/cwd` + `mountinfo` + `ns/mnt` + OverlayFS + `/proc/locks` + Samba/NFS/iSCSI/Loop/Swap/`mdadm`/LVM | `PROC_PIDVNODEPATHINFO` + APFS firmlink + `statfs` |

For deep implementation details (including mount/symlink/OverlayFS/APFS firmlink detection accuracy and remote syscall/dlclose internals), see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Benchmarks (Windows, Linux & macOS)

### Windows: Word `.doc` (OLE2 Protected Handle) Unlock vs Competitors

| Tool | Privilege / Mode | Latency | OLE2 Non-Destructive Unlock (No Process Kill) |
| --- | --- | :---: | --- |
| **Unlocker (This Project)** | **Pure Ring3 (Zero Driver)** | **233 ms** (engine **170 ms**) | **Yes** (Cross-arch `HANDLE_FLAG_PROTECT_FROM_CLOSE` clear + `\\.\NUL` & RAM Mock) |
| Sysinternals Handle64 | Ring3 | 1084 ms (4.7× slower) | No (inspect only) |
| LockHunter | Ring0 Kernel Driver | 3783 ms (16.2× slower) | No (requires killing `WINWORD.EXE` on OLE2) |

![Windows Benchmark](website/assets/benchmark_windows_en.png)

### Linux: File Handle, Orphan `mmap` & Non-Destructive Unlock vs `fuser` / `lsof` (WSL Alpine)

| Scenario | Unlocker (`--fast`) | Unlocker (`--deep`) | `fuser` (PSmisc 23.7) | `lsof` 4.99.4 |
| --- | :---: | :---: | :---: | :---: |
| File Handle Inspect (idle, median of 15 runs) | **6.28 ms** (`min 3.72 ms`) | **4.54 ms** (fastest) | 6.87 ms (inspect only) | 60.84 ms (13.4× slower) |
| File Handle Inspect (80+ procs, median of 8 runs) | **6.90 ms** (`min 5.66 ms`) | **7.85 ms** (`min 6.21 ms`) | 37.29–43.13 ms (5.5–6.2× slower) | 100.53–108.08 ms (12.8–15.7× slower) |
| Directory `cwd` Inspect (median of 8 runs) | **6.24 ms** (`min 3.36 ms`) | **4.88 ms** (fastest) | 5.42 ms (inspect only) | — |
| Orphan `mmap` Inspect (Closed FD) | — | **4.92 ms** | 5.67 ms (inspect only) | 25.47 ms (5.2× slower) |
| Non-Destructive Unlock (Holder Alive) | — | **5.01 ms** (File) / **10.83 ms** (`mmap`) | Must kill (`-k SIGKILL`) | Not supported |

![Linux Benchmark](website/assets/benchmark_linux_en.png)

### macOS (Apple Silicon `arm64`, macOS 26.6.2): File Handle, Orphan `mmap` & Mach Unlock vs `lsof`

| Scenario | Unlocker (`--fast`) | Unlocker (`--deep`) | macOS `lsof` |
| --- | :---: | :---: | :---: |
| File Handle Inspect (median of 8 runs) | **6.17 ms** (`min 3.57 ms`, **3.9× faster**) | **25.52 ms** (full VM + `dyld_shared_cache` skip) | 23.85 ms (inspect only) |
| Orphan `mmap` Inspect (Closed FD) | — | **25.37 ms** | 23.85 ms |
| Non-Destructive Unlock (`sudo`, Holder Alive) | **8 ms** (`dup2(/dev/null)` via Mach `task_for_pid`) | **69 ms** (`mach_vm_deallocate` orphan `mmap`) | Not supported |

![macOS Benchmark](website/assets/benchmark_macos_en.png)

---

## Distribution Packages & Official Website

Every release builds **3 formats** across **Windows (`x64` / `arm64` / `x86`)**, **macOS (`arm64` Apple Silicon / `x64` Intel)**, and **Linux (`x64` / `arm64`)**:

1. **Installer (安装包)**: Windows `.exe` setup (NSIS Unicode + Explorer Shell Extension), macOS `.dmg` (`Unlocker.app` + Finder Quick Actions), Linux `.deb`
2. **CLI (命令行版)**: Compact single binary + `SKILL.md` for scripting, CI, and AI agents
3. **Portable / Green Edition (绿色便携版)**: Zero-install `.zip` / `.tar.gz` bundle (GUI + CLI + optional context-menu scripts + `SKILL.md`)

#### `v1.0.0` Release Packages & Sizes (`gh-proxy.com` Accelerated)

| Platform & Arch | Installer | CLI | Portable |
| :--- | :---: | :---: | :---: |
| **Windows x64** | [`.exe` (1020 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x64-installer.exe) | [`.zip` (176 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x64-cli.zip) | [`.zip` (400 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x64-portable.zip) |
| **Windows ARM64** | [`.exe` (1000 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-arm64-installer.exe) | [`.zip` (170 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-arm64-cli.zip) | [`.zip` (389 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-arm64-portable.zip) |
| **Windows x86** | [`.exe` (1010 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x86-installer.exe) | [`.zip` (156 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x86-cli.zip) | [`.zip` (354 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x86-portable.zip) |
| **macOS Apple Silicon** | [`.dmg` (96.9 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-arm64.dmg) | [`.tar.gz` (116 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-arm64-cli.tar.gz) | [`.tar.gz` (190 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-arm64-portable.tar.gz) |
| **macOS Intel x64** | [`.dmg` (106 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-x64.dmg) | [`.tar.gz` (124 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-x64-cli.tar.gz) | [`.tar.gz` (207 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-x64-portable.tar.gz) |
| **Linux x64** | [`.deb` (298 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-x64.deb) | [`.tar.gz` (174 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-x64-cli.tar.gz) | [`.tar.gz` (317 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-x64-portable.tar.gz) |
| **Linux ARM64** | [`.deb` (224 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-arm64.deb) | [`.tar.gz` (134 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-arm64-cli.tar.gz) | [`.tar.gz` (239 KB)](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-arm64-portable.tar.gz) |

The official download site lives in [website/](website/) with [vercel.json](vercel.json), featuring automatic OS/CPU architecture detection and one-click switching to download packages for any other machine.

---

## CLI & Library Usage

### Build & Test (CMake + C++20)

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure --verbose
```

The test suite ([tests/test_unlocker.cpp](tests/test_unlocker.cpp)) covers **128 assertions** across 6 unit-test groups and 22 cross-process scenarios (Fast Mode, multi-handle, multi-process `--pid` filter, active/section-only/orphan MMF views, 3× refcounted DLL unload, CWD locks, nested directories, hardlink `ExactInode` matching, ReadOnly+Hidden+System files, malformed trailing `.`/` `/reserved `CON`/`NUL`, dry-run safety, ForceRename/ForceMove, legacy API, read-only `Inspect`/`InspectBatch` by-process & by-file aggregation, C++20 coroutine parallel speedup benchmark — **~8× faster** — CLI exit codes `0`/`1`/`2`/`3`, and one-liner CLI & stdin pipe workflows).

### Command-Line Quick Reference

```bash
# One-liner & pipe shorthand (filens / drj style)
unlocker "C:\path\to\folder_or_file"                 # direct path -> read-only inspect
unlocker 'unlock "C:\path\to\locked.dat" deep as json'
unlocker 'delete "C:\path\to\malformed_dir."'
echo 'inspect "C:\path\to\file.dat" as json' | unlocker

# Read-only occupancy check: see WHICH programs & WHICH files are locked (parallel C++20 coroutines)
unlocker inspect "C:\path\to\folder_or_file"
unlocker inspect --json --mode deep "C:\path\to\locked_dir"
unlocker check --exit-on-lock "C:\path\to\file.dat"   # exit 3 if locked, 0 if free
unlocker inspect "C:\path1" "C:\path2" -j 8           # parallel batch check

# Raw handle-level scan (read-only)
unlocker scan --json --mode deep "C:\path\to\locked.dat"

# Fast unlock (Layer 1, ~20-80ms on Windows)
unlocker unlock --mode fast "C:\path\to\locked.dat"

# Progressive multi-layer unlock (Auto: escalates to Layer 3 Orphan MMF if needed)
unlocker unlock --mode auto "C:\path\to\locked.dat"

# Unlock & Force Delete / Rename / Move
unlocker delete "C:\path\to\malformed_dir."
unlocker rename "C:\path\to\locked.txt" "unlocked.txt"
unlocker move "/mnt/busy/file.bin" "/tmp/file.bin"

# Context Menu Integration (Windows Explorer Shell Extension & macOS Finder Quick Actions)
unlocker shell-ext install            # Current User (no UAC needed; installs Finder Quick Action on macOS)
unlocker shell-ext install --machine  # All Users (Administrator / sudo)
unlocker shell-ext status
unlocker shell-ext uninstall

# Note on macOS: non-destructive Mach handle closing (task_for_pid) requires sudo;
# apps signed with Hardened Runtime / SIP block remote task_for_pid even as root (use --kill fallback).

# Launch Desktop UI or local browser Web UI
unlocker ui "C:\path\to\locked.dat"
unlocker ui --web "/path/to/locked.dat"
```

### Header-Only C++20 Library Usage

```cpp
#include "unlocker.hpp"

int main() {
    unlocker::UnlockOptions opts;
    opts.scan.mode = unlocker::UnlockMode::Auto; // L1 Fast -> L2 Handle -> L3 Orphan MMF -> L4 Modules
    auto report = unlocker::Unlock("C:\\path\\to\\locked.dat", opts);

    if (report.target_unlocked) {
        auto del = unlocker::ForceDelete("C:\\path\\to\\locked.dat", opts);
    }
}
```

Legacy Windows v1 API (`unlocker::Path::Exists(...)`, `file->Unlock()`, `file->ForceDelete()`) remains supported out of the box.

### AI Agent Integration

Point your AI coding agent (Antigravity, Claude Code, Codex, Cursor, Gemini CLI) to [SKILL.md](SKILL.md) for safe read-only `scan --json` -> progressive `unlock --json` workflows and safety guardrails.

---

## References

Thanks to following projects, in no particular order:

* [vmmap @ twpol](https://github.com/twpol/vmmap)
* [Mixing x64 & x86 code @ Mr.Rewolf's article](http://blog.rewolf.pl/blog/?p=102)
* [Hang on NtQuerySystemInformation @ Robert Simpson (StackOverflow)](http://stackoverflow.com/questions/16127948/hang-on-ntquerysysteminformation-in-winxpx32-but-works-fine-in-win7x64)

## About Author

```javascript
  var orca = {
    name : "Zhang Wei",
    site : "http://ez8.co"
  }
```
