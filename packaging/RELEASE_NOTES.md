## Unlocker v1.0.0 — Cross-Platform Ring3 File, Folder, Mount & Module Unlocker

> **Zero kernel drivers. Pure user-mode (Ring3) speed with C++20 coroutines.**  
> Official Download Site (auto-detects OS & CPU arch, `gh-proxy.com` accelerated): **https://unlocker-one.vercel.app**

---

### What's New & Core Highlights

#### Windows (`x64` / `arm64` / `x86`)
- **Non-Destructive OLE2 Word `.doc` Unlock**: Pure Ring3 cross-arch (`32/64-bit`) `HANDLE_FLAG_PROTECT_FROM_CLOSE` clear + in-place LIFO `\\.\NUL` handle & anonymous RAM view dual-mock — unlocks Word `.doc` in **233 ms** (**16.2× faster** than Ring0 driver tools) without killing `WINWORD.EXE`.
- **Orphan MMF Hunter (Layer 3)**: Detects and unmaps `MapViewOfFile` views via threadless `NtUnmapViewOfSection` even after both `File` and `Section` handles have been closed.
- **High-Accuracy Path & Filesystem Coverage**: NTFS `FileIndex64` hardlinks, symlinks, `subst` mapped drives, SMB UNC (`\\server\share`), and malformed/reserved paths (`CON`, `NUL`, trailing `.` / space).
- **7-Language Native Win32 GUI & Shell Extension**: Instant startup, anti-aliased Explorer single-entry `"Unlocker"` context menu, and a new **borderless `nsNiuniuSkin` Unicode NSIS installer** (with silent `shell-ext` registration and formal EULA).

#### macOS (`arm64` Apple Silicon / `x64` Intel)
- **Native Cocoa/AppKit App (`Unlocker.app`)**: Crisp vector Dock icon, outer `.app` bundle name/icon resolution (e.g. Electron/Helper apps), Finder **Quick Actions** (`解除占用 (Unlocker)`), and built-in Touch ID / admin elevation prompts when `task_for_pid` requires `sudo`.
- **Fast `libproc` & Mach VM Engine**: `--fast` inspects file handles in **6.17 ms** (`min 3.57 ms`, **3.9× faster** than built-in `lsof`), `--deep` automatically skips `dyld_shared_cache` regions (**25.52 ms**), and `sudo` Mach `task_for_pid` performs non-destructive `dup2(/dev/null)` (**8 ms**) and `mach_vm_deallocate` (**69 ms**).

#### Linux (`x64` / `arm64`)
- **Sub-10ms Raw Syscall Scanning**: Uses `SYS_getdents64`, zero-stdio `::open`/`::read` `/proc/<pid>/maps` & `/proc/locks` parsing, and lazy metadata resolution — **6.90 ms** (`--fast`) / **7.85 ms** (`--deep`) under 80+ concurrent processes (**5.5×–6.2× faster** than `fuser`, **13×–15× faster** than `lsof`).
- **Non-Destructive `ptrace` Unlock**: Zero-code-patch `dup3(/dev/null)`, `munmap`, and `dlopen(RTLD_NOLOAD)` + `dlclose` loop on `x86_64` & `aarch64`.
- **Containers, Mounts & Kernel Services**: Detects Docker/containerd `mnt` namespaces, `overlay2`, `/proc/locks`, Samba (`smbd`), Kernel NFS (`/var/lib/nfs/etab`), Kernel LIO/iSCSI (`configfs`), Loop devices, Swap, `mdadm` RAID, and LVM (`dm-*`).

#### CLI & AI Agent Ready
- One-liner natural CLI & stdin pipe support (`unlocker "<path>"`, `unlocker 'unlock "<path>" deep as json'`, `echo 'inspect "<path>" as json' | unlocker`) + `SKILL.md` for AI coding agents.

---

### Downloads (`gh-proxy.com` Mirror & GitHub Direct)

| Platform & Arch | Installer | CLI | Portable |
| :--- | :---: | :---: | :---: |
| **Windows x64** | [Installer `.exe`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x64-installer.exe) | [CLI `.zip`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x64-cli.zip) | [Portable `.zip`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x64-portable.zip) |
| **Windows ARM64** | [Installer `.exe`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-arm64-installer.exe) | [CLI `.zip`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-arm64-cli.zip) | [Portable `.zip`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-arm64-portable.zip) |
| **Windows x86** | [Installer `.exe`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x86-installer.exe) | [CLI `.zip`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x86-cli.zip) | [Portable `.zip`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-windows-x86-portable.zip) |
| **macOS Apple Silicon (`arm64`)** | [DMG `.dmg`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-arm64.dmg) | [CLI `.tar.gz`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-arm64-cli.tar.gz) | [Portable `.tar.gz`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-arm64-portable.tar.gz) |
| **macOS Intel (`x64`)** | [DMG `.dmg`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-x64.dmg) | [CLI `.tar.gz`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-x64-cli.tar.gz) | [Portable `.tar.gz`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-macos-x64-portable.tar.gz) |
| **Linux x64** | [Debian `.deb`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-x64.deb) | [CLI `.tar.gz`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-x64-cli.tar.gz) | [Portable `.tar.gz`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-x64-portable.tar.gz) |
| **Linux ARM64** | [Debian `.deb`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-arm64.deb) | [CLI `.tar.gz`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-arm64-cli.tar.gz) | [Portable `.tar.gz`](https://gh-proxy.com/https://github.com/ez8-co/unlocker/releases/download/v1.0.0/unlocker-v1.0.0-linux-arm64-portable.tar.gz) |

Verify checksums with `SHA256SUMS.txt`:
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```
