# Unlocker Architecture & Technical Research

This document details the cross-platform architecture of **Unlocker** (Windows, Linux, macOS), including:

1. **Detection Accuracy Research**: Handling mounts, bind mounts, OverlayFS copy-up, symlinks, hardlinks, APFS firmlinks, unlinked-but-open inodes, and Windows reparse points/UNC/subst drives.
2. **Windows Multi-Layer Unlocking (Fast / Deep / Auto)**: Specifically addressing **orphan Memory-Mapped File (MMF) views** whose file and section handles have already been closed.
3. **Conquering Two Hard Systems-Programming Problems**:
   - **Problem A**: Force-closing file descriptors in another process (Windows `DUPLICATE_CLOSE_SOURCE` / Linux `ptrace` syscall injection `dup2(/dev/null, fd)` & `close(fd)` / macOS Mach `task_for_pid` + remote thread syscall).
   - **Problem B**: Force-unloading shared libraries in another process (Windows `LdrUnloadDll` refcount loop + WOW64/x64 / Linux `ptrace` `dlopen(RTLD_NOLOAD)` + `dlclose` loop + `munmap` force-unmap fallback / macOS Mach remote `dlopen(RTLD_NOLOAD)` + `dlclose` loop + `mach_vm_deallocate` fallback).

---

## 1. Open-File Detection Accuracy Research (Mounts, Symlinks & Special Paths)

Naive string comparison of `/proc/<pid>/fd/*` or `PROC_PIDFDVNODEPATHINFO` paths produces frequent **false negatives** and **false positives** in real systems. Below is our analysis and the exact matching pipeline implemented in Unlocker.

### 1.1 Edge Cases by Platform

| Scenario | Naive Path Match Result | Root Cause | Unlocker Solution |
| --- | --- | --- | --- |
| **Linux Symlinks** (`/var/run/foo` -> `/run/foo`) | False negative | Kernel `/proc/pid/fd/N` resolves to canonical target, whereas user passed symlink path | Canonicalize target with `realpath()` AND keep raw `lstat()` identity so both symlink target and link itself are tracked |
| **Linux Bind Mounts** (`/data/a` bind-mounted at `/mnt/b`) | False negative | Process opened `/mnt/b/f`, user queries `/data/a/f`; path strings differ completely | Primary match by `(st_dev, st_ino)` via `stat("/proc/<pid>/fd/<n>")` — identical across bind mounts! |
| **Linux Mount Namespaces** (containers / chroot) | False negative | `/proc/<pid>/fd/N` path is relative to target's mount namespace, not scanner's | Parse `/proc/<pid>/mountinfo` (mount ID, root, mount point, `major:minor`, fs type) + match `(st_dev, st_ino)` |
| **Linux OverlayFS Copy-Up** (Docker/Podman) | False negative | Old FD stays bound to `lowerdir` inode after write triggers copy-up to `upperdir` | Detect `overlay` fs in `mountinfo`, collect `lowerdir`/`upperdir` paths from mount options, match canonical relative path + both lower/upper `(st_dev, st_ino)` |
| **Linux Unlinked-but-Open Files** (`foo (deleted)`) | False negative | `readlink` appends `" (deleted)"` and `realpath()` fails on deleted path | Strip `" (deleted)"` suffix when matching directory prefix; match `fstat` `(st_dev, st_ino)` if target still linked via hardlink |
| **Linux Hardlinks** | False negative | Two directory entries point to the same inode | Match `(st_dev, st_ino)` directly; tag match reason as `inode_match` |
| **Linux POSIX Locks (`flock`/`fcntl`)** | Missed if FD hidden | Process may hold advisory/mandatory lock tracked in kernel | Cross-check `/proc/locks` using `major:minor:inode` triplet |
| **macOS Symlinks** (`/tmp` -> `/private/tmp`, `/var` -> `/private/var`) | False negative | `PROC_PIDFDVNODEPATHINFO` returns `/private/tmp/...`, user passes `/tmp/...` | Resolve via `realpath()` AND `F_GETPATH`; normalize `/private` prefix |
| **macOS APFS Firmlinks** (`/` <-> `/System/Volumes/Data`) | False negative / `st_dev` mismatch | Firmlink transparently bridges System & Data volumes; `/Users/x` vs `/System/Volumes/Data/Users/x` can report different synthetic prefixes or cross volume boundaries | Normalize `/System/Volumes/Data` prefix, match `(vst_dev, vst_ino)` from `vnode_fdinfowithpath.pvip.vip_vi.vi_stat` AND canonicalized path comparison |
| **macOS External / DMG / Network Mounts** | False negative on unmount | Directory lock inside volume prevents `diskutil eject` | Query `statfs()` to detect if target is a mount point; match any open vnode whose `vst_dev == target_stat.st_dev` when scanning a mount point! |
| **Windows Reparse Points, Junctions, Symlinks, `subst`, UNC, `\\?\`** | False negative | `NtQueryObject` returns `\Device\HarddiskVolume3\...` or `\Device\Mup\server\share\...`; user passes `Z:\...`, `\\?\C:\...`, or junction path | Resolve target via `GetFinalPathNameByHandleW(VOLUME_NAME_DOS | FILE_NAME_NORMALIZED)`, maintain live `QueryDosDeviceW` + `\Device\Mup` + `\Device\LanmanRedirector` + `\Device\HGFS` mapping table, AND compare `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` via `GetFileInformationByHandle` when available! |

### 1.2 Multi-Signal Matching Pipeline (Accuracy Scoring)

Every candidate FD / handle / mapped region is evaluated through a deterministic 4-stage matcher:

1. **Identity Match (`Confidence: ExactInode`)**:
   - Linux: `(st_dev, st_ino)` from `stat("/proc/<pid>/fd/<n>")` == target `(st_dev, st_ino)`.
   - macOS: `(vip_vi.vi_stat.vst_dev, vip_vi.vi_stat.vst_ino)` == target `(st_dev, st_ino)`.
   - Windows: `(dwVolumeSerialNumber, FileIndex64)` from `GetFileInformationByHandle` == target file ID.
2. **Mount-Point Device Match (`Confidence: MountVolume`)**:
   - When the target is a mount point (detected via `mountinfo` on Linux or `statfs` on macOS), any FD/CWD/mmap whose `st_dev` matches the mounted volume's `st_dev` is matched as holding the mount busy.
3. **Canonical Path / Subtree Match (`Confidence: CanonicalPath`)**:
   - Both target and candidate paths are canonicalized (resolving symlinks, macOS `/System/Volumes/Data` firmlinks, Windows device paths / `\\?\` / UNC, stripping Linux ` (deleted)`).
   - Exact equality for files; path-boundary-safe prefix check for directories.
4. **OverlayFS Layer Match (`Confidence: OverlayLayer`)** (Linux):
   - When the target resides on an `overlay` mount, the relative path under the overlay mountpoint is checked against `upperdir` and all `lowerdir` layers from `/proc/self/mountinfo`.

---

## 2. Windows Multi-Layer Unlocking & Orphan MMF Views

### 2.1 Why Orphan MMF Views Are Hard to Find

On Windows, a process can lock a file via Memory-Mapped File (MMF) and immediately close both the `File` handle and the `Section` handle:

```cpp
HANDLE hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
HANDLE hMap  = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
void*  pView = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
CloseHandle(hFile); // Legal in Win32!
CloseHandle(hMap);  // Legal in Win32! (Or previously closed remotely by another unlocker!)
// File is STILL locked on disk because the process VAD holds a kernel reference to the Section!
```

Once `hFile` and `hMap` are closed:
- `NtQuerySystemInformation(SystemExtendedHandleInformation)` **does NOT list the process at all**.
- Classic handle-table unlockers (including v1 of this repo) only scanned `VirtualQueryEx` on processes that already appeared in the handle table, so they **completely missed orphan MMF views**!
- Additionally, v1 capped `VirtualQueryEx` at `0x80000000000` (43-bit), missing views mapped in modern Windows 10/11 47-bit user address space (`0x7FFFFFFFFFFF`).

### 2.2 Five-Layer Progressive Architecture (Fast / Deep / Auto)

Unlocker organizes Windows unlocking into 5 progressive layers with an early-exit lock verification probe (`IsTargetUnlocked()`) between every layer:

| Layer | Mode | Technique | Typical Latency | What It Catches |
| --- | --- | --- | --- | --- |
| **Layer 1: Restart Manager & Fast Probe** | Fast / Auto / Deep | `RmStartSession` + `RmRegisterResources` + `RmGetList`, plus targeted inspection of only RM-reported PIDs (handles + mapped views) and quick `.exe`/`.dll` check | **15–80 ms** | Standard file handles, Explorer previews, Office locks, many MMF holders |
| **Layer 2: System Handle & Section Table** | Deep / Auto | `NtQuerySystemInformation(SystemExtendedHandleInformation)` with cached `OpenProcess` per PID, cached `File`/`Section` `ObjectTypeIndex`, non-hanging `GetFileType` + timed worker thread `NtQueryObject`, plus local 1-page `MapViewOfFile` verification of `SEC_FILE` Section handles | **150–600 ms** | Open File handles, CWD directory handles, active MMF Section handles (even hidden from Restart Manager) |
| **Layer 3: Full-Process Virtual Memory Scan (Orphan MMF)** | Deep / Auto | Enumerates **ALL** accessible processes (not just handle-table PIDs), walks full native VA space up to `SYSTEM_INFO.lpMaximumApplicationAddress` via `VirtualQueryEx`, checks every `MEM_MAPPED` & `MEM_IMAGE` allocation with `GetMappedFileNameW`, unmaps via **`NtUnmapViewOfSection`** (no remote thread needed, works across WOW64!) with `CreateRemoteThread(UnmapViewOfFile)` fallback | **300–1500 ms** | **Orphan MMF views whose `hFile` & `hMap` were already closed**, image mappings, Office compatibility mode, Explorer copy caches |
| **Layer 4: PE Modules & Kernel Services** | Fast (targeted) / Deep / Auto | `.dll`: multi-pass `LdrUnloadDll` refcount loop (handles `LoadLibrary` refcount > 1, supports x64 & WOW64 via PEB64/32); `.sys`: Service Control Manager (`EnumServicesStatusExW` + `QueryServiceConfigW` + `ControlService(STOP)`); `.exe`: image match & controlled termination | **50–300 ms** | Loaded DLLs (including multi-refcounted DLLs), running EXEs, loaded `.sys` drivers |
| **Layer 5: Process Escalation Fallback** | Opt-in (`--kill`) | `WM_CLOSE` graceful close -> wait -> `TerminateProcess` (strictly excluding critical OS processes: `System`, `smss`, `csrss`, `wininit`, `lsass`, `services`, `winlogon`, self) | **< 500 ms** | PPL / ACG / kernel oplock / un-unmappable holders |

- **Fast Mode (`--mode fast`)**: Runs Layer 1 + targeted Layer 4 -> verifies unlock.
- **Deep Mode (`--mode deep`)**: Runs Layers 1 -> 2 -> 3 -> 4 unconditionally to discover and clear every possible lock including orphan MMF views.
- **Auto Mode (`--mode auto`, default)**: Runs Layer 1 -> verify -> if still locked, Layer 2 -> verify -> if still locked, Layer 3 (orphan MMF!) -> verify -> if still locked, Layer 4 -> verify.

---

## 3. Conquering the Two Hard Systems-Programming Problems

### 3.1 Problem A: Force-Closing Another Process's File Descriptor

#### Windows
1. Primary: `DuplicateHandle(hRemoteProc, hRemoteHandle, GetCurrentProcess(), &hDup, 0, FALSE, DUPLICATE_CLOSE_SOURCE)` followed by `CloseHandle(hDup)`. Completely atomic, no remote thread needed, works cross-architecture.
2. Fallback: `CreateRemoteThread(hRemoteProc, ..., kernel32!CloseHandle, hRemoteHandle, ...)`.

#### Linux (`x86_64` & `aarch64`) — `ptrace` Syscall Injection
We implement a self-contained, zero-dependency C++ `ptrace` syscall injector (`include/unlocker/remote_linux.hpp`):
1. **Safety & Privilege Check**: Checks `CAP_SYS_PTRACE` / same UID & `/proc/sys/kernel/yama/ptrace_scope`, refuses critical PIDs (`PID <= 1`, self, init/systemd/sshd).
2. **Attach & Save State**: `ptrace(PTRACE_ATTACH, tid)` -> `waitpid` -> save full register set via `PTRACE_GETREGSET(NT_PRSTATUS)` (works uniformly on both `x86_64` and `aarch64`!).
3. **Locate Executable Syscall Gadget**:
   - Instead of blindly overwriting code at `RIP`/`PC` (which can race with other threads in a multithreaded process!), we locate a clean `syscall` (`0x0f 0x05` on `x86_64`) or `svc #0` (`0xd4000001` on `aarch64`) instruction inside an already-mapped executable segment (e.g., `libc` or `[vdso]`) — **zero code patching in remote memory, 100% thread-safe with respect to code pages!**
   - Fallback if gadget not found: temporarily patch 4 bytes at a safe return site and restore immediately.
4. **Safe FD Neutralization Strategy (`dup2(/dev/null)` vs `close(fd)`)**:
   - **Why `dup2(/dev/null, fd)` is often safer than raw `close(fd)`**: If a target process later writes to a closed FD number, raw `close(fd)` allows a *new* socket or unrelated file to reuse that exact FD integer, causing silent data corruption! Redirecting `fd` to `/dev/null` via `openat(AT_FDCWD, "/dev/null", O_RDWR)` + `dup3(null_fd, target_fd, 0)` + `close(null_fd)` **immediately releases the kernel `struct file` & inode reference of the locked file** while keeping `target_fd` harmlessly bound to `/dev/null`!
   - **Direct `close(target_fd)` mode** is also supported (default for non-stdio FDs > 2 when `--close-mode raw` or when `/dev/null` allocation is unnecessary, while `dup2(/dev/null)` is used automatically for stdio FDs `0, 1, 2` and safe-close mode!).
   - Syscall execution uses `PTRACE_SINGLESTEP` over the `syscall`/`svc #0` gadget (checking `PTRACE_GETREGSET` return register `rax` / `x0`), then restores the exact original registers (including `orig_rax` / syscall restart handling!) and calls `PTRACE_DETACH`.

#### macOS (`arm64` & `x86_64`) — Mach Task Port + Remote Thread / Syscall Execution
On macOS, `ptrace` does not support general syscall injection like Linux; instead, XNU provides Mach task ports:
1. Acquire `mach_port_t task` via `task_for_pid(mach_task_self(), pid, &task)`.
   - **Honest Platform Constraint**: Protected by SIP & Hardened Runtime (`com.apple.security.get-task-allow` / `taskgated` / root + debugger entitlement). When `task_for_pid` returns `KERN_FAILURE` / `EPERM` on a SIP-protected or hardened Apple binary, Unlocker reports the exact reason (`SIP / Hardened Runtime denied task_for_pid`) and offers safe escalation (`SIGTERM`/`SIGKILL`).
2. When `task_for_pid` succeeds (unsigned/adhoc/dev binaries, same-user non-hardened processes, or SIP-disabled environments):
   - Allocate remote stack (`mach_vm_allocate`) and shellcode page (`mach_vm_allocate` + `mach_vm_write` + `mach_vm_protect(VM_PROT_READ | VM_PROT_EXECUTE)`).
   - Resolve `close` / `open` / `dup2` (or BSD syscall numbers `SYS_close = 0x2000006` on x86_64 / `svc #0x80` with `x16 = 6` on arm64) and `thread_terminate` / `_pthread_exit`.
   - Spawn remote thread via `thread_create_running` (with `x86_THREAD_STATE64` or `ARM_THREAD_STATE64`), poll completion cleanly, read return value from shared scratch page, deallocate remote pages, and release `task` port.

---

### 3.2 Problem B: Force-Unloading Another Process's Dynamic Library

#### Windows (`.dll`)
- **Multi-Pass `LdrUnloadDll` Refcount Loop**:
  - A DLL loaded via multiple `LoadLibrary` calls has `LoadCount > 1`. Calling `LdrUnloadDll` once does not unload it!
  - Unlocker inspects the target's loaded module list (`TH32CS_SNAPMODULE` / `TH32CS_SNAPMODULE32` / PEB64), calls `LdrUnloadDll(modBaseAddr)` via `CreateRemoteThread` (or `RtlCreateUserThread` for cross-arch), and loops up to `MAX_UNLOAD_PASSES = 32` while checking after each call whether `modBaseAddr` is still present in the module list.
  - If `LoadCount` is pinned (`0xFFFF` / `GET_MODULE_HANDLE_EX_FLAG_PIN`) or still mapped after `LdrUnloadDll`, reports `"DLL pinned or statically linked"` and, if `--force-unmap` is enabled, attempts `NtUnmapViewOfSection(hProcess, modBaseAddr)`.

#### Linux (`.so`) — 2-Stage Remote Dynamic Library Unloader
1. **Stage 1: Clean Dynamic Linker Unload (`dlopen(RTLD_NOLOAD)` + `dlclose` Loop)**:
   - Resolves `dlopen` and `dlclose` addresses in the remote process by finding the base address of `libc.so.6` (glibc >= 2.34 merged `libdl` into `libc`) or `libdl.so.2` in `/proc/<pid>/maps`, reading its ELF `.dynsym`/`.dynstr` (or matching local offset if same binary on disk).
   - Uses `ptrace` to allocate a scratch page in the remote process via remote `mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)`, writes the `.so` path string into it.
   - Calls remote `void* h = dlopen(remote_path, RTLD_LAZY | RTLD_NOLOAD)` via injected call frame (setting return address to a trap/canary address `0x0` or trap gadget, waiting for `SIGSEGV`/`SIGTRAP`, reading return value `rax`/`x0`!).
   - If `h != NULL`: calls `dlclose(h)` once to release the `RTLD_NOLOAD` ref, then loops `dlclose(h)` (up to 32 passes) checking `/proc/<pid>/maps` after each pass until the `.so` is unmapped!
   - Cleans up scratch page via remote `munmap`, restores registers, detaches.
2. **Stage 2: Force-Unmap Fallback (`--force-unmap`) for `RTLD_NODELETE` / `DT_NEEDED`**:
   - If `dlclose()` returned 0 repeatedly yet the `.so` remains in `/proc/<pid>/maps` (due to `RTLD_NODELETE`, `DF_1_NODELETE`, `STB_GNU_UNIQUE`, or `DT_NEEDED`), Stage 1 reports the exact reason clearly.
   - Only when the user explicitly enables aggressive `--force-unmap`, Stage 2 invokes remote `munmap(start, end - start)` on every mapped segment of that `.so` (warning that this may destabilize the target process if it later executes code from that library).

#### macOS (`.dylib`) — 2-Stage Remote Dynamic Library Unloader
1. **Stage 1: Clean `dyld` Unload (`dlopen(RTLD_NOLOAD)` + `dlclose` Loop)**:
   - Via `task_for_pid` + remote pthread bootstrap (`_pthread_create_from_mach_thread` / `pthread_create_from_mach_thread` or direct `dlopen`/`dlclose` call in remote thread using `dyld` shared cache addresses, which share identical slide/addresses for system `libdyld.dylib` symbols across processes on the same boot!).
   - Calls `dlopen(path, RTLD_LAZY | RTLD_NOLOAD)` -> loops `dlclose(handle)` until `PROC_PIDREGIONPATHINFO` no longer shows the `.dylib` mapped.
   - Note: Libraries in the macOS dyld shared cache cannot be unmapped from disk (nor do they lock user files); Unlocker automatically filters out dyld shared cache system libraries.
2. **Stage 2: Force-Unmap Fallback (`--force-unmap`)**:
   - Calls `mach_vm_deallocate(task, addr, size)` on each mapped region of the target `.dylib` (after warning of target instability), or escalates to `SIGTERM`/`SIGKILL` when SIP blocks `task_for_pid`.

---

## 4. Repository Layout

```text
unlocker/
├── unlocker.hpp                    # Public single-include entry point (C++17 + Windows v1 compat)
├── include/unlocker/
│   ├── types.hpp                   # Cross-platform types, modes, layers, reports, JSON serializer
│   ├── path_utils.hpp              # Canonicalization, symlinks, firmlinks, mountinfo, Windows device paths
│   ├── engine.hpp                  # Unified cross-platform facade (Scan, Unlock, ForceDelete, ForceMove, ForceRename)
│   ├── platform_windows.hpp        # 5-layer Windows engine (RM, HandleTable, Orphan MMF, LdrUnloadDll loop, SCM)
│   ├── platform_linux.hpp          # Linux /proc + mountinfo + /proc/locks + OverlayFS detector & unlocker
│   ├── remote_linux.hpp            # Linux x86_64 & aarch64 ptrace remote close/dup2 & dlclose/munmap
│   ├── platform_macos.hpp          # macOS libproc + APFS firmlink/mount detector & unlocker
│   └── remote_macos.hpp            # macOS arm64 & x86_64 Mach task_for_pid remote close & dlclose
├── src/
│   ├── cli/main.cpp                # Cross-platform CLI (scan, unlock, delete, move, rename, kill, shell-ext, --json)
│   ├── shell_ext/                  # Windows Explorer Shell Extension COM DLL + IExplorerCommand + installer
│   └── gui/
│       ├── win32_gui.cpp           # Native Windows 10/11 Fluent Dark/Light GUI (HiDPI, Drag&Drop, UAC, Shell Ext toggle)
│       ├── macos_gui.mm            # Native macOS Cocoa + WKWebView .app bundle + Finder Quick Action / Services
│       ├── linux_gui.cpp           # Native Linux GTK3 GUI (with built-in local Web UI fallback)
│       └── web_ui.hpp              # Shared sleek HTML5/CSS3/JS UI (used by macOS WKWebView & Linux/cross-platform --web-ui)
├── packaging/
│   ├── macos/Info.plist.in         # macOS .app bundle + NSServices Finder right-click integration
│   └── windows/                    # Shell extension manifest / reg templates
├── tests/
│   └── test_unlocker.cpp           # End-to-end integration test suite (handles, orphan MMF, DLL refcount, bad names, symlinks)
├── docs/ARCHITECTURE.md            # This technical research & architecture document
├── SKILL.md                        # AI Agent skill definition (machine-readable workflows + JSON contracts)
├── CMakeLists.txt                  # Cross-platform CMake build (Windows / Linux / macOS)
└── .github/workflows/ci.yml        # Multi-OS CI matrix (Windows MSVC, Ubuntu GCC/Clang, macOS Clang)
```
