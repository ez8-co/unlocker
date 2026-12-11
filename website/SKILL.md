---
name: unlocker
description: Inspect, unlock, force-delete, force-move, or force-rename locked files, folders, mount points, orphan memory-mapped files (MMF), and loaded dynamic libraries (.dll/.so/.dylib) across Windows, Linux, and macOS using the Unlocker CLI.
---

# Unlocker — AI Agent Skill

Use this skill whenever a file, folder, mount point, executable, or shared library is locked by another process (file handle/FD, CWD, active or orphan MMF view, loaded `.dll`/`.so`/`.dylib`, or Windows `.sys` service).

## 1. Hard Invariants (Follow Strictly)

1. **Always inspect before mutating**: Run read-only `unlocker scan --json` FIRST on any target (including busy mount points and live servers) before running `unlock`, `delete`, `move`, `rename`, or `kill`. Never unlock blindly without scanning first.
2. **Always pass `--json`**: Parse structured JSON instead of scraping human text.
3. **Orphan MMF escalation (Windows)**: If Windows reports `ERROR_USER_MAPPED_FILE` (1224) / `ERROR_SHARING_VIOLATION` and `--mode fast` returns `discovered_locks: []`, immediately run `unlocker scan --json --mode deep "<path>"` (Layer 3 full-process VA scan). Do NOT jump to `--force-unmap` or `--kill`.
4. **Critical-process shield & surgical PID targeting**: Never touch entries where `is_critical_process: true` (`System`, PID 0/1/4, `csrss`, `lsass`, `launchd`, `WindowServer`, `systemd`). When critical and non-critical PIDs both appear, target ONLY the non-critical PID(s) with `--pid <pid>`.
5. **Confirm before destructive/risky flags**: Ask explicit user confirmation before:
   - `--force-unmap` (`munmap` / `mach_vm_deallocate` / `NtUnmapViewOfSection` on `RTLD_NODELETE`/pinned libs — **may crash the target process**),
   - `--kill` (Layer 5 graceful close → force terminate),
   - `delete` (unless user already explicitly requested permanent deletion),
   - `--raw-close` on Linux/macOS (raw `close(fd)` risks FD-number reuse corruption in live servers; **omit `--raw-close`** to use the safe default `dup3`/`dup2(/dev/null, fd)` neutralization).

## 2. Symptom → Exact Command Decision Matrix

| Situation / Error | Exact Command(s) | Notes |
| --- | --- | --- |
| Unknown lock / first step | `unlocker inspect --json --mode auto "<path>"` (or `scan --json`) | Read-only; `inspect` returns `by_process[]` & `by_file[]` summaries (parallel C++20 coroutines) |
| Script/CI lock check only | `unlocker check --exit-on-lock "<path>"` | Read-only; exits `3` if locked, `0` if free (supports multiple paths in parallel) |
| Windows `ERROR_USER_MAPPED_FILE` (1224) or empty `fast` scan | `unlocker scan --json --mode deep "<path>"` → `unlocker unlock --json --mode deep "<path>"` | Layer 3 finds orphan MMF views whose file & section handles were already closed |
| Fast Windows unlock (~20–80 ms) | `unlocker unlock --json --mode fast "<path>"` | Layer 1 Restart Manager + targeted PIDs |
| Mixed critical + normal PIDs | `unlocker unlock --json --pid <safe_pid> "<path>"` | Leaves critical OS processes untouched |
| Busy Linux/macOS mount point (`umount` busy) | `unlocker scan --json "<mount>"` → `unlocker unlock --json "<mount>"` | Omit `--raw-close` so FDs redirect safely to `/dev/null` |
| Unacceptable Windows name (`dir.`, `dir `, `CON`, `NUL`) | `unlocker delete --json --mode auto "<path>"` | Handles `\\?\`, trailing `\` / XP `.\`, read-only/hidden/system attrs |
| Rename / Move locked target | `unlocker rename --json "<src>" "<new_name>"` / `unlocker move --json "<src>" "<dst>"` | Unlocks then renames/moves atomically |
| Preview without mutating | `unlocker unlock --json --dry-run "<path>"` | Reports `"action":"dry_run"`, exits `2` if still locked |
| Linux/macOS `RTLD_NODELETE` (exit `2`) | **Stop & ask user** before `--force-unmap` or `--kill` | Explain crash risk of forced `munmap`/`mach_vm_deallocate` |
| macOS `task_for_pid denied (SIP / Hardened Runtime)` | **Stop & inform user**; propose `--kill` after confirmation | Detection works under SIP (`libproc`), remote Mach close is blocked by SIP |
| Windows Explorer context menu | `unlocker shell-ext <status\|install\|uninstall> [--machine] --json` | Per-user `install` needs no UAC |
| Launch GUI / browser Web UI | `unlocker ui "<path>"` or `unlocker ui --web "<path>"` | Cross-platform 7-language desktop or local Web UI |
| One-liner / stdin pipe shorthand | `unlocker "<path>" --json` · `unlocker 'unlock "<path>" deep as json'` · `echo 'inspect "<path>" as json' \| unlocker` | Natural-language one-liner & pipeline friendly (`filens`/`drj` style) |

## 3. Multi-Layer Architecture (`--mode` & `--layer`)

- `--mode fast`: Layer 1 (Windows Restart Manager / Unix same-UID FD).
- `--mode auto` *(default)*: Progressive Layer 1 → verify → Layer 2 (Handle/Section/`mountinfo`/`flock`) → verify → Layer 3 (Full-process VA orphan MMF / `maps`) → verify → Layer 4 (Multi-pass `LdrUnloadDll` / `dlopen(RTLD_NOLOAD)`+`dlclose` / `.sys` SCM) → verify.
- `--mode deep`: Runs Layers 1–4 unconditionally.
- `--layer <1,2,3,4,5|all>`: Target specific layer(s) (e.g., `--layer 3` for orphan MMF only).

## 4. Exit Codes & JSON Contract

- **Exit `0`**: Unlocked / scan or inspect succeeded / file operation succeeded (or target free under `--exit-on-lock`).
- **Exit `3`**: Target is locked when running `inspect`/`check`/`scan` with `--exit-on-lock`.
- **Exit `2`**: Command ran, but target remains locked (`"target_unlocked": false`), dry-run left locks intact, or operation failed. **Do not treat as a CLI syntax error** — inspect `actions[].error_message` and `warnings[]`.
- **Exit `1`**: Invalid arguments or invocation error.

Key fields in `OccupancyReport` (`inspect --json`) / `UnlockReport` (`scan`/`unlock --json`):
- `inspect` returns `is_locked`, `total_locking_processes`, `total_locked_files`, `total_locks`, `by_process[]` (`pid`, `process_name`, `process_path`, `locked_files[]`, `lock_kinds[]`, `lock_count`, `has_orphan_mmf`, `is_critical_process`), `by_file[]` (`file_path`, `holder_pids[]`, `holder_names[]`, `lock_kinds[]`, `lock_count`), and `locks[]`.
- Performance flags: parallel C++20 coroutines enabled by default (`--jobs <N>` / `--no-parallel`).
- `platform` (`"windows"|"linux"|"macos"`), `canonical_path`, `exists`, `is_directory`, `is_mount_point`, `initially_locked`, `target_unlocked`, `mode_used`, `elapsed_ms`, `layers_executed[]`
- `discovered_locks[]`: `{ pid, process_name, process_path, kind, discovered_by, match_method, handle_or_address, region_size, locked_path, detail, is_orphan_mmf, is_critical_process }`
  - `kind`: `file_handle | mmf_section | mmf_view | loaded_module | executable_image | current_directory | kernel_service | advisory_lock | restart_manager`
  - `match_method`: `exact_inode | mount_volume | canonical_path | overlay_layer | service_config | restart_manager`
- `actions[]`: `{ pid, process_name, kind, handle_or_address, action, success, error_message }`
- `warnings[]`: Elevation hints (Windows Admin, Linux `sudo`/`CAP_SYS_PTRACE`, OverlayFS copy-up, macOS SIP).

## 5. Binary Discovery & Build

Look for `unlocker` / `unlocker.exe` on `PATH` or `build/Release/unlocker.exe` / `build/unlocker`. Build if missing:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --config Release
```
