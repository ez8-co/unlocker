/*
  unlocker -- Unified Cross-Platform Engine Facade (Windows / Linux / macOS)
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#include "parallel.hpp"
#include "path_utils.hpp"
#include "types.hpp"

#if defined(_WIN32)
#  include "platform_windows.hpp"
#elif defined(__linux__)
#  include "platform_linux.hpp"
#elif defined(__APPLE__)
#  include "platform_macos.hpp"
#endif

#if !defined(_WIN32)
#  include <cerrno>
#  include <cstdio>
#  include <cstring>
#  include <dirent.h>
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <unistd.h>
#  if defined(__APPLE__)
#    include <sys/stat.h> // chflags
#  endif
#endif

namespace unlocker {

namespace detail {

#if !defined(_WIN32)
inline bool DeletePathRawPosix(const std::string& path, std::string& errOut) {
    struct stat lst{};
    if (::lstat(path.c_str(), &lst) != 0) {
        if (errno == ENOENT) return true;
        errOut = std::strerror(errno);
        return false;
    }

#if defined(__APPLE__)
    // Clear user immutable flag (UF_IMMUTABLE / UF_APPEND) if set
    ::chflags(path.c_str(), 0);
#endif

    if (S_ISDIR(lst.st_mode) && !S_ISLNK(lst.st_mode)) {
        ::chmod(path.c_str(), lst.st_mode | S_IRWXU);
        DIR* dir = ::opendir(path.c_str());
        if (!dir) {
            errOut = std::strerror(errno);
            return false;
        }
        int dfd = ::dirfd(dir);
        while (struct dirent* ent = ::readdir(dir)) {
            if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
#if defined(__linux__) || defined(__APPLE__)
            if (ent->d_type != DT_DIR && ent->d_type != DT_UNKNOWN) {
#if defined(__APPLE__)
                // Clear immutable flag on child before unlinkat if needed
                if (::unlinkat(dfd, ent->d_name, 0) == 0) continue;
#else
                if (::unlinkat(dfd, ent->d_name, 0) == 0) continue;
#endif
            }
#else
            (void)dfd;
#endif
            std::string child = path + "/" + ent->d_name;
            if (!DeletePathRawPosix(child, errOut)) {
                ::closedir(dir);
                return false;
            }
        }
        ::closedir(dir);
        if (::rmdir(path.c_str()) != 0) {
            errOut = std::strerror(errno);
            return false;
        }
        return true;
    }

    if (::unlink(path.c_str()) != 0) {
        errOut = std::strerror(errno);
        return false;
    }
    return true;
}

inline bool MovePathRawPosix(const std::string& src, const std::string& dst, std::string& errOut) {
    if (::rename(src.c_str(), dst.c_str()) == 0) return true;
    errOut = std::strerror(errno);
    return false;
}
#endif

} // namespace detail

inline UnlockReport Scan(const std::string& path, const ScanOptions& scanOpts = {}) {
    UnlockOptions opts;
    opts.scan = scanOpts;
#if defined(_WIN32)
    return win::RunWindowsEngine(path, opts, true);
#elif defined(__linux__)
    return linux_impl::RunLinuxEngine(path, opts, true);
#elif defined(__APPLE__)
    return macos_impl::RunMacOSEngine(path, opts, true);
#else
    UnlockReport r;
    r.target_path = path;
    r.warnings.push_back("Unsupported operating system.");
    return r;
#endif
}

// Build an aggregated, 100% read-only OccupancyReport showing:
//   - by_process: which programs are holding locks (and which files each program locks)
//   - by_file:    which files/subfiles are locked (and which programs hold each file)
//   - locks:      exact low-level handle / FD / MMF view / module / service entries
inline OccupancyReport BuildOccupancyReport(const UnlockReport& scanRep) {
    OccupancyReport occ;
    occ.platform = scanRep.platform;
    occ.target_path = scanRep.target_path;
    occ.canonical_path = scanRep.canonical_path;
    occ.exists = scanRep.exists;
    occ.is_directory = scanRep.is_directory;
    occ.is_mount_point = scanRep.is_mount_point;
    occ.is_locked = scanRep.initially_locked || !scanRep.discovered_locks.empty();
    occ.mode_used = scanRep.mode_used;
    occ.elapsed_ms = scanRep.elapsed_ms;
    occ.layers_executed = scanRep.layers_executed;
    occ.locks = scanRep.discovered_locks;
    occ.warnings = scanRep.warnings;

    auto pushUniqueStr = [](std::vector<std::string>& vec, const std::string& val) {
        if (val.empty()) return;
        for (const auto& x : vec) if (x == val) return;
        vec.push_back(val);
    };
    auto pushUniqueUid = [](std::vector<uint32_t>& vec, uint32_t val) {
        for (uint32_t x : vec) if (x == val) return;
        vec.push_back(val);
    };

    // Group by process (keyed by pid + process_name so kernel services under PID 4 stay distinct)
    std::map<std::pair<uint32_t, std::string>, size_t> procIdx;
    // Group by locked file path (case-insensitive key on Windows)
    std::map<std::string, size_t> fileIdx;

    for (const auto& l : scanRep.discovered_locks) {
        std::string kindLabel = l.is_orphan_mmf ? "orphan_mmf" : LockKindName(l.kind);
        std::string lockedFile = l.locked_path.empty()
            ? (scanRep.canonical_path.empty() ? scanRep.target_path : scanRep.canonical_path)
            : l.locked_path;

        // 1. Process aggregation
        auto pKey = std::make_pair(l.pid, l.process_name);
        auto itP = procIdx.find(pKey);
        if (itP == procIdx.end()) {
            ProcessOccupancy po;
            po.pid = l.pid;
            po.process_name = l.process_name;
            po.process_path = l.process_path;
            po.is_critical_process = l.is_critical_process;
            po.has_orphan_mmf = l.is_orphan_mmf;
            po.lock_count = 1;
            pushUniqueStr(po.locked_files, lockedFile);
            pushUniqueStr(po.lock_kinds, kindLabel);
            procIdx[pKey] = occ.by_process.size();
            occ.by_process.push_back(std::move(po));
        } else {
            auto& po = occ.by_process[itP->second];
            po.lock_count += 1;
            if (l.is_orphan_mmf) po.has_orphan_mmf = true;
            if (po.process_path.empty() && !l.process_path.empty()) po.process_path = l.process_path;
            pushUniqueStr(po.locked_files, lockedFile);
            pushUniqueStr(po.lock_kinds, kindLabel);
        }

        // 2. File aggregation
#if defined(_WIN32)
        std::string fKey = detail::ToLowerAscii(lockedFile);
#else
        std::string fKey = lockedFile;
#endif
        auto itF = fileIdx.find(fKey);
        if (itF == fileIdx.end()) {
            FileOccupancy fo;
            fo.file_path = lockedFile;
            fo.has_orphan_mmf = l.is_orphan_mmf;
            fo.lock_count = 1;
            pushUniqueUid(fo.holder_pids, l.pid);
            pushUniqueStr(fo.holder_names, l.process_name);
            pushUniqueStr(fo.lock_kinds, kindLabel);
            fileIdx[fKey] = occ.by_file.size();
            occ.by_file.push_back(std::move(fo));
        } else {
            auto& fo = occ.by_file[itF->second];
            fo.lock_count += 1;
            if (l.is_orphan_mmf) fo.has_orphan_mmf = true;
            pushUniqueUid(fo.holder_pids, l.pid);
            pushUniqueStr(fo.holder_names, l.process_name);
            pushUniqueStr(fo.lock_kinds, kindLabel);
        }
    }

    return occ;
}

inline OccupancyReport Inspect(const std::string& path, const ScanOptions& scanOpts = {}) {
    return BuildOccupancyReport(Scan(path, scanOpts));
}

inline OccupancyReport WhoLocks(const std::string& path, const ScanOptions& scanOpts = {}) {
    return Inspect(path, scanOpts);
}

// Parallel multi-path read-only occupancy inspection via C++20 coroutines
inline std::vector<OccupancyReport> InspectBatch(const std::vector<std::string>& paths, const ScanOptions& scanOpts = {}) {
    if (paths.size() <= 1) {
        std::vector<OccupancyReport> single;
        if (!paths.empty()) single.push_back(Inspect(paths[0], scanOpts));
        return single;
    }
    // Avoid oversubscription: divide inner concurrency when running multiple paths in parallel
    ScanOptions innerOpts = scanOpts;
    if (scanOpts.parallel && scanOpts.max_concurrency == 0) {
        innerOpts.max_concurrency = 4;
    }
    return parallel::RunCoroParallel<std::string, OccupancyReport>(
        paths,
        scanOpts.parallel,
        scanOpts.max_concurrency,
        []() { return 0; },
        [&](int&, const std::string& p) -> OccupancyReport {
            return Inspect(p, innerOpts);
        });
}

inline UnlockReport Unlock(const std::string& path, const UnlockOptions& opts = {}) {
#if defined(_WIN32)
    return win::RunWindowsEngine(path, opts, false);
#elif defined(__linux__)
    return linux_impl::RunLinuxEngine(path, opts, false);
#elif defined(__APPLE__)
    return macos_impl::RunMacOSEngine(path, opts, false);
#else
    UnlockReport r;
    r.target_path = path;
    r.warnings.push_back("Unsupported operating system.");
    return r;
#endif
}

inline OperationReport ForceDelete(const std::string& path, const UnlockOptions& opts = {}) {
    OperationReport op;
    op.operation = "delete";
    op.source_path = path;

    if (opts.dry_run) {
        op.unlock_report = Unlock(path, opts);
        op.success = true;
        return op;
    }

#if defined(_WIN32)
    detail::TargetIdentityWin target = detail::ResolveTargetWin(path, opts.scan.follow_symlinks);
    if (!target.exists) {
        op.success = true;
        op.unlock_report.target_path = path;
        op.unlock_report.exists = false;
        op.unlock_report.target_unlocked = true;
        return op;
    }
    std::string err;
    if (win::DeletePathRawWin(target, err)) {
        op.success = true;
        op.unlock_report.target_path = path;
        op.unlock_report.canonical_path = detail::WideToUtf8(target.canonical_path);
        op.unlock_report.exists = true;
        op.unlock_report.is_directory = target.is_directory;
        op.unlock_report.target_unlocked = true;
        return op;
    }
    // Locked: run multi-layer unlock + delete with up to 3 attempts.
    // On retry (>=1), briefly suspend non-critical holding processes so they cannot race-reopen handles mid-delete.
    for (int attempt = 0; attempt < 3; ++attempt) {
        std::vector<HANDLE> suspended;
        if (attempt > 0 && win::nt::NtApi::Get().NtSuspendProcess && win::nt::NtApi::Get().NtResumeProcess) {
            std::set<uint32_t> pids;
            for (const auto& l : op.unlock_report.discovered_locks) {
                if (l.pid > 4 && !l.is_critical_process) pids.insert(l.pid);
            }
            for (uint32_t pid : pids) {
                HANDLE hp = ::OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
                if (hp) {
                    if (win::nt::NtApi::Get().NtSuspendProcess(hp) >= 0) {
                        suspended.push_back(hp);
                    } else {
                        ::CloseHandle(hp);
                    }
                }
            }
        }
        op.unlock_report = Unlock(path, opts);
        err.clear();
        bool deleted = win::DeletePathRawWin(target, err);
        for (HANDLE hp : suspended) {
            win::nt::NtApi::Get().NtResumeProcess(hp);
            ::CloseHandle(hp);
        }
        if (deleted) {
            op.success = true;
            op.unlock_report.target_unlocked = true;
            return op;
        }
        ::Sleep(20);
    }
    op.success = false;
    op.error_message = err;
    return op;
#else
    // On POSIX, unlock first (closing remote FDs / unloading libs / killing if requested) so disk space & mount locks are released
    op.unlock_report = Unlock(path, opts);
    std::string err;
    if (detail::DeletePathRawPosix(path, err)) {
        op.success = true;
    } else {
        op.success = false;
        op.error_message = err;
    }
    return op;
#endif
}

inline OperationReport ForceMove(const std::string& src, const std::string& dst, const UnlockOptions& opts = {}) {
    OperationReport op;
    op.operation = "move";
    op.source_path = src;
    op.destination_path = dst;

    if (opts.dry_run) {
        op.unlock_report = Unlock(src, opts);
        op.success = true;
        return op;
    }

    std::string err;
#if defined(_WIN32)
    if (win::MovePathRawWin(src, dst, err)) {
        op.success = true;
        op.unlock_report.target_path = src;
        op.unlock_report.target_unlocked = true;
        return op;
    }
    for (int attempt = 0; attempt < 3; ++attempt) {
        std::vector<HANDLE> suspended;
        if (attempt > 0 && win::nt::NtApi::Get().NtSuspendProcess && win::nt::NtApi::Get().NtResumeProcess) {
            std::set<uint32_t> pids;
            for (const auto& l : op.unlock_report.discovered_locks) {
                if (l.pid > 4 && !l.is_critical_process) pids.insert(l.pid);
            }
            for (uint32_t pid : pids) {
                HANDLE hp = ::OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
                if (hp) {
                    if (win::nt::NtApi::Get().NtSuspendProcess(hp) >= 0) {
                        suspended.push_back(hp);
                    } else {
                        ::CloseHandle(hp);
                    }
                }
            }
        }
        op.unlock_report = Unlock(src, opts);
        err.clear();
        bool moved = win::MovePathRawWin(src, dst, err);
        for (HANDLE hp : suspended) {
            win::nt::NtApi::Get().NtResumeProcess(hp);
            ::CloseHandle(hp);
        }
        if (moved) {
            op.success = true;
            op.unlock_report.target_unlocked = true;
            return op;
        }
        ::Sleep(20);
    }
    op.success = false;
    op.error_message = err;
#else
    op.unlock_report = Unlock(src, opts);
    if (detail::MovePathRawPosix(src, dst, err)) {
        op.success = true;
    } else {
        op.success = false;
        op.error_message = err;
    }
#endif
    return op;
}

inline OperationReport ForceRename(const std::string& src, const std::string& newName, const UnlockOptions& opts = {}) {
    std::string parent;
    size_t pos = src.find_last_of("/\\");
    if (pos != std::string::npos) {
        parent = src.substr(0, pos + 1);
    }
    OperationReport op = ForceMove(src, parent + newName, opts);
    op.operation = "rename";
    return op;
}

inline OperationReport KillLockingProcesses(const std::string& path, UnlockOptions opts = {}) {
    OperationReport op;
    op.operation = "kill";
    op.source_path = path;
    opts.allow_terminate_process = true;
    opts.allow_terminate_exe = true;
    opts.stop_on_file_unlocked = false;
    opts.scan.layers_mask |= static_cast<uint32_t>(UnlockLayer::Layer5_ProcessKill);
    op.unlock_report = Unlock(path, opts);
    op.success = op.unlock_report.target_unlocked;
    if (!op.success) {
        op.error_message = "One or more locking processes could not be terminated (may be critical OS process or access denied).";
    }
    return op;
}

} // namespace unlocker
