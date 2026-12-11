/*
  unlocker -- macOS Multi-Layer Detection & Unlocking Engine
  Features:
    - High-accuracy APFS firmlink (/System/Volumes/Data), symlink (/tmp -> /private/tmp),
      external volume mount point (statfs st_dev), and vnode (vst_dev, vst_ino) matching
    - Layer 1/2: libproc (PROC_PIDLISTFDS + PROC_PIDFDVNODEPATHINFO + PROC_PIDVNODEPATHINFO)
    - Layer 3/4: PROC_PIDREGIONPATHINFO (works even under SIP!) for mmap views & .dylibs
    - Remote FD close (dup2(/dev/null) / close) & remote .dylib unload (dlclose loop + mach_vm_deallocate)
    - Handles macOS UF_IMMUTABLE / chflags on ForceDelete
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#if defined(__APPLE__)

#include "parallel.hpp"
#include "path_utils.hpp"
#include "remote_macos.hpp"
#include "types.hpp"

#include <chrono>
#include <csignal>
#include <cstring>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <set>

extern "C" const void* _dyld_get_shared_cache_range(size_t* length);
#include <string>
#include <sys/proc_info.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace unlocker {
namespace macos_impl {

struct ProcMetaMacOS {
    std::string name;
    std::string exe_path;
    uid_t       uid = 0;
    bool        critical = false;
};

inline bool IsCriticalProcessMacOS(pid_t pid, const std::string& name) {
    if (pid <= 1 || pid == ::getpid()) return true;
    static const char* kCritical[] = {
        "kernel_task", "launchd", "WindowServer", "loginwindow", "logd",
        "opendirectoryd", "securityd", "diskarbitrationd", "mds", "coreaudiod"
    };
    for (const char* c : kCritical) {
        if (name == c) return true;
    }
    return false;
}

inline ProcMetaMacOS QueryProcMetaMacOS(pid_t pid, bool resolveExePath = true) {
    ProcMetaMacOS m;
    struct proc_bsdshortinfo bsi{};
    if (::proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &bsi, sizeof(bsi)) > 0) {
        m.uid = bsi.pbsi_uid;
        if (bsi.pbsi_comm[0]) m.name = bsi.pbsi_comm;
    }
    if (resolveExePath) {
        char pathBuf[PROC_PIDPATHINFO_MAXSIZE] = {0};
        if (::proc_pidpath(pid, pathBuf, sizeof(pathBuf)) > 0) {
            m.exe_path = pathBuf;
            m.name = detail::BaseName(m.exe_path);
        }
    }
    if (m.name.empty()) m.name = "pid-" + std::to_string(pid);
    m.critical = IsCriticalProcessMacOS(pid, m.name);
    return m;
}

inline std::vector<pid_t> ListAllPidsMacOS() {
    std::vector<pid_t> pids;
    int bufSize = ::proc_listallpids(nullptr, 0);
    if (bufSize <= 0) return pids;
    pids.resize(static_cast<size_t>(bufSize) + 64);
    int count = ::proc_listallpids(pids.data(), static_cast<int>(pids.size() * sizeof(pid_t)));
    if (count > 0) {
        pids.resize(static_cast<size_t>(count));
    } else {
        pids.clear();
    }
    return pids;
}

inline bool MatchTargetMacOS(
    const detail::TargetIdentityPosix& target,
    const char* candPath,
    size_t candLen,
    bool hasVnodeStat,
    dev_t candDev,
    ino_t candIno,
    bool includeSubpaths,
    MatchMethod& outMethod)
{
    // 1. Exact vnode (vst_dev, vst_ino) match (accurate across symlinks, hardlinks, APFS firmlinks!)
    if (hasVnodeStat && target.has_stat && !target.is_directory) {
        if (candDev == target.st_dev && candIno == target.st_ino) {
            outMethod = MatchMethod::ExactInode;
            return true;
        }
    }
    if (hasVnodeStat && target.has_lstat && target.is_symlink) {
        if (candDev == target.lstat_dev && candIno == target.lstat_ino) {
            outMethod = MatchMethod::ExactInode;
            return true;
        }
    }
    // 2. Mount-point volume match (DMG / external USB / NFS / SMB unmount blockers)
    if (hasVnodeStat && target.is_mount_point && target.has_stat) {
        if (candDev == target.st_dev) {
            outMethod = MatchMethod::MountVolume;
            return true;
        }
    }
    // 3. Canonical & APFS firmlink-normalized path match (zero-allocation)
    if (candPath && candLen > 0) {
        const char* noFirm = candPath;
        size_t noFirmLen = candLen;
        constexpr const char kFirm[] = "/System/Volumes/Data";
        constexpr size_t kFirmLen = sizeof(kFirm) - 1;
        if (candLen > kFirmLen && std::memcmp(candPath, kFirm, kFirmLen) == 0 && candPath[kFirmLen] == '/') {
            noFirm = candPath + kFirmLen;
            noFirmLen = candLen - kFirmLen;
        }
        if (detail::PathContainsPosixLen(target.canonical_path, candPath, candLen, includeSubpaths) ||
            detail::PathContainsPosixLen(target.normalized_alias_path, noFirm, noFirmLen, includeSubpaths) ||
            detail::PathContainsPosixLen(target.raw_path, candPath, candLen, includeSubpaths)) {
            outMethod = MatchMethod::CanonicalPath;
            return true;
        }
    }
    return false;
}

inline bool MatchesPidFilterMacOS(uint32_t pid, const std::vector<uint32_t>& filter) {
    if (filter.empty()) return true;
    for (uint32_t p : filter) if (p == pid) return true;
    return false;
}

inline void DeduplicateMacOS(std::vector<LockEntry>& dst, const std::vector<LockEntry>& src) {
    for (const auto& e : src) {
        bool dup = false;
        for (const auto& ex : dst) {
            if (ex.pid == e.pid && ex.kind == e.kind && ex.handle_or_address == e.handle_or_address && ex.locked_path == e.locked_path) {
                dup = true;
                break;
            }
        }
        if (!dup) dst.push_back(e);
    }
}

inline void DeduplicateMacOS(std::vector<LockEntry>& dst, std::vector<LockEntry>&& src) {
    for (auto& e : src) {
        bool dup = false;
        for (const auto& ex : dst) {
            if (ex.pid == e.pid && ex.kind == e.kind && ex.handle_or_address == e.handle_or_address && ex.locked_path == e.locked_path) {
                dup = true;
                break;
            }
        }
        if (!dup) dst.push_back(std::move(e));
    }
}

inline std::vector<LockEntry> ScanFdsAndCwdsMacOS(
    const detail::TargetIdentityPosix& target,
    const ScanOptions& opts,
    bool sameUidOnly,
    UnlockLayer layer,
    bool skipSameUid = false,
    const std::vector<pid_t>* cachedPids = nullptr)
{
    std::vector<LockEntry> locks;
    pid_t self = ::getpid();
    uid_t myUid = ::geteuid();
    uid_t sudoUid = myUid;
    if (myUid == 0) {
        if (const char* su = ::getenv("SUDO_UID")) {
            sudoUid = static_cast<uid_t>(std::strtoul(su, nullptr, 10));
        }
    }
    std::vector<pid_t> ownedPids;
    const std::vector<pid_t>& allPids = cachedPids ? *cachedPids : (ownedPids = ListAllPidsMacOS());
    const bool canBeExe = target.is_directory || target.is_mount_point ||
                          (!target.canonical_path.empty() && ::access(target.canonical_path.c_str(), X_OK) == 0);

    auto perPid = parallel::RunCoroParallel<pid_t, std::vector<LockEntry>>(
        allPids,
        opts.parallel,
        opts.max_concurrency,
        []() { return std::vector<struct proc_fdinfo>(256); },
        [&](std::vector<struct proc_fdinfo>& fds, pid_t pid) -> std::vector<LockEntry> {
            std::vector<LockEntry> local;
            if (pid <= 1 || pid == self) return local;
            ProcMetaMacOS meta = QueryProcMetaMacOS(pid, false);
            if (sameUidOnly && meta.uid != myUid && meta.uid != sudoUid) return local;
            if (skipSameUid && (meta.uid == myUid || meta.uid == sudoUid)) return local;
            if (opts.skip_critical_processes && meta.critical) return local;
            bool exePathLoaded = false;
            auto loadExePath = [&]() -> bool {
                if (exePathLoaded) return !(opts.skip_critical_processes && meta.critical);
                exePathLoaded = true;
                char pathBuf[PROC_PIDPATHINFO_MAXSIZE] = {0};
                if (::proc_pidpath(pid, pathBuf, sizeof(pathBuf)) > 0) {
                    meta.exe_path = pathBuf;
                    meta.name = detail::BaseName(meta.exe_path);
                    meta.critical = IsCriticalProcessMacOS(pid, meta.name);
                }
                return !(opts.skip_critical_processes && meta.critical);
            };
            if (canBeExe) {
                if (!loadExePath()) return local;
            }

            if (canBeExe && !meta.exe_path.empty()) {
                struct stat exeSt{};
                bool hasSt = (::stat(meta.exe_path.c_str(), &exeSt) == 0);
                MatchMethod mm = MatchMethod::CanonicalPath;
                if (MatchTargetMacOS(target, meta.exe_path.data(), meta.exe_path.size(), hasSt, exeSt.st_dev, exeSt.st_ino, opts.include_subpaths, mm)) {
                    LockEntry e;
                    e.pid = static_cast<uint32_t>(pid);
                    e.process_name = meta.name;
                    e.process_path = meta.exe_path;
                    e.kind = LockKind::ExecutableImage;
                    e.discovered_by = layer;
                    e.match_method = mm;
                    e.locked_path = meta.exe_path;
                    e.detail = "Running executable";
                    e.is_critical_process = meta.critical;
                    local.push_back(std::move(e));
                }
            }

            if (target.is_directory || target.is_mount_point) {
                struct proc_vnodepathinfo vpi{};
                if (::proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vpi, sizeof(vpi)) == static_cast<int>(sizeof(vpi))) {
                    auto checkVnode = [&](const struct vnode_info_path& vip, const char* label) {
                        size_t plen = ::strnlen(vip.vip_path, sizeof(vip.vip_path));
                        if (plen == 0 && vip.vip_vi.vi_stat.vst_ino == 0) return;
                        MatchMethod mm = MatchMethod::CanonicalPath;
                        if (MatchTargetMacOS(target, vip.vip_path, plen, vip.vip_vi.vi_stat.vst_ino != 0,
                            static_cast<dev_t>(vip.vip_vi.vi_stat.vst_dev),
                            static_cast<ino_t>(vip.vip_vi.vi_stat.vst_ino),
                            opts.include_subpaths, mm)) {
                            if (!loadExePath()) return;
                            LockEntry e;
                            e.pid = static_cast<uint32_t>(pid);
                            e.process_name = meta.name;
                            e.process_path = meta.exe_path;
                            e.kind = LockKind::CurrentDirectory;
                            e.discovered_by = layer;
                            e.match_method = mm;
                            e.locked_path.assign(vip.vip_path, plen);
                            e.detail = std::string("Process ") + label;
                            e.is_critical_process = meta.critical;
                            local.push_back(std::move(e));
                        }
                    };
                    checkVnode(vpi.pvi_cdir, "cwd");
                    checkVnode(vpi.pvi_rdir, "root");
                }
            }

            int bufSize = ::proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
            if (bufSize <= 0) return local;
            size_t needed = static_cast<size_t>(bufSize) / sizeof(struct proc_fdinfo) + 16;
            if (fds.size() < needed) fds.resize(needed);
            int actual = ::proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.data(), static_cast<int>(fds.size() * sizeof(struct proc_fdinfo)));
            if (actual <= 0) return local;
            size_t fdCount = static_cast<size_t>(actual) / sizeof(struct proc_fdinfo);

            for (size_t i = 0; i < fdCount; ++i) {
                if (fds[i].proc_fdtype != PROX_FDTYPE_VNODE) continue;
                struct vnode_fdinfowithpath fdInfo{};
                int nb = ::proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDVNODEPATHINFO, &fdInfo, sizeof(fdInfo));
                if (nb <= 0) continue;
                size_t plen = ::strnlen(fdInfo.pvip.vip_path, sizeof(fdInfo.pvip.vip_path));
                dev_t dev = static_cast<dev_t>(fdInfo.pvip.vip_vi.vi_stat.vst_dev);
                ino_t ino = static_cast<ino_t>(fdInfo.pvip.vip_vi.vi_stat.vst_ino);
                MatchMethod mm = MatchMethod::CanonicalPath;
                if (MatchTargetMacOS(target, fdInfo.pvip.vip_path, plen, ino != 0, dev, ino, opts.include_subpaths, mm)) {
                    if (!loadExePath()) return local;
                    LockEntry e;
                    e.pid = static_cast<uint32_t>(pid);
                    e.process_name = meta.name;
                    e.process_path = meta.exe_path;
                    e.kind = LockKind::FileHandle;
                    e.discovered_by = layer;
                    e.match_method = mm;
                    e.handle_or_address = static_cast<uint64_t>(fds[i].proc_fd);
                    e.locked_path.assign(fdInfo.pvip.vip_path, plen);
                    e.detail = "Open vnode fd=" + std::to_string(fds[i].proc_fd);
                    e.is_critical_process = meta.critical;
                    local.push_back(std::move(e));
                }
            }
            return local;
        });

    for (auto& vec : perPid) {
        for (auto& l : vec) locks.push_back(std::move(l));
    }
    return locks;
}

inline std::vector<LockEntry> ScanMemoryRegionsMacOS(
    const detail::TargetIdentityPosix& target,
    const ScanOptions& opts,
    const std::vector<pid_t>* cachedPids = nullptr)
{
    std::vector<LockEntry> locks;
    pid_t self = ::getpid();
    uid_t myUid = ::geteuid();
    std::vector<pid_t> ownedPids;
    const std::vector<pid_t>& allPids = cachedPids ? *cachedPids : (ownedPids = ListAllPidsMacOS());

    static const std::pair<uint64_t, uint64_t> kSharedCache = []() -> std::pair<uint64_t, uint64_t> {
        size_t len = 0;
        const void* base = ::_dyld_get_shared_cache_range(&len);
        if (!base || len == 0) return {0, 0};
        uint64_t s = reinterpret_cast<uint64_t>(base);
        return {s, s + static_cast<uint64_t>(len)};
    }();
    const bool skipSharedCache = (kSharedCache.second > kSharedCache.first) &&
                                 (target.canonical_path.find("dyld_shared_cache") == std::string::npos);

    auto perPid = parallel::RunCoroParallel<pid_t, std::vector<LockEntry>>(
        allPids,
        opts.parallel,
        opts.max_concurrency,
        []() { return 0; },
        [&](int&, pid_t pid) -> std::vector<LockEntry> {
            std::vector<LockEntry> local;
            if (pid <= 1 || pid == self) return local;
            ProcMetaMacOS meta = QueryProcMetaMacOS(pid, false);
            if (myUid != 0 && meta.uid != myUid) return local;
            if (opts.skip_critical_processes && meta.critical) return local;
            bool fullMetaLoaded = false;

            uint64_t addr = 0;
            struct proc_regionwithpathinfo rwpi{};
            std::vector<std::string> seenDylibs;

            while (true) {
                if (skipSharedCache && addr >= kSharedCache.first && addr < kSharedCache.second) {
                    addr = kSharedCache.second;
                }
                int nb = ::proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, addr, &rwpi, sizeof(rwpi));
                if (nb <= 0) break;

                uint64_t regStart = rwpi.prp_prinfo.pri_address;
                uint64_t regSize  = rwpi.prp_prinfo.pri_size;
                uint64_t nextAddr = regStart + regSize;
                if (skipSharedCache && regStart >= kSharedCache.first && regStart < kSharedCache.second) {
                    if (kSharedCache.second <= addr) break;
                    addr = kSharedCache.second;
                    continue;
                }

                if (rwpi.prp_vip.vip_path[0] != '\0') {
                    size_t plen = ::strnlen(rwpi.prp_vip.vip_path, sizeof(rwpi.prp_vip.vip_path));
                    dev_t dev = static_cast<dev_t>(rwpi.prp_vip.vip_vi.vi_stat.vst_dev);
                    ino_t ino = static_cast<ino_t>(rwpi.prp_vip.vip_vi.vi_stat.vst_ino);
                    MatchMethod mm = MatchMethod::CanonicalPath;
                    if (MatchTargetMacOS(target, rwpi.prp_vip.vip_path, plen, ino != 0, dev, ino, opts.include_subpaths, mm)) {
                        if (!fullMetaLoaded) {
                            meta = QueryProcMetaMacOS(pid, true);
                            fullMetaLoaded = true;
                            if (opts.skip_critical_processes && meta.critical) break;
                        }
                        std::string p(rwpi.prp_vip.vip_path, plen);
                        bool isDylib = (p.find(".dylib") != std::string::npos || p.find(".framework/") != std::string::npos || p.find(".bundle") != std::string::npos);
                        if (isDylib) {
                            bool seen = false;
                            for (const auto& sd : seenDylibs) {
                                if (sd == p) { seen = true; break; }
                            }
                            if (seen) {
                                if (nextAddr <= addr) break;
                                addr = nextAddr;
                                continue;
                            }
                            seenDylibs.push_back(p);
                        }
                        LockEntry e;
                        e.pid = static_cast<uint32_t>(pid);
                        e.process_name = meta.name;
                        e.process_path = meta.exe_path;
                        e.kind = isDylib ? LockKind::LoadedModule : LockKind::MemoryMapView;
                        e.discovered_by = isDylib ? UnlockLayer::Layer4_ModuleService : UnlockLayer::Layer3_MemoryMapScan;
                        e.match_method = mm;
                        e.handle_or_address = regStart;
                        e.region_size = regSize;
                        e.locked_path = p;
                        e.detail = isDylib ? "Loaded macOS dynamic library (.dylib)" : "Memory-mapped region (mmap)";
                        e.is_critical_process = meta.critical;
                        local.push_back(std::move(e));
                    }
                }

                if (nextAddr <= addr) break;
                addr = nextAddr;
            }
            return local;
        });

    for (auto& vec : perPid) {
        for (auto& l : vec) locks.push_back(std::move(l));
    }
    return locks;
}

inline bool TerminateProcessMacOS(pid_t pid, std::string& errOut) {
    if (::kill(pid, SIGTERM) != 0) {
        if (errno == ESRCH) return true;
        errOut = "SIGTERM failed: " + std::string(std::strerror(errno));
        return false;
    }
    for (int i = 0; i < 15; ++i) {
        ::usleep(i < 5 ? 5000 : 50000);
        if (::kill(pid, 0) != 0 && errno == ESRCH) return true;
    }
    if (::kill(pid, SIGKILL) != 0 && errno != ESRCH) {
        errOut = "SIGKILL failed: " + std::string(std::strerror(errno));
        return false;
    }
    return true;
}

inline void ExecuteUnlockBatchMacOS(
    const std::vector<LockEntry>& batch,
    const UnlockOptions& opts,
    std::vector<UnlockActionResult>& outActions)
{
    for (const auto& entry : batch) {
        if (!MatchesPidFilterMacOS(entry.pid, opts.target_pids)) continue;
        UnlockActionResult res;
        res.entry = entry;

        if (entry.is_critical_process && opts.scan.skip_critical_processes) {
            res.action = "skipped_critical";
            res.success = false;
            res.error_message = "Refused to touch critical macOS process";
            outActions.push_back(std::move(res));
            continue;
        }
        if (opts.dry_run) {
            res.action = "dry_run";
            res.success = true;
            outActions.push_back(std::move(res));
            continue;
        }

        std::string err;
        switch (entry.kind) {
            case LockKind::FileHandle:
                res.success = macos_remote::RemoteCloseFdMacOS(
                    static_cast<pid_t>(entry.pid),
                    static_cast<int>(entry.handle_or_address),
                    opts.fd_close_strategy,
                    res.action,
                    err);
                res.error_message = err;
                break;

            case LockKind::MemoryMapView:
                res.action = "unmap_view";
                res.success = macos_remote::RemoteUnmapRegionMacOS(
                    static_cast<pid_t>(entry.pid),
                    entry.handle_or_address,
                    entry.region_size,
                    err);
                res.error_message = err;
                break;

            case LockKind::LoadedModule:
                res.success = macos_remote::RemoteUnloadDylibMacOS(
                    static_cast<pid_t>(entry.pid),
                    entry.locked_path,
                    opts.max_unload_passes,
                    opts.force_unmap_library,
                    res.action,
                    err);
                res.error_message = err;
                break;

            case LockKind::ExecutableImage:
                if (opts.allow_terminate_exe || opts.allow_terminate_process) {
                    res.action = "terminate_process";
                    res.success = TerminateProcessMacOS(static_cast<pid_t>(entry.pid), err);
                    res.error_message = err;
                } else {
                    res.action = "skipped_exe_termination";
                    res.success = false;
                    res.error_message = "Running executable; pass --kill to stop";
                }
                break;

            case LockKind::CurrentDirectory:
                if (opts.allow_terminate_process) {
                    res.action = "terminate_process";
                    res.success = TerminateProcessMacOS(static_cast<pid_t>(entry.pid), err);
                    res.error_message = err;
                } else {
                    res.action = "reported_only";
                    res.success = false;
                    res.error_message = "Process CWD lock requires changing cwd or terminating process (--kill)";
                }
                break;

            case LockKind::KernelService:
                if (opts.allow_terminate_process && entry.process_name.rfind("mount:", 0) == 0) {
                    std::string mnt = entry.process_name.substr(6);
                    std::string quoted = "'";
                    for (char c : mnt) {
                        if (c == '\'') quoted += "'\\''";
                        else quoted += c;
                    }
                    quoted += "'";
                    std::string cmd = "diskutil unmount " + quoted + " >/dev/null 2>&1";
                    res.action = "diskutil_unmount";
                    int rc = ::system(cmd.c_str());
                    res.success = (rc == 0);
                    if (!res.success) res.error_message = "diskutil unmount failed (files may still be open on " + mnt + ")";
                } else {
                    res.action = "reported_only";
                    res.success = false;
                    res.error_message = entry.detail;
                }
                break;

            default:
                continue;
        }
        outActions.push_back(std::move(res));
    }
}

inline UnlockReport RunMacOSEngine(const std::string& path, const UnlockOptions& opts, bool scanOnly) {
    auto t0 = std::chrono::steady_clock::now();
    UnlockReport report;
    report.target_path = path;
    report.mode_used = opts.scan.mode;

    if (::geteuid() != 0) {
        report.warnings.push_back("Not running as root; inspecting other users' processes may require sudo.");
    }

    detail::TargetIdentityPosix target = detail::ResolveTargetPosix(path, opts.scan.follow_symlinks);
    report.exists = target.exists;
    report.is_directory = target.is_directory;
    report.is_mount_point = target.is_mount_point;
    report.canonical_path = target.canonical_path;

    auto notify = [&](UnlockLayer l, int pct, const std::string& msg) {
        if (opts.scan.progress_cb) opts.scan.progress_cb(l, pct, msg);
    };

    uint32_t mask = opts.scan.layers_mask;
    if (opts.scan.mode == UnlockMode::Fast) {
        mask &= (UnlockLayer::Layer1_FastProbe | UnlockLayer::Layer5_ProcessKill);
    }

    auto allPids = ListAllPidsMacOS();

    const bool l1Ran = HasLayer(mask, UnlockLayer::Layer1_FastProbe) &&
                       !(scanOnly && HasLayer(mask, UnlockLayer::Layer2_HandleScan));
    if (l1Ran) {
        notify(UnlockLayer::Layer1_FastProbe, 20, "Layer 1: Fast scanning current-user vnodes & CWDs...");
        report.layers_executed.push_back(UnlockLayer::Layer1_FastProbe);
        auto l1 = ScanFdsAndCwdsMacOS(target, opts.scan, true, UnlockLayer::Layer1_FastProbe, false, &allPids);
        DeduplicateMacOS(report.discovered_locks, l1);
        if (!scanOnly && !l1.empty()) ExecuteUnlockBatchMacOS(l1, opts, report.actions);
    }

    if (HasLayer(mask, UnlockLayer::Layer2_HandleScan)) {
        notify(UnlockLayer::Layer2_HandleScan, 50, "Layer 2: Scanning all processes via libproc...");
        report.layers_executed.push_back(UnlockLayer::Layer2_HandleScan);
        auto l2 = ScanFdsAndCwdsMacOS(target, opts.scan, false, UnlockLayer::Layer2_HandleScan, l1Ran, &allPids);
        DeduplicateMacOS(report.discovered_locks, l2);
        if (!scanOnly && !l2.empty()) ExecuteUnlockBatchMacOS(l2, opts, report.actions);
    }

    bool l34FoundAny = false;
    bool l34AnyUnlocked = false;
    if (HasLayer(mask, UnlockLayer::Layer3_MemoryMapScan) || HasLayer(mask, UnlockLayer::Layer4_ModuleService)) {
        notify(UnlockLayer::Layer3_MemoryMapScan, 80, "Layer 3/4: Scanning mapped memory regions & loaded .dylibs...");
        report.layers_executed.push_back(UnlockLayer::Layer3_MemoryMapScan);
        report.layers_executed.push_back(UnlockLayer::Layer4_ModuleService);
        auto l34 = ScanMemoryRegionsMacOS(target, opts.scan, &allPids);
        l34FoundAny = !l34.empty();
        DeduplicateMacOS(report.discovered_locks, l34);
        if (target.is_mount_point) {
            struct statfs sfs{};
            if (::statfs(target.canonical_path.c_str(), &sfs) == 0) {
                LockEntry mntEntry;
                mntEntry.pid = 0;
                mntEntry.process_name = "mount:" + target.canonical_path;
                mntEntry.kind = LockKind::KernelService;
                mntEntry.discovered_by = UnlockLayer::Layer4_ModuleService;
                mntEntry.match_method = MatchMethod::MountVolume;
                mntEntry.locked_path = target.canonical_path;
                mntEntry.detail = std::string("Mounted macOS volume (") + sfs.f_fstypename + ": " + sfs.f_mntfromname + "); unmount with: diskutil unmount " + target.canonical_path;
                mntEntry.is_critical_process = false;
                report.warnings.push_back(mntEntry.detail);
                report.discovered_locks.push_back(mntEntry);
                if (!scanOnly) {
                    ExecuteUnlockBatchMacOS({mntEntry}, opts, report.actions);
                }
            }
        }
        if (!scanOnly && !l34.empty()) {
            size_t before = report.actions.size();
            ExecuteUnlockBatchMacOS(l34, opts, report.actions);
            for (size_t i = before; i < report.actions.size(); ++i) {
                if (report.actions[i].success) { l34AnyUnlocked = true; break; }
            }
        }
    }

    report.initially_locked = !report.discovered_locks.empty();

    if (!scanOnly) {
        auto remaining = ScanFdsAndCwdsMacOS(target, opts.scan, false, UnlockLayer::Layer2_HandleScan, false, &allPids);
        if (HasLayer(mask, UnlockLayer::Layer3_MemoryMapScan) && l34FoundAny) {
            if (l34AnyUnlocked) {
                auto remReg = ScanMemoryRegionsMacOS(target, opts.scan, &allPids);
                DeduplicateMacOS(remaining, std::move(remReg));
            } else {
                for (const auto& e : report.discovered_locks) {
                    if (e.kind == LockKind::MemoryMapView || e.kind == LockKind::LoadedModule) {
                        remaining.push_back(e);
                    }
                }
            }
        }
        report.target_unlocked = remaining.empty();

        if (!report.target_unlocked && opts.allow_terminate_process && HasLayer(mask, UnlockLayer::Layer5_ProcessKill)) {
            notify(UnlockLayer::Layer5_ProcessKill, 95, "Layer 5: Escalating to SIGTERM/SIGKILL...");
            report.layers_executed.push_back(UnlockLayer::Layer5_ProcessKill);
            std::set<uint32_t> killed;
            for (const auto& r : remaining) {
                if (killed.count(r.pid) || (r.is_critical_process && opts.scan.skip_critical_processes)) continue;
                if (!MatchesPidFilterMacOS(r.pid, opts.target_pids)) continue;
                killed.insert(r.pid);
                UnlockActionResult act;
                act.entry = r;
                act.action = opts.dry_run ? "dry_run" : "terminate_process";
                if (opts.dry_run) act.success = true;
                else act.success = TerminateProcessMacOS(static_cast<pid_t>(r.pid), act.error_message);
                report.actions.push_back(std::move(act));
            }
            report.target_unlocked = ScanFdsAndCwdsMacOS(target, opts.scan, false, UnlockLayer::Layer2_HandleScan).empty();
        }
    }

    notify(UnlockLayer::None, 100, "Complete.");
    report.elapsed_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return report;
}

} // namespace macos_impl
} // namespace unlocker

#endif // __APPLE__
