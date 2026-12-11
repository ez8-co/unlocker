/*
  unlocker -- Linux Multi-Layer Detection & Unlocking Engine
  Features:
    - High-accuracy mount / bind-mount / symlink / OverlayFS / hardlink / (deleted) inode matching
    - Layer 1: Fast probe (same-user FDs & CWDs)
    - Layer 2: Full /proc/<pid>/fd, cwd, root, exe + /proc/locks (flock/fcntl)
    - Layer 3: Full /proc/<pid>/maps & map_files memory-mapped file & shared library scan
    - Layer 4: Remote shared library (.so) unload via ptrace dlopen(RTLD_NOLOAD) + dlclose loop (+ optional munmap)
    - Layer 5: Graceful SIGTERM -> SIGKILL fallback
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#if defined(__linux__)

#include "parallel.hpp"
#include "path_utils.hpp"
#include "remote_linux.hpp"
#include "types.hpp"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <csignal>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <vector>

namespace unlocker {
namespace linux_impl {

inline bool IsNumericDir(const char* name) {
    if (!name || !*name) return false;
    for (const char* p = name; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
    }
    return true;
}

inline std::string ReadLinkSafe(const std::string& p) {
    char buf[PATH_MAX];
    ssize_t n = ::readlink(p.c_str(), buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf, static_cast<size_t>(n));
}

struct ProcMetaLinux {
    std::string name;
    std::string exe_path;
    uid_t       uid = 0;
    bool        critical = false;
};

inline bool IsCriticalProcessNameLinux(pid_t pid, const char* name, size_t len) {
    if (pid <= 1 || pid == ::getpid()) return true;
    static const char* kCritical[] = { "systemd", "init", "kthreadd", "systemd-journald", "systemd-udevd", "dbus-daemon" };
    for (const char* c : kCritical) {
        if (std::strlen(c) == len && std::memcmp(name, c, len) == 0) return true;
    }
    return false;
}

inline bool IsCriticalProcessLinux(pid_t pid, const std::string& name) {
    return IsCriticalProcessNameLinux(pid, name.data(), name.size());
}

inline size_t FormatProcPathLinux(pid_t pid, char* buf, const char* suffix = nullptr) {
    static constexpr char kPrefix[] = "/proc/";
    std::memcpy(buf, kPrefix, 6);
    size_t pos = 6;
    char digits[16];
    int n = 0;
    unsigned int v = static_cast<unsigned int>(pid);
    do {
        digits[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    } while (v > 0);
    while (n > 0) buf[pos++] = digits[--n];
    if (suffix) {
        size_t slen = std::strlen(suffix);
        std::memcpy(buf + pos, suffix, slen);
        pos += slen;
    }
    buf[pos] = '\0';
    return pos;
}

struct LinuxDirent64 {
    uint64_t       d_ino;
    int64_t        d_off;
    unsigned short d_reclen;
    unsigned char  d_type;
    char           d_name[1];
};

inline std::string ReadLinkAtSafe(int dirFd, const char* name) {
    char buf[PATH_MAX];
    ssize_t n = ::readlinkat(dirFd, name, buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf, static_cast<size_t>(n));
}

inline ProcMetaLinux QueryProcMetaAtLinux(int procFd, pid_t pid, uid_t uid, bool resolveExePath = true) {
    ProcMetaLinux m;
    m.uid = uid;
    int commFd = ::openat(procFd, "comm", O_RDONLY | O_CLOEXEC);
    if (commFd >= 0) {
        char buf[128];
        ssize_t n = ::read(commFd, buf, sizeof(buf));
        ::close(commFd);
        if (n > 0) {
            while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == '\0')) --n;
            if (n > 0) m.name.assign(buf, static_cast<size_t>(n));
        }
    }
    if (!m.name.empty() && IsCriticalProcessLinux(pid, m.name)) {
        m.critical = true;
        return m;
    }
    if (resolveExePath) {
        m.exe_path = ReadLinkAtSafe(procFd, "exe");
    }
    if (m.name.empty() && !m.exe_path.empty()) m.name = detail::BaseName(m.exe_path);
    if (m.name.empty()) m.name = "pid-" + std::to_string(pid);
    m.critical = IsCriticalProcessLinux(pid, m.name);
    return m;
}

inline ProcMetaLinux QueryProcMetaLinux(pid_t pid) {
    ProcMetaLinux m;
    char pbuf[32];
    std::snprintf(pbuf, sizeof(pbuf), "/proc/%d", static_cast<int>(pid));
    int procFd = ::open(pbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (procFd >= 0) {
        struct stat st{};
        uid_t uid = (::fstat(procFd, &st) == 0) ? st.st_uid : 0;
        m = QueryProcMetaAtLinux(procFd, pid, uid);
        ::close(procFd);
        return m;
    }
    m.name = "pid-" + std::to_string(pid);
    m.critical = IsCriticalProcessLinux(pid, m.name);
    return m;
}

inline bool MatchTargetLinuxLen(
    const detail::TargetIdentityPosix& target,
    const char* candPath,
    size_t candLen,
    bool hasCandStat,
    dev_t candDev,
    ino_t candIno,
    bool includeSubpaths,
    MatchMethod& outMethod)
{
    // 1. Exact inode match (handles bind mounts, hardlinks, symlinks, mount namespaces!)
    if (hasCandStat && target.has_stat && !target.is_directory) {
        if (candDev == target.st_dev && candIno == target.st_ino) {
            outMethod = MatchMethod::ExactInode;
            return true;
        }
    }
    // Also check symlink's own lstat inode if target itself was a symlink
    if (hasCandStat && target.has_lstat && target.is_symlink) {
        if (candDev == target.lstat_dev && candIno == target.lstat_ino) {
            outMethod = MatchMethod::ExactInode;
            return true;
        }
    }
    // 2. Mount-point volume match: if target is a full filesystem mount point (not a bind mount), any FD on that device blocks umount!
    if (hasCandStat && target.is_mount_point && !target.is_bind_mount && target.has_stat) {
        if (candDev == target.st_dev) {
            outMethod = MatchMethod::MountVolume;
            return true;
        }
    }
    // 2b. Nested sub-mounts inside target directory
    if (hasCandStat && target.is_directory && !target.submount_devs.empty()) {
        for (dev_t sd : target.submount_devs) {
            if (candDev == sd) {
                outMethod = MatchMethod::MountVolume;
                return true;
            }
        }
    }
    // 3. OverlayFS lowerdir / upperdir match (catches pre-copy-up FDs!)
    if (target.is_overlay) {
        if (hasCandStat) {
            for (const auto& pair : target.overlay_layer_inodes) {
                if (candDev == pair.first && candIno == pair.second) {
                    outMethod = MatchMethod::OverlayLayer;
                    return true;
                }
            }
        }
        for (const auto& lp : target.overlay_layer_paths) {
            if (candPath && candLen > 0 && detail::PathContainsPosixLen(lp, candPath, candLen, includeSubpaths)) {
                outMethod = MatchMethod::OverlayLayer;
                return true;
            }
        }
    }
    // 4. Canonical, raw & bind-mount alias path match (handles directories and unlinked "(deleted)" files)
    if (candPath && candLen > 0) {
        if (detail::PathContainsPosixLen(target.canonical_path, candPath, candLen, includeSubpaths) ||
            detail::PathContainsPosixLen(target.raw_path, candPath, candLen, includeSubpaths)) {
            outMethod = MatchMethod::CanonicalPath;
            return true;
        }
        for (const auto& ap : target.alias_paths) {
            if (detail::PathContainsPosixLen(ap, candPath, candLen, includeSubpaths)) {
                outMethod = MatchMethod::CanonicalPath;
                return true;
            }
        }
    }
    return false;
}

inline bool MatchTargetLinux(
    const detail::TargetIdentityPosix& target,
    const std::string& candPath,
    bool hasCandStat,
    dev_t candDev,
    ino_t candIno,
    bool includeSubpaths,
    MatchMethod& outMethod)
{
    return MatchTargetLinuxLen(target, candPath.data(), candPath.size(), hasCandStat, candDev, candIno, includeSubpaths, outMethod);
}

inline std::vector<pid_t> ListAllPidsLinux() {
    std::vector<pid_t> pids;
    pids.reserve(256);
    int procRoot = ::open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (procRoot < 0) return pids;
    alignas(8) char dBuf[8192];
    for (;;) {
        long nread = ::syscall(SYS_getdents64, procRoot, dBuf, sizeof(dBuf));
        if (nread <= 0) break;
        for (long bpos = 0; bpos < nread;) {
            const auto* d = reinterpret_cast<const LinuxDirent64*>(dBuf + bpos);
            bpos += d->d_reclen;
            const char* p = d->d_name;
            if (!*p) continue;
            pid_t val = 0;
            bool ok = true;
            for (; *p; ++p) {
                unsigned char c = static_cast<unsigned char>(*p) - '0';
                if (c > 9) { ok = false; break; }
                val = val * 10 + static_cast<pid_t>(c);
            }
            if (ok) pids.push_back(val);
        }
    }
    ::close(procRoot);
    return pids;
}

inline bool MatchesPidFilterLinux(uint32_t pid, const std::vector<uint32_t>& filter) {
    if (filter.empty()) return true;
    for (uint32_t p : filter) if (p == pid) return true;
    return false;
}

inline void DeduplicateLinux(std::vector<LockEntry>& dst, const std::vector<LockEntry>& src) {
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

inline void DeduplicateLinux(std::vector<LockEntry>& dst, std::vector<LockEntry>&& src) {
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

inline std::vector<LockEntry> ScanFdsAndCwdsLinux(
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
    std::string selfMntNs = (target.is_directory && target.has_stat) ? ReadLinkSafe("/proc/self/ns/mnt") : std::string{};
    std::vector<pid_t> ownedPids;
    const std::vector<pid_t>& allPids = cachedPids ? *cachedPids : (ownedPids = ListAllPidsLinux());
    const bool canBeExe = target.is_directory || target.is_mount_point ||
                          (!target.canonical_path.empty() && ::access(target.canonical_path.c_str(), X_OK) == 0);

    auto perPid = parallel::RunCoroParallel<pid_t, std::vector<LockEntry>>(
        allPids,
        opts.parallel,
        opts.max_concurrency,
        []() { return 0; },
        [&](int&, pid_t pid) -> std::vector<LockEntry> {
            std::vector<LockEntry> local;
            if (pid <= 1 || pid == self) return local;
            char procPathBuf[32];
            FormatProcPathLinux(pid, procPathBuf);
            int procFd = ::open(procPathBuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (procFd < 0) return local;
            struct ProcFdGuard {
                int fd;
                ~ProcFdGuard() { if (fd >= 0) ::close(fd); }
            } procGuard{procFd};

            struct stat pst{};
            if (::fstat(procFd, &pst) != 0) return local;
            if (sameUidOnly && pst.st_uid != myUid && pst.st_uid != sudoUid) return local;
            if (skipSameUid && (pst.st_uid == myUid || pst.st_uid == sudoUid)) return local;

            char commBuf[128];
            ssize_t commLen = 0;
            bool commRead = false;
            auto readComm = [&]() {
                if (commRead) return;
                commRead = true;
                int commFd = ::openat(procFd, "comm", O_RDONLY | O_CLOEXEC);
                if (commFd >= 0) {
                    ssize_t n = ::read(commFd, commBuf, sizeof(commBuf));
                    ::close(commFd);
                    while (n > 0 && (commBuf[n - 1] == '\n' || commBuf[n - 1] == '\r' || commBuf[n - 1] == '\0')) --n;
                    if (n > 0) commLen = n;
                }
            };
            if (opts.skip_critical_processes) {
                readComm();
                if (commLen > 0 && IsCriticalProcessNameLinux(pid, commBuf, static_cast<size_t>(commLen))) {
                    return local;
                }
            }

            ProcMetaLinux meta;
            meta.uid = pst.st_uid;
            bool metaLoaded = false;
            bool exeLoaded = false;
            auto ensureMeta = [&]() {
                if (!metaLoaded) {
                    metaLoaded = true;
                    readComm();
                    if (commLen > 0) {
                        meta.name.assign(commBuf, static_cast<size_t>(commLen));
                    }
                    if (!exeLoaded) {
                        exeLoaded = true;
                        meta.exe_path = ReadLinkAtSafe(procFd, "exe");
                    }
                    if (meta.name.empty() && !meta.exe_path.empty()) meta.name = detail::BaseName(meta.exe_path);
                    if (meta.name.empty()) meta.name = "pid-" + std::to_string(pid);
                    meta.critical = IsCriticalProcessLinux(pid, meta.name);
                } else if (!exeLoaded) {
                    exeLoaded = true;
                    meta.exe_path = ReadLinkAtSafe(procFd, "exe");
                    if (meta.name == ("pid-" + std::to_string(pid)) && !meta.exe_path.empty()) {
                        meta.name = detail::BaseName(meta.exe_path);
                    }
                }
            };
            if (canBeExe) {
                ensureMeta();
                if (opts.skip_critical_processes && meta.critical) return local;
            }

            // Check if process is in a different mount namespace (Docker / containerd / Podman / umount -l)
            // and inspect its /proc/<pid>/mountinfo only when its mount namespace differs.
            dev_t nsMountDev = 0;
            bool hasNsMountDev = false;
            std::vector<std::string> nsMountPoints;
            if (target.is_directory && target.has_stat && !selfMntNs.empty()) {
                char mntNsBuf[64];
                ssize_t nsLen = ::readlinkat(procFd, "ns/mnt", mntNsBuf, sizeof(mntNsBuf) - 1);
                bool diffNs = (nsLen > 0 &&
                               (static_cast<size_t>(nsLen) != selfMntNs.size() ||
                                std::memcmp(mntNsBuf, selfMntNs.data(), selfMntNs.size()) != 0));
                if (diffNs) {
                    auto nsMounts = detail::ParseMountInfo(std::string(procPathBuf) + "/mountinfo");
                    for (const auto& nm : nsMounts) {
                        if (!target.is_mount_point && nm.mount_point == target.canonical_path) {
                            nsMountDev = nm.dev;
                            hasNsMountDev = true;
                        }
                        if (diffNs) {
                            if (nm.dev == target.st_dev && !target.fs_rel_path.empty() &&
                                (detail::PathContainsPosix(nm.root, target.fs_rel_path, true) ||
                                 detail::PathContainsPosix(target.fs_rel_path, nm.root, true))) {
                                std::string mp = nm.mount_point;
                                if (detail::PathContainsPosix(nm.root, target.fs_rel_path, true) && nm.root != target.fs_rel_path) {
                                    std::string sub = target.fs_rel_path.substr(nm.root == "/" ? 1 : nm.root.size());
                                    if (!sub.empty() && sub[0] == '/') sub.erase(0, 1);
                                    if (!sub.empty()) {
                                        if (mp.back() != '/') mp += '/';
                                        mp += sub;
                                    }
                                }
                                nsMountPoints.push_back(detail::NormalizePosixPath(mp));
                            } else if (nm.fs_type == "overlay") {
                                std::stringstream oss(nm.super_options);
                                std::string opt;
                                auto checkLayer = [&](const std::string& ldir) {
                                    std::string norm = detail::NormalizePosixPath(ldir);
                                    if (detail::PathContainsPosix(target.canonical_path, norm, true) ||
                                        detail::PathContainsPosix(norm, target.canonical_path, true)) {
                                        nsMountPoints.push_back(nm.mount_point);
                                    }
                                };
                                while (std::getline(oss, opt, ',')) {
                                    if (opt.rfind("upperdir=", 0) == 0) checkLayer(opt.substr(9));
                                    else if (opt.rfind("lowerdir=", 0) == 0) {
                                        std::stringstream lss(opt.substr(9));
                                        std::string ld;
                                        while (std::getline(lss, ld, ':')) checkLayer(ld);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (canBeExe && !meta.exe_path.empty()) {
                struct stat st{};
                bool hasSt = (::fstatat(procFd, "exe", &st, 0) == 0);
                MatchMethod mm = MatchMethod::CanonicalPath;
                if (MatchTargetLinux(target, meta.exe_path, hasSt, st.st_dev, st.st_ino, opts.include_subpaths, mm)) {
                    LockEntry e;
                    e.pid = static_cast<uint32_t>(pid);
                    e.process_name = meta.name;
                    e.process_path = meta.exe_path;
                    e.kind = LockKind::ExecutableImage;
                    e.discovered_by = layer;
                    e.match_method = mm;
                    e.locked_path = meta.exe_path;
                    e.detail = "Running executable (/proc/" + std::to_string(pid) + "/exe)";
                    e.is_critical_process = meta.critical;
                    local.push_back(std::move(e));
                }
            }

            auto matchNsMount = [&](const std::string& p, MatchMethod& mm) -> bool {
                for (const auto& nm : nsMountPoints) {
                    if (detail::PathContainsPosix(nm, p, opts.include_subpaths)) {
                        mm = MatchMethod::MountVolume;
                        return true;
                    }
                }
                return false;
            };

            bool matchedInNs = false;
            if (target.is_directory || target.is_mount_point) {
                for (const char* linkName : { "cwd", "root" }) {
                    std::string resolved = ReadLinkAtSafe(procFd, linkName);
                    struct stat st{};
                    bool hasSt = (::fstatat(procFd, linkName, &st, 0) == 0);
                    MatchMethod mm = MatchMethod::CanonicalPath;
                    if (MatchTargetLinux(target, resolved, hasSt, st.st_dev, st.st_ino, opts.include_subpaths, mm) ||
                        matchNsMount(resolved, mm)) {
                        ensureMeta();
                        matchedInNs = true;
                        LockEntry e;
                        e.pid = static_cast<uint32_t>(pid);
                        e.process_name = meta.name;
                        e.process_path = meta.exe_path;
                        e.kind = LockKind::CurrentDirectory;
                        e.discovered_by = layer;
                        e.match_method = mm;
                        e.locked_path = resolved;
                        e.detail = std::string("Process ") + linkName;
                        e.is_critical_process = meta.critical;
                        local.push_back(std::move(e));
                    }
                }
            }

            const bool needFdStat = !target.is_directory || target.is_mount_point || target.is_overlay ||
                                    !target.submount_devs.empty() || hasNsMountDev || target.is_symlink;
            int fdDirRaw = ::openat(procFd, "fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (fdDirRaw >= 0) {
                char linkBuf[PATH_MAX];
                alignas(8) char dBuf[4096];
                for (;;) {
                    long nread = ::syscall(SYS_getdents64, fdDirRaw, dBuf, sizeof(dBuf));
                    if (nread <= 0) break;
                    for (long bpos = 0; bpos < nread;) {
                        const auto* d = reinterpret_cast<const LinuxDirent64*>(dBuf + bpos);
                        bpos += d->d_reclen;
                        const char* fp = d->d_name;
                        if (!*fp) continue;
                        int fdNum = 0;
                        bool isNum = true;
                        for (; *fp; ++fp) {
                            unsigned char c = static_cast<unsigned char>(*fp) - '0';
                            if (c > 9) { isNum = false; break; }
                            fdNum = fdNum * 10 + static_cast<int>(c);
                        }
                        if (!isNum) continue;

                        ssize_t n = ::readlinkat(fdDirRaw, d->d_name, linkBuf, sizeof(linkBuf) - 1);
                        if (n <= 0 || linkBuf[0] != '/') continue;
                        linkBuf[n] = '\0';
                        size_t linkLen = static_cast<size_t>(n);
                        struct stat st{};
                        bool hasSt = needFdStat ? (::fstatat(fdDirRaw, d->d_name, &st, 0) == 0) : false;
                        MatchMethod mm = MatchMethod::CanonicalPath;
                        bool matched = MatchTargetLinuxLen(target, linkBuf, linkLen, hasSt, st.st_dev, st.st_ino, opts.include_subpaths, mm) ||
                                       (hasNsMountDev && hasSt && st.st_dev == nsMountDev && ((mm = MatchMethod::MountVolume), true));
                        if (!matched && !nsMountPoints.empty()) {
                            for (const auto& nm : nsMountPoints) {
                                if (detail::PathContainsPosixLen(nm, linkBuf, linkLen, opts.include_subpaths)) {
                                    mm = MatchMethod::MountVolume;
                                    matched = true;
                                    break;
                                }
                            }
                        }
                        if (matched) {
                            ensureMeta();
                            matchedInNs = true;
                            LockEntry e;
                            e.pid = static_cast<uint32_t>(pid);
                            e.process_name = meta.name;
                            e.process_path = meta.exe_path;
                            e.kind = LockKind::FileHandle;
                            e.discovered_by = layer;
                            e.match_method = mm;
                            e.handle_or_address = static_cast<uint64_t>(fdNum);
                            e.locked_path.assign(linkBuf, linkLen);
                            e.detail = "Open file descriptor fd=" + std::to_string(fdNum);
                            e.is_critical_process = meta.critical;
                            local.push_back(std::move(e));
                        }
                    }
                }
                ::close(fdDirRaw);
            }
            if (!matchedInNs && !nsMountPoints.empty()) {
                ensureMeta();
                LockEntry e;
                e.pid = static_cast<uint32_t>(pid);
                e.process_name = meta.name;
                e.process_path = meta.exe_path;
                e.kind = LockKind::CurrentDirectory;
                e.discovered_by = layer;
                e.match_method = MatchMethod::MountVolume;
                e.locked_path = nsMountPoints.front();
                e.detail = "Container mount namespace pins target (" + nsMountPoints.front() + ")";
                e.is_critical_process = meta.critical;
                local.push_back(std::move(e));
            }
            return local;
        });

    for (auto& vec : perPid) {
        for (auto& l : vec) locks.push_back(std::move(l));
    }

    return locks;
}

inline std::vector<LockEntry> ScanMemoryMapsLinux(
    const detail::TargetIdentityPosix& target,
    const ScanOptions& opts,
    const std::vector<pid_t>* cachedPids = nullptr)
{
    std::vector<LockEntry> locks;
    pid_t self = ::getpid();
    std::vector<pid_t> ownedPids;
    const std::vector<pid_t>& allPids = cachedPids ? *cachedPids : (ownedPids = ListAllPidsLinux());

    auto perPid = parallel::RunCoroParallel<pid_t, std::vector<LockEntry>>(
        allPids,
        opts.parallel,
        opts.max_concurrency,
        []() { return 0; },
        [&](int&, pid_t pid) -> std::vector<LockEntry> {
            std::vector<LockEntry> local;
            if (pid <= 1 || pid == self) return local;

            char mapsPath[32];
            FormatProcPathLinux(pid, mapsPath, "/maps");
            int mfd = ::open(mapsPath, O_RDONLY | O_CLOEXEC);
            if (mfd < 0) return local;

            bool metaLoaded = false;
            ProcMetaLinux meta;
            std::vector<std::string> seenLibs;

            auto parseDec = [](const char* s, const char* e) -> uint64_t {
                uint64_t v = 0;
                for (; s < e; ++s) {
                    unsigned d = static_cast<unsigned>(*s - '0');
                    if (d > 9u) break;
                    v = v * 10u + d;
                }
                return v;
            };
            auto parseHex = [](const char* s, const char* e) -> uint32_t {
                uint32_t v = 0;
                for (; s < e; ++s) {
                    unsigned c = static_cast<unsigned>(*s);
                    if (c - '0' <= 9u) v = (v << 4) | (c - '0');
                    else if (c - 'a' <= 5u) v = (v << 4) | (10u + (c - 'a'));
                    else if (c - 'A' <= 5u) v = (v << 4) | (10u + (c - 'A'));
                    else break;
                }
                return v;
            };

            char rbuf[16384];
            size_t carry = 0;
            bool stopProc = false;
            while (!stopProc) {
                ssize_t nr = ::read(mfd, rbuf + carry, sizeof(rbuf) - carry);
                if (nr <= 0 && carry == 0) break;
                size_t total = carry + (nr > 0 ? static_cast<size_t>(nr) : 0);
                size_t pos = 0;
                while (pos < total) {
                    const char* nl = static_cast<const char*>(std::memchr(rbuf + pos, '\n', total - pos));
                    if (!nl && nr > 0) break;
                    size_t lineEnd = nl ? static_cast<size_t>(nl - rbuf) : total;
                    const char* p = rbuf + pos;
                    const char* endp = rbuf + lineEnd;
                    pos = nl ? (lineEnd + 1) : total;

                    auto skipWs = [&]() { while (p < endp && (*p == ' ' || *p == '\t')) ++p; };
                    auto nextTok = [&](const char*& tokStart, const char*& tokEnd) -> bool {
                        skipWs();
                        tokStart = p;
                        while (p < endp && *p != ' ' && *p != '\t') ++p;
                        tokEnd = p;
                        return tokEnd > tokStart;
                    };
                    const char *rS = nullptr, *rE = nullptr, *pS = nullptr, *pE = nullptr;
                    const char *oS = nullptr, *oE = nullptr, *dS = nullptr, *dE = nullptr, *iS = nullptr, *iE = nullptr;
                    if (!nextTok(rS, rE) || !nextTok(pS, pE) || !nextTok(oS, oE) || !nextTok(dS, dE) || !nextTok(iS, iE)) continue;

                    ino_t ino = static_cast<ino_t>(parseDec(iS, iE));
                    if (ino == 0) continue;
                    skipWs();
                    if (p >= endp || *p != '/') continue;

                    dev_t dev = 0;
                    bool hasDevIno = false;
                    const char* colon = static_cast<const char*>(std::memchr(dS, ':', static_cast<size_t>(dE - dS)));
                    if (colon) {
                        unsigned int maj = parseHex(dS, colon);
                        unsigned int min = parseHex(colon + 1, dE);
                        dev = makedev(maj, min);
                        hasDevIno = true;
                    }

                    size_t mapLen = static_cast<size_t>(endp - p);
                    MatchMethod mm = MatchMethod::CanonicalPath;
                    if (!MatchTargetLinuxLen(target, p, mapLen, hasDevIno, dev, ino, opts.include_subpaths, mm)) continue;
                    std::string mapPath(p, mapLen);

                    if (!metaLoaded) {
                        meta = QueryProcMetaLinux(pid);
                        metaLoaded = true;
                        if (opts.skip_critical_processes && meta.critical) { stopProc = true; break; }
                    }

                    const char* dash = static_cast<const char*>(std::memchr(rS, '-', static_cast<size_t>(rE - rS)));
                    if (!dash) continue;
                    uintptr_t start = static_cast<uintptr_t>(std::strtoull(rS, nullptr, 16));
                    uintptr_t end   = static_cast<uintptr_t>(std::strtoull(dash + 1, nullptr, 16));

                    bool isSo = (mapPath.find(".so") != std::string::npos);
                    if (isSo) {
                        std::string cleanLib = detail::StripDeletedSuffix(mapPath);
                        bool seen = false;
                        for (const auto& sl : seenLibs) {
                            if (sl == cleanLib) { seen = true; break; }
                        }
                        if (seen) continue;
                        seenLibs.push_back(std::move(cleanLib));
                    }

                    LockEntry e;
                    e.pid = static_cast<uint32_t>(pid);
                    e.process_name = meta.name;
                    e.process_path = meta.exe_path;
                    e.kind = isSo ? LockKind::LoadedModule : LockKind::MemoryMapView;
                    e.discovered_by = isSo ? UnlockLayer::Layer4_ModuleService : UnlockLayer::Layer3_MemoryMapScan;
                    e.match_method = mm;
                    e.handle_or_address = static_cast<uint64_t>(start);
                    e.region_size = static_cast<uint64_t>(end - start);
                    e.locked_path = mapPath;
                    std::string perms(pS, pE);
                    e.detail = isSo ? ("Loaded shared library (" + perms + ")") : ("mmap region (" + perms + ")");
                    e.is_critical_process = meta.critical;
                    local.push_back(std::move(e));
                }
                carry = (pos < total) ? (total - pos) : 0;
                if (carry > 0 && pos > 0) std::memmove(rbuf, rbuf + pos, carry);
                if (carry >= sizeof(rbuf)) carry = 0; // guard overly long single line
                if (nr <= 0) break;
            }
            ::close(mfd);
            return local;
        });

    for (auto& vec : perPid) {
        for (auto& l : vec) locks.push_back(std::move(l));
    }
    return locks;
}

inline bool TerminateProcessLinux(pid_t pid, std::string& errOut) {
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

inline void ExecuteUnlockBatchLinux(
    const std::vector<LockEntry>& batch,
    const UnlockOptions& opts,
    std::vector<UnlockActionResult>& outActions)
{
    for (const auto& entry : batch) {
        if (!MatchesPidFilterLinux(entry.pid, opts.target_pids)) continue;
        UnlockActionResult res;
        res.entry = entry;

        if (entry.is_critical_process && opts.scan.skip_critical_processes) {
            res.action = "skipped_critical";
            res.success = false;
            res.error_message = "Refused to touch critical system process";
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
                res.success = linux_remote::RemoteCloseFdLinux(
                    static_cast<pid_t>(entry.pid),
                    static_cast<int>(entry.handle_or_address),
                    opts.fd_close_strategy,
                    res.action,
                    err);
                res.error_message = err;
                break;

            case LockKind::MemoryMapView:
                res.action = "unmap_view";
                res.success = linux_remote::RemoteUnmapRegionLinux(
                    static_cast<pid_t>(entry.pid),
                    static_cast<uintptr_t>(entry.handle_or_address),
                    static_cast<size_t>(entry.region_size),
                    err);
                res.error_message = err;
                break;

            case LockKind::LoadedModule:
                res.success = linux_remote::RemoteUnloadSharedLibraryLinux(
                    static_cast<pid_t>(entry.pid),
                    detail::StripDeletedSuffix(entry.locked_path),
                    opts.max_unload_passes,
                    opts.force_unmap_library,
                    res.action,
                    err);
                res.error_message = err;
                break;

            case LockKind::ExecutableImage:
                if (opts.allow_terminate_exe || opts.allow_terminate_process) {
                    res.action = "terminate_process";
                    res.success = TerminateProcessLinux(static_cast<pid_t>(entry.pid), err);
                    res.error_message = err;
                } else {
                    res.action = "skipped_exe_termination";
                    res.success = false;
                    res.error_message = "Running executable; pass --kill or allow_terminate_exe to stop";
                }
                break;

            case LockKind::CurrentDirectory:
            case LockKind::AdvisoryLock:
                if (opts.allow_terminate_process) {
                    res.action = "terminate_process";
                    res.success = TerminateProcessLinux(static_cast<pid_t>(entry.pid), err);
                    res.error_message = err;
                } else {
                    res.action = "reported_only";
                    res.success = false;
                    res.error_message = "CWD / advisory lock requires closing associated FD or terminating process (--kill)";
                }
                break;

            case LockKind::KernelService: {
                if (opts.allow_terminate_process) {
                    if (entry.process_name.rfind("kernel:", 0) == 0) {
                        std::string dev = entry.process_name.substr(7);
                        std::string cmd;
                        if (dev.rfind("md", 0) == 0) {
                            cmd = "mdadm --stop /dev/" + dev + " >/dev/null 2>&1";
                            res.action = "mdadm_stop";
                        } else if (dev.rfind("dm-", 0) == 0) {
                            cmd = "dmsetup remove /dev/" + dev + " >/dev/null 2>&1";
                            res.action = "dmsetup_remove";
                        }
                        if (!cmd.empty()) {
                            int rc = ::system(cmd.c_str());
                            res.success = (rc == 0);
                            if (!res.success) res.error_message = "Command failed: " + cmd;
                            break;
                        }
                    } else if (entry.process_name.rfind("mount:", 0) == 0) {
                        std::string mnt = entry.process_name.substr(6);
                        std::string quoted = "'";
                        for (char c : mnt) {
                            if (c == '\'') quoted += "'\\''";
                            else quoted += c;
                        }
                        quoted += "'";
                        std::string cmd = "umount " + quoted + " >/dev/null 2>&1";
                        res.action = "umount";
                        int rc = ::system(cmd.c_str());
                        res.success = (rc == 0);
                        if (!res.success) {
                            res.error_message = "umount failed (files may still be open on " + mnt + "; run unlocker on " + mnt + " first)";
                        }
                        break;
                    } else if (entry.process_name.rfind("smb:", 0) == 0) {
                        std::string share = entry.process_name.substr(4);
                        std::string quoted = "'";
                        for (char c : share) {
                            if (c == '\'') quoted += "'\\''";
                            else quoted += c;
                        }
                        quoted += "'";
                        std::string cmd = "smbcontrol smbd close-share " + quoted + " >/dev/null 2>&1";
                        res.action = "smb_close_share";
                        int rc = ::system(cmd.c_str());
                        res.success = (rc == 0);
                        if (!res.success) res.error_message = "Command failed: " + cmd;
                        break;
                    } else if (entry.process_name.rfind("nfs:", 0) == 0) {
                        std::string expPath = entry.process_name.substr(4);
                        std::string quoted = "'";
                        for (char c : expPath) {
                            if (c == '\'') quoted += "'\\''";
                            else quoted += c;
                        }
                        quoted += "'";
                        std::string cmd = "exportfs -u *:" + quoted + " >/dev/null 2>&1";
                        res.action = "nfs_unexport";
                        int rc = ::system(cmd.c_str());
                        res.success = (rc == 0);
                        if (!res.success) res.error_message = "Command failed: " + cmd;
                        break;
                    } else if (entry.process_name.rfind("loop:", 0) == 0) {
                        std::string loopDev = entry.process_name.substr(5);
                        std::string cmd = "losetup -d /dev/" + loopDev + " >/dev/null 2>&1";
                        res.action = "losetup_detach";
                        int rc = ::system(cmd.c_str());
                        res.success = (rc == 0);
                        if (!res.success) res.error_message = "Command failed: " + cmd;
                        break;
                    } else if (entry.process_name.rfind("swap:", 0) == 0) {
                        std::string swapPath = entry.process_name.substr(5);
                        std::string quoted = "'";
                        for (char c : swapPath) {
                            if (c == '\'') quoted += "'\\''";
                            else quoted += c;
                        }
                        quoted += "'";
                        std::string cmd = "swapoff " + quoted + " >/dev/null 2>&1";
                        res.action = "swapoff";
                        int rc = ::system(cmd.c_str());
                        res.success = (rc == 0);
                        if (!res.success) res.error_message = "Command failed: " + cmd;
                        break;
                    }
                }
                res.action = "reported_only";
                res.success = false;
                res.error_message = entry.detail;
                break;
            }

            default:
                continue;
        }
        outActions.push_back(std::move(res));
    }
}

// Scan /proc/locks for POSIX / FLOCK / LEASE (e.g. Samba oplocks) / OFDLCK locks
inline std::vector<LockEntry> ScanProcLocksLinux(const detail::TargetIdentityPosix& target, const ScanOptions& opts) {
    std::vector<LockEntry> locks;
    int lfd = ::open("/proc/locks", O_RDONLY | O_CLOEXEC);
    if (lfd < 0) return locks;

    auto parseDec = [](const char* s, const char* e) -> uint64_t {
        uint64_t v = 0;
        for (; s < e; ++s) {
            unsigned d = static_cast<unsigned>(*s - '0');
            if (d > 9u) break;
            v = v * 10u + d;
        }
        return v;
    };
    auto parseHex = [](const char* s, const char* e) -> uint32_t {
        uint32_t v = 0;
        for (; s < e; ++s) {
            unsigned c = static_cast<unsigned>(*s);
            if (c - '0' <= 9u) v = (v << 4) | (c - '0');
            else if (c - 'a' <= 5u) v = (v << 4) | (10u + (c - 'a'));
            else if (c - 'A' <= 5u) v = (v << 4) | (10u + (c - 'A'));
            else break;
        }
        return v;
    };

    char rbuf[8192];
    size_t carry = 0;
    for (;;) {
        ssize_t nr = ::read(lfd, rbuf + carry, sizeof(rbuf) - carry);
        if (nr <= 0 && carry == 0) break;
        size_t total = carry + (nr > 0 ? static_cast<size_t>(nr) : 0);
        size_t pos = 0;
        while (pos < total) {
            const char* nl = static_cast<const char*>(std::memchr(rbuf + pos, '\n', total - pos));
            if (!nl && nr > 0) break;
            size_t lineEnd = nl ? static_cast<size_t>(nl - rbuf) : total;
            const char* p = rbuf + pos;
            const char* endp = rbuf + lineEnd;
            pos = nl ? (lineEnd + 1) : total;

            auto nextTok = [&](const char*& tokS, const char*& tokE) -> bool {
                while (p < endp && (*p == ' ' || *p == '\t')) ++p;
                tokS = p;
                while (p < endp && *p != ' ' && *p != '\t') ++p;
                tokE = p;
                return tokE > tokS;
            };
            const char *idxS, *idxE, *ltS, *ltE, *mdS, *mdE, *acS, *acE, *pidS, *pidE, *diS, *diE;
            if (!nextTok(idxS, idxE) || !nextTok(ltS, ltE) || !nextTok(mdS, mdE) ||
                !nextTok(acS, acE) || !nextTok(pidS, pidE) || !nextTok(diS, diE)) continue;

            // Format of devIno: MAJ:MIN:INODE (hex maj:min, dec inode)
            const char* c1 = static_cast<const char*>(std::memchr(diS, ':', static_cast<size_t>(diE - diS)));
            if (!c1) continue;
            const char* c2 = static_cast<const char*>(std::memchr(c1 + 1, ':', static_cast<size_t>(diE - (c1 + 1))));
            if (!c2) continue;
            unsigned int maj = parseHex(diS, c1);
            unsigned int min = parseHex(c1 + 1, c2);
            ino_t ino = static_cast<ino_t>(parseDec(c2 + 1, diE));
            dev_t dev = makedev(maj, min);

            MatchMethod mm = MatchMethod::ExactInode;
            bool matched = false;
            if (target.has_stat && !target.is_directory && dev == target.st_dev && ino == target.st_ino) {
                matched = true;
                mm = MatchMethod::ExactInode;
            } else if (target.is_mount_point && !target.is_bind_mount && target.has_stat && dev == target.st_dev) {
                matched = true;
                mm = MatchMethod::MountVolume;
            } else if (target.is_directory) {
                for (dev_t sd : target.submount_devs) {
                    if (dev == sd) {
                        matched = true;
                        mm = MatchMethod::MountVolume;
                        break;
                    }
                }
            }
            if (!matched && target.is_overlay) {
                for (const auto& pair : target.overlay_layer_inodes) {
                    if (dev == pair.first && ino == pair.second) {
                        matched = true;
                        mm = MatchMethod::OverlayLayer;
                        break;
                    }
                }
            }
            if (!matched) continue;

            pid_t pid = (*pidS >= '0' && *pidS <= '9') ? static_cast<pid_t>(parseDec(pidS, pidE)) : 0;
            LockEntry e;
            e.pid = static_cast<uint32_t>(pid);
            if (pid > 0) {
                ProcMetaLinux meta = QueryProcMetaLinux(pid);
                if (opts.skip_critical_processes && meta.critical) continue;
                e.process_name = meta.name;
                e.process_path = meta.exe_path;
                e.is_critical_process = meta.critical;
            } else {
                e.process_name = "kernel:ofdlock";
                e.is_critical_process = false;
            }
            e.kind = LockKind::AdvisoryLock;
            e.discovered_by = UnlockLayer::Layer2_HandleScan;
            e.match_method = mm;
            e.handle_or_address = static_cast<uint64_t>(ino);
            e.locked_path = target.canonical_path;
            e.detail = std::string(ltS, static_cast<size_t>(ltE - ltS)) + " " +
                       std::string(mdS, static_cast<size_t>(mdE - mdS)) + " " +
                       std::string(acS, static_cast<size_t>(acE - acS)) + " lock (/proc/locks)";
            locks.push_back(std::move(e));
        }
        carry = (pos < total) ? (total - pos) : 0;
        if (carry > 0 && pos > 0) std::memmove(rbuf, rbuf + pos, carry);
        if (carry >= sizeof(rbuf)) carry = 0;
        if (nr <= 0) break;
    }
    ::close(lfd);
    return locks;
}

// Detect Samba (smbd) shares & kernel NFS exports covering the target path or mountpoint
inline std::vector<LockEntry> ScanServiceSharesLinux(
    const detail::TargetIdentityPosix& target,
    const std::vector<pid_t>* cachedPids = nullptr) {
    std::vector<LockEntry> locks;
    auto pathOverlaps = [&](const std::string& p) -> bool {
        if (detail::PathContainsPosix(p, target.canonical_path, true) ||
            detail::PathContainsPosix(target.canonical_path, p, true)) {
            return true;
        }
        for (const auto& ap : target.alias_paths) {
            if (detail::PathContainsPosix(p, ap, true) || detail::PathContainsPosix(ap, p, true)) {
                return true;
            }
        }
        return false;
    };

    // 1. Samba shares (/etc/samba/smb.conf) if smb.conf exists and smbd is running
    if (::access("/etc/samba/smb.conf", R_OK) == 0) {
        bool smbdActive = false;
        if (::access("/run/samba/smbd.pid", F_OK) == 0 || ::access("/var/run/samba/smbd.pid", F_OK) == 0) {
            smbdActive = true;
        } else {
            std::vector<pid_t> ownedPids;
            const std::vector<pid_t>& allPids = cachedPids ? *cachedPids : (ownedPids = ListAllPidsLinux());
            for (pid_t pid : allPids) {
                std::ifstream comm("/proc/" + std::to_string(pid) + "/comm");
                std::string cname;
                if (comm && std::getline(comm, cname) && cname == "smbd") {
                    smbdActive = true;
                    break;
                }
            }
        }
        if (smbdActive) {
            std::ifstream smb("/etc/samba/smb.conf");
            std::string line, currentSection;
            while (std::getline(smb, line)) {
                std::string t = detail::Trim(line);
                if (t.empty() || t[0] == '#' || t[0] == ';') continue;
                if (t.front() == '[' && t.back() == ']') {
                    currentSection = detail::Trim(t.substr(1, t.size() - 2));
                    continue;
                }
                if (currentSection.empty() || currentSection == "global" ||
                    currentSection == "printers" || currentSection == "print$" || currentSection == "homes") {
                    continue;
                }
                size_t eq = t.find('=');
                if (eq == std::string::npos) continue;
                std::string key = detail::ToLowerAscii(detail::Trim(t.substr(0, eq)));
                if (key == "path") {
                    std::string val = detail::Trim(t.substr(eq + 1));
                    char resolved[PATH_MAX] = {0};
                    std::string norm = (::realpath(val.c_str(), resolved) != nullptr)
                        ? detail::NormalizePosixPath(resolved)
                        : detail::NormalizePosixPath(val);
                    if (pathOverlaps(norm)) {
                        LockEntry e;
                        e.pid = 0;
                        e.process_name = "smb:" + currentSection;
                        e.kind = LockKind::KernelService;
                        e.discovered_by = UnlockLayer::Layer4_ModuleService;
                        e.match_method = MatchMethod::CanonicalPath;
                        e.locked_path = norm;
                        e.detail = "Samba share [" + currentSection + "] (" + norm + "); close with: smbcontrol smbd close-share " + currentSection;
                        e.is_critical_process = false;
                        locks.push_back(std::move(e));
                    }
                }
            }
        }
    }

    // 2. Kernel NFS active exports (/var/lib/nfs/etab)
    if (::access("/var/lib/nfs/etab", R_OK) == 0) {
        std::ifstream etab("/var/lib/nfs/etab");
        std::string eline;
        std::set<std::string> seenExports;
        while (std::getline(etab, eline)) {
            std::istringstream iss(eline);
            std::string expRaw;
            if (!(iss >> expRaw) || expRaw.empty() || expRaw[0] == '#') continue;
            std::string expPath = detail::NormalizePosixPath(detail::UnescapeMountInfoPath(expRaw));
            if (seenExports.count(expPath)) continue;
            seenExports.insert(expPath);
            if (pathOverlaps(expPath)) {
                LockEntry e;
                e.pid = 0;
                e.process_name = "nfs:" + expPath;
                e.kind = LockKind::KernelService;
                e.discovered_by = UnlockLayer::Layer4_ModuleService;
                e.match_method = MatchMethod::CanonicalPath;
                e.locked_path = expPath;
                e.detail = "Kernel NFS export (" + expPath + "); unexport with: exportfs -u *:" + expPath;
                e.is_critical_process = false;
                locks.push_back(std::move(e));
            }
        }
    }

    // 3. Loop devices (/sys/block/loop*/loop/backing_file) backing ISO/IMG files
    if (DIR* bdir = ::opendir("/sys/block")) {
        while (struct dirent* ent = ::readdir(bdir)) {
            if (std::strncmp(ent->d_name, "loop", 4) != 0) continue;
            char bfPath[256];
            std::snprintf(bfPath, sizeof(bfPath), "/sys/block/%s/loop/backing_file", ent->d_name);
            int bfd = ::open(bfPath, O_RDONLY | O_CLOEXEC);
            if (bfd < 0) continue;
            char bbuf[PATH_MAX];
            ssize_t bn = ::read(bfd, bbuf, sizeof(bbuf) - 1);
            ::close(bfd);
            if (bn <= 0) continue;
            while (bn > 0 && (bbuf[bn - 1] == '\n' || bbuf[bn - 1] == '\r' || bbuf[bn - 1] == ' ')) --bn;
            if (bn <= 0) continue;
            bbuf[bn] = '\0';
            std::string backing = detail::NormalizePosixPath(std::string(bbuf, static_cast<size_t>(bn)));
            bool match = pathOverlaps(backing);
            if (!match && target.has_stat && !target.is_directory) {
                struct stat bst{};
                if (::stat(backing.c_str(), &bst) == 0 && bst.st_dev == target.st_dev && bst.st_ino == target.st_ino) {
                    match = true;
                }
            }
            if (match) {
                LockEntry e;
                e.pid = 0;
                e.process_name = std::string("loop:") + ent->d_name;
                e.kind = LockKind::KernelService;
                e.discovered_by = UnlockLayer::Layer4_ModuleService;
                e.match_method = MatchMethod::ExactInode;
                e.locked_path = backing;
                e.detail = std::string("Kernel loop device (/dev/") + ent->d_name + ") backs " + backing + "; detach with: losetup -d /dev/" + ent->d_name;
                e.is_critical_process = false;
                locks.push_back(std::move(e));
            }
        }
        ::closedir(bdir);
    }

    // 4. Active kernel swap files / partitions (/proc/swaps)
    std::ifstream swfs("/proc/swaps");
    std::string swline;
    bool firstSwapLine = true;
    while (std::getline(swfs, swline)) {
        if (firstSwapLine) { firstSwapLine = false; continue; }
        std::istringstream iss(swline);
        std::string swPathRaw;
        if (!(iss >> swPathRaw) || swPathRaw.empty()) continue;
        std::string swPath = detail::NormalizePosixPath(detail::UnescapeMountInfoPath(swPathRaw));
        bool match = pathOverlaps(swPath);
        if (!match && target.has_stat && !target.is_directory) {
            struct stat sst{};
            if (::stat(swPath.c_str(), &sst) == 0 && sst.st_dev == target.st_dev && sst.st_ino == target.st_ino) {
                match = true;
            }
        }
        if (match) {
            LockEntry e;
            e.pid = 0;
            e.process_name = "swap:" + swPath;
            e.kind = LockKind::KernelService;
            e.discovered_by = UnlockLayer::Layer4_ModuleService;
            e.match_method = MatchMethod::ExactInode;
            e.locked_path = swPath;
            e.detail = "Active kernel swap (" + swPath + "); disable with: swapoff " + swPath;
            e.is_critical_process = false;
            locks.push_back(std::move(e));
        }
    }

    // 5. Kernel LIO / iSCSI target backstores (/sys/kernel/config/target/core/{fileio_*,iblock_*}/*/udev_path)
    if (DIR* tdir = ::opendir("/sys/kernel/config/target/core")) {
        while (struct dirent* hba = ::readdir(tdir)) {
            if (std::strncmp(hba->d_name, "fileio_", 7) != 0 &&
                std::strncmp(hba->d_name, "iblock_", 7) != 0) {
                continue;
            }
            std::string hbaPath = std::string("/sys/kernel/config/target/core/") + hba->d_name;
            DIR* ldir = ::opendir(hbaPath.c_str());
            if (!ldir) continue;
            while (struct dirent* lun = ::readdir(ldir)) {
                if (lun->d_name[0] == '.') continue;
                std::string lunDir = hbaPath + "/" + lun->d_name;
                std::string backPath;
                auto readTrimmedFile = [](const std::string& p) -> std::string {
                    int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
                    if (fd < 0) return {};
                    char buf[2048];
                    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
                    ::close(fd);
                    if (n <= 0) return {};
                    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) --n;
                    return (n > 0) ? std::string(buf, static_cast<size_t>(n)) : std::string{};
                };
                std::string udevVal = readTrimmedFile(lunDir + "/udev_path");
                if (!udevVal.empty()) {
                    backPath = detail::NormalizePosixPath(udevVal);
                } else {
                    std::string infoVal = readTrimmedFile(lunDir + "/info");
                    size_t fpos = infoVal.find("File: ");
                    if (fpos != std::string::npos) {
                        fpos += 6;
                        size_t fend = infoVal.find("  Size:", fpos);
                        if (fend == std::string::npos) fend = infoVal.find_first_of("\r\n", fpos);
                        std::string raw = (fend != std::string::npos)
                            ? infoVal.substr(fpos, fend - fpos)
                            : infoVal.substr(fpos);
                        while (!raw.empty() && raw.back() == ' ') raw.pop_back();
                        if (!raw.empty()) backPath = detail::NormalizePosixPath(raw);
                    }
                }
                if (backPath.empty()) continue;
                bool match = pathOverlaps(backPath);
                if (!match && target.has_stat && !target.is_directory) {
                    struct stat ust{};
                    if (::stat(backPath.c_str(), &ust) == 0 &&
                        ust.st_dev == target.st_dev && ust.st_ino == target.st_ino) {
                        match = true;
                    }
                }
                if (match) {
                    LockEntry e;
                    e.pid = 0;
                    e.process_name = std::string("iscsi-lio:") + hba->d_name + "/" + lun->d_name;
                    e.kind = LockKind::KernelService;
                    e.discovered_by = UnlockLayer::Layer4_ModuleService;
                    e.match_method = MatchMethod::ExactInode;
                    e.locked_path = backPath;
                    e.detail = std::string("Kernel LIO/iSCSI backstore (") + hba->d_name + "/" + lun->d_name + ") holds " + backPath + "; disable via targetcli";
                    e.is_critical_process = false;
                    locks.push_back(std::move(e));
                }
            }
            ::closedir(ldir);
        }
        ::closedir(tdir);
    }

    return locks;
}

// Fallback probe for kernel block-device holders (mdadm RAID / LVM dm-* / active mounts)
inline std::vector<LockEntry> ScanBlockDeviceHoldersLinux(const detail::TargetIdentityPosix& target) {
    std::vector<LockEntry> locks;
    struct stat st{};
    if (::stat(target.canonical_path.c_str(), &st) != 0 || !S_ISBLK(st.st_mode)) {
        return locks;
    }
    std::string devName = detail::BaseName(target.canonical_path);
    if (devName.empty()) return locks;

    // 1. Check /sys/class/block/<dev>/holders/ (e.g. md0 held by dm-0, or sdb held by md0)
    std::string holdersDir = "/sys/class/block/" + devName + "/holders";
    if (DIR* dir = ::opendir(holdersDir.c_str())) {
        while (struct dirent* ent = ::readdir(dir)) {
            if (ent->d_name[0] == '.') continue;
            std::string holderName = ent->d_name;
            LockEntry e;
            e.pid = 0;
            e.process_name = "kernel:" + holderName;
            e.kind = LockKind::KernelService;
            e.discovered_by = UnlockLayer::Layer4_ModuleService;
            e.match_method = MatchMethod::ExactInode;
            e.locked_path = target.canonical_path;
            if (holderName.rfind("md", 0) == 0) {
                e.detail = "Kernel mdadm RAID holder (/dev/" + holderName + "); stop with: mdadm --stop /dev/" + holderName;
            } else if (holderName.rfind("dm-", 0) == 0) {
                e.detail = "Kernel device-mapper/LVM holder (/dev/" + holderName + "); release with: dmsetup remove /dev/" + holderName;
            } else {
                e.detail = "Kernel block holder (/dev/" + holderName + ")";
            }
            e.is_critical_process = false;
            locks.push_back(std::move(e));
        }
        ::closedir(dir);
    }

    // 2. Check /proc/mounts to see if this block device (or partition of it) is currently mounted
    std::ifstream mounts("/proc/mounts");
    std::string mline;
    std::string devPrefix = "/dev/" + devName;
    while (std::getline(mounts, mline)) {
        std::istringstream iss(mline);
        std::string spec, mntPoint;
        if (!(iss >> spec >> mntPoint)) continue;
        bool match = (spec == target.canonical_path || spec == devPrefix ||
                      spec.rfind(devPrefix + "p", 0) == 0);
        if (!match && spec.rfind("/dev/", 0) == 0) {
            struct stat mst{};
            if (::stat(spec.c_str(), &mst) == 0 && S_ISBLK(mst.st_mode) && mst.st_rdev == st.st_rdev) {
                match = true;
            }
        }
        if (match) {
            // Unescape \040 etc. in /proc/mounts
            std::string unescaped;
            unescaped.reserve(mntPoint.size());
            for (size_t i = 0; i < mntPoint.size(); ++i) {
                if (mntPoint[i] == '\\' && i + 3 < mntPoint.size() &&
                    mntPoint[i + 1] >= '0' && mntPoint[i + 1] <= '7' &&
                    mntPoint[i + 2] >= '0' && mntPoint[i + 2] <= '7' &&
                    mntPoint[i + 3] >= '0' && mntPoint[i + 3] <= '7') {
                    char ch = static_cast<char>(((mntPoint[i + 1] - '0') << 6) |
                                                ((mntPoint[i + 2] - '0') << 3) |
                                                (mntPoint[i + 3] - '0'));
                    unescaped.push_back(ch);
                    i += 3;
                } else {
                    unescaped.push_back(mntPoint[i]);
                }
            }
            LockEntry e;
            e.pid = 0;
            e.process_name = "mount:" + unescaped;
            e.kind = LockKind::KernelService;
            e.discovered_by = UnlockLayer::Layer4_ModuleService;
            e.match_method = MatchMethod::ExactInode;
            e.locked_path = target.canonical_path;
            e.detail = "Mounted at " + unescaped + " (umount " + unescaped + " before mdadm --stop)";
            e.is_critical_process = false;
            locks.push_back(std::move(e));
        }
    }

    return locks;
}

inline UnlockReport RunLinuxEngine(const std::string& path, const UnlockOptions& opts, bool scanOnly) {
    auto t0 = std::chrono::steady_clock::now();
    UnlockReport report;
    report.target_path = path;
    report.mode_used = opts.scan.mode;

    if (::geteuid() != 0) {
        report.warnings.push_back("Not running as root; FDs/maps in other users' processes or restricted ptrace targets may require sudo/CAP_SYS_PTRACE.");
    }

    detail::TargetIdentityPosix target = detail::ResolveTargetPosix(path, opts.scan.follow_symlinks);
    report.exists = target.exists;
    report.is_directory = target.is_directory;
    report.is_mount_point = target.is_mount_point;
    report.canonical_path = target.canonical_path;
    if (target.is_overlay) {
        report.warnings.push_back("Target resides on OverlayFS; matching includes lowerdir/upperdir layers for copy-up accuracy.");
    }

    auto notify = [&](UnlockLayer l, int pct, const std::string& msg) {
        if (opts.scan.progress_cb) opts.scan.progress_cb(l, pct, msg);
    };

    uint32_t mask = opts.scan.layers_mask;
    if (opts.scan.mode == UnlockMode::Fast) {
        mask &= (UnlockLayer::Layer1_FastProbe | UnlockLayer::Layer5_ProcessKill);
    }

    auto allPids = ListAllPidsLinux();

    // Layer 1: Fast same-UID FD/CWD/EXE scan (skipped in read-only scanOnly when Layer 2 covers all UIDs in 1 pass)
    const bool l1Ran = HasLayer(mask, UnlockLayer::Layer1_FastProbe) &&
                       !(scanOnly && HasLayer(mask, UnlockLayer::Layer2_HandleScan));
    if (l1Ran) {
        notify(UnlockLayer::Layer1_FastProbe, 20, "Layer 1: Fast scanning current-user FDs & CWDs...");
        report.layers_executed.push_back(UnlockLayer::Layer1_FastProbe);
        auto l1 = ScanFdsAndCwdsLinux(target, opts.scan, true, UnlockLayer::Layer1_FastProbe, false, &allPids);
        DeduplicateLinux(report.discovered_locks, l1);
        if (!scanOnly && !l1.empty()) ExecuteUnlockBatchLinux(l1, opts, report.actions);
    }

    // Layer 2: Full system FD/CWD/EXE + /proc/locks
    if (HasLayer(mask, UnlockLayer::Layer2_HandleScan)) {
        notify(UnlockLayer::Layer2_HandleScan, 50, "Layer 2: Scanning all processes' FDs, CWDs, and /proc/locks...");
        report.layers_executed.push_back(UnlockLayer::Layer2_HandleScan);
        auto l2 = ScanFdsAndCwdsLinux(target, opts.scan, false, UnlockLayer::Layer2_HandleScan, l1Ran, &allPids);
        auto lLocks = ScanProcLocksLinux(target, opts.scan);
        DeduplicateLinux(l2, std::move(lLocks));
        DeduplicateLinux(report.discovered_locks, l2);
        if (!scanOnly && !l2.empty()) ExecuteUnlockBatchLinux(l2, opts, report.actions);
    }

    // Layer 3 & 4: /proc/<pid>/maps (mmap views & .so libraries) + kernel/service holders
    bool l34FoundAny = false;
    if (HasLayer(mask, UnlockLayer::Layer3_MemoryMapScan) || HasLayer(mask, UnlockLayer::Layer4_ModuleService)) {
        notify(UnlockLayer::Layer3_MemoryMapScan, 80, "Layer 3/4: Scanning /proc/*/maps for mmap views & loaded .so libraries...");
        report.layers_executed.push_back(UnlockLayer::Layer3_MemoryMapScan);
        report.layers_executed.push_back(UnlockLayer::Layer4_ModuleService);
        auto l34 = ScanMemoryMapsLinux(target, opts.scan, &allPids);
        l34FoundAny = !l34.empty();
        DeduplicateLinux(report.discovered_locks, l34);
        auto lBlk = ScanBlockDeviceHoldersLinux(target);
        auto lSvc = ScanServiceSharesLinux(target, &allPids);
        DeduplicateLinux(lBlk, std::move(lSvc));
        DeduplicateLinux(report.discovered_locks, lBlk);
        for (const auto& bh : lBlk) {
            report.warnings.push_back(bh.detail);
        }
        if (!scanOnly && !lBlk.empty()) ExecuteUnlockBatchLinux(lBlk, opts, report.actions);
        if (!scanOnly && !l34.empty()) ExecuteUnlockBatchLinux(l34, opts, report.actions);
    }

    if (report.discovered_locks.empty() && target.is_directory && !target.is_mount_point) {
        if (target.canonical_path.rfind("/mnt/", 0) == 0 ||
            target.canonical_path.rfind("/media/", 0) == 0 ||
            target.canonical_path.rfind("/run/media/", 0) == 0) {
            report.warnings.push_back("If this path was lazily unmounted (umount -l), target the underlying block device (/dev/sdX) or inspect /proc/*/fdinfo.");
        }
    }

    report.initially_locked = !report.discovered_locks.empty();

    // Re-scan quickly to check if any locks remain
    if (!scanOnly) {
        auto remaining = ScanFdsAndCwdsLinux(target, opts.scan, false, UnlockLayer::Layer2_HandleScan, false, &allPids);
        if (HasLayer(mask, UnlockLayer::Layer3_MemoryMapScan) && l34FoundAny) {
            auto remMaps = ScanMemoryMapsLinux(target, opts.scan, &allPids);
            DeduplicateLinux(remaining, std::move(remMaps));
        }
        report.target_unlocked = remaining.empty();

        if (!report.target_unlocked && opts.allow_terminate_process && HasLayer(mask, UnlockLayer::Layer5_ProcessKill)) {
            notify(UnlockLayer::Layer5_ProcessKill, 95, "Layer 5: Escalating to SIGTERM/SIGKILL...");
            report.layers_executed.push_back(UnlockLayer::Layer5_ProcessKill);
            std::set<uint32_t> killed;
            for (const auto& r : remaining) {
                if (killed.count(r.pid) || (r.is_critical_process && opts.scan.skip_critical_processes)) continue;
                if (!MatchesPidFilterLinux(r.pid, opts.target_pids)) continue;
                killed.insert(r.pid);
                UnlockActionResult act;
                act.entry = r;
                act.action = opts.dry_run ? "dry_run" : "terminate_process";
                if (opts.dry_run) act.success = true;
                else act.success = TerminateProcessLinux(static_cast<pid_t>(r.pid), act.error_message);
                report.actions.push_back(std::move(act));
            }
            report.target_unlocked = ScanFdsAndCwdsLinux(target, opts.scan, false, UnlockLayer::Layer2_HandleScan).empty();
        }
    }

    notify(UnlockLayer::None, 100, "Complete.");
    report.elapsed_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return report;
}

} // namespace linux_impl
} // namespace unlocker

#endif // __linux__
