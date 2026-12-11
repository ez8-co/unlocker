/*
  unlocker -- Cross-platform path canonicalization, mount/symlink/firmlink/device-path resolution
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#include "types.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <climits>
#  include <cstdlib>
#  include <sys/stat.h>
#  include <unistd.h>
#  if defined(__APPLE__)
#    include <fcntl.h>
#    include <sys/mount.h>
#    include <sys/param.h>
#  elif defined(__linux__)
#    include <fcntl.h>
#    include <sys/sysmacros.h>
#  endif
#endif

namespace unlocker {
namespace detail {

inline std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

inline std::string Trim(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
}

inline std::string BaseName(const std::string& p) {
    if (p.empty()) return {};
    size_t end = p.size();
    while (end > 1 && (p[end - 1] == '/' || p[end - 1] == '\\')) --end;
    size_t pos = p.find_last_of("/\\", end - 1);
    if (pos == std::string::npos) return p.substr(0, end);
    return p.substr(pos + 1, end - pos - 1);
}

#if defined(_WIN32)

inline std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int needed = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) {
        needed = ::MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (needed <= 0) return {};
        std::wstring out(static_cast<size_t>(needed), L'\0');
        ::MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), &out[0], needed);
        return out;
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], needed);
    return out;
}

inline std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &out[0], needed, nullptr, nullptr);
    return out;
}

inline std::wstring ToLowerWide(std::wstring s) {
    for (wchar_t& c : s) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return s;
}

inline bool StartsWithNoCaseW(const std::wstring& s, const std::wstring& prefix) {
    if (s.size() < prefix.size()) return false;
    return _wcsnicmp(s.c_str(), prefix.c_str(), prefix.size()) == 0;
}

inline std::wstring StripExtendedPrefixW(const std::wstring& p) {
    if (StartsWithNoCaseW(p, L"\\\\?\\UNC\\")) {
        return L"\\\\" + p.substr(8);
    }
    if (StartsWithNoCaseW(p, L"\\\\?\\") || StartsWithNoCaseW(p, L"\\??\\")) {
        return p.substr(4);
    }
    return p;
}

// Preserves trailing dots/spaces and reserved names (CON, NUL, PRN, AUX, COM1..9, LPT1..9)
inline std::wstring MakeExtendedPathW(const std::wstring& raw) {
    if (raw.empty()) return {};
    std::wstring p = raw;
    for (wchar_t& c : p) {
        if (c == L'/') c = L'\\';
    }
    if (StartsWithNoCaseW(p, L"\\\\?\\")) {
        return p;
    }
    if (p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\') {
        // UNC path \\server\share -> \\?\UNC\server\share
        return L"\\\\?\\UNC\\" + p.substr(2);
    }
    // Check if path already has a drive prefix "X:\"
    if (p.size() >= 2 && p[1] == L':') {
        return L"\\\\?\\" + p;
    }
    // Resolve relative path via GetFullPathNameW ONLY if it does not end in dot/space
    // (GetFullPathNameW strips trailing dots/spaces!)
    bool hasUnacceptableEnding = (!p.empty() && (p.back() == L'.' || p.back() == L' '));
    if (!hasUnacceptableEnding) {
        DWORD need = ::GetFullPathNameW(p.c_str(), 0, nullptr, nullptr);
        if (need > 0) {
            std::wstring full(need, L'\0');
            DWORD got = ::GetFullPathNameW(p.c_str(), need, &full[0], nullptr);
            if (got > 0 && got < need) {
                full.resize(got);
                return MakeExtendedPathW(full);
            }
        }
    } else {
        // Prepend current directory without letting GetFullPathNameW strip trailing dot/space
        DWORD cwdLen = ::GetCurrentDirectoryW(0, nullptr);
        if (cwdLen > 0) {
            std::wstring cwd(cwdLen, L'\0');
            DWORD got = ::GetCurrentDirectoryW(cwdLen, &cwd[0]);
            if (got > 0 && got < cwdLen) {
                cwd.resize(got);
                if (!cwd.empty() && cwd.back() != L'\\') cwd.push_back(L'\\');
                return L"\\\\?\\" + cwd + p;
            }
        }
    }
    return L"\\\\?\\" + p;
}

inline std::wstring NormalizeComparePathW(const std::wstring& raw) {
    std::wstring s = StripExtendedPrefixW(raw);
    for (wchar_t& c : s) {
        if (c == L'/') c = L'\\';
    }
    // Trim trailing backslash except for root like "C:\"
    while (s.size() > 3 && s.back() == L'\\') {
        s.pop_back();
    }
    return s;
}

inline bool PathContainsW(const std::wstring& baseRaw, const std::wstring& candidateRaw, bool includeSubpaths = true) {
    std::wstring base = NormalizeComparePathW(baseRaw);
    std::wstring cand = NormalizeComparePathW(candidateRaw);
    if (base.empty() || cand.empty()) return false;
    if (base.size() > cand.size()) return false;
    if (_wcsnicmp(base.c_str(), cand.c_str(), base.size()) != 0) return false;
    if (base.size() == cand.size()) return true;
    if (!includeSubpaths) return false;
    return base.back() == L'\\' || cand[base.size()] == L'\\';
}

inline std::map<std::wstring, std::wstring> BuildDeviceDriveMapW() {
    std::map<std::wstring, std::wstring> mapping;
    DWORD driveMask = ::GetLogicalDrives();
    wchar_t drivePath[4] = L"A:";
    for (int i = 0; i < 26; ++i) {
        if (driveMask & (1u << i)) {
            drivePath[0] = static_cast<wchar_t>(L'A' + i);
            wchar_t deviceBuf[1024] = {0};
            DWORD len = ::QueryDosDeviceW(drivePath, deviceBuf, 1024);
            if (len > 0) {
                std::wstring dev(deviceBuf);
                // Handle subst drives ("\??\C:\foo")
                if (StartsWithNoCaseW(dev, L"\\??\\")) {
                    dev = dev.substr(4);
                }
                // Handle network drives e.g. \Device\HGFS\;z:0000000000010289\vmware-host\Shared Folders
                wchar_t rootCheck[4] = { drivePath[0], L':', L'\\', L'\0' };
                if (::GetDriveTypeW(rootCheck) == DRIVE_REMOTE) {
                    size_t slashCount = 0;
                    size_t thirdSlash = std::wstring::npos;
                    for (size_t k = 0; k < dev.size(); ++k) {
                        if (dev[k] == L'\\') {
                            if (++slashCount == 3) {
                                thirdSlash = k;
                                break;
                            }
                        }
                    }
                    if (thirdSlash != std::wstring::npos && thirdSlash + 1 < dev.size() && dev[thirdSlash + 1] == L';') {
                        size_t nextSlash = dev.find(L'\\', thirdSlash + 1);
                        if (nextSlash != std::wstring::npos) {
                            std::wstring stripped = dev.substr(0, thirdSlash) + dev.substr(nextSlash);
                            mapping[stripped] = drivePath;
                        }
                    }
                }
                mapping[dev] = drivePath;
            }
        }
    }
    return mapping;
}

inline bool DevicePathToDrivePathW(std::wstring& path, const std::map<std::wstring, std::wstring>& mapping) {
    if (path.empty()) return false;

    if (StartsWithNoCaseW(path, L"\\SystemRoot\\")) {
        wchar_t winDir[MAX_PATH] = {0};
        UINT n = ::GetWindowsDirectoryW(winDir, MAX_PATH);
        if (n > 0) {
            path.replace(0, 11, winDir);
            return true;
        }
    }
    if (StartsWithNoCaseW(path, L"\\??\\")) {
        path.erase(0, 4);
        return true;
    }
    if (StartsWithNoCaseW(path, L"\\Device\\Mup\\")) {
        // \Device\Mup\server\share\file -> \\server\share\file
        path.replace(0, 12, L"\\\\");
        return true;
    }
    if (StartsWithNoCaseW(path, L"\\Device\\LanmanRedirector\\")) {
        // \Device\LanmanRedirector\;X:00000\server\share or \Device\LanmanRedirector\server\share
        std::wstring rest = path.substr(25);
        if (!rest.empty() && rest[0] == L';') {
            size_t sl = rest.find(L'\\');
            if (sl != std::wstring::npos) rest = rest.substr(sl + 1);
        }
        path = L"\\\\" + rest;
        return true;
    }

    // Match longest device prefix first to avoid \Device\HarddiskVolume1 matching \Device\HarddiskVolume10
    const std::wstring* bestKey = nullptr;
    const std::wstring* bestVal = nullptr;
    for (const auto& kv : mapping) {
        if (StartsWithNoCaseW(path, kv.first)) {
            if (path.size() == kv.first.size() || path[kv.first.size()] == L'\\') {
                if (!bestKey || kv.first.size() > bestKey->size()) {
                    bestKey = &kv.first;
                    bestVal = &kv.second;
                }
            }
        }
    }
    if (bestKey && bestVal) {
        path.replace(0, bestKey->size(), *bestVal);
        return true;
    }
    return false;
}

struct TargetIdentityWin {
    std::wstring extended_path;
    std::wstring display_path;
    std::wstring canonical_path;
    bool         exists = false;
    bool         is_directory = false;
    bool         has_file_id = false;
    DWORD        volume_serial = 0;
    uint64_t     file_index = 0;
};

inline TargetIdentityWin ResolveTargetWin(const std::string& utf8Path, bool followSymlinks = true) {
    TargetIdentityWin id;
    std::wstring raw = Utf8ToWide(utf8Path);
    id.extended_path = MakeExtendedPathW(raw);
    id.display_path = StripExtendedPrefixW(id.extended_path);
    id.canonical_path = NormalizeComparePathW(id.display_path);

    DWORD attrs = ::GetFileAttributesW(id.extended_path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES && !id.extended_path.empty() && id.extended_path.back() != L'\\') {
        std::wstring withSlash = id.extended_path + L"\\";
        attrs = ::GetFileAttributesW(withSlash.c_str());
    }
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        // Fallback try FindFirstFileW (works for some root/device cases)
        WIN32_FIND_DATAW fd{};
        HANDLE hFind = ::FindFirstFileW(id.extended_path.c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            attrs = fd.dwFileAttributes;
            ::FindClose(hFind);
        }
    }
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        id.exists = true;
        id.is_directory = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

        DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;
        if (!followSymlinks) flags |= FILE_FLAG_OPEN_REPARSE_POINT;
        HANDLE h = ::CreateFileW(id.extended_path.c_str(), 0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, flags, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION bhfi{};
            if (::GetFileInformationByHandle(h, &bhfi)) {
                id.has_file_id = true;
                id.volume_serial = bhfi.dwVolumeSerialNumber;
                id.file_index = (static_cast<uint64_t>(bhfi.nFileIndexHigh) << 32) | bhfi.nFileIndexLow;
            }
            if (followSymlinks) {
                wchar_t finalBuf[2048] = {0};
                DWORD len = ::GetFinalPathNameByHandleW(h, finalBuf, 2048, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                if (len > 0 && len < 2048) {
                    id.canonical_path = NormalizeComparePathW(finalBuf);
                }
            }
            ::CloseHandle(h);
        }
    }
    return id;
}

#else // POSIX (Linux & macOS)

struct OverlayInfo {
    std::string mount_point;
    std::string upper_dir;
    std::vector<std::string> lower_dirs;
};

struct TargetIdentityPosix {
    std::string raw_path;
    std::string canonical_path;
    std::string normalized_alias_path; // e.g. macOS without /System/Volumes/Data or with /private
    bool        exists = false;
    bool        is_directory = false;
    bool        is_symlink = false;
    bool        is_mount_point = false;
    bool        is_bind_mount = false;
    bool        has_stat = false;
    dev_t       st_dev = 0;
    ino_t       st_ino = 0;
    bool        has_lstat = false;
    dev_t       lstat_dev = 0;
    ino_t       lstat_ino = 0;
    // Linux OverlayFS layers if target resides on an overlay mount
    bool        is_overlay = false;
    std::vector<std::pair<dev_t, ino_t>> overlay_layer_inodes;
    std::vector<std::string>             overlay_layer_paths;
    // Linux bind-mount alias paths & nested sub-mount device IDs
    std::string                          fs_rel_path;
    std::vector<std::string>             alias_paths;
    std::vector<dev_t>                   submount_devs;
};

inline std::string NormalizePosixPath(std::string p) {
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    return p;
}

inline std::string StripDeletedSuffix(const std::string& p) {
    const std::string suffix = " (deleted)";
    if (p.size() > suffix.size() && p.compare(p.size() - suffix.size(), suffix.size(), suffix) == 0) {
        return p.substr(0, p.size() - suffix.size());
    }
    return p;
}

inline std::string StripMacFirmlinkPrefix(const std::string& p) {
    const std::string prefix = "/System/Volumes/Data";
    if (p.size() > prefix.size() && p.compare(0, prefix.size(), prefix) == 0 && p[prefix.size()] == '/') {
        return p.substr(prefix.size());
    }
    return p;
}

inline bool PathContainsPosixLen(const std::string& baseRaw, const char* candRaw, size_t cLen, bool includeSubpaths = true) {
    size_t bLen = baseRaw.size();
    while (bLen > 1 && baseRaw[bLen - 1] == '/') --bLen;
    constexpr const char kDel[] = " (deleted)";
    constexpr size_t kDelLen = sizeof(kDel) - 1;
    if (cLen > kDelLen && std::memcmp(candRaw + cLen - kDelLen, kDel, kDelLen) == 0) {
        cLen -= kDelLen;
    }
    while (cLen > 1 && candRaw[cLen - 1] == '/') --cLen;
    if (bLen == 0 || cLen == 0) return false;
    if (bLen == 1 && baseRaw[0] == '/') return includeSubpaths || (cLen == 1 && candRaw[0] == '/');
    if (cLen < bLen) return false;
    if (std::memcmp(candRaw, baseRaw.data(), bLen) != 0) return false;
    if (cLen == bLen) return true;
    if (!includeSubpaths) return false;
    return candRaw[bLen] == '/';
}

inline bool PathContainsPosix(const std::string& baseRaw, const std::string& candRaw, bool includeSubpaths = true) {
    return PathContainsPosixLen(baseRaw, candRaw.data(), candRaw.size(), includeSubpaths);
}

#if defined(__linux__)
inline std::string UnescapeMountInfoPath(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 3 < s.size() &&
            s[i + 1] >= '0' && s[i + 1] <= '7' &&
            s[i + 2] >= '0' && s[i + 2] <= '7' &&
            s[i + 3] >= '0' && s[i + 3] <= '7') {
            int val = (s[i + 1] - '0') * 64 + (s[i + 2] - '0') * 8 + (s[i + 3] - '0');
            out.push_back(static_cast<char>(val));
            i += 3;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

struct MountInfoEntry {
    int         mount_id = 0;
    int         parent_id = 0;
    dev_t       dev = 0;
    std::string root;
    std::string mount_point;
    std::string fs_type;
    std::string mount_source;
    std::string super_options;
};

inline std::vector<MountInfoEntry> ParseMountInfo(const std::string& path = "/proc/self/mountinfo") {
    std::vector<MountInfoEntry> entries;
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return entries;
    entries.reserve(32);

    auto parseDec = [](const char* s, const char* e) -> unsigned long {
        unsigned long v = 0;
        for (; s < e; ++s) {
            unsigned d = static_cast<unsigned>(*s - '0');
            if (d > 9u) break;
            v = v * 10u + d;
        }
        return v;
    };

    char rbuf[16384];
    size_t carry = 0;
    for (;;) {
        ssize_t nr = ::read(fd, rbuf + carry, sizeof(rbuf) - carry);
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
            while (endp > p && (endp[-1] == '\r' || endp[-1] == '\n')) --endp;

            auto nextTok = [&](const char*& ts, const char*& te) -> bool {
                while (p < endp && (*p == ' ' || *p == '\t')) ++p;
                ts = p;
                while (p < endp && *p != ' ' && *p != '\t') ++p;
                te = p;
                return te > ts;
            };

            const char *idS, *idE, *parS, *parE, *devS, *devE, *rtS, *rtE, *mpS, *mpE, *optS, *optE;
            if (!nextTok(idS, idE) || !nextTok(parS, parE) || !nextTok(devS, devE) ||
                !nextTok(rtS, rtE) || !nextTok(mpS, mpE) || !nextTok(optS, optE)) {
                continue;
            }

            MountInfoEntry e;
            e.mount_id = static_cast<int>(parseDec(idS, idE));
            e.parent_id = static_cast<int>(parseDec(parS, parE));
            const char* col = static_cast<const char*>(std::memchr(devS, ':', static_cast<size_t>(devE - devS)));
            if (col) {
                unsigned int maj = static_cast<unsigned int>(parseDec(devS, col));
                unsigned int min = static_cast<unsigned int>(parseDec(col + 1, devE));
                e.dev = makedev(maj, min);
            }

            size_t rtLen = static_cast<size_t>(rtE - rtS);
            e.root = std::memchr(rtS, '\\', rtLen) ? UnescapeMountInfoPath(std::string(rtS, rtLen)) : std::string(rtS, rtLen);
            size_t mpLen = static_cast<size_t>(mpE - mpS);
            std::string mpRaw = std::memchr(mpS, '\\', mpLen) ? UnescapeMountInfoPath(std::string(mpS, mpLen)) : std::string(mpS, mpLen);
            e.mount_point = NormalizePosixPath(std::move(mpRaw));

            const char *tS, *tE;
            bool foundSep = false;
            while (nextTok(tS, tE)) {
                if (tE - tS == 1 && *tS == '-') { foundSep = true; break; }
            }
            if (!foundSep) continue;

            const char *fsS, *fsE, *srcS, *srcE, *soS, *soE;
            if (nextTok(fsS, fsE) && nextTok(srcS, srcE) && nextTok(soS, soE)) {
                e.fs_type.assign(fsS, static_cast<size_t>(fsE - fsS));
                e.mount_source.assign(srcS, static_cast<size_t>(srcE - srcS));
                e.super_options.assign(soS, static_cast<size_t>(soE - soS));
                entries.push_back(std::move(e));
            }
        }
        carry = (pos < total) ? (total - pos) : 0;
        if (carry > 0 && pos > 0) std::memmove(rbuf, rbuf + pos, carry);
        if (carry >= sizeof(rbuf)) carry = 0;
        if (nr <= 0) break;
    }
    ::close(fd);
    return entries;
}
#endif

inline TargetIdentityPosix ResolveTargetPosix(const std::string& path, bool followSymlinks = true) {
    TargetIdentityPosix id;
    id.raw_path = NormalizePosixPath(path);
    id.canonical_path = id.raw_path;

    struct stat lst{};
    if (::lstat(path.c_str(), &lst) == 0) {
        id.exists = true;
        id.has_lstat = true;
        id.lstat_dev = lst.st_dev;
        id.lstat_ino = lst.st_ino;
        id.is_symlink = S_ISLNK(lst.st_mode);
    }

    char resolved[PATH_MAX] = {0};
    if (followSymlinks && ::realpath(path.c_str(), resolved) != nullptr) {
        id.canonical_path = NormalizePosixPath(resolved);
    } else if (!path.empty() && path[0] != '/') {
        char cwd[PATH_MAX] = {0};
        if (::getcwd(cwd, sizeof(cwd)) != nullptr) {
            id.canonical_path = NormalizePosixPath(std::string(cwd) + "/" + path);
        }
    }

    struct stat st{};
    const std::string& statTarget = followSymlinks ? id.canonical_path : id.raw_path;
    if ((followSymlinks ? ::stat(statTarget.c_str(), &st) : ::lstat(statTarget.c_str(), &st)) == 0) {
        id.exists = true;
        id.has_stat = true;
        id.st_dev = st.st_dev;
        id.st_ino = st.st_ino;
        id.is_directory = S_ISDIR(st.st_mode);
    }

#if defined(__APPLE__)
    id.normalized_alias_path = StripMacFirmlinkPrefix(id.canonical_path);
    if (id.exists && id.is_directory) {
        struct statfs sfs{};
        if (::statfs(id.canonical_path.c_str(), &sfs) == 0) {
            std::string mnt = NormalizePosixPath(sfs.f_mntonname);
            if (mnt == id.canonical_path || mnt == id.normalized_alias_path) {
                id.is_mount_point = true;
            }
        }
    }
#elif defined(__linux__)
    auto mounts = ParseMountInfo();
    const MountInfoEntry* bestMount = nullptr;
    for (const auto& m : mounts) {
        if (m.mount_point == id.canonical_path) {
            id.is_mount_point = true;
        }
        if (PathContainsPosix(m.mount_point, id.canonical_path, true)) {
            if (!bestMount || m.mount_point.size() > bestMount->mount_point.size()) {
                bestMount = &m;
            }
        }
    }
    if (bestMount) {
        if (bestMount->root != "/" && bestMount->root != "." && id.canonical_path == bestMount->mount_point) {
            id.is_bind_mount = true;
        }
        // Resolve bind-mount / subvolume alias paths across mounts sharing the same filesystem dev_t
        std::string relFromMnt = id.canonical_path.substr(bestMount->mount_point.size());
        if (!relFromMnt.empty() && relFromMnt[0] == '/') relFromMnt.erase(0, 1);
        std::string fsRel = bestMount->root;
        if (!relFromMnt.empty()) {
            if (fsRel.empty() || fsRel.back() != '/') fsRel += '/';
            fsRel += relFromMnt;
        }
        fsRel = NormalizePosixPath(fsRel);
        id.fs_rel_path = fsRel;

        for (const auto& m : mounts) {
            if (id.is_directory && PathContainsPosix(id.canonical_path, m.mount_point, true) && m.mount_point != id.canonical_path) {
                id.submount_devs.push_back(m.dev);
            }
            if (m.dev == bestMount->dev && m.mount_point != bestMount->mount_point) {
                if (PathContainsPosix(m.root, fsRel, true)) {
                    std::string sub = fsRel.substr(m.root == "/" ? 1 : m.root.size());
                    if (!sub.empty() && sub[0] == '/') sub.erase(0, 1);
                    std::string alias = m.mount_point;
                    if (!sub.empty()) {
                        if (alias.back() != '/') alias += '/';
                        alias += sub;
                    }
                    alias = NormalizePosixPath(alias);
                    if (alias != id.canonical_path) {
                        id.alias_paths.push_back(std::move(alias));
                    }
                }
            }
        }
    }
    if (bestMount && bestMount->fs_type == "overlay") {
        id.is_overlay = true;
        std::string rel = id.canonical_path.substr(bestMount->mount_point.size());
        if (!rel.empty() && rel[0] == '/') rel.erase(0, 1);

        // Extract upperdir= and lowerdir= from super_options
        std::stringstream ss(bestMount->super_options);
        std::string opt;
        auto addLayerPath = [&](const std::string& dir) {
            if (dir.empty()) return;
            std::string candidate = rel.empty() ? dir : (NormalizePosixPath(dir) + "/" + rel);
            id.overlay_layer_paths.push_back(candidate);
            struct stat layerSt{};
            if (::stat(candidate.c_str(), &layerSt) == 0) {
                id.overlay_layer_inodes.emplace_back(layerSt.st_dev, layerSt.st_ino);
            }
        };
        while (std::getline(ss, opt, ',')) {
            if (opt.rfind("upperdir=", 0) == 0) {
                addLayerPath(opt.substr(9));
            } else if (opt.rfind("lowerdir=", 0) == 0) {
                std::string lowers = opt.substr(9);
                std::stringstream lss(lowers);
                std::string ldir;
                while (std::getline(lss, ldir, ':')) {
                    addLayerPath(ldir);
                }
            }
        }
    }
#endif
    return id;
}

#endif // _WIN32

} // namespace detail
} // namespace unlocker
