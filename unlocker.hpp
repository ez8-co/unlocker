/*
  unlocker -- Cross-platform Ring3 file/folder unlocker library (Windows / Linux / macOS)

  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  This library is released under the MIT License.

  Please see LICENSE file or visit https://github.com/ez8-co/unlocker for details.

  Modern Cross-Platform C++17 API:
    - unlocker::Scan(path, scanOpts)
    - unlocker::Unlock(path, unlockOpts)        // Fast / Deep / Auto multi-layer
    - unlocker::ForceDelete(path, unlockOpts)
    - unlocker::ForceMove(src, dst, unlockOpts)
    - unlocker::ForceRename(src, newName, unlockOpts)
    - unlocker::KillLockingProcesses(path, unlockOpts)

  Legacy Windows v1 API (unlocker::Path / unlocker::File / unlocker::Dir) is preserved below for compatibility.
*/
#pragma once

#include "include/unlocker/engine.hpp"

#if defined(_WIN32)
#include <tchar.h>

namespace unlocker {

typedef std::basic_string<TCHAR, std::char_traits<TCHAR>, std::allocator<TCHAR>> tstring;

namespace legacy_detail {
inline std::string TStringToUtf8(const tstring& ts) {
#ifdef UNICODE
    return detail::WideToUtf8(ts);
#else
    if (ts.empty()) return {};
    int wlen = ::MultiByteToWideChar(CP_ACP, 0, ts.data(), static_cast<int>(ts.size()), nullptr, 0);
    if (wlen <= 0) return ts;
    std::wstring ws(static_cast<size_t>(wlen), L'\0');
    ::MultiByteToWideChar(CP_ACP, 0, ts.data(), static_cast<int>(ts.size()), &ws[0], wlen);
    return detail::WideToUtf8(ws);
#endif
}
} // namespace legacy_detail

class File;

class Path {
public:
    Path(const tstring& path) : _path() {
        if (path.length() > 2 && !_tcsnicmp(path.c_str(), _T("\\\\"), 2))
            _path = path;
        else {
            _path = _T("\\\\?\\");
            _path += path;
        }
    }
    static tstring Combine(const tstring& prefix, const tstring& path) {
        tstring ret(prefix);
        ret += _T('\\');
        tstring::size_type pos = path.find_first_not_of(_T('\\'));
        if (pos != tstring::npos) {
            ret.append(path, pos, path.length() - pos);
        }
        return ret;
    }
    const TCHAR* GetDevicePath() const { return _path.c_str(); }
    operator tstring() const { return _path.length() >= 4 ? _path.substr(4) : _path; }
    operator const TCHAR*() const { return _path.length() >= 4 ? (_path.c_str() + 4) : _path.c_str(); }

    static File* Exists(const tstring& path);

    static BOOL Contains(const tstring& path, const tstring& sub_path) {
        return path.length() <= sub_path.length()
            && !_tcsnicmp(path.c_str(), sub_path.c_str(), path.length())
            && (path.length() == sub_path.length() || path[path.length() - 1] == _T('\\') || sub_path[path.length()] == _T('\\'));
    }

private:
    tstring _path;
};

class File {
public:
    File(const tstring& path) : _path(path) {}
    virtual ~File() {}
    virtual operator Path() const { return _path; }
    virtual const TCHAR* GetDevicePath() const { return _path.GetDevicePath(); }

    virtual BOOL Unlock(UnlockMode mode = UnlockMode::Auto) {
        UnlockOptions opts;
        opts.scan.mode = mode;
        auto rep = unlocker::Unlock(legacy_detail::TStringToUtf8(_path.GetDevicePath()), opts);
        return rep.target_unlocked ? TRUE : FALSE;
    }

    virtual OccupancyReport Inspect(UnlockMode mode = UnlockMode::Auto) const {
        ScanOptions opts;
        opts.mode = mode;
        return unlocker::Inspect(legacy_detail::TStringToUtf8(_path.GetDevicePath()), opts);
    }

    virtual BOOL IsLocked(UnlockMode mode = UnlockMode::Fast) const {
        return Inspect(mode).is_locked ? TRUE : FALSE;
    }

    virtual BOOL ForceDelete(UnlockMode mode = UnlockMode::Auto) {
        UnlockOptions opts;
        opts.scan.mode = mode;
        auto op = unlocker::ForceDelete(legacy_detail::TStringToUtf8(_path.GetDevicePath()), opts);
        return op.success ? TRUE : FALSE;
    }

    virtual BOOL Delete() {
        std::string err;
        auto target = detail::ResolveTargetWin(legacy_detail::TStringToUtf8(_path.GetDevicePath()), false);
        return win::DeletePathRawWin(target, err) ? TRUE : FALSE;
    }

protected:
    Path _path;
};

class Dir : public File {
public:
    Dir(const tstring& path)
        : File((!path.empty() && path[path.length() - 1] == _T('\\')) ? path.substr(0, path.length() - 1) : path) {}
};

inline File* Path::Exists(const tstring& path) {
    auto target = detail::ResolveTargetWin(legacy_detail::TStringToUtf8(path), false);
    if (!target.exists) return nullptr;
    if (target.is_directory) return new Dir(path);
    return new File(path);
}

} // namespace unlocker
#endif // _WIN32
