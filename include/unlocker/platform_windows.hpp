/*
  unlocker -- Windows 5-Layer Unlocking Engine
  Supports:
    - Fast Mode (Layer 1: Restart Manager + targeted handles/views + quick PE check)
    - Deep Mode (Layers 1 -> 2 -> 3 -> 4: full handle table, orphan MMF VA scan, DLL/EXE/.sys)
    - Auto Mode (Progressive multi-layer escalation with unlock probe between layers)
    - Orphan MMF views whose File & Section handles were already closed
    - Multi-pass LdrUnloadDll refcount loop + NtUnmapViewOfSection (cross-arch, threadless)
    - Unacceptable-name files (\\?\, reserved names, trailing dots/spaces), UNC, junctions/symlinks
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#if defined(_WIN32)

#include "parallel.hpp"
#include "path_utils.hpp"
#include "types.hpp"

#ifndef NOMINMAX
#  define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <restartmanager.h>

#ifndef _NTDEF_
using NTSTATUS = LONG;
#endif

#include <atomic>
#include <chrono>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <vector>

#ifdef _MSC_VER
#  pragma comment(lib, "psapi.lib")
#  pragma comment(lib, "advapi32.lib")
#  pragma comment(lib, "user32.lib")
#endif

namespace unlocker {
namespace win {

namespace nt {

#ifndef NT_SUCCESS
#  define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

constexpr NTSTATUS kStatusSuccess            = static_cast<NTSTATUS>(0x00000000L);
constexpr NTSTATUS kStatusBufferOverflow     = static_cast<NTSTATUS>(0x80000005L);
constexpr NTSTATUS kStatusInfoLengthMismatch = static_cast<NTSTATUS>(0xC0000004L);

struct UNICODE_STRING_W {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
};

struct OBJECT_NAME_INFORMATION {
    UNICODE_STRING_W Name;
    WCHAR            NameBuffer[1];
};

struct OBJECT_TYPE_INFORMATION {
    UNICODE_STRING_W Name;
    ULONG            TotalNumberOfObjects;
    ULONG            TotalNumberOfHandles;
    // remaining fields omitted
};

enum OBJECT_INFORMATION_CLASS {
    ObjectNameInformation = 1,
    ObjectTypeInformation = 2
};

struct SYSTEM_HANDLE_ENTRY {
    USHORT UniqueProcessId;
    USHORT CreatorBackTraceIndex;
    UCHAR  ObjectTypeIndex;
    UCHAR  HandleAttributes;
    USHORT HandleValue;
    PVOID  Object;
    ULONG  GrantedAccess;
};

struct SYSTEM_HANDLE_INFORMATION {
    ULONG               NumberOfHandles;
    SYSTEM_HANDLE_ENTRY Handles[1];
};

struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID     Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG     GrantedAccess;
    USHORT    CreatorBackTraceIndex;
    USHORT    ObjectTypeIndex;
    ULONG     HandleAttributes;
    ULONG     Reserved;
};

struct SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR                         NumberOfHandles;
    ULONG_PTR                         Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
};

enum SYSTEM_INFORMATION_CLASS {
    SystemHandleInformation   = 16,
    SystemExtendedHandleInfo  = 64
};

enum SECTION_INFORMATION_CLASS {
    SectionBasicInformation = 0
};

struct SECTION_BASIC_INFORMATION {
    PVOID         BaseAddress;
    ULONG         Attributes;
    LARGE_INTEGER Size;
};

using FnNtQuerySystemInformation = NTSTATUS(NTAPI*)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
using FnNtQueryObject            = NTSTATUS(NTAPI*)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
using FnNtQuerySection           = NTSTATUS(NTAPI*)(HANDLE, SECTION_INFORMATION_CLASS, PVOID, ULONG, PULONG);
using FnNtUnmapViewOfSection     = NTSTATUS(NTAPI*)(HANDLE, PVOID);
using FnNtSuspendProcess         = NTSTATUS(NTAPI*)(HANDLE);
using FnNtResumeProcess          = NTSTATUS(NTAPI*)(HANDLE);
using FnNtQueryInformationProcess = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

struct PROCESS_HANDLE_TABLE_ENTRY_INFO_W {
    HANDLE    HandleValue;
    ULONG_PTR HandleCount;
    ULONG_PTR PointerCount;
    ULONG     GrantedAccess;
    ULONG     ObjectTypeIndex;
    ULONG     HandleAttributes;
    ULONG     Reserved;
};

struct PROCESS_HANDLE_SNAPSHOT_INFORMATION_W {
    ULONG_PTR                         NumberOfHandles;
    ULONG_PTR                         Reserved;
    PROCESS_HANDLE_TABLE_ENTRY_INFO_W Handles[1];
};

// Dynamic Restart Manager function pointers (avoids hard import)
using FnRmStartSession      = DWORD(WINAPI*)(DWORD*, DWORD, WCHAR[]);
using FnRmRegisterResources = DWORD(WINAPI*)(DWORD, UINT, LPCWSTR[], UINT, RM_UNIQUE_PROCESS[], UINT, LPCWSTR[]);
using FnRmGetList           = DWORD(WINAPI*)(DWORD, UINT*, UINT*, RM_PROCESS_INFO[], LPDWORD);
using FnRmEndSession        = DWORD(WINAPI*)(DWORD);

struct NtApi {
    HMODULE                    hNtDll = nullptr;
    HMODULE                    hKernel32 = nullptr;
    HMODULE                    hRstrtmgr = nullptr;
    FnNtQuerySystemInformation NtQuerySystemInformation = nullptr;
    FnNtQueryObject            NtQueryObject = nullptr;
    FnNtQuerySection           NtQuerySection = nullptr;
    FnNtUnmapViewOfSection     NtUnmapViewOfSection = nullptr;
    FnNtSuspendProcess          NtSuspendProcess = nullptr;
    FnNtResumeProcess           NtResumeProcess = nullptr;
    FnNtQueryInformationProcess NtQueryInformationProcess = nullptr;
    FnRmStartSession           RmStartSession = nullptr;
    FnRmRegisterResources      RmRegisterResources = nullptr;
    FnRmGetList                RmGetList = nullptr;
    FnRmEndSession             RmEndSession = nullptr;

    static NtApi& Get() {
        static NtApi api;
        return api;
    }

private:
    NtApi() {
        hNtDll = ::GetModuleHandleW(L"ntdll.dll");
        if (!hNtDll) hNtDll = ::LoadLibraryW(L"ntdll.dll");
        hKernel32 = ::GetModuleHandleW(L"kernel32.dll");
        if (!hKernel32) hKernel32 = ::LoadLibraryW(L"kernel32.dll");
        if (hNtDll) {
            NtQuerySystemInformation = reinterpret_cast<FnNtQuerySystemInformation>(::GetProcAddress(hNtDll, "NtQuerySystemInformation"));
            NtQueryObject            = reinterpret_cast<FnNtQueryObject>(::GetProcAddress(hNtDll, "NtQueryObject"));
            NtQuerySection           = reinterpret_cast<FnNtQuerySection>(::GetProcAddress(hNtDll, "NtQuerySection"));
            NtUnmapViewOfSection     = reinterpret_cast<FnNtUnmapViewOfSection>(::GetProcAddress(hNtDll, "NtUnmapViewOfSection"));
            NtSuspendProcess          = reinterpret_cast<FnNtSuspendProcess>(::GetProcAddress(hNtDll, "NtSuspendProcess"));
            NtResumeProcess           = reinterpret_cast<FnNtResumeProcess>(::GetProcAddress(hNtDll, "NtResumeProcess"));
            NtQueryInformationProcess = reinterpret_cast<FnNtQueryInformationProcess>(::GetProcAddress(hNtDll, "NtQueryInformationProcess"));
        }
        hRstrtmgr = ::LoadLibraryW(L"rstrtmgr.dll");
        if (hRstrtmgr) {
            RmStartSession      = reinterpret_cast<FnRmStartSession>(::GetProcAddress(hRstrtmgr, "RmStartSession"));
            RmRegisterResources = reinterpret_cast<FnRmRegisterResources>(::GetProcAddress(hRstrtmgr, "RmRegisterResources"));
            RmGetList           = reinterpret_cast<FnRmGetList>(::GetProcAddress(hRstrtmgr, "RmGetList"));
            RmEndSession        = reinterpret_cast<FnRmEndSession>(::GetProcAddress(hRstrtmgr, "RmEndSession"));
        }
    }
};

} // namespace nt

class ScopedHandle {
public:
    ScopedHandle(HANDLE h = nullptr) : h_(h) {}
    ~ScopedHandle() { Reset(); }
    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    ScopedHandle(ScopedHandle&& o) noexcept : h_(o.h_) { o.h_ = nullptr; }
    ScopedHandle& operator=(ScopedHandle&& o) noexcept {
        if (this != &o) { Reset(); h_ = o.h_; o.h_ = nullptr; }
        return *this;
    }
    void Reset(HANDLE h = nullptr) {
        if (h_ && h_ != INVALID_HANDLE_VALUE) ::CloseHandle(h_);
        h_ = h;
    }
    HANDLE Get() const { return h_; }
    HANDLE* Put() { Reset(); return &h_; }
    explicit operator bool() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }
private:
    HANDLE h_;
};

class ScopedPrivilege {
public:
    ScopedPrivilege(LPCWSTR privName = SE_DEBUG_NAME) : priv_(privName), enabled_(false) {
        enabled_ = SetPrivilege(priv_, TRUE);
    }
    ~ScopedPrivilege() {
        if (enabled_) SetPrivilege(priv_, FALSE);
    }
    bool Enabled() const { return enabled_; }
private:
    static bool SetPrivilege(LPCWSTR name, BOOL enable) {
        ScopedHandle hToken;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, hToken.Put())) {
            return false;
        }
        LUID luid{};
        if (!::LookupPrivilegeValueW(nullptr, name, &luid)) return false;
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
        ::AdjustTokenPrivileges(hToken.Get(), FALSE, &tp, sizeof(tp), nullptr, nullptr);
        return ::GetLastError() == ERROR_SUCCESS;
    }
    LPCWSTR priv_;
    bool    enabled_;
};

inline bool IsProcessElevated() {
    ScopedHandle hToken;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, hToken.Put())) return false;
    TOKEN_ELEVATION elev{};
    DWORD len = 0;
    if (!::GetTokenInformation(hToken.Get(), TokenElevation, &elev, sizeof(elev), &len)) return false;
    return elev.TokenIsElevated != 0;
}

inline std::string FormatWinError(DWORD err) {
    if (err == 0) return {};
    LPWSTR buf = nullptr;
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    DWORD len = ::FormatMessageW(flags, nullptr, err, 0, reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
    std::string msg;
    if (len > 0 && buf) {
        msg = detail::Trim(detail::WideToUtf8(std::wstring(buf, len)));
        ::LocalFree(buf);
    } else {
        msg = "Win32 error " + std::to_string(err);
    }
    return msg;
}

inline bool IsCriticalProcessWin(DWORD pid, const std::string& processName) {
    if (pid == 0 || pid == 4 || pid == ::GetCurrentProcessId()) return true;
    std::string lower = detail::ToLowerAscii(processName);
    static const char* kCritical[] = {
        "system", "registry", "memory compression", "smss.exe", "csrss.exe",
        "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
        "lsaiso.exe", "fontdrvhost.exe", "dwm.exe", "ntoskrnl.exe"
    };
    for (const char* c : kCritical) {
        if (lower == c) return true;
    }
    return false;
}

struct ProcessMeta {
    std::string name;
    std::string path;
    bool        critical = false;
};

inline ProcessMeta QueryProcessMeta(DWORD pid, const std::map<std::wstring, std::wstring>& devMap) {
    ProcessMeta meta;
    if (pid == 0) { meta.name = "System Idle Process"; meta.critical = true; return meta; }
    if (pid == 4) { meta.name = "System"; meta.critical = true; return meta; }

    ScopedHandle hProc(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (hProc) {
        wchar_t buf[1024] = {0};
        DWORD sz = 1024;
        if (::QueryFullProcessImageNameW(hProc.Get(), 0, buf, &sz)) {
            meta.path = detail::WideToUtf8(std::wstring(buf, sz));
            meta.name = detail::BaseName(meta.path);
        } else {
            DWORD n = ::GetProcessImageFileNameW(hProc.Get(), buf, 1024);
            if (n > 0) {
                std::wstring wp(buf, n);
                detail::DevicePathToDrivePathW(wp, devMap);
                meta.path = detail::WideToUtf8(wp);
                meta.name = detail::BaseName(meta.path);
            }
        }
    }
    if (meta.name.empty()) {
        meta.name = "PID " + std::to_string(pid);
    }
    meta.critical = IsCriticalProcessWin(pid, meta.name);
    return meta;
}

// Reusable single-worker timed NtQueryObject(ObjectNameInformation) to guarantee zero deadlocks
// on synchronous named pipes without spawning thousands of threads.
class SafeHandleNameQuerier {
public:
    bool Query(HANDLE dupHandle, std::wstring& outDevicePath, DWORD timeoutMs = 60) {
        // Fast filter: avoid classic blocking named pipe GrantedAccess masks
        // Note: GetFileType can itself block on synchronous pipes, so do the whole probe on worker if needed.
        // Fast check: CreateFileMapping returns ERROR_BAD_EXE_FORMAT for device handles (pipes/sockets/null/afd)
        // without blocking (Robert Simpson technique).
        ScopedHandle hMap(::CreateFileMappingW(dupHandle, nullptr, PAGE_READONLY, 0, 0, nullptr));
        if (!hMap && ::GetLastError() == ERROR_BAD_EXE_FORMAT) {
            return false;
        }
        hMap.Reset();

        EnsureWorker();
        if (!workerValid_) return false;

        curHandle_ = dupHandle;
        curResult_.clear();
        curOk_ = false;
        ::ResetEvent(doneEvent_);
        ::SetEvent(workEvent_);

        DWORD waitRes = ::WaitForSingleObject(doneEvent_, timeoutMs);
        if (waitRes == WAIT_OBJECT_0) {
            if (curOk_) {
                outDevicePath = std::move(curResult_);
                return true;
            }
            return false;
        }

        // Worker hung on a stubborn pipe/device handle: detach/abandon it and spin up a clean worker next time
        workerAbandoned_ = true;
        if (workerThread_) {
            ::CloseHandle(workerThread_);
            workerThread_ = nullptr;
        }
        workerValid_ = false;
        return false;
    }

    ~SafeHandleNameQuerier() {
        if (workerValid_ && workerThread_) {
            stopFlag_ = true;
            ::SetEvent(workEvent_);
            ::WaitForSingleObject(workerThread_, 200);
            ::CloseHandle(workerThread_);
        }
        if (workEvent_) ::CloseHandle(workEvent_);
        if (doneEvent_) ::CloseHandle(doneEvent_);
    }

private:
    struct WorkerCtx {
        HANDLE            workEvent;
        HANDLE            doneEvent;
        std::atomic<bool>* stopFlag;
        HANDLE*           handlePtr;
        std::wstring*     resultPtr;
        bool*             okPtr;
    };

    static DWORD WINAPI WorkerProc(LPVOID param) {
        auto* ctx = reinterpret_cast<WorkerCtx*>(param);
        auto& api = nt::NtApi::Get();
        std::vector<BYTE> buf(4096);
        while (::WaitForSingleObject(ctx->workEvent, INFINITE) == WAIT_OBJECT_0) {
            if (ctx->stopFlag->load()) break;
            HANDLE h = *ctx->handlePtr;
            bool ok = false;
            std::wstring name;
            if (h && api.NtQueryObject) {
                ULONG retLen = 0;
                NTSTATUS st = api.NtQueryObject(h, nt::ObjectNameInformation, buf.data(), static_cast<ULONG>(buf.size()), &retLen);
                if ((st == nt::kStatusBufferOverflow || st == nt::kStatusInfoLengthMismatch) && retLen > buf.size() && retLen < 65536) {
                    buf.resize(retLen + 64);
                    st = api.NtQueryObject(h, nt::ObjectNameInformation, buf.data(), static_cast<ULONG>(buf.size()), &retLen);
                }
                if (NT_SUCCESS(st)) {
                    auto* oni = reinterpret_cast<nt::OBJECT_NAME_INFORMATION*>(buf.data());
                    if (oni->Name.Buffer && oni->Name.Length > 0) {
                        name.assign(oni->Name.Buffer, oni->Name.Length / sizeof(WCHAR));
                        ok = true;
                    }
                }
            }
            *ctx->resultPtr = std::move(name);
            *ctx->okPtr = ok;
            ::SetEvent(ctx->doneEvent);
        }
        delete ctx;
        return 0;
    }

    void EnsureWorker() {
        if (workerValid_) return;
        if (!workEvent_) workEvent_ = ::CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!doneEvent_) doneEvent_ = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        stopFlag_ = false;
        auto* ctx = new WorkerCtx{ workEvent_, doneEvent_, &stopFlag_, &curHandle_, &curResult_, &curOk_ };
        workerThread_ = ::CreateThread(nullptr, 0, WorkerProc, ctx, 0, nullptr);
        workerValid_ = (workerThread_ != nullptr);
    }

    HANDLE            workEvent_ = nullptr;
    HANDLE            doneEvent_ = nullptr;
    HANDLE            workerThread_ = nullptr;
    bool              workerValid_ = false;
    bool              workerAbandoned_ = false;
    std::atomic<bool> stopFlag_{ false };
    HANDLE            curHandle_ = nullptr;
    std::wstring      curResult_;
    bool              curOk_ = false;
};

// Check whether target file/dir is currently unlocked (can be opened exclusively for deletion/rename)
inline bool IsTargetUnlockedWin(const detail::TargetIdentityWin& target) {
    if (!target.exists) return true;
    if (target.is_directory) {
        // Test opening directory with DELETE access & share=0
        ScopedHandle h(::CreateFileW(target.extended_path.c_str(),
            DELETE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!h) {
            DWORD err = ::GetLastError();
            if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION || err == ERROR_ACCESS_DENIED) {
                return false;
            }
        }
        // Note: a directory itself can open with DELETE while a child file is locked;
        // test recursive child probe up to 64 files for fast feedback
        std::deque<std::wstring> dirs;
        dirs.push_back(target.extended_path);
        int checked = 0;
        while (!dirs.empty() && checked < 64) {
            std::wstring cur = dirs.front();
            dirs.pop_front();
            std::wstring pattern = cur;
            if (!pattern.empty() && pattern.back() != L'\\') pattern += L'\\';
            pattern += L'*';
            WIN32_FIND_DATAW fd{};
            HANDLE hFind = ::FindFirstFileW(pattern.c_str(), &fd);
            if (hFind == INVALID_HANDLE_VALUE) continue;
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                std::wstring child = cur;
                if (!child.empty() && child.back() != L'\\') child += L'\\';
                child += fd.cFileName;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    dirs.push_back(child);
                } else {
                    ++checked;
                    ScopedHandle hf(::CreateFileW(child.c_str(), DELETE | GENERIC_WRITE, 0, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
                    if (!hf) {
                        DWORD err = ::GetLastError();
                        if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION || err == ERROR_USER_MAPPED_FILE) {
                            ::FindClose(hFind);
                            return false;
                        }
                    }
                }
            } while (::FindNextFileW(hFind, &fd) && checked < 64);
            ::FindClose(hFind);
        }
        return true;
    }

    // For a regular file: test opening with DELETE and dwShareMode = 0,
    // then run a non-destructive FileDispositionInfo (TRUE -> immediate FALSE) probe
    // to detect active read-only user-mapped sections (ERROR_USER_MAPPED_FILE / 1224)
    // that CreateFileW alone does not reject!
    ScopedHandle h(::CreateFileW(target.extended_path.c_str(),
        DELETE, 0, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (h) {
        DWORD attrs = ::GetFileAttributesW(target.extended_path.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_READONLY)) {
            FILE_DISPOSITION_INFO fdiSet{ TRUE };
            if (!::SetFileInformationByHandle(h.Get(), FileDispositionInfo, &fdiSet, sizeof(fdiSet))) {
                DWORD err = ::GetLastError();
                if (err == ERROR_USER_MAPPED_FILE || err == ERROR_SHARING_VIOLATION ||
                    err == ERROR_LOCK_VIOLATION || err == ERROR_ACCESS_DENIED) {
                    return false;
                }
            } else {
                // Immediately clear disposition flag on the same exclusive handle before closing
                FILE_DISPOSITION_INFO fdiClear{ FALSE };
                ::SetFileInformationByHandle(h.Get(), FileDispositionInfo, &fdiClear, sizeof(fdiClear));
            }
        }
        return true;
    }
    DWORD err = ::GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
    return false;
}

inline bool ForceClearProtectAndCloseRemoteHandleWin(HANDLE hProcFull, HANDLE hRemote) {
    BOOL targetWow64 = FALSE;
    ::IsWow64Process(hProcFull, &targetWow64);

    if (targetWow64) {
        // Resolve 32-bit kernel32.dll in WOW64 target and parse its 32-bit PE export table
        HMODULE mods[256]{};
        DWORD needed = 0;
        if (!::EnumProcessModulesEx(hProcFull, mods, sizeof(mods), &needed, LIST_MODULES_32BIT)) return false;
        uintptr_t k32Base = 0;
        DWORD count = needed / sizeof(HMODULE);
        for (DWORD i = 0; i < count; ++i) {
            wchar_t name[MAX_PATH]{};
            if (::GetModuleBaseNameW(hProcFull, mods[i], name, MAX_PATH)) {
                if (_wcsicmp(name, L"kernel32.dll") == 0) {
                    k32Base = reinterpret_cast<uintptr_t>(mods[i]);
                    break;
                }
            }
        }
        if (!k32Base) return false;

        auto readU32 = [&](uintptr_t addr, uint32_t& out) -> bool {
            SIZE_T r = 0;
            return ::ReadProcessMemory(hProcFull, reinterpret_cast<LPCVOID>(addr), &out, 4, &r) && r == 4;
        };
        auto readU16 = [&](uintptr_t addr, uint16_t& out) -> bool {
            SIZE_T r = 0;
            return ::ReadProcessMemory(hProcFull, reinterpret_cast<LPCVOID>(addr), &out, 2, &r) && r == 2;
        };

        uint32_t e_lfanew = 0, expRva = 0, numNames = 0, addrFuncs = 0, addrNames = 0, addrOrds = 0;
        if (!readU32(k32Base + 0x3C, e_lfanew)) return false;
        if (!readU32(k32Base + e_lfanew + 0x78, expRva) || expRva == 0) return false;
        uintptr_t exp = k32Base + expRva;
        if (!readU32(exp + 0x18, numNames) || !readU32(exp + 0x1C, addrFuncs) ||
            !readU32(exp + 0x20, addrNames) || !readU32(exp + 0x24, addrOrds)) return false;

        uint32_t fnSetInfo = 0, fnClose = 0;
        for (uint32_t i = 0; i < numNames; ++i) {
            uint32_t nameRva = 0;
            if (!readU32(k32Base + addrNames + i * 4, nameRva)) continue;
            char fnName[64]{};
            SIZE_T r = 0;
            if (!::ReadProcessMemory(hProcFull, reinterpret_cast<LPCVOID>(k32Base + nameRva), fnName, sizeof(fnName) - 1, &r)) continue;
            if (std::strcmp(fnName, "SetHandleInformation") == 0 || std::strcmp(fnName, "CloseHandle") == 0) {
                uint16_t ord = 0;
                uint32_t fnRva = 0;
                if (readU16(k32Base + addrOrds + i * 2, ord) && readU32(k32Base + addrFuncs + ord * 4, fnRva)) {
                    uint32_t va = static_cast<uint32_t>(k32Base) + fnRva;
                    if (fnName[0] == 'S') fnSetInfo = va;
                    else fnClose = va;
                    if (fnSetInfo && fnClose) break;
                }
            }
        }
        if (!fnSetInfo || !fnClose) return false;

        uint32_t hVal = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(hRemote));
        uint8_t code[31] = {
            0x6A, 0x00,             // push 0
            0x6A, 0x02,             // push HANDLE_FLAG_PROTECT_FROM_CLOSE (2)
            0x68, 0,0,0,0,          // push hVal
            0xB8, 0,0,0,0,          // mov eax, fnSetInfo
            0xFF, 0xD0,             // call eax
            0x68, 0,0,0,0,          // push hVal
            0xB8, 0,0,0,0,          // mov eax, fnClose
            0xFF, 0xD0,             // call eax
            0xC2, 0x04, 0x00        // ret 4
        };
        std::memcpy(code + 5,  &hVal, 4);
        std::memcpy(code + 10, &fnSetInfo, 4);
        std::memcpy(code + 17, &hVal, 4);
        std::memcpy(code + 22, &fnClose, 4);

        LPVOID mem = ::VirtualAllocEx(hProcFull, nullptr, sizeof(code), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!mem) return false;
        SIZE_T wr = 0;
        bool ok = ::WriteProcessMemory(hProcFull, mem, code, sizeof(code), &wr) && wr == sizeof(code);
        if (ok) {
            ScopedHandle hThread(::CreateRemoteThread(hProcFull, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(mem), nullptr, 0, nullptr));
            ok = hThread && (::WaitForSingleObject(hThread.Get(), 1500) == WAIT_OBJECT_0);
        }
        ::VirtualFreeEx(hProcFull, mem, 0, MEM_RELEASE);
        return ok;
    }

    // Native 64-bit target: x64 stub clearing HANDLE_FLAG_PROTECT_FROM_CLOSE + CloseHandle
    if (!nt::NtApi::Get().hKernel32) return false;
    uint64_t fnSetInfo64 = reinterpret_cast<uint64_t>(::GetProcAddress(nt::NtApi::Get().hKernel32, "SetHandleInformation"));
    uint64_t fnClose64   = reinterpret_cast<uint64_t>(::GetProcAddress(nt::NtApi::Get().hKernel32, "CloseHandle"));
    if (!fnSetInfo64 || !fnClose64) return false;

    uint64_t hVal64 = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hRemote));
    uint8_t code64[61] = {
        0x48, 0x83, 0xEC, 0x28,                         // sub rsp, 28h (4)
        0x48, 0xB9, 0,0,0,0,0,0,0,0,                    // mov rcx, hVal64 (10 -> off 6)
        0xBA, 0x02, 0x00, 0x00, 0x00,                   // mov edx, 2 (5)
        0x45, 0x31, 0xC0,                               // xor r8d, r8d (3)
        0x48, 0xB8, 0,0,0,0,0,0,0,0,                    // mov rax, fnSetInfo64 (10 -> off 24)
        0xFF, 0xD0,                                     // call rax (2)
        0x48, 0xB9, 0,0,0,0,0,0,0,0,                    // mov rcx, hVal64 (10 -> off 36)
        0x48, 0xB8, 0,0,0,0,0,0,0,0,                    // mov rax, fnClose64 (10 -> off 46)
        0xFF, 0xD0,                                     // call rax (2)
        0x48, 0x83, 0xC4, 0x28,                         // add rsp, 28h (4)
        0xC3                                            // ret (1)
    };
    std::memcpy(code64 + 6,  &hVal64, 8);
    std::memcpy(code64 + 24, &fnSetInfo64, 8);
    std::memcpy(code64 + 36, &hVal64, 8);
    std::memcpy(code64 + 46, &fnClose64, 8);

    LPVOID mem64 = ::VirtualAllocEx(hProcFull, nullptr, sizeof(code64), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem64) return false;
    SIZE_T wr64 = 0;
    bool ok64 = ::WriteProcessMemory(hProcFull, mem64, code64, sizeof(code64), &wr64) && wr64 == sizeof(code64);
    if (ok64) {
        ScopedHandle hThread(::CreateRemoteThread(hProcFull, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(mem64), nullptr, 0, nullptr));
        ok64 = hThread && (::WaitForSingleObject(hThread.Get(), 1500) == WAIT_OBJECT_0);
    }
    ::VirtualFreeEx(hProcFull, mem64, 0, MEM_RELEASE);
    return ok64;
}

inline bool CloseRemoteHandleWin(DWORD pid, HANDLE hRemote, std::string& errOut) {
    // Primary: atomic DUPLICATE_CLOSE_SOURCE (no remote thread needed, cross-arch safe!)
    ScopedHandle hProc(::OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid));
    if (hProc) {
        HANDLE hDup = nullptr;
        if (::DuplicateHandle(hProc.Get(), hRemote, ::GetCurrentProcess(), &hDup, 0, FALSE, DUPLICATE_CLOSE_SOURCE)) {
            if (hDup) ::CloseHandle(hDup);
            // Verify the remote handle actually closed (HANDLE_FLAG_PROTECT_FROM_CLOSE silently keeps it open!)
            HANDLE hCheck = nullptr;
            if (!::DuplicateHandle(hProc.Get(), hRemote, ::GetCurrentProcess(), &hCheck, 0, FALSE, 0)) {
                // LIFO handle mock: immediately duplicate NUL into the freed handle slot so Word/OLE2 won't hit STATUS_INVALID_HANDLE on exit
                ScopedHandle hNul(::CreateFileW(L"\\\\.\\NUL", GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
                if (hNul) {
                    HANDLE hMock = nullptr;
                    ::DuplicateHandle(::GetCurrentProcess(), hNul.Get(), hProc.Get(), &hMock, 0, FALSE, DUPLICATE_SAME_ACCESS);
                }
                return true;
            }
            if (hCheck) ::CloseHandle(hCheck);
        }
        DWORD err1 = ::GetLastError();
        // Fallback: clear HANDLE_FLAG_PROTECT_FROM_CLOSE & CloseHandle in remote process (handles WOW64 + x64!)
        ScopedHandle hProcFull(::OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));
        if (hProcFull) {
            if (ForceClearProtectAndCloseRemoteHandleWin(hProcFull.Get(), hRemote)) {
                ScopedHandle hNul(::CreateFileW(L"\\\\.\\NUL", GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
                if (hNul) {
                    HANDLE hMock = nullptr;
                    ::DuplicateHandle(::GetCurrentProcess(), hNul.Get(), hProc.Get(), &hMock, 0, FALSE, DUPLICATE_SAME_ACCESS);
                }
                return true;
            }
        }
        errOut = FormatWinError(err1);
        return false;
    }
    errOut = FormatWinError(::GetLastError());
    return false;
}

// Primary: threadless NtUnmapViewOfSection (works cross-arch x64 -> WOW64!)
// Fallback: CreateRemoteThread(UnmapViewOfFile)
inline bool UnmapRemoteViewWin(DWORD pid, uint64_t baseAddr, std::string& errOut) {
    ScopedHandle hProc(::OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (!hProc) {
        errOut = FormatWinError(::GetLastError());
        return false;
    }
    // Snapshot mapped view bytes before unmapping so we can replace it with an anonymous RAM mock (prevents app crash on exit)
    MEMORY_BASIC_INFORMATION mbi{};
    std::vector<uint8_t> savedBytes;
    bool canMock = false;
    if (::VirtualQueryEx(hProc.Get(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(baseAddr)), &mbi, sizeof(mbi)) &&
        mbi.Type == MEM_MAPPED && mbi.RegionSize > 0 && mbi.RegionSize <= 64ull * 1024 * 1024) {
        savedBytes.resize(mbi.RegionSize);
        SIZE_T rd = 0;
        if (::ReadProcessMemory(hProc.Get(), mbi.BaseAddress, savedBytes.data(), mbi.RegionSize, &rd) && rd > 0) {
            canMock = true;
        }
    }

    auto& api = nt::NtApi::Get();
    if (api.NtUnmapViewOfSection) {
        NTSTATUS st = api.NtUnmapViewOfSection(hProc.Get(), reinterpret_cast<PVOID>(static_cast<uintptr_t>(baseAddr)));
        if (NT_SUCCESS(st)) {
            if (canMock) {
                LPVOID mockMem = ::VirtualAllocEx(hProc.Get(), mbi.BaseAddress, mbi.RegionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (mockMem) {
                    SIZE_T wr = 0;
                    ::WriteProcessMemory(hProc.Get(), mockMem, savedBytes.data(), savedBytes.size(), &wr);
                }
            }
            return true;
        }
    }
    // Fallback to CreateRemoteThread(UnmapViewOfFile)
    ScopedHandle hProcThread(::OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (hProcThread && api.hKernel32) {
        auto fnUnmap = reinterpret_cast<LPTHREAD_START_ROUTINE>(::GetProcAddress(api.hKernel32, "UnmapViewOfFile"));
        if (fnUnmap) {
            ScopedHandle hThread(::CreateRemoteThread(hProcThread.Get(), nullptr, 0, fnUnmap,
                reinterpret_cast<LPVOID>(static_cast<uintptr_t>(baseAddr)), 0, nullptr));
            if (hThread) {
                if (::WaitForSingleObject(hThread.Get(), 1500) == WAIT_OBJECT_0) {
                    DWORD exitCode = 0;
                    ::GetExitCodeThread(hThread.Get(), &exitCode);
                    if (exitCode != 0) return true;
                }
            }
        }
    }
    errOut = "NtUnmapViewOfSection and remote UnmapViewOfFile both failed (" + FormatWinError(::GetLastError()) + ")";
    return false;
}

inline bool IsModuleStillLoadedWin(DWORD pid, uint64_t modBaseAddr) {
    ScopedHandle hSnap(::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!hSnap) return false;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (::Module32FirstW(hSnap.Get(), &me)) {
        do {
            if (reinterpret_cast<uintptr_t>(me.modBaseAddr) == static_cast<uintptr_t>(modBaseAddr)) {
                return true;
            }
        } while (::Module32NextW(hSnap.Get(), &me));
    }
    return false;
}

// Multi-pass LdrUnloadDll refcount loop (solves LoadLibrary refcount > 1!)
inline bool UnloadRemoteModuleWin(DWORD pid, uint64_t modBaseAddr, uint32_t maxPasses, bool forceUnmap, std::string& actionUsed, std::string& errOut) {
    actionUsed = "unload_module";
    ScopedHandle hProc(::OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (!hProc) {
        errOut = FormatWinError(::GetLastError());
        return false;
    }

    auto& api = nt::NtApi::Get();
    auto fnUnload = api.hNtDll ? reinterpret_cast<LPTHREAD_START_ROUTINE>(::GetProcAddress(api.hNtDll, "LdrUnloadDll")) : nullptr;
    if (!fnUnload) {
        errOut = "Failed to resolve ntdll!LdrUnloadDll";
        return false;
    }

    // Check architecture mismatch (32-bit vs 64-bit)
    BOOL targetWow64 = FALSE, selfWow64 = FALSE;
    ::IsWow64Process(hProc.Get(), &targetWow64);
    ::IsWow64Process(::GetCurrentProcess(), &selfWow64);

    if (targetWow64 == selfWow64) {
        for (uint32_t pass = 0; pass < maxPasses; ++pass) {
            if (!IsModuleStillLoadedWin(pid, modBaseAddr)) {
                return true;
            }
            ScopedHandle hThread(::CreateRemoteThread(hProc.Get(), nullptr, 0, fnUnload,
                reinterpret_cast<LPVOID>(static_cast<uintptr_t>(modBaseAddr)), 0, nullptr));
            if (!hThread) {
                errOut = FormatWinError(::GetLastError());
                break;
            }
            ::WaitForSingleObject(hThread.Get(), 1500);
        }
        if (!IsModuleStillLoadedWin(pid, modBaseAddr)) {
            return true;
        }
    } else {
        errOut = "Cross-architecture LdrUnloadDll (x64 <-> WOW64) requires matching helper or NtUnmapViewOfSection";
    }

    if (forceUnmap) {
        actionUsed = "force_unmap_module";
        if (UnmapRemoteViewWin(pid, modBaseAddr, errOut)) {
            return true;
        }
    } else if (errOut.empty()) {
        errOut = "Module still loaded after " + std::to_string(maxPasses) + " LdrUnloadDll passes (likely pinned or statically linked; use --force-unmap or --kill)";
    }
    return false;
}

inline bool StopKernelServiceWin(const std::string& serviceName, std::string& errOut) {
    SC_HANDLE hScm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hScm) {
        errOut = FormatWinError(::GetLastError());
        return false;
    }
    std::wstring wName = detail::Utf8ToWide(serviceName);
    SC_HANDLE hSvc = ::OpenServiceW(hScm, wName.c_str(), SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!hSvc) {
        errOut = FormatWinError(::GetLastError());
        ::CloseServiceHandle(hScm);
        return false;
    }
    SERVICE_STATUS status{};
    BOOL ok = ::ControlService(hSvc, SERVICE_CONTROL_STOP, &status);
    DWORD err = ok ? 0 : ::GetLastError();
    if (!ok && err == ERROR_SERVICE_NOT_ACTIVE) {
        ok = TRUE;
    }
    if (!ok) {
        errOut = FormatWinError(err);
    } else {
        // Wait briefly for SERVICE_STOPPED
        for (int i = 0; i < 20; ++i) {
            if (::QueryServiceStatus(hSvc, &status) && status.dwCurrentState == SERVICE_STOPPED) break;
            ::Sleep(100);
        }
    }
    ::CloseServiceHandle(hSvc);
    ::CloseServiceHandle(hScm);
    return ok != FALSE;
}

inline bool TerminateProcessGracefullyWin(DWORD pid, std::string& errOut) {
    // Send WM_CLOSE to all top-level windows owned by pid
    struct EnumCtx { DWORD pid; };
    EnumCtx ctx{ pid };
    ::EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<EnumCtx*>(lp);
        DWORD wpid = 0;
        ::GetWindowThreadProcessId(hwnd, &wpid);
        if (wpid == c->pid) {
            ::PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));

    ScopedHandle hProc(::OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid));
    if (!hProc) {
        errOut = FormatWinError(::GetLastError());
        return false;
    }
    if (::WaitForSingleObject(hProc.Get(), 400) == WAIT_OBJECT_0) {
        return true;
    }
    if (::TerminateProcess(hProc.Get(), 1)) {
        ::WaitForSingleObject(hProc.Get(), 1500);
        return true;
    }
    errOut = FormatWinError(::GetLastError());
    return false;
}

// Scan virtual memory of a single process for MEM_MAPPED and MEM_IMAGE regions matching target
inline void ScanProcessVirtualMemoryWin(
    DWORD pid,
    const ProcessMeta& meta,
    const detail::TargetIdentityWin& target,
    const std::map<std::wstring, std::wstring>& devMap,
    bool includeSubpaths,
    UnlockLayer layer,
    bool markAsOrphanIfMapped,
    std::vector<LockEntry>& outLocks,
    bool scanImages = true)
{
    ScopedHandle hProc(::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (!hProc) {
        hProc.Reset(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
        if (!hProc) return;
    }

    static const SYSTEM_INFO si = []() {
        SYSTEM_INFO s{};
        ::GetNativeSystemInfo(&s);
        return s;
    }();
    BOOL targetWow64 = FALSE;
    ::IsWow64Process(hProc.Get(), &targetWow64);
    uintptr_t maxAddr = targetWow64
        ? static_cast<uintptr_t>(0xFFFFFFFFull)
        : reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    uintptr_t addr = 0;
    PVOID lastAllocBase = nullptr;
    MEMORY_BASIC_INFORMATION mbi{};
    wchar_t mappedBuf[1024];
    const DWORD wantTypes = scanImages ? (MEM_MAPPED | MEM_IMAGE) : MEM_MAPPED;

    while (addr < maxAddr) {
        SIZE_T ret = ::VirtualQueryEx(hProc.Get(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi));
        if (ret == 0 || mbi.RegionSize == 0) break;

        if (mbi.State == MEM_COMMIT && (mbi.Type & wantTypes) != 0) {
            if (mbi.AllocationBase != lastAllocBase) {
                lastAllocBase = mbi.AllocationBase;
                DWORD n = ::GetMappedFileNameW(hProc.Get(), mbi.AllocationBase, mappedBuf, 1024);
                if (n > 0) {
                    std::wstring mappedPath(mappedBuf, n);
                    detail::DevicePathToDrivePathW(mappedPath, devMap);
                    if (detail::PathContainsW(target.canonical_path, mappedPath, includeSubpaths) ||
                        detail::PathContainsW(target.display_path, mappedPath, includeSubpaths)) {
                        LockEntry e;
                        e.pid = pid;
                        e.process_name = meta.name;
                        e.process_path = meta.path;
                        e.kind = (mbi.Type == MEM_IMAGE) ? LockKind::LoadedModule : LockKind::MemoryMapView;
                        e.discovered_by = layer;
                        e.match_method = MatchMethod::CanonicalPath;
                        e.handle_or_address = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
                        e.region_size = static_cast<uint64_t>(mbi.RegionSize);
                        e.locked_path = detail::WideToUtf8(mappedPath);
                        e.is_critical_process = meta.critical;
                        if (mbi.Type == MEM_MAPPED && markAsOrphanIfMapped) {
                            e.is_orphan_mmf = true;
                            e.detail = "Orphan MMF view (file & section handles already closed)";
                        } else if (mbi.Type == MEM_MAPPED) {
                            e.detail = "Active MMF mapped view";
                        } else {
                            e.detail = "Mapped PE image view";
                        }
                        outLocks.push_back(std::move(e));
                    }
                }
            }
        }

        uintptr_t nextAddr = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (nextAddr <= addr) break;
        addr = nextAddr;
    }
}

enum class PeKind { Unknown, Normal, Exe, Dll, Sys };

inline PeKind DetectPeKindWin(const detail::TargetIdentityWin& target) {
    if (!target.exists || target.is_directory) return PeKind::Normal;
    std::wstring lower = detail::ToLowerWide(target.display_path);
    if (lower.size() >= 4 && lower.compare(lower.size() - 4, 4, L".sys") == 0) {
        return PeKind::Sys;
    }
    ScopedHandle hFile(::CreateFileW(target.extended_path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!hFile) {
        if (lower.size() >= 4 && lower.compare(lower.size() - 4, 4, L".dll") == 0) return PeKind::Dll;
        if (lower.size() >= 4 && lower.compare(lower.size() - 4, 4, L".exe") == 0) return PeKind::Exe;
        return PeKind::Unknown;
    }
    BYTE hdr[4096] = {0};
    DWORD read = 0;
    if (!::ReadFile(hFile.Get(), hdr, sizeof(hdr), &read, nullptr) || read < sizeof(IMAGE_DOS_HEADER)) {
        return PeKind::Normal;
    }
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        static_cast<DWORD>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > read) {
        return PeKind::Normal;
    }
    DWORD sig = *reinterpret_cast<const DWORD*>(hdr + dos->e_lfanew);
    if (sig != IMAGE_NT_SIGNATURE) return PeKind::Normal;
    auto* fh = reinterpret_cast<const IMAGE_FILE_HEADER*>(hdr + dos->e_lfanew + sizeof(DWORD));
    return (fh->Characteristics & IMAGE_FILE_DLL) ? PeKind::Dll : PeKind::Exe;
}

inline bool MatchesPidFilter(uint32_t pid, const std::vector<uint32_t>& filter) {
    if (filter.empty()) return true;
    for (uint32_t p : filter) {
        if (p == pid) return true;
    }
    return false;
}

inline void DeduplicateAndAppend(std::vector<LockEntry>& dst, const std::vector<LockEntry>& src) {
    for (const auto& e : src) {
        bool dup = false;
        for (const auto& existing : dst) {
            if (existing.pid == e.pid && existing.kind == e.kind && existing.handle_or_address == e.handle_or_address) {
                dup = true;
                break;
            }
        }
        if (!dup) dst.push_back(e);
    }
    // Remove placeholder RestartManager entries when concrete handles/views/modules for the same PID exist
    std::set<uint32_t> concretePids;
    for (const auto& e : dst) {
        if (e.kind != LockKind::RestartManager) concretePids.insert(e.pid);
    }
    dst.erase(std::remove_if(dst.begin(), dst.end(), [&](const LockEntry& e) {
        return e.kind == LockKind::RestartManager && concretePids.count(e.pid) > 0;
    }), dst.end());
}

// Helper: query SystemExtendedHandleInformation into a byte buffer
inline bool QuerySystemHandlesEx(std::vector<BYTE>& outBuf) {
    auto& api = nt::NtApi::Get();
    if (!api.NtQuerySystemInformation) return false;
    static std::atomic<ULONG> s_hintSize{ 8 * 1024 * 1024 };
    ULONG size = s_hintSize.load(std::memory_order_relaxed);
    if (size < 4 * 1024 * 1024) size = 4 * 1024 * 1024;
    for (int attempt = 0; attempt < 8; ++attempt) {
        outBuf.resize(size);
        ULONG retLen = 0;
        NTSTATUS st = api.NtQuerySystemInformation(nt::SystemExtendedHandleInfo, outBuf.data(), size, &retLen);
        if (NT_SUCCESS(st)) {
            s_hintSize.store(size + 512 * 1024, std::memory_order_relaxed);
            return true;
        }
        if (st == nt::kStatusInfoLengthMismatch || st == nt::kStatusBufferOverflow) {
            size = (retLen > size) ? (retLen + 256 * 1024) : (size * 2);
            continue;
        }
        return false;
    }
    return false;
}

// Layer 1: Restart Manager + targeted PID handles/views
inline std::vector<LockEntry> ScanLayer1_FastProbe(
    const detail::TargetIdentityWin& target,
    const std::map<std::wstring, std::wstring>& devMap,
    const ScanOptions& opts,
    std::set<DWORD>& outCandidatePids,
    std::vector<BYTE>* sharedHandleBuf = nullptr,
    bool scanOnly = true)
{
    std::vector<LockEntry> locks;
    auto& api = nt::NtApi::Get();
    if (!api.RmStartSession || !api.RmRegisterResources || !api.RmGetList || !api.RmEndSession) {
        return locks;
    }

    // Collect files to register with Restart Manager
    std::vector<std::wstring> files;
    if (!target.is_directory) {
        files.push_back(target.display_path);
    } else {
        // Register up to 64 files in directory tree for fast RM probe
        std::deque<std::wstring> dirs;
        dirs.push_back(target.extended_path);
        while (!dirs.empty() && files.size() < 64) {
            std::wstring cur = dirs.front();
            dirs.pop_front();
            std::wstring pat = cur;
            if (!pat.empty() && pat.back() != L'\\') pat += L'\\';
            pat += L'*';
            WIN32_FIND_DATAW fd{};
            HANDLE hFind = ::FindFirstFileW(pat.c_str(), &fd);
            if (hFind == INVALID_HANDLE_VALUE) continue;
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                std::wstring child = cur;
                if (!child.empty() && child.back() != L'\\') child += L'\\';
                child += fd.cFileName;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    dirs.push_back(child);
                } else {
                    files.push_back(detail::StripExtendedPrefixW(child));
                }
            } while (::FindNextFileW(hFind, &fd) && files.size() < 64);
            ::FindClose(hFind);
        }
    }

    if (files.empty()) return locks;

    DWORD session = 0;
    WCHAR sessionKey[CCH_RM_SESSION_KEY + 1] = {0};
    if (api.RmStartSession(&session, 0, sessionKey) != ERROR_SUCCESS) {
        return locks;
    }

    std::vector<LPCWSTR> ptrs;
    ptrs.reserve(files.size());
    for (const auto& f : files) ptrs.push_back(f.c_str());

    if (api.RmRegisterResources(session, static_cast<UINT>(ptrs.size()), ptrs.data(), 0, nullptr, 0, nullptr) == ERROR_SUCCESS) {
        UINT needed = 0, count = 0;
        DWORD rebootReasons = RmRebootReasonNone;
        DWORD res = api.RmGetList(session, &needed, &count, nullptr, &rebootReasons);
        if (res == ERROR_MORE_DATA && needed > 0) {
            std::vector<RM_PROCESS_INFO> procs(needed + 8);
            count = static_cast<UINT>(procs.size());
            if (api.RmGetList(session, &needed, &count, procs.data(), &rebootReasons) == ERROR_SUCCESS) {
                for (UINT i = 0; i < count; ++i) {
                    DWORD pid = procs[i].Process.dwProcessId;
                    if (pid == ::GetCurrentProcessId()) continue;
                    outCandidatePids.insert(pid);
                    ProcessMeta meta = QueryProcessMeta(pid, devMap);
                    if (opts.skip_critical_processes && meta.critical) continue;

                    // Inspect this candidate PID's mapped views right away only when scanOnly;
                    // during active unlock, check exact handles first and scan virtual memory only if needed!
                    size_t before = locks.size();
                    if (scanOnly) {
                        ScanProcessVirtualMemoryWin(pid, meta, target, devMap, opts.include_subpaths,
                            UnlockLayer::Layer1_FastProbe, false, locks);
                    }

                    // Record RM entry as well if no mapped view was found yet (handles resolved below)
                    if (locks.size() == before) {
                        LockEntry e;
                        e.pid = pid;
                        e.process_name = meta.name;
                        e.process_path = meta.path;
                        e.kind = LockKind::RestartManager;
                        e.discovered_by = UnlockLayer::Layer1_FastProbe;
                        e.match_method = MatchMethod::RestartManager;
                        e.handle_or_address = 0;
                        e.locked_path = detail::WideToUtf8(target.display_path);
                        e.detail = "Restart Manager: " + detail::WideToUtf8(procs[i].strAppName);
                        e.is_critical_process = meta.critical;
                        locks.push_back(std::move(e));
                    }
                }
            }
        }
    }
    api.RmEndSession(session);

    // If Restart Manager found candidate PIDs, query ONLY each candidate PID's own handle table
    // via ProcessHandleInformation (class 51, Win8+/10/11) to avoid snapping the 100k+ global OS handle table!
    if (!outCandidatePids.empty()) {
        SafeHandleNameQuerier querier;
        auto& ntApi = nt::NtApi::Get();
        std::map<DWORD, ScopedHandle> procCache;
        std::map<USHORT, int> typeKindCache; // 1 = File, 2 = Section, 0 = other
        std::vector<BYTE> typeBuf(1024);

        auto inspectCandidateHandle = [&](DWORD pid, HANDLE hProc, HANDLE hVal, USHORT objTypeIdx) {
            ScopedHandle hDup;
            if (!::DuplicateHandle(hProc, hVal, ::GetCurrentProcess(), hDup.Put(), 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                return;
            }
            int kind = -1;
            auto itT = typeKindCache.find(objTypeIdx);
            if (itT != typeKindCache.end()) {
                kind = itT->second;
            } else if (ntApi.NtQueryObject) {
                if (NT_SUCCESS(ntApi.NtQueryObject(hDup.Get(), nt::ObjectTypeInformation, typeBuf.data(), static_cast<ULONG>(typeBuf.size()), nullptr))) {
                    auto* oti = reinterpret_cast<nt::OBJECT_TYPE_INFORMATION*>(typeBuf.data());
                    if (oti->Name.Buffer) {
                        if (_wcsicmp(oti->Name.Buffer, L"File") == 0) kind = 1;
                        else if (_wcsicmp(oti->Name.Buffer, L"Section") == 0) kind = 2;
                        else kind = 0;
                        typeKindCache[objTypeIdx] = kind;
                    }
                }
            }
            if (kind == 1) {
                bool matched = false;
                bool inodeChecked = false;
                MatchMethod mm = MatchMethod::CanonicalPath;
                std::wstring devPath;
                if (target.has_file_id && !target.is_directory) {
                    BY_HANDLE_FILE_INFORMATION bhfi{};
                    if (::GetFileInformationByHandle(hDup.Get(), &bhfi)) {
                        inodeChecked = true;
                        uint64_t idx = (static_cast<uint64_t>(bhfi.nFileIndexHigh) << 32) | bhfi.nFileIndexLow;
                        if (bhfi.dwVolumeSerialNumber == target.volume_serial && idx == target.file_index) {
                            matched = true;
                            mm = MatchMethod::ExactInode;
                        }
                    }
                }
                if (!matched && !inodeChecked && querier.Query(hDup.Get(), devPath, opts.handle_query_timeout_ms)) {
                    detail::DevicePathToDrivePathW(devPath, devMap);
                    if (detail::PathContainsW(target.canonical_path, devPath, opts.include_subpaths) ||
                        detail::PathContainsW(target.display_path, devPath, opts.include_subpaths)) {
                        matched = true;
                    }
                }
                if (matched) {
                    ProcessMeta meta = QueryProcessMeta(pid, devMap);
                    LockEntry e;
                    e.pid = pid;
                    e.process_name = meta.name;
                    e.process_path = meta.path;
                    e.kind = LockKind::FileHandle;
                    e.discovered_by = UnlockLayer::Layer1_FastProbe;
                    e.match_method = mm;
                    e.handle_or_address = reinterpret_cast<uint64_t>(hVal);
                    e.locked_path = devPath.empty() ? detail::WideToUtf8(target.display_path) : detail::WideToUtf8(devPath);
                    e.detail = "File handle (targeted via Restart Manager)";
                    e.is_critical_process = meta.critical;
                    locks.push_back(std::move(e));
                }
            } else if (kind == 2 && ntApi.NtQuerySection) {
                nt::SECTION_BASIC_INFORMATION sbi{};
                if (NT_SUCCESS(ntApi.NtQuerySection(hDup.Get(), nt::SectionBasicInformation, &sbi, sizeof(sbi), nullptr)) &&
                    (sbi.Attributes & SEC_FILE)) {
                    LPVOID pView = ::MapViewOfFile(hDup.Get(), FILE_MAP_READ, 0, 0, 1);
                    if (pView) {
                        wchar_t mapBuf[1024] = {0};
                        DWORD n = ::GetMappedFileNameW(::GetCurrentProcess(), pView, mapBuf, 1024);
                        ::UnmapViewOfFile(pView);
                        if (n > 0) {
                            std::wstring mapPath(mapBuf, n);
                            detail::DevicePathToDrivePathW(mapPath, devMap);
                            if (detail::PathContainsW(target.canonical_path, mapPath, opts.include_subpaths) ||
                                detail::PathContainsW(target.display_path, mapPath, opts.include_subpaths)) {
                                ProcessMeta meta = QueryProcessMeta(pid, devMap);
                                LockEntry e;
                                e.pid = pid;
                                e.process_name = meta.name;
                                e.process_path = meta.path;
                                e.kind = LockKind::MemoryMapSection;
                                e.discovered_by = UnlockLayer::Layer1_FastProbe;
                                e.match_method = MatchMethod::CanonicalPath;
                                e.handle_or_address = reinterpret_cast<uint64_t>(hVal);
                                e.locked_path = detail::WideToUtf8(mapPath);
                                e.detail = "MMF Section handle (SEC_FILE)";
                                e.is_critical_process = meta.critical;
                                locks.push_back(std::move(e));
                            }
                        }
                    }
                }
            }
        };

        std::set<DWORD> fallbackPids;
        if (ntApi.NtQueryInformationProcess) {
            std::vector<BYTE> procBuf(128 * 1024);
            for (DWORD pid : outCandidatePids) {
                ScopedHandle hProc(::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE, FALSE, pid));
                if (!hProc) {
                    hProc.Reset(::OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid));
                }
                if (!hProc) continue;

                bool okProc = false;
                ULONG sz = static_cast<ULONG>(procBuf.size());
                for (int attempt = 0; attempt < 4; ++attempt) {
                    procBuf.resize(sz);
                    ULONG retLen = 0;
                    NTSTATUS st = ntApi.NtQueryInformationProcess(hProc.Get(), 51 /*ProcessHandleInformation*/, procBuf.data(), sz, &retLen);
                    if (NT_SUCCESS(st)) {
                        auto* snap = reinterpret_cast<nt::PROCESS_HANDLE_SNAPSHOT_INFORMATION_W*>(procBuf.data());
                        for (ULONG_PTR i = 0; i < snap->NumberOfHandles; ++i) {
                            const auto& he = snap->Handles[i];
                            inspectCandidateHandle(pid, hProc.Get(), he.HandleValue, static_cast<USHORT>(he.ObjectTypeIndex));
                        }
                        okProc = true;
                        break;
                    }
                    if (st == nt::kStatusInfoLengthMismatch || st == nt::kStatusBufferOverflow) {
                        sz = (retLen > sz) ? (retLen + 16384) : (sz * 2);
                        continue;
                    }
                    break;
                }
                if (!okProc) fallbackPids.insert(pid);
            }
        } else {
            fallbackPids = outCandidatePids;
        }

        if (!fallbackPids.empty()) {
            std::vector<BYTE> localBuf;
            std::vector<BYTE>& buf = sharedHandleBuf ? *sharedHandleBuf : localBuf;
            if (!buf.empty() || QuerySystemHandlesEx(buf)) {
                auto* info = reinterpret_cast<nt::SYSTEM_HANDLE_INFORMATION_EX*>(buf.data());
                for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
                    const auto& h = info->Handles[i];
                    DWORD pid = static_cast<DWORD>(h.UniqueProcessId);
                    if (fallbackPids.find(pid) == fallbackPids.end()) continue;
                    auto itP = procCache.find(pid);
                    if (itP == procCache.end()) {
                        itP = procCache.emplace(pid, ScopedHandle(::OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid))).first;
                    }
                    if (!itP->second) continue;
                    inspectCandidateHandle(pid, itP->second.Get(), reinterpret_cast<HANDLE>(h.HandleValue), h.ObjectTypeIndex);
                }
            }
        }
        if (!scanOnly) {
            bool hasFileHandle = false;
            bool hasMmfSection = false;
            for (const auto& l : locks) {
                if (l.kind == LockKind::FileHandle) hasFileHandle = true;
                else if (l.kind == LockKind::MemoryMapSection) hasMmfSection = true;
            }
            if (!hasFileHandle || hasMmfSection) {
                for (DWORD pid : outCandidatePids) {
                    ProcessMeta meta = QueryProcessMeta(pid, devMap);
                    if (opts.skip_critical_processes && meta.critical) continue;
                    ScanProcessVirtualMemoryWin(pid, meta, target, devMap, opts.include_subpaths,
                        UnlockLayer::Layer1_FastProbe, false, locks);
                }
            }
        }
    }

    return locks;
}

// Layer 2: Full System Handle & Section Table Scan (parallelized per-PID via C++20 coroutines)
inline std::vector<LockEntry> ScanLayer2_HandleTable(
    const detail::TargetIdentityWin& target,
    const std::map<std::wstring, std::wstring>& devMap,
    const ScanOptions& opts,
    std::set<DWORD>& outHandleHolderPids,
    std::vector<BYTE>* sharedHandleBuf = nullptr)
{
    std::vector<LockEntry> locks;
    std::vector<BYTE> localBuf;
    std::vector<BYTE>& buf = sharedHandleBuf ? *sharedHandleBuf : localBuf;
    if (buf.empty() && !QuerySystemHandlesEx(buf)) return locks;

    auto* info = reinterpret_cast<nt::SYSTEM_HANDLE_INFORMATION_EX*>(buf.data());
    auto& ntApi = nt::NtApi::Get();
    DWORD selfPid = ::GetCurrentProcessId();

    // Fast pre-pass: discover the OS ObjectTypeIndex for "File" and "Section" using our own handles
    // (avoids querying ObjectTypeInformation across thousands of unrelated Event/Key/Mutant handles!)
    USHORT fileTypeIndex = 0xFFFF;
    USHORT sectionTypeIndex = 0xFFFF;
    {
        ScopedHandle hNul(::CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
        ScopedHandle hSec(::CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READONLY, 0, 4096, nullptr));
        // Re-query handles or inspect self handles in existing snapshot? Better: probe first few handles
        // in snapshot to learn File & Section type indices cheaply if not yet known.
        std::map<USHORT, int> seen;
        std::vector<BYTE> typeBuf(1024);
        std::map<DWORD, ScopedHandle> probeProcs;
        for (ULONG_PTR i = 0; i < info->NumberOfHandles && (fileTypeIndex == 0xFFFF || sectionTypeIndex == 0xFFFF); ++i) {
            const auto& h = info->Handles[i];
            if (seen.count(h.ObjectTypeIndex)) continue;
            DWORD pid = static_cast<DWORD>(h.UniqueProcessId);
            if (pid == 0 || pid == 4) continue;
            auto itP = probeProcs.find(pid);
            if (itP == probeProcs.end()) {
                itP = probeProcs.emplace(pid, ScopedHandle(::OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid))).first;
            }
            if (!itP->second) continue;
            ScopedHandle hDup;
            if (!::DuplicateHandle(itP->second.Get(), reinterpret_cast<HANDLE>(h.HandleValue),
                ::GetCurrentProcess(), hDup.Put(), 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                continue;
            }
            if (ntApi.NtQueryObject && NT_SUCCESS(ntApi.NtQueryObject(hDup.Get(), nt::ObjectTypeInformation, typeBuf.data(), static_cast<ULONG>(typeBuf.size()), nullptr))) {
                auto* oti = reinterpret_cast<nt::OBJECT_TYPE_INFORMATION*>(typeBuf.data());
                if (oti->Name.Buffer) {
                    if (_wcsicmp(oti->Name.Buffer, L"File") == 0) {
                        fileTypeIndex = h.ObjectTypeIndex;
                        seen[h.ObjectTypeIndex] = 1;
                    } else if (_wcsicmp(oti->Name.Buffer, L"Section") == 0) {
                        sectionTypeIndex = h.ObjectTypeIndex;
                        seen[h.ObjectTypeIndex] = 2;
                    } else {
                        seen[h.ObjectTypeIndex] = 0;
                    }
                }
            }
        }
    }

    // Bucket only File & Section handles by PID (single fast O(N) pass)
    struct RawHandleRef {
        ULONG_PTR handleValue;
        ULONG     grantedAccess;
        bool      isSection;
    };
    struct PidBucket {
        DWORD                     pid = 0;
        std::vector<RawHandleRef> handles;
    };

    std::map<DWORD, size_t> pidToIdx;
    std::vector<PidBucket> buckets;
    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& h = info->Handles[i];
        DWORD pid = static_cast<DWORD>(h.UniqueProcessId);
        if (pid == 0 || pid == 4 || pid == selfPid) continue;
        bool isFile = (fileTypeIndex != 0xFFFF && h.ObjectTypeIndex == fileTypeIndex);
        bool isSec  = (sectionTypeIndex != 0xFFFF && h.ObjectTypeIndex == sectionTypeIndex);
        if (!isFile && !isSec) continue;

        auto it = pidToIdx.find(pid);
        if (it == pidToIdx.end()) {
            size_t idx = buckets.size();
            pidToIdx[pid] = idx;
            buckets.push_back(PidBucket{ pid, {} });
            it = pidToIdx.find(pid);
        }
        buckets[it->second].handles.push_back(RawHandleRef{ h.HandleValue, h.GrantedAccess, isSec });
    }

    struct BucketResult {
        DWORD                  pid = 0;
        bool                   hasHolder = false;
        std::vector<LockEntry> locks;
    };

    // Execute per-PID handle & section verification in parallel across C++20 coroutine lanes!
    auto perPidResults = parallel::RunCoroParallel<PidBucket, BucketResult>(
        buckets,
        opts.parallel,
        opts.max_concurrency,
        []() { return std::make_unique<SafeHandleNameQuerier>(); },
        [&](std::unique_ptr<SafeHandleNameQuerier>& querier, const PidBucket& b) -> BucketResult {
            BucketResult res;
            res.pid = b.pid;
            ProcessMeta meta = QueryProcessMeta(b.pid, devMap);
            if (opts.skip_critical_processes && meta.critical) return res;

            ScopedHandle hProc(::OpenProcess(PROCESS_DUP_HANDLE, FALSE, b.pid));
            if (!hProc) return res;

            bool hasMatchingSection = false;
            for (const auto& hr : b.handles) {
                ScopedHandle hDup;
                if (!::DuplicateHandle(hProc.Get(), reinterpret_cast<HANDLE>(hr.handleValue),
                    ::GetCurrentProcess(), hDup.Put(), 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                    continue;
                }

                if (!hr.isSection) {
                    bool matched = false;
                    bool inodeChecked = false;
                    MatchMethod mm = MatchMethod::CanonicalPath;
                    std::wstring devPath;

                    if (target.has_file_id && !target.is_directory) {
                        ScopedHandle hMapProbe(::CreateFileMappingW(hDup.Get(), nullptr, PAGE_READONLY, 0, 0, nullptr));
                        bool isDev = (!hMapProbe && ::GetLastError() == ERROR_BAD_EXE_FORMAT);
                        hMapProbe.Reset();
                        if (!isDev) {
                            BY_HANDLE_FILE_INFORMATION bhfi{};
                            if (::GetFileInformationByHandle(hDup.Get(), &bhfi)) {
                                inodeChecked = true;
                                uint64_t idx = (static_cast<uint64_t>(bhfi.nFileIndexHigh) << 32) | bhfi.nFileIndexLow;
                                if (bhfi.dwVolumeSerialNumber == target.volume_serial && idx == target.file_index) {
                                    matched = true;
                                    mm = MatchMethod::ExactInode;
                                }
                            }
                        }
                    }

                    if (!matched && !inodeChecked && querier->Query(hDup.Get(), devPath, opts.handle_query_timeout_ms)) {
                        detail::DevicePathToDrivePathW(devPath, devMap);
                        if (detail::PathContainsW(target.canonical_path, devPath, opts.include_subpaths) ||
                            detail::PathContainsW(target.display_path, devPath, opts.include_subpaths)) {
                            matched = true;
                        }
                    }

                    if (matched) {
                        res.hasHolder = true;
                        LockEntry e;
                        e.pid = b.pid;
                        e.process_name = meta.name;
                        e.process_path = meta.path;
                        e.kind = target.is_directory ? LockKind::CurrentDirectory : LockKind::FileHandle;
                        e.discovered_by = UnlockLayer::Layer2_HandleScan;
                        e.match_method = mm;
                        e.handle_or_address = static_cast<uint64_t>(hr.handleValue);
                        e.locked_path = devPath.empty() ? detail::WideToUtf8(target.display_path) : detail::WideToUtf8(devPath);
                        e.detail = "System handle table (GrantedAccess=" + json::Hex64(hr.grantedAccess) + ")";
                        e.is_critical_process = meta.critical;
                        res.locks.push_back(std::move(e));
                    }
                } else if (ntApi.NtQuerySection) {
                    nt::SECTION_BASIC_INFORMATION sbi{};
                    if (NT_SUCCESS(ntApi.NtQuerySection(hDup.Get(), nt::SectionBasicInformation, &sbi, sizeof(sbi), nullptr)) &&
                        (sbi.Attributes & SEC_FILE)) {
                        LPVOID pView = ::MapViewOfFile(hDup.Get(), FILE_MAP_READ, 0, 0, 1);
                        if (pView) {
                            wchar_t mapBuf[1024] = {0};
                            DWORD n = ::GetMappedFileNameW(::GetCurrentProcess(), pView, mapBuf, 1024);
                            ::UnmapViewOfFile(pView);
                            if (n > 0) {
                                std::wstring mapPath(mapBuf, n);
                                detail::DevicePathToDrivePathW(mapPath, devMap);
                                if (detail::PathContainsW(target.canonical_path, mapPath, opts.include_subpaths) ||
                                    detail::PathContainsW(target.display_path, mapPath, opts.include_subpaths)) {
                                    res.hasHolder = true;
                                    hasMatchingSection = true;
                                    LockEntry e;
                                    e.pid = b.pid;
                                    e.process_name = meta.name;
                                    e.process_path = meta.path;
                                    e.kind = LockKind::MemoryMapSection;
                                    e.discovered_by = UnlockLayer::Layer2_HandleScan;
                                    e.match_method = MatchMethod::CanonicalPath;
                                    e.handle_or_address = static_cast<uint64_t>(hr.handleValue);
                                    e.region_size = static_cast<uint64_t>(sbi.Size.QuadPart);
                                    e.locked_path = detail::WideToUtf8(mapPath);
                                    e.detail = "MMF Section handle (SEC_FILE)";
                                    e.is_critical_process = meta.critical;
                                    res.locks.push_back(std::move(e));
                                }
                            }
                        }
                    }
                }
            }

            if (hasMatchingSection) {
                ScanProcessVirtualMemoryWin(b.pid, meta, target, devMap, opts.include_subpaths,
                    UnlockLayer::Layer2_HandleScan, false, res.locks);
            }
            return res;
        });

    for (auto& r : perPidResults) {
        if (r.hasHolder) outHandleHolderPids.insert(r.pid);
        for (auto& l : r.locks) locks.push_back(std::move(l));
    }

    return locks;
}

// Layer 3: Full-Process Virtual Memory Scan (parallelized per-PID via C++20 coroutines!)
// Catches ORPHAN MMF views whose file & section handles were already closed!
inline std::vector<LockEntry> ScanLayer3_OrphanMemoryMaps(
    const detail::TargetIdentityWin& target,
    const std::map<std::wstring, std::wstring>& devMap,
    const ScanOptions& opts,
    const std::set<DWORD>& knownHandleHolderPids)
{
    std::vector<LockEntry> locks;
    DWORD selfPid = ::GetCurrentProcessId();
    ScopedHandle hSnap(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!hSnap) return locks;

    std::vector<DWORD> pids;
    pids.reserve(256);
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (::Process32FirstW(hSnap.Get(), &pe)) {
        do {
            DWORD pid = pe.th32ProcessID;
            if (pid == 0 || pid == 4 || pid == selfPid) continue;
            if (opts.skip_critical_processes && IsCriticalProcessWin(pid, detail::WideToUtf8(pe.szExeFile))) continue;
            pids.push_back(pid);
        } while (::Process32NextW(hSnap.Get(), &pe));
    }

    const bool scanImages = target.is_directory || (DetectPeKindWin(target) != PeKind::Normal);
    auto perPidLocks = parallel::RunCoroParallel<DWORD, std::vector<LockEntry>>(
        pids,
        opts.parallel,
        opts.max_concurrency,
        []() { return 0; },
        [&](int&, DWORD pid) -> std::vector<LockEntry> {
            std::vector<LockEntry> local;
            ProcessMeta meta = QueryProcessMeta(pid, devMap);
            if (opts.skip_critical_processes && meta.critical) return local;
            bool isOrphanCandidate = (knownHandleHolderPids.find(pid) == knownHandleHolderPids.end());
            ScanProcessVirtualMemoryWin(pid, meta, target, devMap, opts.include_subpaths,
                UnlockLayer::Layer3_MemoryMapScan, isOrphanCandidate, local, scanImages);
            return local;
        });

    for (auto& vec : perPidLocks) {
        for (auto& l : vec) locks.push_back(std::move(l));
    }
    return locks;
}

// Layer 4: PE Modules (.dll / .exe) & Kernel Driver Services (.sys) (parallelized per-PID)
inline std::vector<LockEntry> ScanLayer4_ModulesAndServices(
    const detail::TargetIdentityWin& target,
    const std::map<std::wstring, std::wstring>& devMap,
    const ScanOptions& opts)
{
    std::vector<LockEntry> locks;
    PeKind peKind = DetectPeKindWin(target);
    DWORD selfPid = ::GetCurrentProcessId();

    // 4a. Running EXEs & loaded DLLs
    if (target.is_directory || peKind == PeKind::Exe || peKind == PeKind::Dll || peKind == PeKind::Unknown) {
        std::vector<DWORD> pids;
        pids.reserve(256);
        ScopedHandle hSnap(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        if (hSnap) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (::Process32FirstW(hSnap.Get(), &pe)) {
                do {
                    DWORD pid = pe.th32ProcessID;
                    if (pid == 0 || pid == 4 || pid == selfPid) continue;
                    if (opts.skip_critical_processes && IsCriticalProcessWin(pid, detail::WideToUtf8(pe.szExeFile))) continue;
                    pids.push_back(pid);
                } while (::Process32NextW(hSnap.Get(), &pe));
            }
        }

        auto perPidMods = parallel::RunCoroParallel<DWORD, std::vector<LockEntry>>(
            pids,
            opts.parallel,
            opts.max_concurrency,
            []() { return 0; },
            [&](int&, DWORD pid) -> std::vector<LockEntry> {
                std::vector<LockEntry> local;
                bool metaLoaded = false;
                ProcessMeta meta;
                auto ensureMeta = [&]() -> bool {
                    if (!metaLoaded) {
                        meta = QueryProcessMeta(pid, devMap);
                        metaLoaded = true;
                    }
                    return !(opts.skip_critical_processes && meta.critical);
                };

                if (target.is_directory || peKind == PeKind::Exe || peKind == PeKind::Unknown) {
                    if (!ensureMeta()) return local;
                    if (!meta.path.empty()) {
                        std::wstring wExe = detail::Utf8ToWide(meta.path);
                        if (detail::PathContainsW(target.canonical_path, wExe, opts.include_subpaths) ||
                            detail::PathContainsW(target.display_path, wExe, opts.include_subpaths)) {
                            LockEntry e;
                            e.pid = pid;
                            e.process_name = meta.name;
                            e.process_path = meta.path;
                            e.kind = LockKind::ExecutableImage;
                            e.discovered_by = UnlockLayer::Layer4_ModuleService;
                            e.match_method = MatchMethod::CanonicalPath;
                            e.handle_or_address = 0;
                            e.locked_path = meta.path;
                            e.detail = "Running executable image";
                            e.is_critical_process = meta.critical;
                            local.push_back(std::move(e));
                            return local;
                        }
                    }
                }

                if (target.is_directory || peKind == PeKind::Dll || peKind == PeKind::Unknown) {
                    ScopedHandle hModSnap(::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
                    if (!hModSnap) return local;
                    MODULEENTRY32W me{};
                    me.dwSize = sizeof(me);
                    if (::Module32FirstW(hModSnap.Get(), &me)) {
                        do {
                            std::wstring modPath(me.szExePath);
                            if (detail::PathContainsW(target.canonical_path, modPath, opts.include_subpaths) ||
                                detail::PathContainsW(target.display_path, modPath, opts.include_subpaths)) {
                                if (!ensureMeta()) return local;
                                LockEntry e;
                                e.pid = pid;
                                e.process_name = meta.name;
                                e.process_path = meta.path;
                                e.kind = LockKind::LoadedModule;
                                e.discovered_by = UnlockLayer::Layer4_ModuleService;
                                e.match_method = MatchMethod::CanonicalPath;
                                e.handle_or_address = reinterpret_cast<uintptr_t>(me.modBaseAddr);
                                e.region_size = static_cast<uint64_t>(me.modBaseSize);
                                e.locked_path = detail::WideToUtf8(modPath);
                                e.detail = "Loaded DLL (" + detail::WideToUtf8(me.szModule) + ")";
                                e.is_critical_process = meta.critical;
                                local.push_back(std::move(e));
                            }
                        } while (::Module32NextW(hModSnap.Get(), &me));
                    }
                }
                return local;
            });

        for (auto& vec : perPidMods) {
            for (auto& l : vec) locks.push_back(std::move(l));
        }
    }

    // 4b. Kernel Driver Services (.sys)
    if (target.is_directory || peKind == PeKind::Sys) {
        SC_HANDLE hScm = ::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
        if (hScm) {
            DWORD bytesNeeded = 0, svcCount = 0, resume = 0;
            ::EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE,
                nullptr, 0, &bytesNeeded, &svcCount, &resume, nullptr);
            if (bytesNeeded > 0) {
                std::vector<BYTE> svcBuf(bytesNeeded);
                if (::EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE,
                    svcBuf.data(), bytesNeeded, &bytesNeeded, &svcCount, &resume, nullptr)) {
                    auto* svcs = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(svcBuf.data());
                    for (DWORD i = 0; i < svcCount; ++i) {
                        SC_HANDLE hSvc = ::OpenServiceW(hScm, svcs[i].lpServiceName, SERVICE_QUERY_CONFIG);
                        if (!hSvc) continue;
                        DWORD cfgNeed = 0;
                        ::QueryServiceConfigW(hSvc, nullptr, 0, &cfgNeed);
                        if (cfgNeed > 0) {
                            std::vector<BYTE> cfgBuf(cfgNeed);
                            auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
                            if (::QueryServiceConfigW(hSvc, cfg, cfgNeed, &cfgNeed) && cfg->lpBinaryPathName) {
                                std::wstring binPath = cfg->lpBinaryPathName;
                                detail::DevicePathToDrivePathW(binPath, devMap);
                                if (detail::StartsWithNoCaseW(binPath, L"system32\\")) {
                                    wchar_t winDir[MAX_PATH] = {0};
                                    if (::GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
                                        binPath = std::wstring(winDir) + L"\\" + binPath;
                                    }
                                }
                                if (detail::PathContainsW(target.canonical_path, binPath, opts.include_subpaths) ||
                                    detail::PathContainsW(target.display_path, binPath, opts.include_subpaths)) {
                                    LockEntry e;
                                    e.pid = 4;
                                    e.process_name = detail::WideToUtf8(svcs[i].lpServiceName);
                                    e.process_path = detail::WideToUtf8(binPath);
                                    e.kind = LockKind::KernelService;
                                    e.discovered_by = UnlockLayer::Layer4_ModuleService;
                                    e.match_method = MatchMethod::ServiceConfig;
                                    e.handle_or_address = 0;
                                    e.locked_path = detail::WideToUtf8(binPath);
                                    e.detail = "Active kernel driver service: " + e.process_name;
                                    e.is_critical_process = false;
                                    locks.push_back(std::move(e));
                                }
                            }
                        }
                        ::CloseServiceHandle(hSvc);
                    }
                }
            }
            ::CloseServiceHandle(hScm);
        }
    }

    return locks;
}

// Apply unlock actions for a batch of locks in optimal order:
// 1. Unmap views (MemoryMapView) first so sections/files drop references cleanly
// 2. Close MMF Section handles (MemoryMapSection)
// 3. Close File / Directory handles (FileHandle / CurrentDirectory)
// 4. Unload LoadedModule (.dll) via multi-pass LdrUnloadDll
// 5. Stop KernelService (.sys)
// 6. Terminate ExecutableImage (.exe) if allowed
inline void ExecuteUnlockBatchWin(
    const std::vector<LockEntry>& batch,
    const UnlockOptions& opts,
    std::vector<UnlockActionResult>& outActions)
{
    auto priority = [](LockKind k) -> int {
        switch (k) {
            case LockKind::MemoryMapView:    return 1;
            case LockKind::MemoryMapSection: return 2;
            case LockKind::FileHandle:       return 3;
            case LockKind::CurrentDirectory: return 3;
            case LockKind::LoadedModule:     return 4;
            case LockKind::KernelService:    return 5;
            case LockKind::ExecutableImage:  return 6;
            case LockKind::RestartManager:   return 7;
            default:                         return 8;
        }
    };

    std::vector<LockEntry> ordered = batch;
    std::sort(ordered.begin(), ordered.end(), [&](const LockEntry& a, const LockEntry& b) {
        return priority(a.kind) < priority(b.kind);
    });

    for (const auto& entry : ordered) {
        if (!MatchesPidFilter(entry.pid, opts.target_pids)) continue;
        // Skip pure informational RestartManager rows (exact handles/views were already extracted or handled in Layer 2/3)
        if (entry.kind == LockKind::RestartManager) continue;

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
            case LockKind::MemoryMapView:
                res.action = "unmap_view";
                res.success = UnmapRemoteViewWin(entry.pid, entry.handle_or_address, err);
                res.error_message = err;
                break;

            case LockKind::MemoryMapSection:
            case LockKind::FileHandle:
            case LockKind::CurrentDirectory:
                res.action = "close_handle";
                res.success = CloseRemoteHandleWin(entry.pid, reinterpret_cast<HANDLE>(static_cast<uintptr_t>(entry.handle_or_address)), err);
                res.error_message = err;
                break;

            case LockKind::LoadedModule:
                res.success = UnloadRemoteModuleWin(entry.pid, entry.handle_or_address,
                    opts.max_unload_passes, opts.force_unmap_library, res.action, err);
                res.error_message = err;
                break;

            case LockKind::KernelService:
                res.action = "stop_service";
                res.success = StopKernelServiceWin(entry.process_name, err);
                res.error_message = err;
                break;

            case LockKind::ExecutableImage:
                if (opts.allow_terminate_exe || opts.allow_terminate_process) {
                    res.action = "terminate_process";
                    res.success = TerminateProcessGracefullyWin(entry.pid, err);
                    res.error_message = err;
                } else {
                    res.action = "skipped_exe_termination";
                    res.success = false;
                    res.error_message = "Target is a running executable; enable allow_terminate_exe or --kill to stop it";
                }
                break;

            default:
                continue;
        }
        outActions.push_back(std::move(res));
    }
}

inline UnlockReport RunWindowsEngine(const std::string& path, const UnlockOptions& opts, bool scanOnly) {
    auto t0 = std::chrono::steady_clock::now();
    UnlockReport report;
    report.target_path = path;
    report.mode_used = opts.scan.mode;

    ScopedPrivilege debugPriv(SE_DEBUG_NAME);
    if (!IsProcessElevated()) {
        report.warnings.push_back("Not running as Administrator; handles/MMF views in elevated or other-user processes may be inaccessible.");
    }

    detail::TargetIdentityWin target = detail::ResolveTargetWin(path, opts.scan.follow_symlinks);
    report.exists = target.exists;
    report.is_directory = target.is_directory;
    report.canonical_path = detail::WideToUtf8(target.canonical_path);
    if (!target.exists) {
        report.warnings.push_back("Target path does not exist on disk.");
        report.target_unlocked = true;
        report.elapsed_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
        return report;
    }

    report.initially_locked = !IsTargetUnlockedWin(target);
    static const auto devMap = detail::BuildDeviceDriveMapW();

    auto notify = [&](UnlockLayer l, int pct, const std::string& msg) {
        if (opts.scan.progress_cb) opts.scan.progress_cb(l, pct, msg);
    };

    std::set<DWORD> knownHandlePids;

    // Determine active layers from mode + layers_mask
    uint32_t mask = opts.scan.layers_mask;
    if (opts.scan.mode == UnlockMode::Fast) {
        mask &= (UnlockLayer::Layer1_FastProbe | UnlockLayer::Layer4_ModuleService | UnlockLayer::Layer5_ProcessKill);
    }

    auto maybeStopEarly = [&]() -> bool {
        if (scanOnly) return false;
        if (opts.scan.mode == UnlockMode::Auto && opts.stop_on_file_unlocked) {
            if (IsTargetUnlockedWin(target)) {
                report.target_unlocked = true;
                return true;
            }
        }
        return false;
    };

    std::vector<BYTE> sharedHandleBuf;

    // --- LAYER 1: Fast Probe (Restart Manager + targeted PID handles/views) ---
    if (HasLayer(mask, UnlockLayer::Layer1_FastProbe)) {
        notify(UnlockLayer::Layer1_FastProbe, 15, "Layer 1: Restart Manager & targeted fast probe...");
        report.layers_executed.push_back(UnlockLayer::Layer1_FastProbe);
        std::set<DWORD> rmPids;
        auto l1 = ScanLayer1_FastProbe(target, devMap, opts.scan, rmPids, &sharedHandleBuf, scanOnly);
        knownHandlePids.insert(rmPids.begin(), rmPids.end());
        DeduplicateAndAppend(report.discovered_locks, l1);
        if (!scanOnly && !l1.empty()) {
            ExecuteUnlockBatchWin(l1, opts, report.actions);
            if (maybeStopEarly()) {
                notify(UnlockLayer::Layer1_FastProbe, 100, "Unlocked cleanly in Layer 1 (Fast Probe)!");
                report.elapsed_ms = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
                return report;
            }
        }
    }

    // --- LAYER 2: Full System Handle & Section Table Scan ---
    if (HasLayer(mask, UnlockLayer::Layer2_HandleScan)) {
        notify(UnlockLayer::Layer2_HandleScan, 40, "Layer 2: Scanning system handle & MMF section table...");
        report.layers_executed.push_back(UnlockLayer::Layer2_HandleScan);
        auto l2 = ScanLayer2_HandleTable(target, devMap, opts.scan, knownHandlePids, &sharedHandleBuf);
        DeduplicateAndAppend(report.discovered_locks, l2);
        if (!scanOnly && !l2.empty()) {
            ExecuteUnlockBatchWin(l2, opts, report.actions);
            if (maybeStopEarly()) {
                notify(UnlockLayer::Layer2_HandleScan, 100, "Unlocked cleanly in Layer 2 (Handle & Section Table)!");
                report.elapsed_ms = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
                return report;
            }
        }
    }

    // --- LAYER 3: Full-Process Virtual Memory Scan (Orphan MMF Views!) ---
    if (HasLayer(mask, UnlockLayer::Layer3_MemoryMapScan)) {
        notify(UnlockLayer::Layer3_MemoryMapScan, 68, "Layer 3: Deep scanning all processes for orphan MMF views...");
        report.layers_executed.push_back(UnlockLayer::Layer3_MemoryMapScan);
        std::set<DWORD> l3Skip = scanOnly ? knownHandlePids : std::set<DWORD>{};
        auto l3 = ScanLayer3_OrphanMemoryMaps(target, devMap, opts.scan, l3Skip);
        DeduplicateAndAppend(report.discovered_locks, l3);
        if (!scanOnly && !l3.empty()) {
            ExecuteUnlockBatchWin(l3, opts, report.actions);
            if (maybeStopEarly()) {
                notify(UnlockLayer::Layer3_MemoryMapScan, 100, "Unlocked cleanly in Layer 3 (Orphan MMF View Scan)!");
                report.elapsed_ms = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
                return report;
            }
        }
    }

    // --- LAYER 4: PE Modules (.dll/.exe) & Kernel Services (.sys) ---
    if (HasLayer(mask, UnlockLayer::Layer4_ModuleService)) {
        notify(UnlockLayer::Layer4_ModuleService, 85, "Layer 4: Checking loaded DLLs, executables, and kernel services...");
        report.layers_executed.push_back(UnlockLayer::Layer4_ModuleService);
        auto l4 = ScanLayer4_ModulesAndServices(target, devMap, opts.scan);
        DeduplicateAndAppend(report.discovered_locks, l4);
        if (!scanOnly && !l4.empty()) {
            ExecuteUnlockBatchWin(l4, opts, report.actions);
            if (maybeStopEarly()) {
                notify(UnlockLayer::Layer4_ModuleService, 100, "Unlocked cleanly in Layer 4 (Modules & Services)!");
                report.elapsed_ms = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
                return report;
            }
        }
    }

    // --- LAYER 5: Optional Process Termination Escalation ---
    report.target_unlocked = IsTargetUnlockedWin(target);
    if (!scanOnly && !report.target_unlocked && opts.allow_terminate_process && HasLayer(mask, UnlockLayer::Layer5_ProcessKill)) {
        notify(UnlockLayer::Layer5_ProcessKill, 94, "Layer 5: Escalating to graceful/forced process termination...");
        report.layers_executed.push_back(UnlockLayer::Layer5_ProcessKill);
        std::set<DWORD> killed;
        for (const auto& lock : report.discovered_locks) {
            if (lock.pid == 0 || lock.pid == 4 || killed.count(lock.pid)) continue;
            if (!MatchesPidFilter(lock.pid, opts.target_pids)) continue;
            if (lock.is_critical_process && opts.scan.skip_critical_processes) continue;
            killed.insert(lock.pid);
            UnlockActionResult res;
            res.entry = lock;
            res.action = opts.dry_run ? "dry_run" : "terminate_process";
            if (opts.dry_run) {
                res.success = true;
            } else {
                std::string err;
                res.success = TerminateProcessGracefullyWin(lock.pid, err);
                res.error_message = err;
            }
            report.actions.push_back(std::move(res));
        }
        report.target_unlocked = IsTargetUnlockedWin(target);
    }

    notify(UnlockLayer::None, 100, report.target_unlocked ? "Complete: target unlocked." : "Complete.");
    report.elapsed_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    return report;
}

inline bool IsBeforeVistaWin() {
    static const bool kBeforeVista = []() -> bool {
        HMODULE hNt = ::GetModuleHandleW(L"ntdll.dll");
        if (hNt) {
            using FnRtlGetVersion = NTSTATUS(WINAPI*)(PRTL_OSVERSIONINFOW);
            auto fn = reinterpret_cast<FnRtlGetVersion>(::GetProcAddress(hNt, "RtlGetVersion"));
            if (fn) {
                RTL_OSVERSIONINFOW rovi{};
                rovi.dwOSVersionInfoSize = sizeof(rovi);
                if (fn(&rovi) == 0) {
                    return rovi.dwMajorVersion < 6;
                }
            }
        }
        return false;
    }();
    return kBeforeVista;
}

// Malformed / unacceptable-name directory path formatter:
//   - Always append trailing '\' (e.g. \\?\C:\con\ or \\?\C:\foo \)
//   - On pre-Vista (Windows XP / 2003), directories ending with '.' require appending ".\" (e.g. \\?\C:\foo..\)
inline std::wstring FormatMalformedDirPathWin(const std::wstring& extendedDirPath) {
    std::wstring path = extendedDirPath;
    if (!path.empty()) {
        if (IsBeforeVistaWin() && path.back() == L'.') {
            path += L".\\";
        } else if (path.back() != L'\\') {
            path += L'\\';
        }
    }
    return path;
}

// Recursive delete with support for unacceptable-name files (\\?\, trailing dots/spaces, reserved names)
inline bool DeletePathRawWin(const detail::TargetIdentityWin& target, std::string& errOut) {
    if (!target.exists) return true;
    if (!target.is_directory) {
        ::SetFileAttributesW(target.extended_path.c_str(), FILE_ATTRIBUTE_NORMAL);
        if (::DeleteFileW(target.extended_path.c_str())) return true;
        errOut = FormatWinError(::GetLastError());
        return false;
    }

    std::deque<std::wstring> dirs;
    dirs.push_back(target.extended_path);
    while (!dirs.empty()) {
        std::wstring cur = dirs.front();
        std::wstring pat = cur;
        if (!pat.empty() && pat.back() != L'\\') pat += L'\\';
        pat += L'*';
        WIN32_FIND_DATAW fd{};
        HANDLE hFind = ::FindFirstFileW(pat.c_str(), &fd);
        if (hFind == INVALID_HANDLE_VALUE) {
            // Try with malformed dir formatted path (handles '.' ending on XP)
            std::wstring altPat = FormatMalformedDirPathWin(cur) + L"*";
            hFind = ::FindFirstFileW(altPat.c_str(), &fd);
        }
        if (hFind == INVALID_HANDLE_VALUE) {
            errOut = FormatWinError(::GetLastError());
            return false;
        }
        int subDirCnt = 0;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            std::wstring child = cur;
            if (!child.empty() && child.back() != L'\\') child += L'\\';
            child += fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                // Do not recurse into reparse points (junctions/symlinks); remove the link directly
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                    std::wstring linkDir = FormatMalformedDirPathWin(child);
                    ::SetFileAttributesW(linkDir.c_str(), FILE_ATTRIBUTE_NORMAL);
                    if (!::RemoveDirectoryW(linkDir.c_str())) {
                        ::RemoveDirectoryW(child.c_str());
                    }
                } else {
                    ++subDirCnt;
                    dirs.push_front(child);
                }
            } else {
                ::SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (!::DeleteFileW(child.c_str())) {
                    errOut = FormatWinError(::GetLastError());
                    ::FindClose(hFind);
                    return false;
                }
            }
        } while (::FindNextFileW(hFind, &fd));
        ::FindClose(hFind);

        if (subDirCnt == 0) {
            // Malformed directory removal: append '\' (or ".\" if ending in '.' on pre-Vista)
            std::wstring dirDel = FormatMalformedDirPathWin(cur);
            ::SetFileAttributesW(dirDel.c_str(), FILE_ATTRIBUTE_NORMAL);
            if (!::RemoveDirectoryW(dirDel.c_str())) {
                // Fallback without trailing backslash if needed
                ::SetFileAttributesW(cur.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (!::RemoveDirectoryW(cur.c_str())) {
                    errOut = FormatWinError(::GetLastError());
                    return false;
                }
            }
            dirs.pop_front();
        }
    }
    return true;
}

inline bool MovePathRawWin(const std::string& srcUtf8, const std::string& dstUtf8, std::string& errOut) {
    std::wstring src = detail::MakeExtendedPathW(detail::Utf8ToWide(srcUtf8));
    std::wstring dst = detail::MakeExtendedPathW(detail::Utf8ToWide(dstUtf8));
    if (::MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING)) {
        return true;
    }
    errOut = FormatWinError(::GetLastError());
    return false;
}

} // namespace win
} // namespace unlocker

#endif // _WIN32
