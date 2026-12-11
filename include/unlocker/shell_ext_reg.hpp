/*
  unlocker -- Windows Explorer Shell Extension & Context Menu Installer/Uninstaller
  Registers BOTH:
    1. Native COM Shell Extension DLL (unlocker_shell_ext.dll) if present beside the executable
       (supports multi-file selection, sub-menu: Unlock GUI / Fast Unlock / Deep Unlock / Force Delete)
    2. Direct Explorer verb fallback (Software\Classes\*\shell\Unlocker, Directory\shell\Unlocker,
       Directory\Background\shell\Unlocker) so right-click works cleanly even in per-user mode without UAC!
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#if defined(_WIN32)

#include "path_utils.hpp"

#ifndef NOMINMAX
#  define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>

#include <string>

#ifdef _MSC_VER
#  pragma comment(lib, "advapi32.lib")
#  pragma comment(lib, "shell32.lib")
#endif

namespace unlocker {
namespace shell_ext {

// Fixed CLSID for Unlocker COM IContextMenu Shell Extension:
// {8E4F7C1A-5B29-4A91-9D3E-6C1F2A8B4E10}
constexpr const wchar_t* kClsidString = L"{8E4F7C1A-5B29-4A91-9D3E-6C1F2A8B4E10}";
constexpr const wchar_t* kHandlerName = L"UnlockerShellExt";

struct InstallStatus {
    bool verb_installed = false;
    bool com_installed = false;
    bool per_machine = false;
    std::string gui_path;
    std::string cli_path;
    std::string dll_path;
};

inline std::wstring GetExecutableDirW() {
    wchar_t buf[MAX_PATH] = {0};
    DWORD n = ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring p(buf, n);
    size_t pos = p.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"." : p.substr(0, pos);
}

inline bool SetRegString(HKEY root, const std::wstring& subKey, const wchar_t* valueName, const std::wstring& data) {
    HKEY hKey = nullptr;
    LONG rc = ::RegCreateKeyExW(root, subKey.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr);
    if (rc != ERROR_SUCCESS) return false;
    rc = ::RegSetValueExW(hKey, valueName, 0, REG_SZ,
        reinterpret_cast<const BYTE*>(data.c_str()),
        static_cast<DWORD>((data.size() + 1) * sizeof(wchar_t)));
    ::RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

inline void DeleteRegTreeSafe(HKEY root, const std::wstring& subKey) {
    ::RegDeleteTreeW(root, subKey.c_str());
}

inline bool RegKeyExists(HKEY root, const std::wstring& subKey) {
    HKEY hKey = nullptr;
    if (::RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        ::RegCloseKey(hKey);
        return true;
    }
    return false;
}

inline InstallStatus QueryStatus() {
    InstallStatus st;
    std::wstring dir = GetExecutableDirW();
    std::wstring gui = dir + L"\\unlocker-gui.exe";
    std::wstring cli = dir + L"\\unlocker.exe";
    std::wstring dll = dir + L"\\unlocker_shell_ext.dll";
    if (::GetFileAttributesW(gui.c_str()) != INVALID_FILE_ATTRIBUTES) st.gui_path = detail::WideToUtf8(gui);
    if (::GetFileAttributesW(cli.c_str()) != INVALID_FILE_ATTRIBUTES) st.cli_path = detail::WideToUtf8(cli);
    if (::GetFileAttributesW(dll.c_str()) != INVALID_FILE_ATTRIBUTES) st.dll_path = detail::WideToUtf8(dll);

    if (RegKeyExists(HKEY_CURRENT_USER, L"Software\\Classes\\*\\shell\\Unlocker")) {
        st.verb_installed = true;
        st.per_machine = false;
    } else if (RegKeyExists(HKEY_LOCAL_MACHINE, L"Software\\Classes\\*\\shell\\Unlocker")) {
        st.verb_installed = true;
        st.per_machine = true;
    }

    std::wstring clsidKey = std::wstring(L"Software\\Classes\\CLSID\\") + kClsidString;
    if (RegKeyExists(HKEY_CURRENT_USER, clsidKey) || RegKeyExists(HKEY_LOCAL_MACHINE, clsidKey)) {
        st.com_installed = true;
    }
    return st;
}

// Install Explorer right-click menu (cascading submenu + optional COM shell extension DLL)
inline bool Install(bool perMachine, std::string& errOut) {
    HKEY root = perMachine ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    std::wstring dir = GetExecutableDirW();
    std::wstring guiExe = dir + L"\\unlocker-gui.exe";
    std::wstring cliExe = dir + L"\\unlocker.exe";
    std::wstring dllPath = dir + L"\\unlocker_shell_ext.dll";

    if (::GetFileAttributesW(guiExe.c_str()) == INVALID_FILE_ATTRIBUTES) {
        guiExe = cliExe; // fallback if only CLI exists
    }
    if (::GetFileAttributesW(guiExe.c_str()) == INVALID_FILE_ATTRIBUTES) {
        errOut = "Cannot locate unlocker-gui.exe or unlocker.exe in " + detail::WideToUtf8(dir);
        return false;
    }

    // 1. Register a single clean top-level "Unlocker" Explorer context menu entry
    //    Clicking it opens Unlocker UI to inspect locking programs & files first, then user confirms unlock.
    struct TargetSpec {
        const wchar_t* baseKey;
        const wchar_t* argToken;
    };
    const TargetSpec targets[] = {
        { L"Software\\Classes\\*\\shell\\Unlocker",                     L"\"%1\"" },
        { L"Software\\Classes\\Directory\\shell\\Unlocker",             L"\"%1\"" },
        { L"Software\\Classes\\Directory\\Background\\shell\\Unlocker", L"\"%V\"" }
    };

    for (const auto& t : targets) {
        // Clear any previous cascading submenu keys first
        DeleteRegTreeSafe(root, t.baseKey);
        if (!SetRegString(root, t.baseKey, nullptr, L"\u89E3\u9664\u5360\u7528 (Unlocker)")) {
            errOut = "Failed writing registry key (try per-user mode or run as Administrator)";
            return false;
        }
        SetRegString(root, t.baseKey, L"Icon", guiExe + L",0");
        SetRegString(root, std::wstring(t.baseKey) + L"\\command", nullptr,
            L"\"" + guiExe + L"\" " + t.argToken);
    }

    // 2. If unlocker_shell_ext.dll is present, register COM IContextMenu handler as well (enables multi-selection!)
    if (::GetFileAttributesW(dllPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
        std::wstring clsidKey = std::wstring(L"Software\\Classes\\CLSID\\") + kClsidString;
        SetRegString(root, clsidKey, nullptr, L"Unlocker Explorer Context Menu Extension");
        SetRegString(root, clsidKey + L"\\InprocServer32", nullptr, dllPath);
        SetRegString(root, clsidKey + L"\\InprocServer32", L"ThreadingModel", L"Apartment");

        SetRegString(root, std::wstring(L"Software\\Classes\\*\\shellex\\ContextMenuHandlers\\") + kHandlerName, nullptr, kClsidString);
        SetRegString(root, std::wstring(L"Software\\Classes\\Directory\\shellex\\ContextMenuHandlers\\") + kHandlerName, nullptr, kClsidString);
        SetRegString(root, std::wstring(L"Software\\Classes\\Directory\\Background\\shellex\\ContextMenuHandlers\\") + kHandlerName, nullptr, kClsidString);

        if (perMachine) {
            SetRegString(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved",
                kClsidString, L"Unlocker Shell Extension");
        }
    }

    ::SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    return true;
}

inline bool Uninstall(bool perMachine, std::string& errOut) {
    (void)errOut;
    HKEY root = perMachine ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;

    DeleteRegTreeSafe(root, L"Software\\Classes\\*\\shell\\Unlocker");
    DeleteRegTreeSafe(root, L"Software\\Classes\\Directory\\shell\\Unlocker");
    DeleteRegTreeSafe(root, L"Software\\Classes\\Directory\\Background\\shell\\Unlocker");

    DeleteRegTreeSafe(root, std::wstring(L"Software\\Classes\\*\\shellex\\ContextMenuHandlers\\") + kHandlerName);
    DeleteRegTreeSafe(root, std::wstring(L"Software\\Classes\\Directory\\shellex\\ContextMenuHandlers\\") + kHandlerName);
    DeleteRegTreeSafe(root, std::wstring(L"Software\\Classes\\Directory\\Background\\shellex\\ContextMenuHandlers\\") + kHandlerName);
    DeleteRegTreeSafe(root, std::wstring(L"Software\\Classes\\CLSID\\") + kClsidString);

    if (perMachine) {
        HKEY hApproved = nullptr;
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved",
            0, KEY_SET_VALUE, &hApproved) == ERROR_SUCCESS) {
            ::RegDeleteValueW(hApproved, kClsidString);
            ::RegCloseKey(hApproved);
        }
    }

    ::SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    return true;
}

} // namespace shell_ext
} // namespace unlocker

#endif // _WIN32
