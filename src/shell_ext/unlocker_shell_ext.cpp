/*
  unlocker -- Native Windows Explorer COM Shell Extension (IShellExtInit + IContextMenu)
  CLSID: {8E4F7C1A-5B29-4A91-9D3E-6C1F2A8B4E10}
  Supports files, folders, directory backgrounds, and multi-file selection.
  Launches sibling unlocker-gui.exe (or unlocker.exe) with the selected target(s).
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#if defined(_WIN32)

#ifndef NOMINMAX
#  define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <strsafe.h>

#include <atomic>
#include <cmath>
#include <string>
#include <vector>

#ifdef _MSC_VER
#  pragma comment(lib, "shell32.lib")
#  pragma comment(lib, "ole32.lib")
#  pragma comment(lib, "advapi32.lib")
#  pragma comment(lib, "user32.lib")
#endif

namespace {

// {8E4F7C1A-5B29-4A91-9D3E-6C1F2A8B4E10}
const CLSID CLSID_UnlockerShellExt =
    { 0x8e4f7c1a, 0x5b29, 0x4a91, { 0x9d, 0x3e, 0x6c, 0x1f, 0x2a, 0x8b, 0x4e, 0x10 } };

constexpr const wchar_t* kClsidStr = L"{8E4F7C1A-5B29-4A91-9D3E-6C1F2A8B4E10}";
constexpr const wchar_t* kHandlerName = L"UnlockerShellExt";

HINSTANCE g_hInst = nullptr;
std::atomic<long> g_cDllRef{ 0 };

enum MenuCmdId : UINT {
    CMD_OPEN_UI = 0,
    CMD_COUNT = 1
};

std::wstring GetDllDirectory() {
    wchar_t buf[MAX_PATH] = {0};
    DWORD n = ::GetModuleFileNameW(g_hInst, buf, MAX_PATH);
    std::wstring p(buf, n);
    size_t pos = p.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"." : p.substr(0, pos);
}

bool SetRegStr(HKEY root, const std::wstring& key, const wchar_t* valName, const std::wstring& val) {
    HKEY hKey = nullptr;
    if (::RegCreateKeyExW(root, key.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc = ::RegSetValueExW(hKey, valName, 0, REG_SZ,
        reinterpret_cast<const BYTE*>(val.c_str()),
        static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t)));
    ::RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

std::wstring LocalizedMenuLabel(size_t count) {
    LANGID lid = ::GetUserDefaultUILanguage();
    WORD prim = PRIMARYLANGID(lid);
    WORD sub  = SUBLANGID(lid);
    std::wstring base = L"Unlocker";
    if (prim == LANG_CHINESE) {
        if (sub == SUBLANG_CHINESE_TRADITIONAL || sub == SUBLANG_CHINESE_HONGKONG || sub == SUBLANG_CHINESE_MACAU) {
            base = L"Unlocker \u89E3\u9396"; // Unlocker 解鎖
        } else {
            base = L"\u89E3\u9664\u5360\u7528 (Unlocker)"; // 解除占用 (Unlocker)
        }
    } else if (prim == LANG_JAPANESE) {
        base = L"Unlocker \u3067\u30ED\u30C3\u30AF\u89E3\u9664";
    } else if (prim == LANG_KOREAN) {
        base = L"Unlocker \uC7A0\uAE08 \uD574\uC81C";
    } else if (prim == LANG_SPANISH) {
        base = L"Desbloquear con Unlocker";
    } else if (prim == LANG_GERMAN) {
        base = L"Mit Unlocker entsperren";
    } else {
        base = L"Unlocker";
    }
    if (count > 1) {
        base += L" (" + std::to_wstring(count) + L")";
    }
    return base;
}

// Create a 4x4 supersampled anti-aliased 32-bit premultiplied ARGB AI-gradient padlock bitmap for Explorer menu
HBITMAP CreateMenuPadlockBitmap() {
    int W = ::GetSystemMetrics(SM_CXSMICON);
    int H = ::GetSystemMetrics(SM_CYSMICON);
    if (W < 16) W = 16;
    if (H < 16) H = 16;

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth       = W;
    bmi.bmiHeader.biHeight      = -H; // top-down
    bmi.bmiHeader.biPlanes      = 1;
    bmi.bmiHeader.biBitCount    = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    uint32_t* px = nullptr;
    HDC hdc = ::GetDC(nullptr);
    HBITMAP hBmp = ::CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, reinterpret_cast<void**>(&px), nullptr, 0);
    if (hdc) ::ReleaseDC(nullptr, hdc);
    if (!hBmp || !px) return nullptr;

    auto insideRoundedRect = [](float x, float y, float rx0, float ry0, float rx1, float ry1, float rad) -> bool {
        if (x < rx0 || x > rx1 || y < ry0 || y > ry1) return false;
        float cx = x, cy = y;
        if (x < rx0 + rad) cx = rx0 + rad;
        else if (x > rx1 - rad) cx = rx1 - rad;
        if (y < ry0 + rad) cy = ry0 + rad;
        else if (y > ry1 - rad) cy = ry1 - rad;
        float dx = x - cx, dy = y - cy;
        return (dx * dx + dy * dy) <= (rad * rad);
    };

    const int SS = 4;
    for (int y = 0; y < H; ++y) {
        for (int x = 0; x < W; ++x) {
            float sumA = 0, sumR = 0, sumG = 0, sumB = 0;
            for (int sy = 0; sy < SS; ++sy) {
                for (int sx = 0; sx < SS; ++sx) {
                    float u = (x + (sx + 0.5f) / SS) / static_cast<float>(W);
                    float v = (y + (sy + 0.5f) / SS) / static_cast<float>(H);

                    if (!insideRoundedRect(u, v, 0.04f, 0.04f, 0.96f, 0.96f, 0.24f)) {
                        continue;
                    }

                    // Diagonal AI gradient: #3b5bff -> #7c3aed -> #06b6d4
                    float t = (u + v) * 0.5f;
                    float r, g, b;
                    if (t < 0.52f) {
                        float k = t / 0.52f;
                        r = 0x3b + (0x7c - 0x3b) * k;
                        g = 0x5b + (0x3a - 0x5b) * k;
                        b = 0xff + (0xed - 0xff) * k;
                    } else {
                        float k = (t - 0.52f) / 0.48f;
                        r = 0x7c + (0x06 - 0x7c) * k;
                        g = 0x3a + (0xb6 - 0x3a) * k;
                        b = 0xed + (0xd4 - 0xed) * k;
                    }

                    // Unlocked shackle (top arc + left vertical stem)
                    float sdx = u - 0.5f, sdy = v - 0.37f;
                    float sdist = std::sqrt(sdx * sdx + sdy * sdy);
                    bool inArc = (v <= 0.38f && sdist >= 0.11f && sdist <= 0.22f && !(u > 0.62f && v > 0.28f));
                    bool inLeftStem = (u >= 0.28f && u <= 0.39f && v >= 0.37f && v <= 0.50f);
                    // Lock body
                    bool inBody = insideRoundedRect(u, v, 0.24f, 0.47f, 0.76f, 0.83f, 0.09f);
                    // Keyhole dot
                    float kdx = u - 0.50f, kdy = v - 0.65f;
                    bool inKeyhole = (kdx * kdx + kdy * kdy) <= (0.068f * 0.068f);

                    if ((inArc || inLeftStem || inBody) && !inKeyhole) {
                        r = 255.0f; g = 255.0f; b = 255.0f;
                    }

                    sumA += 1.0f;
                    sumR += r;
                    sumG += g;
                    sumB += b;
                }
            }
            float inv = 1.0f / static_cast<float>(SS * SS);
            float aNorm = sumA * inv;
            uint8_t a = static_cast<uint8_t>(aNorm * 255.0f + 0.5f);
            // Premultiplied RGB: average over samples (already weighted by coverage!)
            uint8_t pr = static_cast<uint8_t>(sumR * inv + 0.5f);
            uint8_t pg = static_cast<uint8_t>(sumG * inv + 0.5f);
            uint8_t pb = static_cast<uint8_t>(sumB * inv + 0.5f);
            px[y * W + x] = (static_cast<uint32_t>(a) << 24) | (static_cast<uint32_t>(pr) << 16) |
                            (static_cast<uint32_t>(pg) << 8) | static_cast<uint32_t>(pb);
        }
    }
    return hBmp;
}

class UnlockerContextMenu : public IShellExtInit, public IContextMenu {
public:
    UnlockerContextMenu() : refCount_(1), menuBmp_(CreateMenuPadlockBitmap()) { ++g_cDllRef; }
    ~UnlockerContextMenu() {
        if (menuBmp_) {
            ::DeleteObject(menuBmp_);
            menuBmp_ = nullptr;
        }
        --g_cDllRef;
    }

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IContextMenu)) {
            *ppv = static_cast<IContextMenu*>(this);
        } else if (IsEqualIID(riid, IID_IShellExtInit)) {
            *ppv = static_cast<IShellExtInit*>(this);
        } else {
            *ppv = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override {
        return static_cast<ULONG>(++refCount_);
    }

    IFACEMETHODIMP_(ULONG) Release() override {
        long c = --refCount_;
        if (c == 0) delete this;
        return static_cast<ULONG>(c);
    }

    // IShellExtInit
    IFACEMETHODIMP Initialize(PCIDLIST_ABSOLUTE pidlFolder, IDataObject* pDataObj, HKEY /*hKeyProgID*/) override {
        selectedPaths_.clear();

        if (pDataObj) {
            FORMATETC fe = { CF_HDROP, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            STGMEDIUM stm{};
            if (SUCCEEDED(pDataObj->GetData(&fe, &stm))) {
                HDROP hDrop = static_cast<HDROP>(::GlobalLock(stm.hGlobal));
                if (hDrop) {
                    UINT count = ::DragQueryFileW(hDrop, 0xFFFFFFFF, nullptr, 0);
                    for (UINT i = 0; i < count; ++i) {
                        UINT len = ::DragQueryFileW(hDrop, i, nullptr, 0);
                        if (len > 0) {
                            std::wstring path(len + 1, L'\0');
                            ::DragQueryFileW(hDrop, i, &path[0], len + 1);
                            path.resize(len);
                            selectedPaths_.push_back(std::move(path));
                        }
                    }
                    ::GlobalUnlock(stm.hGlobal);
                }
                ::ReleaseStgMedium(&stm);
            }
        } else if (pidlFolder) {
            wchar_t folderPath[MAX_PATH] = {0};
            if (::SHGetPathFromIDListW(pidlFolder, folderPath)) {
                selectedPaths_.emplace_back(folderPath);
            }
        }

        return selectedPaths_.empty() ? E_INVALIDARG : S_OK;
    }

    // IContextMenu: single clean top-level localized "Unlocker" entry with left padlock icon
    IFACEMETHODIMP QueryContextMenu(HMENU hMenu, UINT indexMenu, UINT idCmdFirst, UINT /*idCmdLast*/, UINT uFlags) override {
        if (uFlags & CMF_DEFAULTONLY) {
            return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 0);
        }

        std::wstring label = LocalizedMenuLabel(selectedPaths_.size());

        MENUITEMINFOW mii{};
        mii.cbSize = sizeof(mii);
        mii.fMask = MIIM_STRING | MIIM_ID | (menuBmp_ ? MIIM_BITMAP : 0);
        mii.wID = idCmdFirst + CMD_OPEN_UI;
        mii.dwTypeData = const_cast<LPWSTR>(label.c_str());
        mii.hbmpItem = menuBmp_;

        if (!::InsertMenuItemW(hMenu, indexMenu, TRUE, &mii)) {
            return HRESULT_FROM_WIN32(::GetLastError());
        }

        return MAKE_HRESULT(SEVERITY_SUCCESS, 0, static_cast<USHORT>(CMD_COUNT));
    }

    IFACEMETHODIMP InvokeCommand(LPCMINVOKECOMMANDINFO pici) override {
        if (!pici) return E_INVALIDARG;
        if (HIWORD(pici->lpVerb) != 0) return E_INVALIDARG;

        UINT cmd = LOWORD(pici->lpVerb);
        if (cmd != CMD_OPEN_UI) return E_INVALIDARG;

        std::wstring dir = GetDllDirectory();
        std::wstring guiExe = dir + L"\\unlocker-gui.exe";
        if (::GetFileAttributesW(guiExe.c_str()) == INVALID_FILE_ATTRIBUTES) {
            guiExe = dir + L"\\unlocker.exe";
        }

        for (const auto& p : selectedPaths_) {
            std::wstring params = L"\"" + p + L"\"";
            ::ShellExecuteW(pici->hwnd, L"open", guiExe.c_str(), params.c_str(), dir.c_str(), SW_SHOWNORMAL);
        }
        return S_OK;
    }

    IFACEMETHODIMP GetCommandString(UINT_PTR idCmd, UINT uType, UINT* /*pReserved*/, CHAR* pszName, UINT cchMax) override {
        if (idCmd != CMD_OPEN_UI) return E_INVALIDARG;
        const wchar_t* helpW = L"Inspect locking programs & files in Unlocker UI";
        if (uType == GCS_HELPTEXTW) {
            return ::StringCchCopyW(reinterpret_cast<LPWSTR>(pszName), cchMax, helpW);
        }
        if (uType == GCS_HELPTEXTA) {
            ::WideCharToMultiByte(CP_ACP, 0, helpW, -1, pszName, static_cast<int>(cchMax), nullptr, nullptr);
            return S_OK;
        }
        return E_INVALIDARG;
    }

private:
    std::atomic<long> refCount_;
    HBITMAP menuBmp_ = nullptr;
    std::vector<std::wstring> selectedPaths_;
};

class UnlockerClassFactory : public IClassFactory {
public:
    UnlockerClassFactory() : refCount_(1) { ++g_cDllRef; }
    ~UnlockerClassFactory() { --g_cDllRef; }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return static_cast<ULONG>(++refCount_); }
    IFACEMETHODIMP_(ULONG) Release() override {
        long c = --refCount_;
        if (c == 0) delete this;
        return static_cast<ULONG>(c);
    }

    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto* obj = new (std::nothrow) UnlockerContextMenu();
        if (!obj) return E_OUTOFMEMORY;
        HRESULT hr = obj->QueryInterface(riid, ppv);
        obj->Release();
        return hr;
    }

    IFACEMETHODIMP LockServer(BOOL fLock) override {
        if (fLock) ++g_cDllRef;
        else --g_cDllRef;
        return S_OK;
    }

private:
    std::atomic<long> refCount_;
};

} // namespace

BOOL APIENTRY DllMain(HINSTANCE hInstance, DWORD dwReason, LPVOID /*lpReserved*/) {
    if (dwReason == DLL_PROCESS_ATTACH) {
        g_hInst = hInstance;
        ::DisableThreadLibraryCalls(hInstance);
    }
    return TRUE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv) {
    if (!IsEqualCLSID(rclsid, CLSID_UnlockerShellExt)) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    auto* factory = new (std::nothrow) UnlockerClassFactory();
    if (!factory) return E_OUTOFMEMORY;
    HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}

STDAPI DllCanUnloadNow(void) {
    return (g_cDllRef.load() > 0) ? S_FALSE : S_OK;
}

STDAPI DllRegisterServer(void) {
    wchar_t dllPath[MAX_PATH] = {0};
    ::GetModuleFileNameW(g_hInst, dllPath, MAX_PATH);
    std::wstring clsidKey = std::wstring(L"Software\\Classes\\CLSID\\") + kClsidStr;
    // Register under HKCU (works without admin!)
    if (!SetRegStr(HKEY_CURRENT_USER, clsidKey, nullptr, L"Unlocker Explorer Shell Extension")) {
        return E_ACCESSDENIED;
    }
    SetRegStr(HKEY_CURRENT_USER, clsidKey + L"\\InprocServer32", nullptr, dllPath);
    SetRegStr(HKEY_CURRENT_USER, clsidKey + L"\\InprocServer32", L"ThreadingModel", L"Apartment");

    SetRegStr(HKEY_CURRENT_USER, std::wstring(L"Software\\Classes\\*\\shellex\\ContextMenuHandlers\\") + kHandlerName, nullptr, kClsidStr);
    SetRegStr(HKEY_CURRENT_USER, std::wstring(L"Software\\Classes\\Directory\\shellex\\ContextMenuHandlers\\") + kHandlerName, nullptr, kClsidStr);
    SetRegStr(HKEY_CURRENT_USER, std::wstring(L"Software\\Classes\\Directory\\Background\\shellex\\ContextMenuHandlers\\") + kHandlerName, nullptr, kClsidStr);

    ::SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    return S_OK;
}

STDAPI DllUnregisterServer(void) {
    ::RegDeleteTreeW(HKEY_CURRENT_USER, (std::wstring(L"Software\\Classes\\*\\shellex\\ContextMenuHandlers\\") + kHandlerName).c_str());
    ::RegDeleteTreeW(HKEY_CURRENT_USER, (std::wstring(L"Software\\Classes\\Directory\\shellex\\ContextMenuHandlers\\") + kHandlerName).c_str());
    ::RegDeleteTreeW(HKEY_CURRENT_USER, (std::wstring(L"Software\\Classes\\Directory\\Background\\shellex\\ContextMenuHandlers\\") + kHandlerName).c_str());
    ::RegDeleteTreeW(HKEY_CURRENT_USER, (std::wstring(L"Software\\Classes\\CLSID\\") + kClsidStr).c_str());

    ::SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    return S_OK;
}

#endif // _WIN32
