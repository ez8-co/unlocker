/*
  unlocker-gui -- Native Windows 10/11 Modern Dark Desktop UI
  Features:
    - Windows 10/11 Immersive Dark Titlebar (DWM), Per-Monitor-V2 HiDPI, Segoe UI
    - Drag & Drop files/folders directly onto window
    - Native IFileOpenDialog (File & Folder picker)
    - Fast (Layer 1) / Deep (All + Orphan MMF) / Auto (Multi-Layer) mode selector
    - Async background engine worker with live progress bar & layer status
    - Rich Lock ListView highlighting ORPHAN MMF, Critical Process Shield, Match Accuracy
    - Row right-click menu (Unlock PID, Kill PID, Open Process Location, Copy Path)
    - 1-click Explorer Shell Extension Install/Uninstall toggle + UAC Elevation button
    - Launches cleanly from Explorer right-click Shell Extension (--auto-unlock / --auto-delete / --mode)
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#if defined(_WIN32)

#include "../../unlocker.hpp"
#include "../../include/unlocker/shell_ext_reg.hpp"
#include "i18n.hpp"
#include "web_ui.hpp"

#ifndef NOMINMAX
#  define NOMINMAX
#endif
#include <windows.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <d2d1.h>
#include <shellapi.h>
#include <shobjidl.h>

#include <atomic>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#ifdef _MSC_VER
#  pragma comment(lib, "comctl32.lib")
#  pragma comment(lib, "dwmapi.lib")
#  pragma comment(lib, "shell32.lib")
#  pragma comment(lib, "ole32.lib")
#  pragma comment(lib, "user32.lib")
#  pragma comment(lib, "gdi32.lib")
#endif

namespace {

constexpr UINT WM_APP_PROGRESS = WM_APP + 101;
constexpr UINT WM_APP_DONE     = WM_APP + 102;

enum CtrlId : int {
    IDC_EDIT_PATH    = 1001,
    IDC_BTN_FILE     = 1002,
    IDC_BTN_FOLDER   = 1003,
    IDC_BTN_SCAN     = 1004,
    IDC_COMBO_MODE   = 1005,
    IDC_CHK_FORCE    = 1006,
    IDC_CHK_KILL     = 1007,
    IDC_CHK_DRYRUN   = 1008,
    IDC_PROGRESS     = 1009,
    IDC_STATUS_LBL   = 1010,
    IDC_LIST_LOCKS   = 1011,
    IDC_BTN_UNLOCK   = 1012,
    IDC_BTN_DELETE   = 1013,
    IDC_BTN_RENAME   = 1014,
    IDC_BTN_MOVE     = 1015,
    IDC_BTN_KILL     = 1016,
    IDC_BTN_SHELLEXT = 1017,
    IDC_BTN_ELEVATE  = 1018,
    IDC_BTN_COPYJSON = 1019,
    IDC_LOG_EDIT     = 1020,
    IDC_COMBO_LANG   = 1021,
    IDC_BTN_LANG     = 1022,
    IDC_BTN_MIN      = 1023,
    IDC_BTN_CLOSE    = 1024,

    IDM_ROW_UNLOCK_PID = 2001,
    IDM_ROW_KILL_PID   = 2002,
    IDM_ROW_OPEN_LOC   = 2003,
    IDM_ROW_COPY_PATH  = 2004
};

// Modern Dark Palette
constexpr COLORREF kColBg        = RGB(248, 250, 252); // #F8FAFC (website light bg)
constexpr COLORREF kColSurface   = RGB(255, 255, 255); // #FFFFFF
constexpr COLORREF kColSurfaceHi = RGB(241, 245, 249); // #F1F5F9
constexpr COLORREF kColBorder    = RGB(229, 231, 235); // #E5E7EB
constexpr COLORREF kColText      = RGB(17, 24, 39);    // #111827
constexpr COLORREF kColMuted     = RGB(107, 114, 128); // #6B7280
constexpr COLORREF kColAccent    = RGB(59, 91, 255);   // #3B5BFF (AI gradient indigo)
constexpr COLORREF kColGreen     = RGB(16, 185, 129);  // #10B981
constexpr COLORREF kColPurple    = RGB(124, 58, 237);  // #7C3AED
constexpr COLORREF kColAmber     = RGB(217, 119, 6);   // #D97706
constexpr COLORREF kColDanger    = RGB(220, 38, 38);   // #DC2626

struct ProgressMsg {
    int percent;
    std::wstring text;
};

struct DoneMsg {
    bool isOp;
    unlocker::UnlockReport report;
    unlocker::OperationReport op;
};

struct AppState {
    HWND hwnd = nullptr;
    HWND editPath = nullptr;
    HWND btnFile = nullptr;
    HWND btnFolder = nullptr;
    HWND btnScan = nullptr;
    HWND comboMode = nullptr;
    HWND chkForce = nullptr;
    HWND chkKill = nullptr;
    HWND chkDryRun = nullptr;
    HWND progress = nullptr;
    HWND statusLbl = nullptr;
    HWND listView = nullptr;
    HWND btnUnlock = nullptr;
    HWND btnDelete = nullptr;
    HWND btnRename = nullptr;
    HWND btnMove = nullptr;
    HWND btnKill = nullptr;
    HWND btnShellExt = nullptr;
    HWND btnElevate = nullptr;
    HWND btnCopyJson = nullptr;
    HWND logEdit = nullptr;
    HWND comboLang = nullptr;
    HWND btnLang = nullptr;
    HWND btnMin = nullptr;
    HWND btnClose = nullptr;
    HICON appIcon = nullptr;
    std::wstring statusText = L"Ready — drop any file or folder here";

    unlocker::i18n::Lang lang = unlocker::i18n::Lang::En;

    HFONT fontUi = nullptr;
    HFONT fontBold = nullptr;
    HFONT fontMono = nullptr;
    HBRUSH brBg = nullptr;
    HBRUSH brSurface = nullptr;

    std::atomic<bool> busy{ false };
    unlocker::UnlockReport lastReport;
    std::string lastJson;

    // Startup flags (from Explorer Shell Extension)
    std::wstring initialPath;
    std::string autoAction; // "", "scan", "unlock", "delete"
    unlocker::UnlockMode initialMode = unlocker::UnlockMode::Auto;
};

AppState g_app;

void EnableDarkTitleBar(HWND hwnd) {
    BOOL dark = TRUE;
    // DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win11 / Win10 2004+)
    if (FAILED(::DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark)))) {
        ::DwmSetWindowAttribute(hwnd, 19, &dark, sizeof(dark));
    }
}

void AppendLog(const std::wstring& line) {
    int len = ::GetWindowTextLengthW(g_app.logEdit);
    ::SendMessageW(g_app.logEdit, EM_SETSEL, len, len);
    std::wstring withNl = line + L"\r\n";
    ::SendMessageW(g_app.logEdit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(withNl.c_str()));
}

void SetStatusText(const std::wstring& s) {
    g_app.statusText = s;
    ::SetWindowTextW(g_app.statusLbl, s.c_str());
    if (g_app.hwnd && g_app.lastReport.discovered_locks.empty()) {
        RECT cr{};
        ::GetClientRect(g_app.hwnd, &cr);
        RECT pillRc{ 18, 106, cr.right - 18, 136 };
        ::InvalidateRect(g_app.hwnd, &pillRc, FALSE);
    }
}

inline const unlocker::i18n::Strings& Tr() {
    return unlocker::i18n::GetStrings(g_app.lang);
}

void UpdateShellExtButtonLabel() {
    auto st = unlocker::shell_ext::QueryStatus();
    ::SetWindowTextW(g_app.btnShellExt, st.verb_installed ? Tr().btn_shell_on : Tr().btn_shell_off);
    ::InvalidateRect(g_app.btnShellExt, nullptr, TRUE);
}

void ApplyLanguage(unlocker::i18n::Lang newLang) {
    g_app.lang = newLang;
    const auto& s = Tr();

    ::SetWindowTextW(g_app.hwnd, unlocker::win::IsProcessElevated() ? s.win_title_admin : s.win_title);
    ::SendMessageW(g_app.editPath, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(s.cue_path));

    ::SetWindowTextW(g_app.btnFile, s.btn_file);
    ::SetWindowTextW(g_app.btnFolder, s.btn_folder);
    ::SetWindowTextW(g_app.btnScan, s.btn_scan);
    ::SetWindowTextW(g_app.btnUnlock, s.btn_unlock);
    ::SetWindowTextW(g_app.btnDelete, s.btn_delete);
    ::SetWindowTextW(g_app.btnRename, s.btn_rename);
    ::SetWindowTextW(g_app.btnMove, s.btn_move);
    ::SetWindowTextW(g_app.btnKill, s.btn_kill);
    ::SetWindowTextW(g_app.btnCopyJson, s.btn_copy_json);
    ::SetWindowTextW(g_app.btnElevate, s.btn_elevate);
    UpdateShellExtButtonLabel();
    if (g_app.lastReport.discovered_locks.empty()) {
        bool zh = (newLang == unlocker::i18n::Lang::ZhCN || newLang == unlocker::i18n::Lang::ZhTW);
        g_app.statusText = zh ? L"\u5C31\u7EEA \u2014 \u62D6\u5165\u4EFB\u610F\u6587\u4EF6\u6216\u6587\u4EF6\u5939\u5373\u53EF\u626B\u63CF" : L"Ready \u2014 drop any file or folder here";
    }
    if (g_app.listView) ::InvalidateRect(g_app.listView, nullptr, TRUE);
    if (g_app.hwnd) ::InvalidateRect(g_app.hwnd, nullptr, TRUE);

    ::SetWindowTextW(g_app.chkForce, s.chk_force);
    ::SetWindowTextW(g_app.chkKill, s.chk_kill);
    ::SetWindowTextW(g_app.chkDryRun, s.chk_dryrun);

    // Update Mode ComboBox preserving current selection
    LRESULT curMode = ::SendMessageW(g_app.comboMode, CB_GETCURSEL, 0, 0);
    if (curMode == CB_ERR) curMode = 0;
    ::SendMessageW(g_app.comboMode, CB_RESETCONTENT, 0, 0);
    ::SendMessageW(g_app.comboMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s.mode_auto));
    ::SendMessageW(g_app.comboMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s.mode_fast));
    ::SendMessageW(g_app.comboMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s.mode_deep));
    ::SendMessageW(g_app.comboMode, CB_SETCURSEL, curMode, 0);

    // Update ListView column headers
    const wchar_t* cols[] = { s.col_pid, s.col_process, s.col_kind, s.col_layer, s.col_accuracy, s.col_handle, s.col_detail };
    for (int i = 0; i < 7; ++i) {
        LVCOLUMNW col{};
        col.mask = LVCF_TEXT;
        col.pszText = const_cast<LPWSTR>(cols[i]);
        ListView_SetColumn(g_app.listView, i, &col);
    }

    if (!g_app.busy && g_app.lastReport.target_path.empty()) {
        SetStatusText(s.status_ready);
    }
    ::InvalidateRect(g_app.hwnd, nullptr, TRUE);
}

std::string GetTargetPathUtf8() {
    int len = ::GetWindowTextLengthW(g_app.editPath);
    if (len <= 0) return {};
    std::wstring ws(static_cast<size_t>(len + 1), L'\0');
    ::GetWindowTextW(g_app.editPath, &ws[0], len + 1);
    ws.resize(static_cast<size_t>(len));
    return unlocker::detail::Trim(unlocker::detail::WideToUtf8(ws));
}

unlocker::UnlockOptions BuildCurrentOptions(uint32_t singlePid = 0) {
    unlocker::UnlockOptions opts;
    LRESULT idx = ::SendMessageW(g_app.comboMode, CB_GETCURSEL, 0, 0);
    if (idx == 1) opts.scan.mode = unlocker::UnlockMode::Fast;
    else if (idx == 2) opts.scan.mode = unlocker::UnlockMode::Deep;
    else opts.scan.mode = unlocker::UnlockMode::Auto;

    opts.force_unmap_library     = true;
    opts.allow_terminate_process = false;
    opts.dry_run                 = false;
    if (singlePid > 0) opts.target_pids.push_back(singlePid);
    return opts;
}

void SetButtonsEnabled(bool enabled) {
    BOOL e = enabled ? TRUE : FALSE;
    ::EnableWindow(g_app.btnScan, e);
    ::EnableWindow(g_app.btnUnlock, e);
    ::EnableWindow(g_app.btnDelete, e);
    ::EnableWindow(g_app.btnRename, e);
    ::EnableWindow(g_app.btnMove, e);
    ::EnableWindow(g_app.btnKill, e);
}

void SetLockControlsVisible(bool hasLocks) {
    int sw = hasLocks ? SW_SHOW : SW_HIDE;
    ::ShowWindow(g_app.listView, sw);
    ::ShowWindow(g_app.btnUnlock, sw);
    ::ShowWindow(g_app.btnDelete, sw);
    ::ShowWindow(g_app.btnRename, sw);
    ::ShowWindow(g_app.btnMove, SW_HIDE);
    ::ShowWindow(g_app.btnKill, sw);
    ::ShowWindow(g_app.btnShellExt, SW_HIDE);
    if (g_app.btnElevate) {
        ::ShowWindow(g_app.btnElevate, SW_HIDE);
    }
    if (g_app.hwnd) {
        RECT wr{};
        ::GetWindowRect(g_app.hwnd, &wr);
        int targetH = hasLocks ? 410 : 156;
        int curW = wr.right - wr.left;
        if (curW < 520) curW = 580;
        ::SetWindowPos(g_app.hwnd, nullptr, 0, 0, curW, targetH, SWP_NOMOVE | SWP_NOZORDER);
        ::InvalidateRect(g_app.hwnd, nullptr, TRUE);
    }
}

void PopulateListView(const unlocker::UnlockReport& rep) {
    ListView_DeleteAllItems(g_app.listView);
    for (size_t i = 0; i < rep.discovered_locks.size(); ++i) {
        const auto& l = rep.discovered_locks[i];
        std::wstring pidStr = std::to_wstring(l.pid);
        std::wstring procStr = unlocker::detail::Utf8ToWide(l.process_name + (l.is_critical_process ? " [CRITICAL]" : ""));
        std::wstring kindStr = l.is_orphan_mmf
            ? L"ORPHAN MMF"
            : unlocker::detail::Utf8ToWide(unlocker::LockKindName(l.kind));
        std::wstring layerStr = unlocker::detail::Utf8ToWide(unlocker::UnlockLayerName(l.discovered_by));
        std::wstring accStr   = unlocker::detail::Utf8ToWide(unlocker::MatchMethodName(l.match_method));
        std::wstring addrStr  = unlocker::detail::Utf8ToWide(unlocker::json::Hex64(l.handle_or_address));
        std::wstring detailStr = unlocker::detail::Utf8ToWide(l.locked_path + (l.detail.empty() ? "" : (" — " + l.detail)));

        LVITEMW item{};
        item.mask = LVIF_TEXT | LVIF_PARAM;
        item.iItem = static_cast<int>(i);
        item.pszText = const_cast<LPWSTR>(pidStr.c_str());
        item.lParam = static_cast<LPARAM>(i);
        int row = ListView_InsertItem(g_app.listView, &item);
        ListView_SetItemText(g_app.listView, row, 1, const_cast<LPWSTR>(procStr.c_str()));
        ListView_SetItemText(g_app.listView, row, 2, const_cast<LPWSTR>(kindStr.c_str()));
        ListView_SetItemText(g_app.listView, row, 3, const_cast<LPWSTR>(layerStr.c_str()));
        ListView_SetItemText(g_app.listView, row, 4, const_cast<LPWSTR>(accStr.c_str()));
        ListView_SetItemText(g_app.listView, row, 5, const_cast<LPWSTR>(addrStr.c_str()));
        ListView_SetItemText(g_app.listView, row, 6, const_cast<LPWSTR>(detailStr.c_str()));
    }
}

void StartAsyncAction(const std::string& action, const std::string& dest = "", uint32_t singlePid = 0) {
    if (g_app.busy.exchange(true)) return;
    std::string path = GetTargetPathUtf8();
    if (path.empty()) {
        g_app.busy = false;
        SetStatusText(Tr().status_need_path);
        return;
    }

    auto opts = BuildCurrentOptions(singlePid);
    SetButtonsEnabled(false);
    {
        bool zh = (g_app.lang == unlocker::i18n::Lang::ZhCN || g_app.lang == unlocker::i18n::Lang::ZhTW);
        if (action == "unlock") {
            ::SetWindowTextW(g_app.btnUnlock, zh ? L"\u89E3\u9501\u4E2D..." : L"Unlocking...");
        } else if (action == "scan") {
            ::SetWindowTextW(g_app.btnScan, zh ? L"\u626B\u63CF\u4E2D..." : L"Scanning...");
        }
    }
    ::SendMessageW(g_app.progress, PBM_SETPOS, 5, 0);
    SetStatusText(std::wstring(Tr().status_running) + L" " + unlocker::detail::Utf8ToWide(action) + L"...");

    HWND hwnd = g_app.hwnd;
    std::thread([hwnd, action, path, dest, opts]() mutable {
        opts.scan.progress_cb = [hwnd](unlocker::UnlockLayer /*layer*/, int pct, const std::string& msg) {
            auto* pm = new ProgressMsg{ pct, unlocker::detail::Utf8ToWide(msg) };
            ::PostMessageW(hwnd, WM_APP_PROGRESS, 0, reinterpret_cast<LPARAM>(pm));
        };

        auto* done = new DoneMsg{};
        if (action == "scan") {
            done->isOp = false;
            done->report = unlocker::Scan(path, opts.scan);
        } else if (action == "unlock") {
            done->isOp = false;
            done->report = unlocker::Unlock(path, opts);
            if (!done->report.target_unlocked) {
                ::Sleep(80);
                auto rescan = unlocker::Scan(path, opts.scan);
                done->report.discovered_locks = std::move(rescan.discovered_locks);
                if (done->report.discovered_locks.empty() && !rescan.initially_locked) {
                    done->report.target_unlocked = true;
                }
            }
            if (done->report.target_unlocked) {
                done->report.discovered_locks.clear();
            }
        } else if (action == "delete") {
            done->isOp = true;
            done->op = unlocker::ForceDelete(path, opts);
            done->report = done->op.unlock_report;
        } else if (action == "rename") {
            done->isOp = true;
            done->op = unlocker::ForceRename(path, dest, opts);
            done->report = done->op.unlock_report;
        } else if (action == "move") {
            done->isOp = true;
            done->op = unlocker::ForceMove(path, dest, opts);
            done->report = done->op.unlock_report;
        } else if (action == "kill") {
            done->isOp = true;
            done->op = unlocker::KillLockingProcesses(path, opts);
            done->report = done->op.unlock_report;
        }
        ::PostMessageW(hwnd, WM_APP_DONE, 0, reinterpret_cast<LPARAM>(done));
    }).detach();
}

std::wstring PickPathDialog(bool pickFolder) {
    std::wstring result;
    IFileOpenDialog* pDlg = nullptr;
    if (SUCCEEDED(::CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_IFileOpenDialog, reinterpret_cast<void**>(&pDlg)))) {
        DWORD opts = 0;
        pDlg->GetOptions(&opts);
        opts |= FOS_FORCEFILESYSTEM | FOS_NOVALIDATE;
        if (pickFolder) opts |= FOS_PICKFOLDERS;
        pDlg->SetOptions(opts);
        if (SUCCEEDED(pDlg->Show(g_app.hwnd))) {
            IShellItem* pItem = nullptr;
            if (SUCCEEDED(pDlg->GetResult(&pItem))) {
                PWSTR pszPath = nullptr;
                if (SUCCEEDED(pItem->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath) {
                    result = pszPath;
                    ::CoTaskMemFree(pszPath);
                }
                pItem->Release();
            }
        }
        pDlg->Release();
    }
    return result;
}

// Simple Win32 text input dialog for Rename / Move
bool PromptInputText(HWND parent, const wchar_t* title, const wchar_t* prompt, std::wstring& outText) {
    // Use an in-memory lightweight dialog window
    struct PromptCtx {
        std::wstring result;
        bool ok = false;
        HWND edit = nullptr;
    } ctx;

    static const wchar_t* kPromptClass = L"UnlockerPromptWnd";
    static bool registered = false;
    if (!registered) {
        WNDCLASSW wc{};
        wc.lpfnWndProc = [](HWND h, UINT m, WPARAM w, LPARAM l) -> LRESULT {
            auto* c = reinterpret_cast<PromptCtx*>(::GetWindowLongPtrW(h, GWLP_USERDATA));
            if (m == WM_CREATE) {
                auto* cs = reinterpret_cast<CREATESTRUCTW*>(l);
                ::SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
                return 0;
            }
            if (m == WM_COMMAND) {
                if (LOWORD(w) == IDOK && c) {
                    int n = ::GetWindowTextLengthW(c->edit);
                    c->result.resize(static_cast<size_t>(n));
                    if (n > 0) ::GetWindowTextW(c->edit, &c->result[0], n + 1);
                    c->ok = true;
                    ::DestroyWindow(h);
                    return 0;
                }
                if (LOWORD(w) == IDCANCEL) {
                    ::DestroyWindow(h);
                    return 0;
                }
            }
            if (m == WM_CLOSE) { ::DestroyWindow(h); return 0; }
            return ::DefWindowProcW(h, m, w, l);
        };
        wc.hInstance = ::GetModuleHandleW(nullptr);
        wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        wc.lpszClassName = kPromptClass;
        ::RegisterClassW(&wc);
        registered = true;
    }

    RECT pr{};
    ::GetWindowRect(parent, &pr);
    int w = 440, h = 155;
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;

    HWND dlg = ::CreateWindowExW(WS_EX_DLGMODALFRAME, kPromptClass, title,
        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        x, y, w, h, parent, nullptr, ::GetModuleHandleW(nullptr), &ctx);

    HWND lbl = ::CreateWindowW(L"STATIC", prompt, WS_CHILD | WS_VISIBLE, 16, 14, 396, 22, dlg, nullptr, nullptr, nullptr);
    ctx.edit = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", outText.c_str(), WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 16, 40, 396, 26, dlg, nullptr, nullptr, nullptr);
    HWND bOk = ::CreateWindowW(L"BUTTON", Tr().dlg_ok, WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 240, 80, 82, 28, dlg, reinterpret_cast<HMENU>(IDOK), nullptr, nullptr);
    HWND bCn = ::CreateWindowW(L"BUTTON", Tr().dlg_cancel, WS_CHILD | WS_VISIBLE, 330, 80, 82, 28, dlg, reinterpret_cast<HMENU>(IDCANCEL), nullptr, nullptr);
    ::SendMessageW(lbl, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);
    ::SendMessageW(ctx.edit, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);
    ::SendMessageW(bOk, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);
    ::SendMessageW(bCn, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);
    ::SetFocus(ctx.edit);

    ::EnableWindow(parent, FALSE);
    MSG msg{};
    while (::IsWindow(dlg) && ::GetMessageW(&msg, nullptr, 0, 0)) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN) {
            ::SendMessageW(dlg, WM_COMMAND, IDOK, 0);
            continue;
        }
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            ::SendMessageW(dlg, WM_COMMAND, IDCANCEL, 0);
            continue;
        }
        ::TranslateMessage(&msg);
        ::DispatchMessageW(&msg);
    }
    ::EnableWindow(parent, TRUE);
    ::SetForegroundWindow(parent);

    if (ctx.ok) {
        outText = ctx.result;
        return true;
    }
    return false;
}

void CopyTextToClipboard(const std::string& utf8) {
    std::wstring w = unlocker::detail::Utf8ToWide(utf8);
    if (!::OpenClipboard(g_app.hwnd)) return;
    ::EmptyClipboard();
    size_t bytes = (w.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = ::GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hMem) {
        void* p = ::GlobalLock(hMem);
        if (p) {
            std::memcpy(p, w.c_str(), bytes);
            ::GlobalUnlock(hMem);
            ::SetClipboardData(CF_UNICODETEXT, hMem);
        }
    }
    ::CloseClipboard();
}

void LayoutControls(int W, int H) {
    const int pad = 18;

    // Header right buttons (y = 10)
    ::MoveWindow(g_app.btnClose, W - 40, 10, 28, 26, TRUE);
    ::MoveWindow(g_app.btnMin,   W - 70, 10, 28, 26, TRUE);
    ::MoveWindow(g_app.btnLang,  W - 144, 11, 66, 24, TRUE);

    // Input row (y = 56): borderless edit + embedded Browse inside rounded box + Scan button
    int scanW = 92;
    int browseW = 68;
    int boxRight = W - pad - scanW - 10;
    int editW = boxRight - (pad + 10) - browseW - 12;
    if (editW < 120) editW = 120;
    ::MoveWindow(g_app.editPath, pad + 10, 64, editW, 20, TRUE);
    ::MoveWindow(g_app.btnFile,  boxRight - browseW - 5, 60, browseW, 26, TRUE);
    ::MoveWindow(g_app.btnScan,  W - pad - scanW, 56, scanW, 34, TRUE);

    // Hidden legacy controls
    ::ShowWindow(g_app.btnFolder, SW_HIDE);
    ::ShowWindow(g_app.comboLang, SW_HIDE);
    ::ShowWindow(g_app.progress, SW_HIDE);
    ::ShowWindow(g_app.statusLbl, SW_HIDE);

    // Locked state list + bottom bar
    int y = 104;
    int actionH = 34;
    int listW = W - pad * 2;
    int listH = H - y - actionH - 22;
    if (listH < 80) listH = 80;
    ::MoveWindow(g_app.listView, pad, y, listW, listH, TRUE);
    ListView_SetColumnWidth(g_app.listView, 0, listW - 20);

    int ay = H - 46;
    ::MoveWindow(g_app.btnUnlock, pad, ay, 96, 32, TRUE);
    ::MoveWindow(g_app.btnKill,   W - pad - 100, ay, 100, 32, TRUE);
    ::MoveWindow(g_app.btnRename, W - pad - 100 - 88, ay, 82, 32, TRUE);
    ::MoveWindow(g_app.btnDelete, W - pad - 100 - 88 - 106, ay, 100, 32, TRUE);
}

static ID2D1Factory* g_d2dFactory = nullptr;
static ID2D1DCRenderTarget* g_d2dDcRt = nullptr;

inline D2D1_COLOR_F ToD2DColor(COLORREF c, float a = 1.0f) {
    return D2D1::ColorF(GetRValue(c) / 255.0f, GetGValue(c) / 255.0f, GetBValue(c) / 255.0f, a);
}

inline bool EnsureD2DRenderTarget(HDC hdc, const RECT& rc) {
    if (!g_d2dFactory) {
        if (FAILED(::D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &g_d2dFactory))) return false;
    }
    if (!g_d2dDcRt) {
        auto props = D2D1::RenderTargetProperties(
            D2D1_RENDER_TARGET_TYPE_DEFAULT,
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE),
            0, 0, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT);
        if (FAILED(g_d2dFactory->CreateDCRenderTarget(&props, &g_d2dDcRt))) return false;
    }
    RECT bindRc = rc;
    return SUCCEEDED(g_d2dDcRt->BindDC(hdc, &bindRc));
}

void DrawModernButton(const DRAWITEMSTRUCT* dis) {
    HDC hdc = dis->hDC;
    RECT rc = dis->rcItem;
    bool pressed = (dis->itemState & ODS_SELECTED) != 0;
    bool disabled = (dis->itemState & ODS_DISABLED) != 0;

    COLORREF fg = kColText;
    COLORREF border = kColBorder;
    bool drawBorder = true;

    if (EnsureD2DRenderTarget(hdc, rc)) {
        g_d2dDcRt->BeginDraw();
        g_d2dDcRt->Clear(ToD2DColor(kColBg));

        float w = static_cast<float>(rc.right - rc.left);
        float h = static_cast<float>(rc.bottom - rc.top);
        D2D1_ROUNDED_RECT rrect = D2D1::RoundedRect(D2D1::RectF(0.5f, 0.5f, w - 1.0f, h - 1.0f), 7.0f, 7.0f);

        if (!disabled && dis->CtlID == IDC_BTN_SCAN) {
            D2D1_GRADIENT_STOP stops[3] = {
                { 0.0f,  D2D1::ColorF(0x3B5BFF, 1.0f) },
                { 0.52f, D2D1::ColorF(0x7C3AED, 1.0f) },
                { 1.0f,  D2D1::ColorF(0x06B6D4, 1.0f) }
            };
            ID2D1GradientStopCollection* stopCol = nullptr;
            ID2D1LinearGradientBrush* gradBr = nullptr;
            if (SUCCEEDED(g_d2dDcRt->CreateGradientStopCollection(stops, 3, &stopCol))) {
                if (SUCCEEDED(g_d2dDcRt->CreateLinearGradientBrush(
                        D2D1::LinearGradientBrushProperties(D2D1::Point2F(0, 0), D2D1::Point2F(w, h)),
                        stopCol, &gradBr))) {
                    g_d2dDcRt->FillRoundedRectangle(rrect, gradBr);
                    gradBr->Release();
                }
                stopCol->Release();
            }
            fg = RGB(255, 255, 255);
            drawBorder = false;
        } else {
            COLORREF bg = kColSurface;
            switch (dis->CtlID) {
                case IDC_BTN_UNLOCK:
                    bg = pressed ? RGB(5, 150, 105) : kColGreen;
                    border = kColGreen;
                    fg = RGB(255, 255, 255);
                    drawBorder = false;
                    break;
                case IDC_BTN_DELETE:
                case IDC_BTN_KILL:
                    bg = pressed ? RGB(254, 226, 226) : RGB(254, 242, 242);
                    border = RGB(252, 165, 165);
                    fg = kColDanger;
                    break;
                case IDC_BTN_ELEVATE:
                    bg = RGB(255, 251, 235);
                    border = RGB(252, 211, 77);
                    fg = kColAmber;
                    break;
                default:
                    bg = pressed ? kColSurfaceHi : kColSurface;
                    break;
            }
            if (disabled) {
                bg = RGB(241, 245, 249);
                fg = RGB(156, 163, 175);
                border = RGB(229, 231, 235);
                drawBorder = true;
            }
            ID2D1SolidColorBrush* fillBr = nullptr;
            if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(bg), &fillBr))) {
                g_d2dDcRt->FillRoundedRectangle(rrect, fillBr);
                fillBr->Release();
            }
        }

        if (drawBorder) {
            ID2D1SolidColorBrush* penBr = nullptr;
            if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(border), &penBr))) {
                g_d2dDcRt->DrawRoundedRectangle(rrect, penBr, 1.0f);
                penBr->Release();
            }
        }
        if (g_d2dDcRt->EndDraw() == D2DERR_RECREATE_TARGET) {
            g_d2dDcRt->Release();
            g_d2dDcRt = nullptr;
        }
    }

    wchar_t text[128] = {0};
    ::GetWindowTextW(dis->hwndItem, text, 128);
    ::SetBkMode(hdc, TRANSPARENT);
    ::SetTextColor(hdc, fg);
    HGDIOBJ oldFont = ::SelectObject(hdc, (dis->CtlID == IDC_BTN_SCAN || dis->CtlID == IDC_BTN_UNLOCK) ? g_app.fontBold : g_app.fontUi);
    ::DrawTextW(hdc, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    ::SelectObject(hdc, oldFont);
}

void DrawLockCardItem(const DRAWITEMSTRUCT* dis) {
    HDC hdc = dis->hDC;
    RECT rc = dis->rcItem;
    bool selected = (dis->itemState & ODS_SELECTED) != 0;

    size_t idx = static_cast<size_t>(dis->itemData);
    if (idx >= g_app.lastReport.discovered_locks.size()) return;
    const auto& lock = g_app.lastReport.discovered_locks[idx];

    COLORREF badgeBg = RGB(239, 246, 255);
    COLORREF badgeFg = RGB(37, 99, 235);
    if (lock.is_critical_process) {
        badgeBg = RGB(254, 242, 242);
        badgeFg = kColDanger;
    } else if (lock.kind == unlocker::LockKind::LoadedModule || lock.kind == unlocker::LockKind::KernelService) {
        badgeBg = RGB(255, 251, 235);
        badgeFg = kColAmber;
    }

    float w = static_cast<float>(rc.right - rc.left);
    float h = static_cast<float>(rc.bottom - rc.top);

    if (EnsureD2DRenderTarget(hdc, rc)) {
        g_d2dDcRt->BeginDraw();
        g_d2dDcRt->Clear(ToD2DColor(kColBg));

        D2D1_ROUNDED_RECT cardRect = D2D1::RoundedRect(D2D1::RectF(2.0f, 3.0f, w - 2.0f, h - 3.0f), 8.0f, 8.0f);
        ID2D1SolidColorBrush* br = nullptr;
        if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(selected ? RGB(239, 246, 255) : kColSurface), &br))) {
            g_d2dDcRt->FillRoundedRectangle(cardRect, br);
            br->Release();
        }
        if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(selected ? RGB(147, 197, 253) : RGB(226, 232, 240)), &br))) {
            g_d2dDcRt->DrawRoundedRectangle(cardRect, br, 1.0f);
            br->Release();
        }

        // Badge pill
        D2D1_ROUNDED_RECT bRect = D2D1::RoundedRect(D2D1::RectF(w - 196.0f, 15.0f, w - 94.0f, 39.0f), 12.0f, 12.0f);
        if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(badgeBg), &br))) {
            g_d2dDcRt->FillRoundedRectangle(bRect, br);
            br->Release();
        }

        // Unlock pill
        D2D1_ROUNDED_RECT uRect = D2D1::RoundedRect(D2D1::RectF(w - 84.0f, 15.0f, w - 16.0f, 39.0f), 6.0f, 6.0f);
        if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(kColBg), &br))) {
            g_d2dDcRt->FillRoundedRectangle(uRect, br);
            br->Release();
        }
        if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(RGB(203, 213, 225)), &br))) {
            g_d2dDcRt->DrawRoundedRectangle(uRect, br, 1.0f);
            br->Release();
        }

        if (g_d2dDcRt->EndDraw() == D2DERR_RECREATE_TARGET) {
            g_d2dDcRt->Release();
            g_d2dDcRt = nullptr;
        }
    }

    HICON hIcon = nullptr;
    if (!lock.process_path.empty()) {
        std::wstring wp = unlocker::detail::Utf8ToWide(lock.process_path);
        SHFILEINFOW sfi{};
        if (::SHGetFileInfoW(wp.c_str(), 0, &sfi, sizeof(sfi), SHGFI_ICON | SHGFI_LARGEICON)) {
            hIcon = sfi.hIcon;
        }
    }
    int ix = rc.left + 14;
    int iy = rc.top + (rc.bottom - rc.top - 28) / 2;
    if (hIcon) {
        ::DrawIconEx(hdc, ix, iy, hIcon, 28, 28, 0, nullptr, DI_NORMAL);
        ::DestroyIcon(hIcon);
    }

    std::wstring procName = unlocker::detail::Utf8ToWide(lock.process_name);
    std::wstring pidText = L"PID " + std::to_wstring(lock.pid);
    ::SetBkMode(hdc, TRANSPARENT);
    ::SetTextColor(hdc, kColText);
    HGDIOBJ oldF = ::SelectObject(hdc, g_app.fontBold);
    RECT rName{ ix + 40, rc.top + 8, rc.right - 210, rc.top + 28 };
    ::DrawTextW(hdc, procName.c_str(), -1, &rName, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    ::SelectObject(hdc, g_app.fontUi);
    ::SetTextColor(hdc, kColMuted);
    RECT rPid{ ix + 40, rc.top + 27, rc.right - 210, rc.top + 45 };
    ::DrawTextW(hdc, pidText.c_str(), -1, &rPid, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    bool zh = (g_app.lang == unlocker::i18n::Lang::ZhCN || g_app.lang == unlocker::i18n::Lang::ZhTW);
    std::wstring kindStr;
    if (lock.is_orphan_mmf) {
        kindStr = zh ? L"\u5B64\u7ACB MMF" : L"Orphan MMF";
    } else if (zh) {
        switch (lock.kind) {
            case unlocker::LockKind::FileHandle:       kindStr = L"\u6587\u4EF6\u53E5\u67C4"; break;
            case unlocker::LockKind::CurrentDirectory: kindStr = L"\u76EE\u5F55\u5360\u7528"; break;
            case unlocker::LockKind::MemoryMapView:    kindStr = L"\u5185\u5B58\u6620\u5C04"; break;
            case unlocker::LockKind::MemoryMapSection: kindStr = L"\u5185\u5B58\u533A\u6BB5"; break;
            case unlocker::LockKind::LoadedModule:     kindStr = L"\u52A0\u8F7D\u6A21\u5757"; break;
            case unlocker::LockKind::ExecutableImage:  kindStr = L"\u8FD0\u884C\u7A0B\u5E8F"; break;
            case unlocker::LockKind::AdvisoryLock:     kindStr = L"\u6587\u4EF6\u9501"; break;
            case unlocker::LockKind::KernelService:    kindStr = L"\u5185\u6838\u670D\u52A1"; break;
            default: kindStr = unlocker::detail::Utf8ToWide(unlocker::LockKindName(lock.kind)); break;
        }
    } else {
        switch (lock.kind) {
            case unlocker::LockKind::FileHandle:       kindStr = L"File Handle"; break;
            case unlocker::LockKind::CurrentDirectory: kindStr = L"Dir / CWD"; break;
            case unlocker::LockKind::MemoryMapView:    kindStr = L"mmap View"; break;
            case unlocker::LockKind::MemoryMapSection: kindStr = L"Section"; break;
            case unlocker::LockKind::LoadedModule:     kindStr = L"Loaded DLL"; break;
            case unlocker::LockKind::ExecutableImage:  kindStr = L"Executable"; break;
            case unlocker::LockKind::AdvisoryLock:     kindStr = L"File Lock"; break;
            case unlocker::LockKind::KernelService:    kindStr = L"Kernel Svc"; break;
            default: kindStr = unlocker::detail::Utf8ToWide(unlocker::LockKindName(lock.kind)); break;
        }
    }
    ::SetTextColor(hdc, badgeFg);
    RECT rBadge{ rc.right - 196, rc.top + 15, rc.right - 94, rc.top + 39 };
    ::DrawTextW(hdc, kindStr.c_str(), -1, &rBadge, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    ::SetTextColor(hdc, kColText);
    RECT rUnlock{ rc.right - 84, rc.top + 15, rc.right - 16, rc.top + 39 };
    ::DrawTextW(hdc, zh ? L"\u89E3\u9501" : L"Unlock", -1, &rUnlock, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    ::SelectObject(hdc, oldF);
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            g_app.hwnd = hwnd;
            ::DragAcceptFiles(hwnd, TRUE);

            g_app.brBg      = ::CreateSolidBrush(kColBg);
            g_app.brSurface = ::CreateSolidBrush(kColSurface);
            g_app.fontUi    = ::CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
            g_app.fontBold  = ::CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
            g_app.fontMono  = ::CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");

            HINSTANCE hi = ::GetModuleHandleW(nullptr);
            auto mkBtn = [&](int id, const wchar_t* label) {
                HWND b = ::CreateWindowW(L"BUTTON", label, WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                    0, 0, 100, 30, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), hi, nullptr);
                ::SendMessageW(b, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);
                return b;
            };

            g_app.appIcon = static_cast<HICON>(::LoadImageW(hi, MAKEINTRESOURCEW(101), IMAGE_ICON, 24, 24, LR_DEFAULTCOLOR));
            ::ChangeWindowMessageFilterEx(hwnd, WM_DROPFILES, MSGFLT_ALLOW, nullptr);
            ::ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, nullptr);
            ::ChangeWindowMessageFilterEx(hwnd, 0x0049 /*WM_COPYGLOBALDATA*/, MSGFLT_ALLOW, nullptr);
            g_app.btnLang  = mkBtn(IDC_BTN_LANG, L"EN / \u4E2D\u6587");
            g_app.btnMin   = mkBtn(IDC_BTN_MIN, L"\u2014");
            g_app.btnClose = mkBtn(IDC_BTN_CLOSE, L"\u00D7");

            g_app.editPath = ::CreateWindowExW(0, L"EDIT", g_app.initialPath.c_str(),
                WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 0, 0, 400, 24, hwnd,
                reinterpret_cast<HMENU>(IDC_EDIT_PATH), hi, nullptr);
            ::SendMessageW(g_app.editPath, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);
            ::SendMessageW(g_app.editPath, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"Drop a locked file/folder here or click File / Folder..."));

            g_app.btnFile   = mkBtn(IDC_BTN_FILE, L"File...");
            g_app.btnFolder = mkBtn(IDC_BTN_FOLDER, L"Folder...");
            g_app.btnScan   = mkBtn(IDC_BTN_SCAN, L"Scan Locks");

            g_app.comboMode = ::CreateWindowW(L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST,
                0, 0, 250, 200, hwnd, reinterpret_cast<HMENU>(IDC_COMBO_MODE), hi, nullptr);
            ::SendMessageW(g_app.comboMode, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);
            ::SendMessageW(g_app.comboMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Auto (Multi-Layer Escalation)"));
            ::SendMessageW(g_app.comboMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Fast Unlock (Layer 1 RM)"));
            ::SendMessageW(g_app.comboMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Deep Unlock (All + Orphan MMF)"));
            int initSel = (g_app.initialMode == unlocker::UnlockMode::Fast) ? 1 : ((g_app.initialMode == unlocker::UnlockMode::Deep) ? 2 : 0);
            ::SendMessageW(g_app.comboMode, CB_SETCURSEL, initSel, 0);

            auto mkChk = [&](int id, const wchar_t* label) {
                HWND c = ::CreateWindowW(L"BUTTON", label, WS_CHILD | BS_AUTOCHECKBOX,
                    0, 0, 180, 22, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), hi, nullptr);
                ::SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);
                return c;
            };
            g_app.chkForce  = mkChk(IDC_CHK_FORCE, L"Force Unmap Pinned DLL");
            g_app.chkKill   = mkChk(IDC_CHK_KILL, L"Allow Kill Fallback (L5)");
            g_app.chkDryRun = mkChk(IDC_CHK_DRYRUN, L"Dry Run");

            g_app.comboLang = ::CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST,
                0, 0, 118, 240, hwnd, reinterpret_cast<HMENU>(IDC_COMBO_LANG), hi, nullptr);
            ::SendMessageW(g_app.comboLang, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);
            for (int li = 0; li < static_cast<int>(unlocker::i18n::Lang::Count); ++li) {
                const auto& ls = unlocker::i18n::GetStrings(static_cast<unlocker::i18n::Lang>(li));
                ::SendMessageW(g_app.comboLang, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(ls.display_name));
            }
            g_app.lang = unlocker::i18n::DetectSystemLanguage();
            ::SendMessageW(g_app.comboLang, CB_SETCURSEL, static_cast<WPARAM>(g_app.lang), 0);

            g_app.progress = ::CreateWindowW(PROGRESS_CLASSW, L"", WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
                0, 0, 200, 16, hwnd, reinterpret_cast<HMENU>(IDC_PROGRESS), hi, nullptr);
            ::SendMessageW(g_app.progress, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

            g_app.statusLbl = ::CreateWindowW(L"STATIC", L"Ready — drop any locked file or folder onto this window.",
                WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP, 0, 0, 400, 22, hwnd,
                reinterpret_cast<HMENU>(IDC_STATUS_LBL), hi, nullptr);
            ::SendMessageW(g_app.statusLbl, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);

            g_app.listView = ::CreateWindowW(WC_LISTVIEWW, L"",
                WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOCOLUMNHEADER | LVS_OWNERDRAWFIXED,
                0, 0, 600, 300, hwnd, reinterpret_cast<HMENU>(IDC_LIST_LOCKS), hi, nullptr);
            ::SendMessageW(g_app.listView, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontUi), TRUE);
            ListView_SetExtendedListViewStyle(g_app.listView, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
            ListView_SetBkColor(g_app.listView, kColBg);
            ListView_SetTextBkColor(g_app.listView, kColBg);
            ListView_SetTextColor(g_app.listView, kColText);

            struct ColSpec { const wchar_t* title; int width; };
            const ColSpec cols[] = {
                { L"Card", 524 }, { L"Process", 0 }, { L"Lock Kind", 0 },
                { L"Layer", 0 }, { L"Accuracy", 0 }, { L"Handle / Base", 0 },
                { L"Locked Path & Detail", 0 }
            };
            for (int i = 0; i < 7; ++i) {
                LVCOLUMNW col{};
                col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
                col.pszText = const_cast<LPWSTR>(cols[i].title);
                col.cx = cols[i].width;
                col.iSubItem = i;
                ListView_InsertColumn(g_app.listView, i, &col);
            }

            g_app.btnUnlock   = mkBtn(IDC_BTN_UNLOCK, L"Unlock All");
            g_app.btnDelete   = mkBtn(IDC_BTN_DELETE, L"Force Delete");
            g_app.btnRename   = mkBtn(IDC_BTN_RENAME, L"Rename...");
            g_app.btnMove     = mkBtn(IDC_BTN_MOVE, L"Move...");
            g_app.btnKill     = mkBtn(IDC_BTN_KILL, L"Kill Holders");
            g_app.btnCopyJson = mkBtn(IDC_BTN_COPYJSON, L"Copy JSON");
            ::ShowWindow(g_app.btnCopyJson, SW_HIDE);
            g_app.btnShellExt = mkBtn(IDC_BTN_SHELLEXT, L"Install Shell Menu");
            UpdateShellExtButtonLabel();

            g_app.btnElevate  = mkBtn(IDC_BTN_ELEVATE, L"Run as Admin");
            if (unlocker::win::IsProcessElevated()) {
                ::ShowWindow(g_app.btnElevate, SW_HIDE);
            }

            g_app.logEdit = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
                0, 0, 600, 90, hwnd, reinterpret_cast<HMENU>(IDC_LOG_EDIT), hi, nullptr);
            ::SendMessageW(g_app.logEdit, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.fontMono), TRUE);

            ApplyLanguage(g_app.lang);
            SetLockControlsVisible(false);
            AppendLog(unlocker::win::IsProcessElevated() ? Tr().log_ready_admin : Tr().log_ready_user);

            if (!g_app.initialPath.empty()) {
                std::string act = g_app.autoAction.empty() ? "scan" : g_app.autoAction;
                if (act == "delete") {
                    if (::MessageBoxW(hwnd, (std::wstring(Tr().dlg_del_body) + g_app.initialPath).c_str(),
                        Tr().dlg_del_title, MB_YESNO | MB_ICONWARNING) == IDYES) {
                        StartAsyncAction("delete");
                    } else {
                        StartAsyncAction("scan");
                    }
                } else {
                    StartAsyncAction(act);
                }
            }
            return 0;
        }

        case WM_SIZE: {
            int W = LOWORD(lp);
            int H = HIWORD(lp);
            if (W > 0 && H > 0) {
                DWORD cornerPref = 2; // DWMWCP_ROUND (Win11)
                if (FAILED(::DwmSetWindowAttribute(hwnd, 33, &cornerPref, sizeof(cornerPref)))) {
                    ::SetWindowRgn(hwnd, ::CreateRoundRectRgn(0, 0, W + 1, H + 1, 16, 16), TRUE);
                }
            }
            LayoutControls(W, H);
            return 0;
        }

        case WM_ERASEBKGND:
            return 1;

        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            ::SetTextColor(hdc, kColText);
            ::SetBkColor(hdc, kColBg);
            return reinterpret_cast<LRESULT>(g_app.brBg);
        }

        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            ::SetTextColor(hdc, kColText);
            ::SetBkColor(hdc, kColSurface);
            return reinterpret_cast<LRESULT>(g_app.brSurface);
        }

        case WM_NCHITTEST: {
            LRESULT hit = ::DefWindowProcW(hwnd, msg, wp, lp);
            if (hit == HTCLIENT) {
                POINT pt{ static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp)) };
                ::ScreenToClient(hwnd, &pt);
                RECT cr{}; ::GetClientRect(hwnd, &cr);
                if (pt.y < 46 && pt.x < (cr.right - 150)) {
                    return HTCAPTION;
                }
            }
            return hit;
        }

        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = ::BeginPaint(hwnd, &ps);
            RECT rc{};
            ::GetClientRect(hwnd, &rc);
            float W = static_cast<float>(rc.right - rc.left);
            float H = static_cast<float>(rc.bottom - rc.top);

            if (EnsureD2DRenderTarget(hdc, rc)) {
                g_d2dDcRt->BeginDraw();
                g_d2dDcRt->Clear(ToD2DColor(kColSurface));

                ID2D1SolidColorBrush* br = nullptr;
                // Subtle outer 1px border aligned with 8px rounded window region
                if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(RGB(226, 232, 240)), &br))) {
                    g_d2dDcRt->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(0.5f, 0.5f, W - 0.5f, H - 0.5f), 8.0f, 8.0f), br, 1.0f);
                    br->Release();
                }

                // Rounded input box around editPath + Browse
                float boxR = W - 18.0f - 92.0f - 10.0f;
                if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(RGB(203, 213, 225)), &br))) {
                    g_d2dDcRt->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(18.0f, 56.0f, boxR, 90.0f), 8.0f, 8.0f), br, 1.0f);
                    br->Release();
                }

                // Status pill when no locks are shown
                bool hasLocks = !g_app.lastReport.discovered_locks.empty();
                if (!hasLocks) {
                    bool isBusy = g_app.busy.load();
                    COLORREF pillBg = isBusy ? RGB(239, 246, 255) : RGB(236, 253, 245);
                    COLORREF pillBd = isBusy ? RGB(191, 219, 254) : RGB(167, 243, 208);
                    COLORREF dotCol = isBusy ? kColAccent : kColGreen;
                    D2D1_ROUNDED_RECT pRect = D2D1::RoundedRect(D2D1::RectF(18.0f, 106.0f, W - 18.0f, 136.0f), 15.0f, 15.0f);
                    if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(pillBg), &br))) {
                        g_d2dDcRt->FillRoundedRectangle(pRect, br);
                        br->Release();
                    }
                    if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(pillBd), &br))) {
                        g_d2dDcRt->DrawRoundedRectangle(pRect, br, 1.0f);
                        br->Release();
                    }
                    if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(ToD2DColor(dotCol), &br))) {
                        g_d2dDcRt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(34.0f, 121.0f), 4.0f, 4.0f), br);
                        br->Release();
                    }
                }

                // Crisp vector Direct2D AI-gradient logo (24x24 at 18,12)
                {
                    D2D1_GRADIENT_STOP stops[3] = {
                        { 0.0f,  D2D1::ColorF(0x3B5BFF, 1.0f) },
                        { 0.52f, D2D1::ColorF(0x7C3AED, 1.0f) },
                        { 1.0f,  D2D1::ColorF(0x06B6D4, 1.0f) }
                    };
                    ID2D1GradientStopCollection* sc = nullptr;
                    ID2D1LinearGradientBrush* lg = nullptr;
                    if (SUCCEEDED(g_d2dDcRt->CreateGradientStopCollection(stops, 3, &sc))) {
                        if (SUCCEEDED(g_d2dDcRt->CreateLinearGradientBrush(
                                D2D1::LinearGradientBrushProperties(D2D1::Point2F(18, 12), D2D1::Point2F(42, 36)), sc, &lg))) {
                            g_d2dDcRt->FillRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(18.0f, 12.0f, 42.0f, 36.0f), 6.0f, 6.0f), lg);
                            lg->Release();
                        }
                        sc->Release();
                    }
                    ID2D1SolidColorBrush* wb = nullptr;
                    if (SUCCEEDED(g_d2dDcRt->CreateSolidColorBrush(D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.95f), &wb))) {
                        g_d2dDcRt->FillRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(24.0f, 23.0f, 36.0f, 32.0f), 2.0f, 2.0f), wb);
                        g_d2dDcRt->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(26.5f, 16.5f, 33.5f, 24.0f), 3.5f, 3.5f), wb, 1.8f);
                        wb->Release();
                    }
                }

                if (g_d2dDcRt->EndDraw() == D2DERR_RECREATE_TARGET) {
                    g_d2dDcRt->Release();
                    g_d2dDcRt = nullptr;
                }
            }

            ::SetBkMode(hdc, TRANSPARENT);
            ::SetTextColor(hdc, kColText);
            HGDIOBJ oldF = ::SelectObject(hdc, g_app.fontBold);
            RECT rTitle{ 50, 12, 220, 36 };
            ::DrawTextW(hdc, L"Unlocker", -1, &rTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            if (g_app.lastReport.discovered_locks.empty()) {
                ::SelectObject(hdc, g_app.fontUi);
                ::SetTextColor(hdc, g_app.busy.load() ? RGB(37, 99, 235) : RGB(5, 150, 105));
                RECT rStat{ 46, 106, rc.right - 26, 136 };
                ::DrawTextW(hdc, g_app.statusText.c_str(), -1, &rStat, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }
            ::SelectObject(hdc, oldF);

            ::EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_MEASUREITEM: {
            auto* mis = reinterpret_cast<MEASUREITEMSTRUCT*>(lp);
            if (mis && mis->CtlID == IDC_LIST_LOCKS) {
                mis->itemHeight = 56;
                return TRUE;
            }
            break;
        }

        case WM_DRAWITEM: {
            const auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
            if (dis && dis->CtlID == IDC_LIST_LOCKS) {
                DrawLockCardItem(dis);
                return TRUE;
            }
            DrawModernButton(dis);
            return TRUE;
        }

        case WM_DROPFILES: {
            HDROP hDrop = reinterpret_cast<HDROP>(wp);
            UINT len = ::DragQueryFileW(hDrop, 0, nullptr, 0);
            if (len > 0) {
                std::wstring dropped(len + 1, L'\0');
                ::DragQueryFileW(hDrop, 0, &dropped[0], len + 1);
                dropped.resize(len);
                ::SetWindowTextW(g_app.editPath, dropped.c_str());
                StartAsyncAction("scan");
            }
            ::DragFinish(hDrop);
            return 0;
        }

        case WM_NOTIFY: {
            auto* hdr = reinterpret_cast<NMHDR*>(lp);
            if (hdr->idFrom == IDC_LIST_LOCKS && hdr->code == NM_CUSTOMDRAW) {
                auto* cd = reinterpret_cast<NMLVCUSTOMDRAW*>(lp);
                if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                    size_t idx = static_cast<size_t>(cd->nmcd.lItemlParam);
                    if (idx < g_app.lastReport.discovered_locks.size()) {
                        const auto& lock = g_app.lastReport.discovered_locks[idx];
                        if (lock.is_orphan_mmf) cd->clrText = kColPurple;
                        else if (lock.is_critical_process) cd->clrText = kColDanger;
                        else if (lock.kind == unlocker::LockKind::LoadedModule || lock.kind == unlocker::LockKind::KernelService) cd->clrText = kColAmber;
                        else cd->clrText = kColText;
                    }
                    cd->clrTextBk = (cd->nmcd.dwItemSpec % 2 == 0) ? kColSurface : RGB(248, 250, 252);
                    return CDRF_NEWFONT;
                }
            }
            if (hdr->idFrom == IDC_LIST_LOCKS && hdr->code == NM_CLICK) {
                auto* nmia = reinterpret_cast<NMITEMACTIVATE*>(lp);
                int itemIdx = nmia->iItem;
                if (itemIdx < 0) {
                    LVHITTESTINFO hti{};
                    hti.pt = nmia->ptAction;
                    itemIdx = ListView_HitTest(g_app.listView, &hti);
                }
                if (itemIdx >= 0 && static_cast<size_t>(itemIdx) < g_app.lastReport.discovered_locks.size()) {
                    RECT lrc{};
                    ::GetClientRect(g_app.listView, &lrc);
                    if (nmia->ptAction.x >= lrc.right - 104) {
                        uint32_t pid = g_app.lastReport.discovered_locks[static_cast<size_t>(itemIdx)].pid;
                        StartAsyncAction("unlock", "", pid);
                    }
                }
            }
            if (hdr->idFrom == IDC_LIST_LOCKS && hdr->code == NM_RCLICK) {
                int sel = ListView_GetNextItem(g_app.listView, -1, LVNI_SELECTED);
                if (sel >= 0 && static_cast<size_t>(sel) < g_app.lastReport.discovered_locks.size()) {
                    HMENU menu = ::CreatePopupMenu();
                    ::AppendMenuW(menu, MF_STRING, IDM_ROW_UNLOCK_PID, Tr().ctx_unlock_pid);
                    ::AppendMenuW(menu, MF_STRING, IDM_ROW_KILL_PID,   Tr().ctx_kill_pid);
                    ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                    ::AppendMenuW(menu, MF_STRING, IDM_ROW_OPEN_LOC,   Tr().ctx_open_loc);
                    ::AppendMenuW(menu, MF_STRING, IDM_ROW_COPY_PATH,  Tr().ctx_copy_path);
                    POINT pt{};
                    ::GetCursorPos(&pt);
                    ::TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, nullptr);
                    ::DestroyMenu(menu);
                }
            }
            return 0;
        }

        case WM_APP_PROGRESS: {
            auto* pm = reinterpret_cast<ProgressMsg*>(lp);
            if (pm) {
                ::SendMessageW(g_app.progress, PBM_SETPOS, pm->percent, 0);
                SetStatusText(pm->text);
                delete pm;
            }
            return 0;
        }

        case WM_APP_DONE: {
            auto* dm = reinterpret_cast<DoneMsg*>(lp);
            g_app.busy = false;
            SetButtonsEnabled(true);
            ::SetWindowTextW(g_app.btnUnlock, Tr().btn_unlock);
            ::SetWindowTextW(g_app.btnScan, Tr().btn_scan);
            ::SendMessageW(g_app.progress, PBM_SETPOS, 100, 0);
            if (dm) {
                g_app.lastReport = dm->report;
                g_app.lastJson = dm->isOp ? unlocker::json::ToJson(dm->op) : unlocker::json::ToJson(dm->report);
                PopulateListView(dm->report);
                SetLockControlsVisible(!dm->report.discovered_locks.empty());

                auto occ = unlocker::BuildOccupancyReport(dm->report);
                std::wstring summary;
                if (dm->isOp) {
                    if (dm->op.success) {
                        g_app.lastReport.discovered_locks.clear();
                        PopulateListView(g_app.lastReport);
                        SetLockControlsVisible(false);
                    }
                    summary = unlocker::detail::Utf8ToWide(dm->op.operation) + L": " +
                              (dm->op.success ? L"SUCCESS" : L"FAILED") +
                              L" (" + std::to_wstring(dm->report.elapsed_ms) + L" ms)";
                    if (!dm->op.error_message.empty()) {
                        summary += L" — " + unlocker::detail::Utf8ToWide(dm->op.error_message);
                    }
                } else if (dm->report.target_unlocked) {
                    bool zh = (g_app.lang == unlocker::i18n::Lang::ZhCN || g_app.lang == unlocker::i18n::Lang::ZhTW);
                    summary = (zh ? L"\u5DF2\u89E3\u9501 \u2014 \u53EF\u5B89\u5168\u5220\u9664\u6216\u79FB\u52A8 (" : L"Unlocked \u2014 safe to delete or move (") +
                              std::to_wstring(dm->report.elapsed_ms) + L" ms)";
                } else {
                    std::string firstErr;
                    for (const auto& a : dm->report.actions) {
                        if (!a.success && !a.error_message.empty()) { firstErr = a.error_message; break; }
                    }
                    if (!firstErr.empty() && !dm->report.discovered_locks.empty()) {
                        std::wstring errMsg = unlocker::detail::Utf8ToWide(firstErr);
                        if (!unlocker::win::IsProcessElevated()) {
                            bool zh = (g_app.lang == unlocker::i18n::Lang::ZhCN || g_app.lang == unlocker::i18n::Lang::ZhTW);
                            errMsg += zh ? L"\n\n\u662F\u5426\u4EE5\u7BA1\u7406\u5458\u8EAB\u4EFD\u91CD\u542F\u5E76\u91CD\u8BD5\uFF1F" : L"\n\nRelaunch as Administrator and retry?";
                            if (::MessageBoxW(hwnd, errMsg.c_str(), L"Unlocker", MB_YESNO | MB_ICONWARNING) == IDYES) {
                                ::SendMessageW(hwnd, WM_COMMAND, IDC_BTN_ELEVATE, 0);
                            }
                        } else {
                            ::MessageBoxW(hwnd, errMsg.c_str(), L"Unlocker", MB_OK | MB_ICONWARNING);
                        }
                    }
                    summary = std::wstring(occ.is_locked ? Tr().status_locked : Tr().status_free) +
                              L" — " + std::to_wstring(occ.by_process.size()) + L" " + Tr().unit_programs +
                              L", " + std::to_wstring(occ.by_file.size()) + L" " + Tr().unit_files +
                              L", " + std::to_wstring(occ.locks.size()) + L" " + Tr().unit_locks +
                              L" (" + std::to_wstring(dm->report.elapsed_ms) + L" ms)";
                }
                SetStatusText(summary);
                AppendLog(L"[DONE] " + summary);
                if (!dm->isOp && !occ.by_process.empty()) {
                    for (const auto& p : occ.by_process) {
                        std::string line = "[HOLDER] PID " + std::to_string(p.pid) + " (" + p.process_name + ") -> " +
                                           std::to_string(p.locked_files.size()) + " file(s), " +
                                           std::to_string(p.lock_count) + " lock(s)";
                        AppendLog(unlocker::detail::Utf8ToWide(line));
                    }
                }
                for (const auto& w : dm->report.warnings) {
                    AppendLog(L"[WARN] " + unlocker::detail::Utf8ToWide(w));
                }
                for (const auto& a : dm->report.actions) {
                    std::string line = (a.success ? "[OK] " : "[FAIL] ") + a.action +
                                       " PID " + std::to_string(a.entry.pid) + " (" + a.entry.process_name + ") " +
                                       unlocker::json::Hex64(a.entry.handle_or_address);
                    if (!a.error_message.empty()) line += " — " + a.error_message;
                    AppendLog(unlocker::detail::Utf8ToWide(line));
                }
                delete dm;
            }
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wp);
            if (id == IDC_BTN_CLOSE) { ::DestroyWindow(hwnd); return 0; }
            if (id == IDC_BTN_MIN) { ::ShowWindow(hwnd, SW_MINIMIZE); return 0; }
            if (id == IDC_BTN_LANG) {
                auto next = (g_app.lang == unlocker::i18n::Lang::ZhCN) ? unlocker::i18n::Lang::En : unlocker::i18n::Lang::ZhCN;
                ApplyLanguage(next);
                return 0;
            }
            if (id == IDC_COMBO_LANG && HIWORD(wp) == CBN_SELCHANGE) {
                LRESULT sel = ::SendMessageW(g_app.comboLang, CB_GETCURSEL, 0, 0);
                if (sel >= 0 && sel < static_cast<LRESULT>(unlocker::i18n::Lang::Count)) {
                    ApplyLanguage(static_cast<unlocker::i18n::Lang>(sel));
                }
                return 0;
            }
            switch (id) {
                case IDC_BTN_FILE: {
                    HMENU menu = ::CreatePopupMenu();
                    bool zh = (g_app.lang == unlocker::i18n::Lang::ZhCN || g_app.lang == unlocker::i18n::Lang::ZhTW);
                    ::AppendMenuW(menu, MF_STRING, 3001, zh ? L"\u9009\u62E9\u6587\u4EF6..." : L"Select File...");
                    ::AppendMenuW(menu, MF_STRING, 3002, zh ? L"\u9009\u62E9\u6587\u4EF6\u5939..." : L"Select Folder...");
                    RECT br{};
                    ::GetWindowRect(g_app.btnFile, &br);
                    int choice = ::TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, br.left, br.bottom + 2, 0, hwnd, nullptr);
                    ::DestroyMenu(menu);
                    if (choice == 3001 || choice == 3002) {
                        std::wstring p = PickPathDialog(choice == 3002);
                        if (!p.empty()) { ::SetWindowTextW(g_app.editPath, p.c_str()); StartAsyncAction("scan"); }
                    }
                    break;
                }
                case IDC_BTN_FOLDER: {
                    std::wstring p = PickPathDialog(true);
                    if (!p.empty()) { ::SetWindowTextW(g_app.editPath, p.c_str()); StartAsyncAction("scan"); }
                    break;
                }
                case IDC_BTN_SCAN:   StartAsyncAction("scan"); break;
                case IDC_BTN_UNLOCK: StartAsyncAction("unlock"); break;
                case IDC_BTN_DELETE: {
                    std::string p = GetTargetPathUtf8();
                    if (!p.empty() && ::MessageBoxW(hwnd,
                        (std::wstring(Tr().dlg_del_body) + unlocker::detail::Utf8ToWide(p)).c_str(),
                        Tr().dlg_del_title, MB_YESNO | MB_ICONWARNING) == IDYES) {
                        StartAsyncAction("delete");
                    }
                    break;
                }
                case IDC_BTN_RENAME: {
                    std::string p = GetTargetPathUtf8();
                    std::wstring newName = unlocker::detail::Utf8ToWide(unlocker::detail::BaseName(p));
                    if (!p.empty() && PromptInputText(hwnd, Tr().dlg_rename_title, Tr().dlg_rename_prompt, newName) && !newName.empty()) {
                        StartAsyncAction("rename", unlocker::detail::WideToUtf8(newName));
                    }
                    break;
                }
                case IDC_BTN_MOVE: {
                    std::wstring dst = PickPathDialog(true);
                    std::string src = GetTargetPathUtf8();
                    if (!dst.empty() && !src.empty()) {
                        std::string fullDst = unlocker::detail::WideToUtf8(dst) + "\\" + unlocker::detail::BaseName(src);
                        StartAsyncAction("move", fullDst);
                    }
                    break;
                }
                case IDC_BTN_KILL: {
                    std::string p = GetTargetPathUtf8();
                    if (!p.empty() && ::MessageBoxW(hwnd,
                        (std::wstring(Tr().dlg_kill_body) + unlocker::detail::Utf8ToWide(p)).c_str(),
                        Tr().dlg_kill_title, MB_YESNO | MB_ICONWARNING) == IDYES) {
                        StartAsyncAction("kill");
                    }
                    break;
                }
                case IDC_BTN_COPYJSON:
                    if (!g_app.lastJson.empty()) {
                        CopyTextToClipboard(g_app.lastJson);
                        SetStatusText(Tr().status_copied_json);
                    }
                    break;
                case IDC_BTN_SHELLEXT: {
                    auto st = unlocker::shell_ext::QueryStatus();
                    std::string err;
                    bool ok = false;
                    if (st.verb_installed) {
                        ok = unlocker::shell_ext::Uninstall(st.per_machine, err);
                        AppendLog(ok ? Tr().log_shell_uninstalled : (L"[FAIL] " + unlocker::detail::Utf8ToWide(err)));
                    } else {
                        ok = unlocker::shell_ext::Install(false, err);
                        AppendLog(ok ? Tr().log_shell_installed : (L"[FAIL] " + unlocker::detail::Utf8ToWide(err)));
                    }
                    UpdateShellExtButtonLabel();
                    break;
                }
                case IDC_BTN_ELEVATE: {
                    wchar_t exe[MAX_PATH] = {0};
                    ::GetModuleFileNameW(nullptr, exe, MAX_PATH);
                    std::string curPath = GetTargetPathUtf8();
                    std::wstring param = curPath.empty() ? L"" : (L"\"" + unlocker::detail::Utf8ToWide(curPath) + L"\"");
                    HINSTANCE r = ::ShellExecuteW(hwnd, L"runas", exe, param.c_str(), nullptr, SW_SHOWNORMAL);
                    if (reinterpret_cast<intptr_t>(r) > 32) {
                        ::PostQuitMessage(0);
                    }
                    break;
                }
                case IDM_ROW_UNLOCK_PID:
                case IDM_ROW_KILL_PID:
                case IDM_ROW_OPEN_LOC:
                case IDM_ROW_COPY_PATH: {
                    int sel = ListView_GetNextItem(g_app.listView, -1, LVNI_SELECTED);
                    if (sel >= 0 && static_cast<size_t>(sel) < g_app.lastReport.discovered_locks.size()) {
                        const auto& lock = g_app.lastReport.discovered_locks[static_cast<size_t>(sel)];
                        if (id == IDM_ROW_UNLOCK_PID) {
                            StartAsyncAction("unlock", "", lock.pid);
                        } else if (id == IDM_ROW_KILL_PID) {
                            StartAsyncAction("kill", "", lock.pid);
                        } else if (id == IDM_ROW_OPEN_LOC && !lock.process_path.empty()) {
                            std::wstring arg = L"/select,\"" + unlocker::detail::Utf8ToWide(lock.process_path) + L"\"";
                            ::ShellExecuteW(hwnd, L"open", L"explorer.exe", arg.c_str(), nullptr, SW_SHOWNORMAL);
                        } else if (id == IDM_ROW_COPY_PATH) {
                            CopyTextToClipboard(lock.locked_path);
                            SetStatusText(Tr().status_copied_path);
                        }
                    }
                    break;
                }
            }
            return 0;
        }

        case WM_DESTROY:
            if (g_app.brBg) ::DeleteObject(g_app.brBg);
            if (g_app.brSurface) ::DeleteObject(g_app.brSurface);
            if (g_app.fontUi) ::DeleteObject(g_app.fontUi);
            if (g_app.fontBold) ::DeleteObject(g_app.fontBold);
            if (g_app.fontMono) ::DeleteObject(g_app.fontMono);
            ::PostQuitMessage(0);
            return 0;
    }
    return ::DefWindowProcW(hwnd, msg, wp, lp);
}

void ParseStartupArgs() {
    int argc = 0;
    LPWSTR* argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc);
    if (!argv) return;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--auto-unlock") g_app.autoAction = "unlock";
        else if (a == L"--auto-delete") g_app.autoAction = "delete";
        else if (a == L"--mode" && i + 1 < argc) {
            std::wstring m = argv[++i];
            if (m == L"fast") g_app.initialMode = unlocker::UnlockMode::Fast;
            else if (m == L"deep") g_app.initialMode = unlocker::UnlockMode::Deep;
            else g_app.initialMode = unlocker::UnlockMode::Auto;
        } else if (!a.empty() && a[0] != L'-') {
            g_app.initialPath = a;
        }
    }
    ::LocalFree(argv);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    INITCOMMONCONTROLSEX icc{ sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES };
    ::InitCommonControlsEx(&icc);

    ParseStartupArgs();

    // Use compact native Win32 UI by default (pass --web to launch embedded browser UI)
    bool useWeb = false;
    {
        int wargc = 0;
        LPWSTR* wargv = ::CommandLineToArgvW(::GetCommandLineW(), &wargc);
        if (wargv) {
            for (int i = 1; i < wargc; ++i) {
                if (std::wstring(wargv[i]) == L"--web") useWeb = true;
            }
            ::LocalFree(wargv);
        }
    }
    if (useWeb) {
        std::string initUtf8 = unlocker::detail::WideToUtf8(g_app.initialPath);
        unlocker::webui::RunEmbeddedWebUiServer(initUtf8, true);
        ::CoUninitialize();
        return 0;
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = ::LoadIconW(hInstance, MAKEINTRESOURCEW(101));
    if (!wc.hIcon) wc.hIcon = ::LoadIconW(nullptr, IDI_SHIELD);
    wc.lpszClassName = L"UnlockerV2MainWnd";
    ::RegisterClassExW(&wc);

    std::wstring title = unlocker::win::IsProcessElevated()
        ? L"Unlocker — Multi-Layer File & MMF Unlocker [Administrator]"
        : L"Unlocker — Multi-Layer File & MMF Unlocker";

    HWND hwnd = ::CreateWindowExW(
        WS_EX_ACCEPTFILES,
        wc.lpszClassName,
        title.c_str(),
        WS_POPUP | WS_MINIMIZEBOX | WS_CLIPCHILDREN,
        260, 180, 580, 156,
        nullptr, nullptr, hInstance, nullptr);

    DWORD cornerPref = 2; // DWMWCP_ROUND
    ::DwmSetWindowAttribute(hwnd, 33, &cornerPref, sizeof(cornerPref));
    MARGINS shadow{ 1, 1, 1, 1 };
    ::DwmExtendFrameIntoClientArea(hwnd, &shadow);

    ::ShowWindow(hwnd, nCmdShow);
    ::UpdateWindow(hwnd);

    MSG msg{};
    while (::GetMessageW(&msg, nullptr, 0, 0)) {
        ::TranslateMessage(&msg);
        ::DispatchMessageW(&msg);
    }

    ::CoUninitialize();
    if (g_d2dDcRt) { g_d2dDcRt->Release(); g_d2dDcRt = nullptr; }
    if (g_d2dFactory) { g_d2dFactory->Release(); g_d2dFactory = nullptr; }
    return 0;
}

#endif // _WIN32
