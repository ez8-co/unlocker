/*
  unlocker-gui -- Built-in 7-Language Internationalization (i18n) for Native Windows UI
  Languages: English (en), 简体中文 (zh-CN), 繁體中文 (zh-TW), 日本語 (ja), 한국어 (ko), Español (es), Deutsch (de)
  Auto-detects Windows UI locale via GetUserDefaultUILanguage() and supports live switching without restart.
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#if defined(_WIN32)

#include <windows.h>

namespace unlocker {
namespace i18n {

enum class Lang : int {
    En   = 0,
    ZhCN = 1,
    ZhTW = 2,
    Ja   = 3,
    Ko   = 4,
    Es   = 5,
    De   = 6,
    Count = 7
};

struct Strings {
    const wchar_t* display_name;
    const wchar_t* win_title;
    const wchar_t* win_title_admin;
    const wchar_t* cue_path;
    const wchar_t* btn_file;
    const wchar_t* btn_folder;
    const wchar_t* btn_scan;
    const wchar_t* mode_auto;
    const wchar_t* mode_fast;
    const wchar_t* mode_deep;
    const wchar_t* chk_force;
    const wchar_t* chk_kill;
    const wchar_t* chk_dryrun;
    const wchar_t* status_ready;
    const wchar_t* status_need_path;
    const wchar_t* status_running;
    const wchar_t* status_locked;
    const wchar_t* status_free;
    const wchar_t* status_copied_json;
    const wchar_t* status_copied_path;
    const wchar_t* col_pid;
    const wchar_t* col_process;
    const wchar_t* col_kind;
    const wchar_t* col_layer;
    const wchar_t* col_accuracy;
    const wchar_t* col_handle;
    const wchar_t* col_detail;
    const wchar_t* btn_unlock;
    const wchar_t* btn_delete;
    const wchar_t* btn_rename;
    const wchar_t* btn_move;
    const wchar_t* btn_kill;
    const wchar_t* btn_copy_json;
    const wchar_t* btn_shell_on;
    const wchar_t* btn_shell_off;
    const wchar_t* btn_elevate;
    const wchar_t* ctx_unlock_pid;
    const wchar_t* ctx_kill_pid;
    const wchar_t* ctx_open_loc;
    const wchar_t* ctx_copy_path;
    const wchar_t* dlg_del_title;
    const wchar_t* dlg_del_body;
    const wchar_t* dlg_kill_title;
    const wchar_t* dlg_kill_body;
    const wchar_t* dlg_rename_title;
    const wchar_t* dlg_rename_prompt;
    const wchar_t* dlg_ok;
    const wchar_t* dlg_cancel;
    const wchar_t* log_ready_admin;
    const wchar_t* log_ready_user;
    const wchar_t* log_shell_installed;
    const wchar_t* log_shell_uninstalled;
    const wchar_t* unit_programs;
    const wchar_t* unit_files;
    const wchar_t* unit_locks;
};

inline const Strings& GetStrings(Lang lang) {
    static const Strings kTable[static_cast<int>(Lang::Count)] = {
        // 0: English
        {
            L"English",
            L"Unlocker — Multi-Layer File & MMF Unlocker",
            L"Unlocker — Multi-Layer File & MMF Unlocker [Administrator]",
            L"Drop a locked file/folder here or click File / Folder...",
            L"File...",
            L"Folder...",
            L"Check Locks",
            L"Auto (Multi-Layer Escalation)",
            L"Fast Mode (Layer 1 RM)",
            L"Deep Mode (All + Orphan MMF)",
            L"Force Unmap Pinned DLL",
            L"Allow Kill Fallback (L5)",
            L"Dry Run",
            L"Ready — drop any locked file or folder onto this window.",
            L"Please enter or drop a file/folder path first.",
            L"Running",
            L"LOCKED",
            L"FREE / UNLOCKED",
            L"Report JSON copied to clipboard.",
            L"Locked path copied to clipboard.",
            L"PID", L"Process", L"Lock Kind", L"Layer", L"Accuracy", L"Handle / Base", L"Locked Path & Detail",
            L"Unlock All", L"Force Delete", L"Rename...", L"Move...", L"Kill Holders", L"Copy JSON",
            L"Shell Menu: ON", L"Install Shell Menu", L"Run as Admin",
            L"Unlock This PID Only", L"Terminate This Process", L"Open Process Folder in Explorer", L"Copy Locked Path",
            L"Confirm Force Delete", L"Unlock and permanently delete:\n\n",
            L"Confirm Kill Holders", L"Terminate non-critical processes locking:\n\n",
            L"Unlock & Rename", L"Enter new name:", L"OK", L"Cancel",
            L"[INFO] Unlocker ready (Administrator — full C++20 parallel handle & orphan MMF visibility).",
            L"[WARN] Running without Administrator elevation. Click 'Run as Admin' for elevated process locks.",
            L"[OK] Explorer right-click menu installed (single 'Unlocker' entry).",
            L"[OK] Explorer right-click menu uninstalled.",
            L"program(s)", L"file(s)", L"lock(s)"
        },
        // 1: 简体中文
        {
            L"简体中文",
            L"Unlocker — 多层文件、孤立 MMF 与动态库解锁工具",
            L"Unlocker — 多层文件、孤立 MMF 与动态库解锁工具 [管理员]",
            L"将占用的文件或文件夹拖放到此处，或点击选择文件 / 文件夹...",
            L"文件...",
            L"文件夹...",
            L"检查占用",
            L"智能模式 (多层自动递增)",
            L"快速模式 (Layer 1 极速)",
            L"深度模式 (全层 + 孤立 MMF)",
            L"强制卸载常驻 DLL",
            L"允许进程兜底 (L5)",
            L"仅模拟",
            L"就绪 — 拖放任意文件或文件夹到此窗口即可检查占用。",
            L"请先输入或拖放一个文件/文件夹路径。",
            L"正在执行",
            L"已被占用",
            L"空闲 / 已解锁",
            L"报告 JSON 已复制到剪贴板。",
            L"被占用路径已复制到剪贴板。",
            L"PID", L"占用程序", L"占用类型", L"发现层级", L"匹配精度", L"句柄 / 基址", L"被占用路径与详情",
            L"全部解锁", L"强制删除", L"重命名...", L"移动...", L"结束占用进程", L"复制 JSON",
            L"右键菜单: 已开", L"安装右键菜单", L"管理员重启",
            L"仅解锁此 PID", L"结束此进程", L"在资源管理器中定位程序", L"复制被占用路径",
            L"确认强制删除", L"确定要解锁并永久删除以下路径吗？\n\n",
            L"确认结束占用进程", L"确定要结束占用以下路径的非关键进程吗？\n\n",
            L"解锁并重命名", L"请输入新名称：", L"确定", L"取消",
            L"[INFO] Unlocker 已就绪（管理员权限 — C++20 协程并行全量句柄与孤立 MMF 可见）。",
            L"[WARN] 当前非管理员权限，若目标被提权进程占用，请点击“管理员重启”。",
            L"[OK] 已安装资源管理器右键菜单（单项 Unlocker 入口）。",
            L"[OK] 已卸载资源管理器右键菜单。",
            L"个程序", L"个文件", L"处占用"
        },
        // 2: 繁體中文
        {
            L"繁體中文",
            L"Unlocker — 多層檔案、孤立 MMF 與動態庫解鎖工具",
            L"Unlocker — 多層檔案、孤立 MMF 與動態庫解鎖工具 [系統管理員]",
            L"將被鎖定的檔案或資料夾拖曳至此，或點擊選擇檔案 / 資料夾...",
            L"檔案...",
            L"資料夾...",
            L"檢查鎖定",
            L"智慧模式 (多層自動遞增)",
            L"快速模式 (Layer 1 極速)",
            L"深度模式 (全層 + 孤立 MMF)",
            L"強制卸載常駐 DLL",
            L"允許結束處理程序 (L5)",
            L"僅模擬",
            L"就緒 — 拖曳任意檔案或資料夾至此視窗即可檢查鎖定。",
            L"請先輸入或拖曳檔案/資料夾路徑。",
            L"正在執行",
            L"已被鎖定",
            L"空閒 / 已解鎖",
            L"報告 JSON 已複製到剪貼簿。",
            L"被鎖定路徑已複製到剪貼簿。",
            L"PID", L"鎖定程式", L"鎖定類型", L"偵測層級", L"比對精度", L"控制碼 / 位址", L"被鎖定路徑與詳情",
            L"全部解鎖", L"強制刪除", L"重新命名...", L"移動...", L"結束鎖定程式", L"複製 JSON",
            L"右鍵選單: 已開", L"安裝右鍵選單", L"管理員重啟",
            L"僅解鎖此 PID", L"結束此處理程序", L"在檔案總管中開啟位置", L"複製被鎖定路徑",
            L"確認強制刪除", L"確定要解鎖並永久刪除以下路徑嗎？\n\n",
            L"確認結束鎖定程式", L"確定要結束鎖定以下路徑的非關鍵處理程序嗎？\n\n",
            L"解鎖並重新命名", L"請輸入新名稱：", L"確定", L"取消",
            L"[INFO] Unlocker 已就緒（系統管理員權限 — 支援 C++20 協程平行全量掃描）。",
            L"[WARN] 目前非系統管理員權限，若需解鎖提權程式請點擊「管理員重啟」。",
            L"[OK] 已安裝檔案總管右鍵選單（單一 Unlocker 項目）。",
            L"[OK] 已移除檔案總管右鍵選單。",
            L"個程式", L"個檔案", L"處鎖定"
        },
        // 3: 日本語
        {
            L"日本語",
            L"Unlocker — マルチレイヤー ファイル・MMF ロック解除ツール",
            L"Unlocker — マルチレイヤー ファイル・MMF ロック解除ツール [管理者]",
            L"ロックされたファイル/フォルダをドロップ、または選択してください...",
            L"ファイル...",
            L"フォルダ...",
            L"ロック確認",
            L"自動モード (多層エスカレーション)",
            L"高速モード (Layer 1 RM)",
            L"詳細モード (全層 + 孤立 MMF)",
            L"固定 DLL を強制アンマップ",
            L"プロセス終了を許可 (L5)",
            L"ドライラン",
            L"準備完了 — ファイルやフォルダをドロップしてロックを確認します。",
            L"対象ファイルまたはフォルダのパスを入力してください。",
            L"実行中",
            L"ロック中",
            L"ロックなし / 解除済み",
            L"JSON レポートをクリップボードにコピーしました。",
            L"ロックされたパスをコピーしました。",
            L"PID", L"プロセス", L"ロック種別", L"レイヤー", L"検出精度", L"ハンドル / アドレス", L"対象パス・詳細",
            L"すべて解除", L"強制削除", L"名前変更...", L"移動...", L"プロセス終了", L"JSONコピー",
            L"右クリック: ON", L"右クリック登録", L"管理者で再起動",
            L"この PID のみ解除", L"このプロセスを終了", L"エクスプローラーで場所を開く", L"パスをコピー",
            L"強制削除の確認", L"ロックを解除して完全に削除しますか？\n\n",
            L"プロセス終了の確認", L"ロックしている非システムプロセスを終了しますか？\n\n",
            L"ロック解除して名前変更", L"新しい名前を入力してください：", L"OK", L"キャンセル",
            L"[INFO] Unlocker 準備完了（管理者権限・C++20 コルーチン並列スキャン有効）。",
            L"[WARN] 管理者権限なしで実行中。昇格プロセスのロックには「管理者で再起動」を使用してください。",
            L"[OK] エクスプローラーの右クリックメニュー（Unlocker）を登録しました。",
            L"[OK] エクスプローラーの右クリックメニューを解除しました。",
            L"プロセス", L"ファイル", L"件のロック"
        },
        // 4: 한국어
        {
            L"한국어",
            L"Unlocker — 다중 계층 파일·MMF 잠금 해제 도구",
            L"Unlocker — 다중 계층 파일·MMF 잠금 해제 도구 [관리자]",
            L"잠긴 파일/폴더를 여기에 끌어다 놓거나 선택하세요...",
            L"파일...",
            L"폴더...",
            L"잠금 확인",
            L"자동 모드 (다중 계층)",
            L"빠른 모드 (Layer 1 RM)",
            L"정밀 모드 (전체 + 고아 MMF)",
            L"고정 DLL 강제 언맵",
            L"프로세스 종료 허용 (L5)",
            L"시뮬레이션",
            L"준비됨 — 파일이나 폴더를 창에 끌어다 놓아 잠금을 확인하세요.",
            L"먼저 파일 또는 폴더 경로를 입력하거나 끌어다 놓으세요.",
            L"실행 중",
            L"잠김",
            L"잠금 없음 / 해제됨",
            L"JSON 보고서가 클립보드에 복사되었습니다.",
            L"잠긴 경로가 클립보드에 복사되었습니다.",
            L"PID", L"프로세스", L"잠금 유형", L"계층", L"정확도", L"핸들 / 주소", L"잠긴 경로 및 상세",
            L"모두 해제", L"강제 삭제", L"이름 변경...", L"이동...", L"프로세스 종료", L"JSON 복사",
            L"우클릭 메뉴: 켜짐", L"우클릭 메뉴 설치", L"관리자 재실행",
            L"이 PID만 해제", L"이 프로세스 종료", L"탐색기에서 위치 열기", L"잠긴 경로 복사",
            L"강제 삭제 확인", L"잠금을 해제하고 영구 삭제하시겠습니까?\n\n",
            L"프로세스 종료 확인", L"이 경로를 잠그고 있는 비핵심 프로세스를 종료하시겠습니까?\n\n",
            L"잠금 해제 후 이름 변경", L"새 이름을 입력하세요:", L"확인", L"취소",
            L"[INFO] Unlocker 준비 완료 (관리자 권한 — C++20 코루틴 병렬 스캔 활성화).",
            L"[WARN] 일반 권한으로 실행 중입니다. 관리자 프로세스 잠금에는 '관리자 재실행'을 클릭하세요.",
            L"[OK] 탐색기 우클릭 메뉴(Unlocker)가 설치되었습니다.",
            L"[OK] 탐색기 우클릭 메뉴가 제거되었습니다.",
            L"개 프로그램", L"개 파일", L"개 잠금"
        },
        // 5: Español
        {
            L"Español",
            L"Unlocker — Desbloqueador Multicapa de Archivos y MMF",
            L"Unlocker — Desbloqueador Multicapa de Archivos y MMF [Administrador]",
            L"Arrastra un archivo o carpeta bloqueado aquí, o selecciona...",
            L"Archivo...",
            L"Carpeta...",
            L"Revisar bloqueos",
            L"Auto (Escalado multicapa)",
            L"Rápido (Capa 1 RM)",
            L"Profundo (Todo + MMF huérfanos)",
            L"Forzar desmapeo DLL fija",
            L"Permitir terminar proceso (L5)",
            L"Simular",
            L"Listo — arrastra cualquier archivo o carpeta bloqueado aquí.",
            L"Introduce o arrastra una ruta de archivo o carpeta primero.",
            L"Ejecutando",
            L"BLOQUEADO",
            L"LIBRE / DESBLOQUEADO",
            L"JSON copiado al portapapeles.",
            L"Ruta bloqueada copiada al portapapeles.",
            L"PID", L"Proceso", L"Tipo", L"Capa", L"Precisión", L"Handle / Base", L"Ruta bloqueada y detalle",
            L"Desbloquear", L"Eliminar", L"Renombrar...", L"Mover...", L"Terminar proc.", L"Copiar JSON",
            L"Menú Expl.: SÍ", L"Instalar Menú", L"Como Admin",
            L"Desbloquear solo este PID", L"Terminar este proceso", L"Abrir carpeta del proceso", L"Copiar ruta bloqueada",
            L"Confirmar eliminación forzada", L"¿Desbloquear y eliminar permanentemente?\n\n",
            L"Confirmar cierre de procesos", L"¿Terminar procesos no críticos que bloquean?\n\n",
            L"Desbloquear y renombrar", L"Nuevo nombre:", L"Aceptar", L"Cancelar",
            L"[INFO] Unlocker listo (Administrador — escaneo paralelo C++20 completo).",
            L"[WARN] Sin privilegios de Administrador. Pulsa 'Como Admin' para procesos elevados.",
            L"[OK] Menú contextual del Explorador instalado (entrada única 'Unlocker').",
            L"[OK] Menú contextual del Explorador desinstalado.",
            L"programa(s)", L"archivo(s)", L"bloqueo(s)"
        },
        // 6: Deutsch
        {
            L"Deutsch",
            L"Unlocker — Mehrschicht-Datei- & MMF-Entsperrer",
            L"Unlocker — Mehrschicht-Datei- & MMF-Entsperrer [Administrator]",
            L"Gesperrte Datei/Ordner hier ablegen oder auswählen...",
            L"Datei...",
            L"Ordner...",
            L"Sperren prüfen",
            L"Auto (Mehrschicht-Eskalation)",
            L"Schnell (Ebene 1 RM)",
            L"Tief (Alle + Verwaiste MMF)",
            L"Gepinnte DLL entmappen",
            L"Prozess-Abbruch erlauben (L5)",
            L"Testlauf",
            L"Bereit — Datei oder Ordner zum Prüfen hier ablegen.",
            L"Bitte zuerst einen Datei- oder Ordnerpfad angeben.",
            L"Läuft",
            L"GESPERRT",
            L"FREI / ENTSPERRT",
            L"JSON-Bericht in Zwischenablage kopiert.",
            L"Gesperrter Pfad kopiert.",
            L"PID", L"Prozess", L"Sperrtyp", L"Ebene", L"Genauigkeit", L"Handle / Basis", L"Gesperrter Pfad & Details",
            L"Alle entsperren", L"Erzw. löschen", L"Umbenennen...", L"Verschieben...", L"Prozesse beenden", L"JSON kopieren",
            L"Kontextmenü: AN", L"Kontextmenü inst.", L"Als Admin",
            L"Nur diese PID entsperren", L"Diesen Prozess beenden", L"Prozessordner öffnen", L"Gesperrten Pfad kopieren",
            L"Erzwungenes Löschen bestätigen", L"Entsperren und dauerhaft löschen?\n\n",
            L"Prozesse beenden bestätigen", L"Unkritische sperrende Prozesse beenden?\n\n",
            L"Entsperren & Umbenennen", L"Neuer Name:", L"OK", L"Abbrechen",
            L"[INFO] Unlocker bereit (Administrator — paralleler C++20-Scan aktiv).",
            L"[WARN] Ohne Administratorrechte gestartet. Für erhöhte Prozesse 'Als Admin' klicken.",
            L"[OK] Explorer-Kontextmenü installiert (einzelner Eintrag 'Unlocker').",
            L"[OK] Explorer-Kontextmenü entfernt.",
            L"Programm(e)", L"Datei(en)", L"Sperre(n)"
        }
    };
    int idx = static_cast<int>(lang);
    if (idx < 0 || idx >= static_cast<int>(Lang::Count)) idx = 0;
    return kTable[idx];
}

inline Lang DetectSystemLanguage() {
    LANGID lid = ::GetUserDefaultUILanguage();
    WORD primary = PRIMARYLANGID(lid);
    WORD sub = SUBLANGID(lid);
    switch (primary) {
        case LANG_CHINESE:
            if (sub == SUBLANG_CHINESE_TRADITIONAL || sub == SUBLANG_CHINESE_HONGKONG || sub == SUBLANG_CHINESE_MACAU) {
                return Lang::ZhTW;
            }
            return Lang::ZhCN;
        case LANG_JAPANESE: return Lang::Ja;
        case LANG_KOREAN:   return Lang::Ko;
        case LANG_SPANISH:  return Lang::Es;
        case LANG_GERMAN:   return Lang::De;
        default:            return Lang::En;
    }
}

} // namespace i18n
} // namespace unlocker

#endif // _WIN32
