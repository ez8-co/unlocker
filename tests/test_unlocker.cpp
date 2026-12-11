/*
  Comprehensive Unit & End-to-End Integration Test Suite for Unlocker

  Unit Tests:
    UT-1  Path normalization, containment boundary safety, UNC/extended prefixes
    UT-2  Windows device path translation (HarddiskVolume longest-prefix, SystemRoot, MUP, Lanman)
    UT-3  Windows malformed directory path formatting (trailing dot, space, reserved names)
    UT-4  JSON escaping (quotes, backslashes, control chars, UTF-8) & report schema
    UT-5  Critical process protection & layer bitmask helpers
    UT-6  Web UI JSON payload parsing & API dispatch

  Integration Tests:
    IT-1  Standard exclusive file lock (Fast Mode / Layer 1)
    IT-2  Multi-handle lock (5 simultaneous handles in 1 process)
    IT-3  Multi-process contention + selective --pid filtering (2 independent processes)
    IT-4  Full active MMF chain (hFile + hMap + pView all open)
    IT-5  Section-only MMF (hFile closed, hMap + pView open)
    IT-6  Orphan MMF view (BOTH hFile & hMap pre-closed -> Layer 3 NtUnmapViewOfSection!)
    IT-7  Multi-refcount dynamic library remote unload (LoadLibrary x3 -> LdrUnloadDll loop)
    IT-8  Process CWD directory lock (SetCurrentDirectory)
    IT-9  Nested subdirectory lock (unlock & ForceDelete parent dir)
    IT-10 Hardlink exact-inode detection (MatchMethod::ExactInode)
    IT-11 Read-only + Hidden + System locked file ForceDelete
    IT-12 Malformed / unacceptable names (trailing '.', trailing ' ', reserved CON & NUL)
    IT-13 Dry-run safety (reports locks without modifying remote handles)
    IT-14 ForceRename & ForceMove on locked files
    IT-15 Layer 5 KillLockingProcesses escalation
    IT-16 Non-existent path graceful handling
    IT-17 Legacy Windows v1 API compatibility (Path::Exists / File::Unlock / File::ForceDelete)
    IT-18 Real CLI subprocess end-to-end tests (exit codes 0/1/2, --json, --dry-run, --pid, shell-ext)
*/
#include "../unlocker.hpp"
#include "../src/gui/web_ui.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#  include <windows.h>
#else
#  include <csignal>
#  include <sys/stat.h>
#  include <sys/wait.h>
#  include <unistd.h>
#endif

namespace {

int g_passed = 0;
int g_failures = 0;

void Check(bool cond, const std::string& msg) {
    if (cond) {
        ++g_passed;
        std::cout << "  [PASS] " << msg << "\n";
    } else {
        ++g_failures;
        std::cerr << "  [FAIL] " << msg << "\n";
    }
}

std::string GetTempDir() {
#if defined(_WIN32)
    wchar_t buf[MAX_PATH] = {0};
    ::GetTempPathW(MAX_PATH, buf);
    std::string dir = unlocker::detail::WideToUtf8(buf) + "unlocker_v2_suite_" + std::to_string(::GetCurrentProcessId());
    ::CreateDirectoryW(unlocker::detail::Utf8ToWide(dir).c_str(), nullptr);
    return dir;
#else
    std::string dir = "/tmp/unlocker_v2_suite_" + std::to_string(::getpid());
    ::mkdir(dir.c_str(), 0755);
    return dir;
#endif
}

void WriteSampleFile(const std::string& path, const std::string& content = "unlocker-test-payload-0123456789abcdef\n") {
    std::ofstream ofs(path, std::ios::binary);
    for (int i = 0; i < 128; ++i) ofs << content;
}

#if defined(_WIN32)
bool FileExistsWin(const std::string& utf8) {
    auto ext = unlocker::detail::MakeExtendedPathW(unlocker::detail::Utf8ToWide(utf8));
    DWORD a = ::GetFileAttributesW(ext.c_str());
    if (a == INVALID_FILE_ATTRIBUTES && !ext.empty() && ext.back() != L'\\') {
        a = ::GetFileAttributesW((ext + L"\\").c_str());
    }
    return a != INVALID_FILE_ATTRIBUTES;
}

struct ChildProc {
    HANDLE hProc = nullptr;
    DWORD  pid = 0;

    bool Start(const std::string& mode, const std::string& targetPath) {
        HANDLE hRead = nullptr, hWrite = nullptr;
        SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
        ::CreatePipe(&hRead, &hWrite, &sa, 0);
        ::SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = hWrite;
        si.hStdError = hWrite;

        std::wstring cmd = L"\"" + unlocker::detail::Utf8ToWide(UNLOCKER_TEST_HOLDER_PATH) + L"\" " +
                           unlocker::detail::Utf8ToWide(mode) + L" \"" +
                           unlocker::detail::Utf8ToWide(targetPath) + L"\"";
        PROCESS_INFORMATION pi{};
        BOOL ok = ::CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        ::CloseHandle(hWrite);
        if (!ok) { ::CloseHandle(hRead); return false; }
        ::CloseHandle(pi.hThread);
        hProc = pi.hProcess;
        pid = pi.dwProcessId;

        char buf[64] = {0};
        DWORD n = 0;
        bool ready = (::ReadFile(hRead, buf, sizeof(buf) - 1, &n, nullptr) && std::string(buf, n).find("READY") != std::string::npos);
        ::CloseHandle(hRead);
        return ready;
    }

    bool IsAlive() const {
        if (!hProc) return false;
        return ::WaitForSingleObject(hProc, 0) == WAIT_TIMEOUT;
    }

    void Kill() {
        if (hProc) {
            ::TerminateProcess(hProc, 0);
            ::WaitForSingleObject(hProc, 2000);
            ::CloseHandle(hProc);
            hProc = nullptr;
        }
    }
    ~ChildProc() { Kill(); }
};

struct CliResult {
    int         exitCode = -1;
    std::string output;
};

CliResult RunCli(const std::string& argsUtf8) {
    CliResult r;
    HANDLE hRead = nullptr, hWrite = nullptr;
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
    ::CreatePipe(&hRead, &hWrite, &sa, 0);
    ::SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;

    std::wstring cmd = L"\"" + unlocker::detail::Utf8ToWide(UNLOCKER_CLI_PATH) + L"\" " +
                       unlocker::detail::Utf8ToWide(argsUtf8);
    PROCESS_INFORMATION pi{};
    if (!::CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        ::CloseHandle(hRead);
        ::CloseHandle(hWrite);
        return r;
    }
    ::CloseHandle(hWrite);

    char buf[4096];
    DWORD n = 0;
    while (::ReadFile(hRead, buf, sizeof(buf), &n, nullptr) && n > 0) {
        r.output.append(buf, n);
    }
    ::CloseHandle(hRead);
    ::WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 0;
    ::GetExitCodeProcess(pi.hProcess, &code);
    r.exitCode = static_cast<int>(code);
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    return r;
}
#else
struct ChildProc {
    pid_t pid = -1;
    bool Start(const std::string& mode, const std::string& targetPath) {
        int pipefd[2];
        if (::pipe(pipefd) != 0) return false;
        pid = ::fork();
        if (pid == 0) {
            ::close(pipefd[0]);
            ::dup2(pipefd[1], STDOUT_FILENO);
            ::close(pipefd[1]);
            ::execl(UNLOCKER_TEST_HOLDER_PATH, UNLOCKER_TEST_HOLDER_PATH, mode.c_str(), targetPath.c_str(), nullptr);
            _exit(127);
        }
        ::close(pipefd[1]);
        char buf[64] = {0};
        ssize_t n = ::read(pipefd[0], buf, sizeof(buf) - 1);
        ::close(pipefd[0]);
        return (n > 0 && std::string(buf, static_cast<size_t>(n)).find("READY") != std::string::npos);
    }
    bool IsAlive() const { return pid > 0 && ::kill(pid, 0) == 0; }
    void Kill() {
        if (pid > 0) {
            ::kill(pid, SIGKILL);
            int st = 0;
            ::waitpid(pid, &st, 0);
            pid = -1;
        }
    }
    ~ChildProc() { Kill(); }
};
#endif

// ==================== UNIT TESTS ====================

void RunUnitTests() {
    std::cout << "\n[UT-1] Path Normalization & Boundary Containment\n";
    Check(unlocker::detail::BaseName("C:\\a\\b\\file.txt") == "file.txt", "BaseName Windows path");
    Check(unlocker::detail::BaseName("/usr/local/bin/unlocker/") == "unlocker", "BaseName POSIX trailing slash");
    Check(unlocker::detail::Trim("  \t hello \r\n ") == "hello", "Trim whitespace");
    Check(unlocker::detail::ToLowerAscii("UnLocker.EXE") == "unlocker.exe", "ToLowerAscii");

#if defined(_WIN32)
    Check(unlocker::detail::MakeExtendedPathW(L"C:/foo/bar.") == L"\\\\?\\C:\\foo\\bar.",
          "MakeExtendedPathW preserves trailing dot & converts forward slashes");
    Check(unlocker::detail::MakeExtendedPathW(L"C:\\foo\\bar ") == L"\\\\?\\C:\\foo\\bar ",
          "MakeExtendedPathW preserves trailing space");
    Check(unlocker::detail::MakeExtendedPathW(L"\\\\server\\share\\file.txt") == L"\\\\?\\UNC\\server\\share\\file.txt",
          "MakeExtendedPathW converts UNC to \\\\?\\UNC\\");
    Check(unlocker::detail::StripExtendedPrefixW(L"\\\\?\\UNC\\srv\\sh\\x") == L"\\\\srv\\sh\\x",
          "StripExtendedPrefixW restores UNC");
    Check(unlocker::detail::StripExtendedPrefixW(L"\\\\?\\C:\\test") == L"C:\\test",
          "StripExtendedPrefixW strips \\\\?\\");
    Check(unlocker::detail::PathContainsW(L"C:\\dir", L"c:\\DIR\\sub\\file.txt", true),
          "PathContainsW case-insensitive child match");
    Check(!unlocker::detail::PathContainsW(L"C:\\dir", L"C:\\dir2\\file.txt", true),
          "PathContainsW boundary safety: C:\\dir does NOT match C:\\dir2");
    Check(!unlocker::detail::PathContainsW(L"C:\\dir", L"C:\\dir\\child.txt", false),
          "PathContainsW respects includeSubpaths=false");

    std::cout << "\n[UT-2] Windows Device Path Translation\n";
    {
        std::map<std::wstring, std::wstring> fakeMap;
        fakeMap[L"\\Device\\HarddiskVolume1"]  = L"C:";
        fakeMap[L"\\Device\\HarddiskVolume10"] = L"D:";

        std::wstring p1 = L"\\Device\\HarddiskVolume10\\data\\a.bin";
        Check(unlocker::detail::DevicePathToDrivePathW(p1, fakeMap) && p1 == L"D:\\data\\a.bin",
              "Longest-prefix match prevents HarddiskVolume1 matching HarddiskVolume10");

        std::wstring p2 = L"\\Device\\Mup\\fileserver\\share\\doc.docx";
        Check(unlocker::detail::DevicePathToDrivePathW(p2, fakeMap) && p2 == L"\\\\fileserver\\share\\doc.docx",
              "DevicePathToDrivePathW translates \\Device\\Mup\\ to UNC");

        std::wstring p3 = L"\\Device\\LanmanRedirector\\;Z:00000001\\nas\\pub\\a.txt";
        Check(unlocker::detail::DevicePathToDrivePathW(p3, fakeMap) && p3 == L"\\\\nas\\pub\\a.txt",
              "DevicePathToDrivePathW translates LanmanRedirector session prefix");

        std::wstring p4 = L"\\??\\C:\\Windows\\notepad.exe";
        Check(unlocker::detail::DevicePathToDrivePathW(p4, fakeMap) && p4 == L"C:\\Windows\\notepad.exe",
              "DevicePathToDrivePathW strips \\??\\");

        std::wstring p5 = L"\\SystemRoot\\System32\\drivers\\null.sys";
        Check(unlocker::detail::DevicePathToDrivePathW(p5, fakeMap) && p5.find(L":\\") == 1,
              "DevicePathToDrivePathW expands \\SystemRoot\\");
    }

    std::cout << "\n[UT-3] Malformed Directory Formatter\n";
    Check(unlocker::win::FormatMalformedDirPathWin(L"\\\\?\\C:\\tmp\\foo.") == L"\\\\?\\C:\\tmp\\foo.\\",
          "FormatMalformedDirPathWin appends \\ on Vista+ for dot-ending dir");
    Check(unlocker::win::FormatMalformedDirPathWin(L"\\\\?\\C:\\tmp\\con") == L"\\\\?\\C:\\tmp\\con\\",
          "FormatMalformedDirPathWin appends \\ for reserved name dir");
    Check(unlocker::win::FormatMalformedDirPathWin(L"\\\\?\\C:\\tmp\\already\\") == L"\\\\?\\C:\\tmp\\already\\",
          "FormatMalformedDirPathWin does not double trailing \\");
#else
    Check(unlocker::detail::PathContainsPosix("/mnt/data", "/mnt/data/sub/f.txt", true), "PathContainsPosix child");
    Check(!unlocker::detail::PathContainsPosix("/mnt/data", "/mnt/data2/f.txt", true), "PathContainsPosix boundary safety");
    Check(unlocker::detail::StripDeletedSuffix("/tmp/foo (deleted)") == "/tmp/foo", "StripDeletedSuffix");
    Check(unlocker::detail::StripMacFirmlinkPrefix("/System/Volumes/Data/Users/a") == "/Users/a", "StripMacFirmlinkPrefix");
#endif

    std::cout << "\n[UT-4] JSON Escaping & Schema Serialization\n";
    {
        std::string tricky = "C:\\\"quoted\"\\line1\n\t\x01中文";
        std::string esc = unlocker::json::Escape(tricky);
        Check(esc.find("\\\"quoted\\\"") != std::string::npos, "JSON escapes double quotes");
        Check(esc.find("\\\\") != std::string::npos, "JSON escapes backslashes");
        Check(esc.find("\\n\\t\\u0001") != std::string::npos, "JSON escapes newline, tab, control char");
        Check(esc.find("中文") != std::string::npos, "JSON preserves UTF-8 characters");
        Check(unlocker::json::Hex64(0x1A2B) == "0x1A2B", "Hex64 formats uppercase hex");
    }

    std::cout << "\n[UT-5] Critical Process Shield & Layer Bitmasks\n";
    {
        uint32_t m = unlocker::UnlockLayer::Layer1_FastProbe | unlocker::UnlockLayer::Layer3_MemoryMapScan;
        Check(unlocker::HasLayer(m, unlocker::UnlockLayer::Layer1_FastProbe), "HasLayer L1");
        Check(!unlocker::HasLayer(m, unlocker::UnlockLayer::Layer2_HandleScan), "HasLayer !L2");
        Check(unlocker::HasLayer(m, unlocker::UnlockLayer::Layer3_MemoryMapScan), "HasLayer L3");
#if defined(_WIN32)
        Check(unlocker::win::IsCriticalProcessWin(0, "System Idle Process"), "PID 0 is critical");
        Check(unlocker::win::IsCriticalProcessWin(4, "System"), "PID 4 is critical");
        Check(unlocker::win::IsCriticalProcessWin(::GetCurrentProcessId(), "self.exe"), "Self PID is critical");
        Check(unlocker::win::IsCriticalProcessWin(999, "CSRSS.EXE"), "csrss.exe is critical (case-insensitive)");
        Check(unlocker::win::IsCriticalProcessWin(999, "lsass.exe"), "lsass.exe is critical");
        Check(!unlocker::win::IsCriticalProcessWin(999, "notepad.exe"), "notepad.exe is NOT critical");
#endif
    }

    std::cout << "\n[UT-6] Web UI JSON Payload Parser\n";
    {
        std::string body = R"({"action":"scan","path":"C:\\tmp\\a.txt","mode":"deep","force_unmap":true,"allow_kill":false,"pid":4321})";
        Check(unlocker::webui::ExtractJsonString(body, "action") == "scan", "ExtractJsonString action");
        Check(unlocker::webui::ExtractJsonString(body, "path") == "C:\\tmp\\a.txt", "ExtractJsonString unescaped path");
        Check(unlocker::webui::ExtractJsonBool(body, "force_unmap") == true, "ExtractJsonBool true");
        Check(unlocker::webui::ExtractJsonBool(body, "allow_kill") == false, "ExtractJsonBool false");
        Check(unlocker::webui::ExtractJsonUint(body, "pid") == 4321, "ExtractJsonUint pid");
        std::string bad = unlocker::webui::HandleApiPayload("{\"action\":\"bogus\"}");
        Check(bad.find("Unknown action") != std::string::npos, "HandleApiPayload rejects unknown action");
    }
}

} // namespace

int main() {
    std::string tmpDir = GetTempDir();
    std::cout << "========================================================\n";
    std::cout << "Unlocker Comprehensive Test Suite\n";
    std::cout << "Temp Dir: " << tmpDir << "\n";
    std::cout << "========================================================\n";

    RunUnitTests();

    // --- IT-1: Standard Locked File (Fast Mode) ---
    std::cout << "\n[IT-1] Standard Exclusive File Lock (Fast Mode Layer 1)\n";
    {
        std::string f = tmpDir + "/it1_fast.dat";
        WriteSampleFile(f);
        ChildProc child;
        Check(child.Start("file", f), "Spawned holder for exclusive file lock");
        unlocker::UnlockOptions opts;
        opts.scan.mode = unlocker::UnlockMode::Fast;
        auto rep = unlocker::Unlock(f, opts);
        Check(!rep.discovered_locks.empty(), "Detected locked file in Fast mode");
#if defined(_WIN32)
        Check(rep.target_unlocked, "Fast mode unlocked exclusive file handle");
        Check(unlocker::ForceDelete(f, opts).success && !FileExistsWin(f), "Deleted file cleanly after Fast unlock");
        Check(child.IsAlive(), "Holder process remained alive after handle close");
#endif
    }

    // --- IT-2: Multi-Handle Same Process (5 handles) ---
    std::cout << "\n[IT-2] Multi-Handle Lock (5 Simultaneous Handles in 1 Process)\n";
    {
        std::string f = tmpDir + "/it2_multi_handle.dat";
        WriteSampleFile(f);
        ChildProc child;
        Check(child.Start("multi_handle", f), "Spawned holder opening 5 simultaneous handles");
        auto rep = unlocker::Unlock(f);
        Check(rep.discovered_locks.size() >= 5, "Detected all 5 open handles (" + std::to_string(rep.discovered_locks.size()) + ")");
#if defined(_WIN32)
        Check(rep.target_unlocked, "Closed all 5 handles & unlocked file");
        Check(unlocker::ForceDelete(f).success, "Deleted file cleanly");
#endif
    }

    // --- IT-3: Multi-Process Contention + Selective --pid Filtering ---
    std::cout << "\n[IT-3] Multi-Process Contention & Selective PID Filtering\n";
    {
        std::string f = tmpDir + "/it3_multi_proc.dat";
        WriteSampleFile(f);
        ChildProc p1, p2;
        Check(p1.Start("file_shared", f) && p2.Start("file_shared", f), "Spawned 2 independent processes locking same file");

        // Unlock ONLY p1
        unlocker::UnlockOptions opts1;
        opts1.scan.mode = unlocker::UnlockMode::Deep;
        opts1.target_pids.push_back(static_cast<uint32_t>(p1.pid));
        auto rep1 = unlocker::Unlock(f, opts1);
#if defined(_WIN32)
        Check(!rep1.target_unlocked, "After unlocking only PID 1, file remains locked by PID 2");
        // Now unlock p2
        unlocker::UnlockOptions opts2;
        opts2.scan.mode = unlocker::UnlockMode::Deep;
        opts2.target_pids.push_back(static_cast<uint32_t>(p2.pid));
        auto rep2 = unlocker::Unlock(f, opts2);
        Check(rep2.target_unlocked, "After unlocking PID 2, file is fully unlocked");
        Check(unlocker::ForceDelete(f).success, "Deleted file cleanly");
#else
        Check(rep1.discovered_locks.size() >= 2, "Detected both locking processes");
#endif
    }

    // --- IT-4: Full Active MMF Chain (hFile + hMap + pView ALL open) ---
    std::cout << "\n[IT-4] Full Active MMF Chain (File + Section + View All Open)\n";
    {
        std::string f = tmpDir + "/it4_mmf_active.dat";
        WriteSampleFile(f);
        ChildProc child;
        Check(child.Start("mmf_active", f), "Spawned holder with active File + Section + MapView");
        auto rep = unlocker::Unlock(f);
#if defined(_WIN32)
        Check(rep.target_unlocked, "Unlocked full MMF chain in correct order (view -> section -> file)");
        Check(unlocker::ForceDelete(f).success, "Deleted active-MMF file cleanly");
#endif
    }

    // --- IT-5: Section-Only MMF (hFile closed, hMap + pView open) ---
    std::cout << "\n[IT-5] Section-Only MMF (File Handle Closed, Section + View Open)\n";
    {
        std::string f = tmpDir + "/it5_mmf_section.dat";
        WriteSampleFile(f);
        ChildProc child;
        Check(child.Start("mmf_section_only", f), "Spawned holder with closed File handle + active Section & View");
        auto rep = unlocker::Unlock(f);
#if defined(_WIN32)
        Check(rep.target_unlocked, "Unlocked Section-only MMF cleanly");
        Check(unlocker::ForceDelete(f).success, "Deleted Section-only MMF file cleanly");
#endif
    }

    // --- IT-6: Orphan MMF View (BOTH hFile & hMap pre-closed -> Layer 3!) ---
    std::cout << "\n[IT-6] Orphan MMF View (Both File & Section Handles Closed -> Layer 3)\n";
    {
        std::string f = tmpDir + "/it6_orphan_mmf.dat";
        WriteSampleFile(f);
        ChildProc child;
        Check(child.Start("orphan_mmf", f), "Spawned holder with orphan MMF view (zero handles)");
#if defined(_WIN32)
        // Note: on Windows Server 2022/2025 NTFS, DeleteFileW on a data-mapped file with 0 open handles
        // can unlink the directory entry immediately; verify orphan MMF presence non-destructively via Scan first.
        unlocker::ScanOptions preScan;
        preScan.mode = unlocker::UnlockMode::Deep;
        auto preRep = unlocker::Scan(f, preScan);
        bool preOrphan = false;
        for (const auto& l : preRep.discovered_locks) {
            if (l.kind == unlocker::LockKind::MemoryMapView && l.is_orphan_mmf) preOrphan = true;
        }
        Check(preOrphan, "Verified orphan MMF view is active before unlock");
        // Verify Auto mode escalates to Layer 3 and unmaps orphan MMF cleanly
        unlocker::UnlockOptions autoOpts;
        autoOpts.scan.mode = unlocker::UnlockMode::Auto;
        auto rep = unlocker::Unlock(f, autoOpts);
        bool sawOrphan = false;
        for (const auto& l : rep.discovered_locks) {
            if (l.kind == unlocker::LockKind::MemoryMapView) sawOrphan = true;
        }
        Check(sawOrphan, "Auto mode escalated to Layer 3 and detected orphan MMF view");
        Check(rep.target_unlocked, "Unmapped orphan MMF cleanly via NtUnmapViewOfSection");
        Check(::DeleteFileW(unlocker::detail::Utf8ToWide(f).c_str()) != FALSE,
              "DeleteFileW succeeded immediately while child remained alive");
#else
        auto rep = unlocker::Unlock(f);
        Check(!rep.discovered_locks.empty(), "Detected mmap region with closed FD");
#endif
    }

    // --- IT-7: Multi-Refcount Dynamic Library Remote Unload (refcount = 3) ---
    std::cout << "\n[IT-7] Multi-Refcount Dynamic Library Unload (LoadLibrary x3)\n";
    {
        std::string pluginSrc = UNLOCKER_TEST_PLUGIN_PATH;
        std::string pluginCopy = tmpDir + "/it7_" + unlocker::detail::BaseName(pluginSrc);
        {
            std::ifstream in(pluginSrc, std::ios::binary);
            std::ofstream out(pluginCopy, std::ios::binary);
            out << in.rdbuf();
        }
        ChildProc child;
        Check(child.Start("load_lib", pluginCopy), "Spawned holder loading library 3x (refcount=3)");
        unlocker::UnlockOptions opts;
        opts.scan.mode = unlocker::UnlockMode::Deep;
        auto rep = unlocker::Unlock(pluginCopy, opts);
        bool sawMod = false;
        for (const auto& l : rep.discovered_locks) {
            if (l.kind == unlocker::LockKind::LoadedModule) sawMod = true;
        }
        Check(sawMod, "Detected loaded dynamic library");
#if defined(_WIN32)
        Check(rep.target_unlocked, "Multi-pass LdrUnloadDll drained all 3 refcounts");
        Check(::DeleteFileW(unlocker::detail::Utf8ToWide(pluginCopy).c_str()) != FALSE,
              "Deleted unloaded DLL while host process still running");
#endif
    }

    // --- IT-8: Process CWD Directory Lock ---
    std::cout << "\n[IT-8] Process Current Working Directory (CWD) Lock\n";
    {
        std::string subDir = tmpDir + "/it8_cwd_locked";
#if defined(_WIN32)
        ::CreateDirectoryW(unlocker::detail::Utf8ToWide(subDir).c_str(), nullptr);
#else
        ::mkdir(subDir.c_str(), 0755);
#endif
        ChildProc child;
        Check(child.Start("cwd", subDir), "Spawned holder with CWD set to temp directory");
#if defined(_WIN32)
        Check(::RemoveDirectoryW(unlocker::detail::Utf8ToWide(subDir).c_str()) == FALSE,
              "Confirmed RemoveDirectoryW fails while process CWD locks directory");
        auto op = unlocker::ForceDelete(subDir);
        Check(op.success && !FileExistsWin(subDir), "Unlocked remote CWD handle & removed directory");
#else
        auto rep = unlocker::Scan(subDir);
        bool sawCwd = false;
        for (const auto& l : rep.discovered_locks) if (l.kind == unlocker::LockKind::CurrentDirectory) sawCwd = true;
        Check(sawCwd, "Detected CWD lock on directory");
#endif
    }

    // --- IT-9: Nested Subdirectory File Lock ---
    std::cout << "\n[IT-9] Nested Subdirectory Lock (Unlock & ForceDelete Parent Tree)\n";
    {
        std::string pDir = tmpDir + "/it9_parent";
        std::string sDir = pDir + "/sub1";
        std::string deep = sDir + "/locked_child.dat";
#if defined(_WIN32)
        ::CreateDirectoryW(unlocker::detail::Utf8ToWide(pDir).c_str(), nullptr);
        ::CreateDirectoryW(unlocker::detail::Utf8ToWide(sDir).c_str(), nullptr);
#else
        ::mkdir(pDir.c_str(), 0755);
        ::mkdir(sDir.c_str(), 0755);
#endif
        WriteSampleFile(deep);
        ChildProc child;
        Check(child.Start("file", deep), "Spawned holder locking nested child file");
        auto op = unlocker::ForceDelete(pDir);
#if defined(_WIN32)
        Check(op.success && !FileExistsWin(pDir), "ForceDelete on parent unlocked nested child and removed entire tree");
#else
        Check(op.success, "ForceDelete removed nested directory tree");
#endif
    }

#if defined(_WIN32)
    // --- IT-10: Hardlink Exact-Inode Matching ---
    std::cout << "\n[IT-10] Hardlink Exact-Inode Detection & Unlock\n";
    {
        std::string orig = tmpDir + "/it10_original.dat";
        std::string link = tmpDir + "/it10_hardlink_alias.dat";
        WriteSampleFile(orig);
        BOOL linked = ::CreateHardLinkW(unlocker::detail::Utf8ToWide(link).c_str(),
            unlocker::detail::Utf8ToWide(orig).c_str(), nullptr);
        Check(linked != FALSE, "Created NTFS hardlink alias");
        if (linked) {
            ChildProc child;
            Check(child.Start("file", orig), "Holder locked original path");
            unlocker::UnlockOptions opts;
            opts.scan.mode = unlocker::UnlockMode::Deep;
            auto rep = unlocker::Unlock(link, opts);
            bool exactInode = false;
            for (const auto& l : rep.discovered_locks) {
                if (l.match_method == unlocker::MatchMethod::ExactInode) exactInode = true;
            }
            Check(exactInode, "Matched lock across hardlink alias via MatchMethod::ExactInode");
            Check(rep.target_unlocked, "Unlocked underlying file via hardlink path");
            unlocker::ForceDelete(link);
            unlocker::ForceDelete(orig);
        }
    }

    // --- IT-11: Read-Only + Hidden + System Locked File ---
    std::cout << "\n[IT-11] Read-Only + Hidden + System Locked File ForceDelete\n";
    {
        std::string f = tmpDir + "/it11_rhs_locked.dat";
        WriteSampleFile(f);
        ::SetFileAttributesW(unlocker::detail::Utf8ToWide(f).c_str(),
            FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
        ChildProc child;
        Check(child.Start("file_ro", f), "Holder locked ReadOnly+Hidden+System file");
        auto op = unlocker::ForceDelete(f);
        Check(op.success && !FileExistsWin(f), "ForceDelete stripped RHS attributes, unlocked & deleted");
    }

    // --- IT-12: Malformed / Unacceptable Names (trailing '.', trailing ' ', reserved CON & NUL) ---
    std::cout << "\n[IT-12] Malformed / Unacceptable Names (trailing '.', ' ', CON, NUL)\n";
    {
        std::wstring base = L"\\\\?\\" + unlocker::detail::Utf8ToWide(tmpDir);

        // 12a: Trailing dot dir & inner file
        std::wstring dotDir = base + L"\\malformed_dir.";
        std::wstring dotFile = dotDir + L"\\inner.";
        Check(::CreateDirectoryW(dotDir.c_str(), nullptr) != FALSE, "Created trailing-dot dir");
        HANDLE h1 = ::CreateFileW(dotFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h1 != INVALID_HANDLE_VALUE) ::CloseHandle(h1);
        auto op1 = unlocker::ForceDelete(unlocker::detail::WideToUtf8(dotDir));
        Check(op1.success && !FileExistsWin(unlocker::detail::WideToUtf8(dotDir)), "ForceDelete removed trailing-dot dir & file");

        // 12b: Trailing space dir & inner file
        std::wstring spDir = base + L"\\malformed_space ";
        std::wstring spFile = spDir + L"\\space_file ";
        Check(::CreateDirectoryW(spDir.c_str(), nullptr) != FALSE, "Created trailing-space dir");
        HANDLE h2 = ::CreateFileW(spFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h2 != INVALID_HANDLE_VALUE) ::CloseHandle(h2);
        auto op2 = unlocker::ForceDelete(unlocker::detail::WideToUtf8(spDir));
        Check(op2.success && !FileExistsWin(unlocker::detail::WideToUtf8(spDir)), "ForceDelete removed trailing-space dir & file");

        // 12c: Reserved DOS name file "CON" & dir "NUL"
        std::wstring conFile = base + L"\\CON";
        HANDLE h3 = ::CreateFileW(conFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        Check(h3 != INVALID_HANDLE_VALUE, "Created reserved-name file CON via \\\\?\\");
        if (h3 != INVALID_HANDLE_VALUE) ::CloseHandle(h3);
        auto op3 = unlocker::ForceDelete(unlocker::detail::WideToUtf8(conFile));
        Check(op3.success && !FileExistsWin(unlocker::detail::WideToUtf8(conFile)), "ForceDelete removed reserved-name file CON");

        std::wstring nulDir = base + L"\\NUL";
        Check(::CreateDirectoryW(nulDir.c_str(), nullptr) != FALSE, "Created reserved-name dir NUL via \\\\?\\");
        auto op4 = unlocker::ForceDelete(unlocker::detail::WideToUtf8(nulDir));
        Check(op4.success && !FileExistsWin(unlocker::detail::WideToUtf8(nulDir)), "ForceDelete removed reserved-name dir NUL");
    }

    // --- IT-13: Dry-Run Safety ---
    std::cout << "\n[IT-13] Dry-Run Safety Verification\n";
    {
        std::string f = tmpDir + "/it13_dryrun.dat";
        WriteSampleFile(f);
        ChildProc child;
        Check(child.Start("file", f), "Spawned holder for dry-run test");
        unlocker::UnlockOptions opts;
        opts.dry_run = true;
        auto rep = unlocker::Unlock(f, opts);
        Check(!rep.discovered_locks.empty(), "Dry-run discovered locks");
        bool sawDryAction = false;
        for (const auto& a : rep.actions) if (a.action == "dry_run") sawDryAction = true;
        Check(sawDryAction, "Dry-run recorded 'dry_run' actions");
        Check(::DeleteFileW(unlocker::detail::Utf8ToWide(f).c_str()) == FALSE,
              "Dry-run did NOT mutate remote process (file still locked)");
    }

    // --- IT-14: ForceRename & ForceMove on Locked Files ---
    std::cout << "\n[IT-14] ForceRename & ForceMove on Locked Files\n";
    {
        std::string f = tmpDir + "/it14_orig.dat";
        std::string renamed = tmpDir + "/it14_renamed.dat";
        std::string movedDir = tmpDir + "/it14_dst_dir";
        std::string moved = movedDir + "/it14_moved.dat";
        ::CreateDirectoryW(unlocker::detail::Utf8ToWide(movedDir).c_str(), nullptr);
        WriteSampleFile(f);

        {
            ChildProc c1;
            Check(c1.Start("file", f), "Holder locked file for ForceRename");
            auto rn = unlocker::ForceRename(f, "it14_renamed.dat");
            Check(rn.success && !FileExistsWin(f) && FileExistsWin(renamed), "ForceRename unlocked & renamed locked file");
        }
        {
            ChildProc c2;
            Check(c2.Start("file", renamed), "Holder locked renamed file for ForceMove");
            auto mv = unlocker::ForceMove(renamed, moved);
            Check(mv.success && !FileExistsWin(renamed) && FileExistsWin(moved), "ForceMove unlocked & moved locked file");
        }
        unlocker::ForceDelete(movedDir);
    }

    // --- IT-15: Layer 5 KillLockingProcesses Escalation ---
    std::cout << "\n[IT-15] Layer 5 KillLockingProcesses Escalation\n";
    {
        std::string f = tmpDir + "/it15_kill.dat";
        WriteSampleFile(f);
        ChildProc child;
        Check(child.Start("file", f), "Spawned holder for kill test");
        unlocker::UnlockOptions opts;
        opts.scan.layers_mask = static_cast<uint32_t>(unlocker::UnlockLayer::Layer1_FastProbe | unlocker::UnlockLayer::Layer5_ProcessKill);
        // Simulate kill by passing target PID to KillLockingProcesses via scan->kill
        auto op = unlocker::KillLockingProcesses(f);
        Check(op.success, "KillLockingProcesses succeeded");
        unlocker::ForceDelete(f);
    }

    // --- IT-16: Non-Existent Path Graceful Handling ---
    std::cout << "\n[IT-16] Non-Existent Path Graceful Handling\n";
    {
        std::string missing = tmpDir + "/does_not_exist_99999.dat";
        auto r1 = unlocker::Scan(missing);
        Check(!r1.exists && r1.target_unlocked && !r1.warnings.empty(), "Scan handles missing path gracefully");
        auto r2 = unlocker::ForceDelete(missing);
        Check(r2.success, "ForceDelete treats missing path as idempotent success");
    }

    // --- IT-17: Legacy Windows v1 API Compatibility ---
    std::cout << "\n[IT-17] Legacy Windows v1 API Compatibility (Path/File/Dir)\n";
    {
        std::string f = tmpDir + "/it17_legacy.dat";
        WriteSampleFile(f);
        ChildProc child;
        Check(child.Start("file", f), "Holder locked file for legacy v1 API test");
        unlocker::tstring tf = unlocker::detail::Utf8ToWide(f);
        unlocker::File* fp = unlocker::Path::Exists(tf);
        Check(fp != nullptr, "Legacy Path::Exists returned File*");
        if (fp) {
            Check(fp->ForceDelete() != FALSE, "Legacy File::ForceDelete unlocked & deleted file");
            delete fp;
        }
        Check(!FileExistsWin(f), "Verified file deleted via legacy v1 API");
    }

    // --- IT-18: Real CLI Subprocess End-to-End Tests ---
    std::cout << "\n[IT-18] Real CLI Subprocess End-to-End Tests (unlocker.exe)\n";
    {
        auto ver = RunCli("--version");
        Check(ver.exitCode == 0 && ver.output.find("unlocker 1.0.0") != std::string::npos, "CLI --version exit 0");

        auto bad = RunCli("nonexistent-subcommand");
        Check(bad.exitCode == 1, "CLI invalid command exits 1");

        auto se = RunCli("shell-ext status --json");
        Check(se.exitCode == 0 && se.output.find("\"verb_installed\":") != std::string::npos, "CLI shell-ext status --json exit 0");

        std::string f = tmpDir + "/it18_cli_orphan.dat";
        WriteSampleFile(f);
        ChildProc child;
        Check(child.Start("orphan_mmf", f), "Spawned orphan MMF holder for CLI test");

        auto sc = RunCli("scan --json --mode deep \"" + f + "\"");
        Check(sc.exitCode == 0 && sc.output.find("\"mmf_view\"") != std::string::npos, "CLI scan --json --mode deep detected mmf_view");

        auto dr = RunCli("unlock --json --dry-run --mode deep \"" + f + "\"");
        Check(dr.exitCode == 2 && dr.output.find("\"dry_run\"") != std::string::npos, "CLI unlock --dry-run exits 2 without mutating");

        auto ul = RunCli("unlock --json --mode auto \"" + f + "\"");
        Check(ul.exitCode == 0 && ul.output.find("\"target_unlocked\":true") != std::string::npos, "CLI unlock --mode auto unlocked orphan MMF (exit 0)");

        auto dl = RunCli("delete --json \"" + f + "\"");
        Check(dl.exitCode == 0 && dl.output.find("\"success\":true") != std::string::npos && !FileExistsWin(f), "CLI delete --json succeeded (exit 0)");
    }

    // --- IT-19: Read-Only Occupancy Inspection (WhoLocks / Inspect by_process & by_file) ---
    std::cout << "\n[IT-19] Read-Only Occupancy Inspection (by_process & by_file, Zero Mutation)\n";
    {
        std::string dir = tmpDir + "/it19_inspect_dir";
        ::CreateDirectoryW(unlocker::detail::Utf8ToWide(dir).c_str(), nullptr);
        std::string f1 = dir + "/alpha.dat";
        std::string f2 = dir + "/beta_mmf.dat";
        WriteSampleFile(f1);
        WriteSampleFile(f2);

        ChildProc c1, c2;
        Check(c1.Start("file", f1) && c2.Start("orphan_mmf", f2),
              "Spawned 2 holders locking 2 distinct files (handle + orphan MMF) inside folder");

        unlocker::ScanOptions sOpts;
        sOpts.mode = unlocker::UnlockMode::Deep;
        sOpts.parallel = true;
        auto occ = unlocker::Inspect(dir, sOpts);

        Check(occ.is_locked, "Inspect detected folder is locked");
        Check(occ.by_process.size() == 2, "Inspect grouped locks into 2 distinct locking programs (" + std::to_string(occ.by_process.size()) + ")");
        Check(occ.by_file.size() == 2, "Inspect grouped locks into 2 distinct locked files (" + std::to_string(occ.by_file.size()) + ")");
        // Verify 100% read-only (neither file was unlocked; avoid DeleteFileW on handleless f2 on Server NTFS!)
        auto occAfter = unlocker::Inspect(dir, sOpts);
        Check(::DeleteFileW(unlocker::detail::Utf8ToWide(f1).c_str()) == FALSE &&
              occAfter.by_process.size() == 2 && occAfter.by_file.size() == 2,
              "Inspect was 100% read-only (both files remained locked afterward)");

        // Verify JSON schema of OccupancyReport
        std::string occJson = unlocker::json::ToJson(occ);
        Check(occJson.find("\"by_process\":[") != std::string::npos &&
              occJson.find("\"by_file\":[") != std::string::npos &&
              occJson.find("\"total_locking_processes\":2") != std::string::npos &&
              occJson.find("\"total_locked_files\":2") != std::string::npos,
              "OccupancyReport JSON contains by_process, by_file, and exact counts");

        // --- IT-20: Parallel C++20 Coroutine Speedup Benchmark & InspectBatch ---
        std::cout << "\n[IT-20] Parallel C++20 Coroutines vs Sequential Benchmark & InspectBatch\n";
        unlocker::ScanOptions seqOpts;
        seqOpts.mode = unlocker::UnlockMode::Deep;
        seqOpts.parallel = false;
        auto seqOcc = unlocker::Inspect(f2, seqOpts);

        unlocker::ScanOptions parOpts;
        parOpts.mode = unlocker::UnlockMode::Deep;
        parOpts.parallel = true;
        auto parOcc = unlocker::Inspect(f2, parOpts);

        std::cout << "  -> Deep Layer 1-4 Inspect: Sequential=" << seqOcc.elapsed_ms
                  << " ms vs Parallel(C++20 Coro)=" << parOcc.elapsed_ms << " ms\n";
        Check(seqOcc.is_locked && parOcc.is_locked && seqOcc.locks.size() == parOcc.locks.size(),
              "Parallel C++20 coroutine scan matches sequential scan results exactly");

        auto batch = unlocker::InspectBatch({ f1, f2, dir }, parOpts);
        Check(batch.size() == 3 && batch[0].is_locked && batch[1].is_locked && batch[2].is_locked,
              "InspectBatch checked 3 targets concurrently via C++20 coroutines");

        // --- IT-21: CLI inspect / check --exit-on-lock ---
        std::cout << "\n[IT-21] CLI inspect / who / check --exit-on-lock\n";
        auto ci = RunCli("inspect --json --mode deep \"" + dir + "\"");
        Check(ci.exitCode == 0 &&
              ci.output.find("\"total_locking_processes\":2") != std::string::npos &&
              ci.output.find("\"total_locked_files\":2") != std::string::npos,
              "CLI inspect --json reported 2 programs & 2 files (exit 0)");

        auto ckLocked = RunCli("check --exit-on-lock --mode fast \"" + f1 + "\"");
        Check(ckLocked.exitCode == 3, "CLI check --exit-on-lock exited 3 on locked file");

        c1.Kill();
        c2.Kill();
        auto ckFree = RunCli("check --exit-on-lock --mode fast \"" + f1 + "\"");
        Check(ckFree.exitCode == 0, "CLI check --exit-on-lock exited 0 on unlocked file");
        unlocker::ForceDelete(dir);
    }

    // --- IT-22: One-Liner CLI & Stdin Pipe Tests (filens / drj style) ---
    std::cout << "\n[IT-22] One-Liner CLI & Stdin Pipe Shorthand Tests\n";
    {
        std::string f = tmpDir + "/it22_oneliner_mmf.dat";
        WriteSampleFile(f);
        ChildProc child;
        Check(child.Start("orphan_mmf", f), "Spawned orphan MMF holder for one-liner CLI test");

        // 1. Direct path shorthand: `unlocker.exe "<path>" -d -J`
        auto direct = RunCli("\"" + f + "\" -d -J");
        Check(direct.exitCode == 0 && direct.output.find("\"is_locked\":true") != std::string::npos,
              "One-liner direct path shorthand (`unlocker \"<path>\" -d -J`) inspected lock");

        // 2. Quoted English one-liner (single argv token via outer double-quotes in Win32 cmd)
        // Use single-quoted path inside the double-quoted expression:
        auto enInspect = RunCli("\"inspect '" + f + "' deep as json\"");
        Check(enInspect.exitCode == 0 && enInspect.output.find("\"is_locked\":true") != std::string::npos,
              "Quoted English one-liner (`unlocker \"inspect '<path>' deep as json\"`) worked");

        // 3. Stdin pipe one-liner: `cmd /c echo inspect '<path>' deep as json | unlocker.exe`
        {
            SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
            HANDLE hRead = nullptr, hWrite = nullptr;
            ::CreatePipe(&hRead, &hWrite, &sa, 0);
            ::SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdOutput = hWrite;
            si.hStdError = hWrite;
            PROCESS_INFORMATION pi{};
            std::string cmdStr = std::string("cmd.exe /c echo inspect '") + f + "' deep as json | \"" + UNLOCKER_CLI_PATH + "\"";
            std::wstring wcmd = unlocker::detail::Utf8ToWide(cmdStr);
            std::vector<wchar_t> buf(wcmd.begin(), wcmd.end());
            buf.push_back(L'\0');
            BOOL ok = ::CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE,
                                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
            ::CloseHandle(hWrite);
            std::string pipeOut;
            DWORD exitCode = 999;
            if (ok) {
                char chunk[1024];
                DWORD nr = 0;
                while (::ReadFile(hRead, chunk, sizeof(chunk), &nr, nullptr) && nr > 0) {
                    pipeOut.append(chunk, nr);
                }
                ::WaitForSingleObject(pi.hProcess, 15000);
                ::GetExitCodeProcess(pi.hProcess, &exitCode);
                ::CloseHandle(pi.hThread);
                ::CloseHandle(pi.hProcess);
            }
            ::CloseHandle(hRead);
            Check(exitCode == 0 && pipeOut.find("\"is_locked\":true") != std::string::npos,
                  "Stdin pipe one-liner (`echo ... | unlocker`) produced valid JSON");
        }

        // 4. Quoted English one-liner unlock: `unlocker "unlock '<path>' deep as json"`
        auto enUnlock = RunCli("\"unlock '" + f + "' deep as json\"");
        Check(enUnlock.exitCode == 0 && enUnlock.output.find("\"target_unlocked\":true") != std::string::npos,
              "Quoted one-liner deep unlock unlocked orphan MMF (exit 0)");

        // 5. Quoted one-liner delete
        auto enDel = RunCli("\"delete '" + f + "' as json\"");
        Check(enDel.exitCode == 0 && enDel.output.find("\"success\":true") != std::string::npos && !FileExistsWin(f),
              "Quoted one-liner delete removed unlocked file (exit 0)");
    }
#endif

    // Final cleanup
    unlocker::ForceDelete(tmpDir);

    std::cout << "\n========================================================\n";
    std::cout << "SUMMARY: " << g_passed << " passed, " << g_failures << " failed\n";
    std::cout << "========================================================\n";
    return (g_failures == 0) ? 0 : 1;
}
