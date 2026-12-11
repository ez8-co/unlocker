/*
  unlocker -- Cross-Platform Command-Line Interface (Windows / Linux / macOS)
  Supports:
    - Standard subcommands: inspect / scan / unlock / delete / move / rename / kill / ui / shell-ext
    - Direct path shorthand: unlocker "<path>"  (safe read-only inspect)
    - One-liner intent expressions (filens / drj style):
        unlocker 'inspect "C:\work\app.db" deep as json'
        unlocker 'unlock "C:\work\app.db" pid 12345 as json'
        unlocker '深度解锁 "C:\work\cache.bin" json'
        echo 'check "C:\work\dir" as json' | unlocker
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#include "../../unlocker.hpp"
#include "../gui/web_ui.hpp"

#if defined(_WIN32)
#  include "../../include/unlocker/shell_ext_reg.hpp"
#  include <io.h>
#  include <shellapi.h>
#elif defined(__APPLE__)
#  include "../../include/unlocker/macos_shell_ext.hpp"
#  include <unistd.h>
#else
#  include <unistd.h>
#endif

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr const char* kVersion = "1.0.0";

void PrintUsage() {
    std::cout <<
R"(Unlocker — Cross-Platform Multi-Layer File, MMF & Library Unlocker

USAGE:
  unlocker <path...>                             Read-only occupancy check (shorthand)
  unlocker <command> [options] <path...> [dest]  Explicit subcommand
  unlocker '<one-liner expression>'              Natural one-liner (filens / drj style)
  echo '<expression>' | unlocker                 Stdin pipe one-liner

ONE-LINER EXAMPLES:
  unlocker "C:\work\app.db"
  unlocker 'inspect "C:\work\dir" deep as json'
  unlocker 'unlock "C:\work\cache.bin" deep as json'
  unlocker 'unlock "C:\work\doc.docx" pid 9412 as json'
  unlocker 'delete "C:\tmp\stuck_dir." as json'
  unlocker 'rename "C:\work\a.txt" to "b.txt" as json'
  unlocker '深度解锁 "C:\work\cache.bin" json'
  echo 'check "C:\work\dir" as json' | unlocker

COMMANDS:
  inspect <path...>         Read-only occupancy check: shows WHICH programs & WHICH files are locked
                            (aliases: who, check, locks, i, w, c)
  scan <path>               Raw low-level lock scan without modifying anything (aliases: list, ls)
  unlock <path>             Unlock file/folder/mount using multi-layer engine (alias: u)
  delete <path>             Unlock and force-delete file/folder (aliases: rm, del)
  move <src> <dst>          Unlock and force-move file/folder (alias: mv)
  rename <src> <new_name>   Unlock and force-rename file/folder (alias: rn)
  kill <path>               Terminate non-critical processes holding <path>
  ui [path] [--web]         Launch GUI (or local browser Web UI with --web)
  shell-ext <install|uninstall|status> [--machine]
                            (Windows) Manage single top-level Explorer right-click menu

OPTIONS:
  --mode <auto|fast|deep>   Strategy: auto (default), fast (-f), deep (-d)
  --fast, -f                Shortcut for --mode fast (Layer 1)
  --deep, -d                Shortcut for --mode deep (All layers + Layer 3 Orphan MMF)
  --layer <list>            Comma-separated layers: 1,2,3,4,5 or all
  --group <both|process|file|raw>
                            (inspect) Group summary by programs, files, or both (default: both)
  --jobs, -j <N>            Parallel C++20 coroutine worker lanes (0 = auto CPU cores, 1 = sequential)
  --no-parallel             Disable parallel coroutine scanning
  --exit-on-lock            (inspect/check) Exit 3 if locked, 0 if free
  --pid <pid[,pid...]>      Restrict unlock actions to specific PID(s)
  --json, -J                Output structured JSON (recommended for scripts & AI agents)
  --dry-run, -n             Simulate unlock actions without mutating remote processes or disk
  --kill, -k                Enable Layer 5 graceful/forced process termination escalation
  --no-kill-exe             Do not terminate running target executable images
  --force-unmap             Aggressive fallback (munmap / NtUnmapViewOfSection) for pinned libs
  --raw-close               (Linux/macOS) Use raw close(fd) instead of safe dup2(/dev/null, fd)
  --no-follow-symlinks      Match the symlink itself rather than resolving to its target
  --verbose, -v             Print live layer progress to stderr
  --version, -V             Show version
  --help, -h                Show this help
)";
}

bool IsKnownCommand(const std::string& s) {
    static const char* kCmds[] = {
        "inspect", "who", "check", "locks", "i", "w", "c",
        "scan", "list", "ls",
        "unlock", "u",
        "delete", "rm", "del",
        "move", "mv",
        "rename", "rn",
        "kill",
        "ui",
        "shell-ext"
    };
    for (const char* k : kCmds) if (s == k) return true;
    return false;
}

// Tokenize a shell-like one-liner string preserving quoted paths ("..." or '...')
std::vector<std::string> TokenizeOneLiner(const std::string& line) {
    std::vector<std::string> out;
    std::string cur;
    bool inSingle = false, inDouble = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (inSingle) {
            if (c == '\'') inSingle = false;
            else cur.push_back(c);
        } else if (inDouble) {
            if (c == '"') inDouble = false;
            else cur.push_back(c);
        } else {
            if (c == '\'') { inSingle = true; }
            else if (c == '"') { inDouble = true; }
            else if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                if (!cur.empty()) { out.push_back(cur); cur.clear(); }
            } else {
                cur.push_back(c);
            }
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

// Parse a natural one-liner expression (English or Chinese) into canonical CLI args:
// e.g. `unlock "C:\a.dat" deep pid 1234 as json` -> ["unlock", "--deep", "--pid", "1234", "--json", "C:\a.dat"]
bool ExpandOneLinerExpression(const std::string& expr, std::vector<std::string>& outArgs, bool* explicitCmdFound = nullptr) {
    auto toks = TokenizeOneLiner(expr);
    if (toks.empty()) return false;

    std::string detectedCmd;
    std::vector<std::string> flags;
    std::vector<std::string> paths;

    auto matchLower = [](const std::string& s) { return unlocker::detail::ToLowerAscii(s); };

    for (size_t i = 0; i < toks.size(); ++i) {
        const std::string& raw = toks[i];
        std::string lo = matchLower(raw);

        // Skip filler words
        if (lo == "as" || lo == "to" || lo == "locks" || lo == "lock" || lo == "file" || lo == "folder" ||
            lo == "for" || lo == "on" || lo == "with" || lo == "in" ||
            raw == "占用" || raw == "文件" || raw == "目录" || raw == "为" || raw == "到" || raw == "输出") {
            continue;
        }

        // Already a flag
        if (!raw.empty() && raw[0] == '-') {
            flags.push_back(raw);
            if ((raw == "--mode" || raw == "--layer" || raw == "--pid" || raw == "--group" || raw == "--jobs" || raw == "-j") &&
                i + 1 < toks.size()) {
                flags.push_back(toks[++i]);
            }
            continue;
        }

        // Intent keywords (English + Chinese)
        if (detectedCmd.empty()) {
            if (lo == "inspect" || lo == "who" || lo == "check" || lo == "i" || lo == "w" || lo == "c" ||
                raw == "检查" || raw == "查看" || raw == "查询" || raw == "检查占用" || raw == "谁占用") {
                detectedCmd = "inspect";
                continue;
            }
            if (lo == "scan" || lo == "list" || lo == "ls" || raw == "扫描") {
                detectedCmd = "scan";
                continue;
            }
            if (lo == "unlock" || lo == "u" || raw == "解锁") {
                detectedCmd = "unlock";
                continue;
            }
            if (raw == "快速解锁") { detectedCmd = "unlock"; flags.push_back("--fast"); continue; }
            if (raw == "深度解锁") { detectedCmd = "unlock"; flags.push_back("--deep"); continue; }
            if (lo == "delete" || lo == "rm" || lo == "del" || raw == "删除" || raw == "强删" || raw == "强制删除") {
                detectedCmd = "delete";
                continue;
            }
            if (lo == "rename" || lo == "rn" || raw == "重命名" || raw == "改名") {
                detectedCmd = "rename";
                continue;
            }
            if (lo == "move" || lo == "mv" || raw == "移动") {
                detectedCmd = "move";
                continue;
            }
            if (lo == "kill" || raw == "结束" || raw == "强杀" || raw == "结束占用") {
                detectedCmd = "kill";
                continue;
            }
            if (lo == "ui" || raw == "界面") {
                detectedCmd = "ui";
                continue;
            }
            if (lo == "shell-ext") {
                detectedCmd = "shell-ext";
                continue;
            }
        }

        // Modifier keywords
        if (lo == "json") { flags.push_back("--json"); continue; }
        if (lo == "fast" || raw == "快速") { flags.push_back("--fast"); continue; }
        if (lo == "deep" || raw == "深度") { flags.push_back("--deep"); continue; }
        if (lo == "auto" || raw == "智能") { flags.push_back("--mode"); flags.push_back("auto"); continue; }
        if (lo == "dry-run" || lo == "dryrun" || raw == "模拟") { flags.push_back("--dry-run"); continue; }
        if (lo == "force-unmap" || lo == "force_unmap") { flags.push_back("--force-unmap"); continue; }
        if (lo == "raw-close" || lo == "raw_close") { flags.push_back("--raw-close"); continue; }
        if (lo == "exit-on-lock") { flags.push_back("--exit-on-lock"); continue; }
        if (lo == "no-parallel") { flags.push_back("--no-parallel"); continue; }
        if (lo == "web") { flags.push_back("--web"); continue; }
        if ((lo == "pid" || raw == "进程") && i + 1 < toks.size()) {
            flags.push_back("--pid");
            flags.push_back(toks[++i]);
            continue;
        }
        if ((lo == "layer" || raw == "层级") && i + 1 < toks.size()) {
            flags.push_back("--layer");
            flags.push_back(toks[++i]);
            continue;
        }
        if ((lo == "jobs" || raw == "并发") && i + 1 < toks.size()) {
            flags.push_back("--jobs");
            flags.push_back(toks[++i]);
            continue;
        }
        if (lo == "by-process" || lo == "process" || raw == "按程序") {
            flags.push_back("--group"); flags.push_back("process"); continue;
        }
        if (lo == "by-file" || raw == "按文件") {
            flags.push_back("--group"); flags.push_back("file"); continue;
        }

        paths.push_back(raw);
    }

    if (explicitCmdFound) *explicitCmdFound = !detectedCmd.empty();
    if (detectedCmd.empty() && paths.empty()) return false;
    outArgs.clear();
    outArgs.push_back(detectedCmd.empty() ? "inspect" : detectedCmd);
    for (const auto& f : flags) outArgs.push_back(f);
    for (const auto& p : paths) outArgs.push_back(p);
    return true;
}

bool IsStdinPiped() {
#if defined(_WIN32)
    return ::_isatty(::_fileno(stdin)) == 0;
#else
    return ::isatty(STDIN_FILENO) == 0;
#endif
}

uint32_t ParseLayersMask(const std::string& spec) {
    if (spec == "all" || spec.empty()) return static_cast<uint32_t>(unlocker::UnlockLayer::All);
    uint32_t mask = 0;
    std::stringstream ss(spec);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        if (tok == "1") mask |= static_cast<uint32_t>(unlocker::UnlockLayer::Layer1_FastProbe);
        else if (tok == "2") mask |= static_cast<uint32_t>(unlocker::UnlockLayer::Layer2_HandleScan);
        else if (tok == "3") mask |= static_cast<uint32_t>(unlocker::UnlockLayer::Layer3_MemoryMapScan);
        else if (tok == "4") mask |= static_cast<uint32_t>(unlocker::UnlockLayer::Layer4_ModuleService);
        else if (tok == "5") mask |= static_cast<uint32_t>(unlocker::UnlockLayer::Layer5_ProcessKill);
    }
    return mask ? mask : static_cast<uint32_t>(unlocker::UnlockLayer::All);
}

void PrintReportHuman(const unlocker::UnlockReport& r, bool isScan) {
    std::cout << "Target    : " << r.target_path << "\n";
    if (!r.canonical_path.empty() && r.canonical_path != r.target_path) {
        std::cout << "Canonical : " << r.canonical_path << "\n";
    }
    std::cout << "Platform  : " << r.platform
              << " | Mode: " << unlocker::UnlockModeName(r.mode_used)
              << " | Elapsed: " << r.elapsed_ms << " ms\n";
    if (r.is_mount_point) {
        std::cout << "Mount     : Target is a mount point (matching all open files on volume)\n";
    }

    std::cout << "Layers    : ";
    for (size_t i = 0; i < r.layers_executed.size(); ++i) {
        if (i) std::cout << " -> ";
        std::cout << unlocker::UnlockLayerName(r.layers_executed[i]);
    }
    std::cout << "\n";

    for (const auto& w : r.warnings) {
        std::cout << "[WARN] " << w << "\n";
    }

    std::cout << "\nDiscovered Locks (" << r.discovered_locks.size() << "):\n";
    if (r.discovered_locks.empty()) {
        std::cout << "  (none)\n";
    } else {
        std::cout << std::left
                  << "  " << std::setw(8) << "PID"
                  << std::setw(22) << "PROCESS"
                  << std::setw(18) << "KIND"
                  << std::setw(16) << "MATCH"
                  << std::setw(14) << "HANDLE/ADDR"
                  << "DETAIL\n";
        std::cout << "  " << std::string(96, '-') << "\n";
        for (const auto& l : r.discovered_locks) {
            std::string kindStr = l.is_orphan_mmf ? "ORPHAN_MMF" : unlocker::LockKindName(l.kind);
            std::string procStr = l.process_name;
            if (l.is_critical_process) procStr += " [CRIT]";
            if (procStr.size() > 21) procStr = procStr.substr(0, 18) + "...";
            std::cout << "  " << std::left
                      << std::setw(8) << l.pid
                      << std::setw(22) << procStr
                      << std::setw(18) << kindStr
                      << std::setw(16) << unlocker::MatchMethodName(l.match_method)
                      << std::setw(14) << unlocker::json::Hex64(l.handle_or_address)
                      << l.detail << "\n";
        }
    }

    if (!isScan) {
        std::cout << "\nActions Executed (" << r.actions.size() << "):\n";
        if (r.actions.empty()) {
            std::cout << "  (none)\n";
        } else {
            for (const auto& a : r.actions) {
                std::cout << "  [" << (a.success ? "OK" : "FAIL") << "] "
                          << "PID " << a.entry.pid << " (" << a.entry.process_name << ") "
                          << a.action << " " << unlocker::json::Hex64(a.entry.handle_or_address);
                if (!a.error_message.empty()) std::cout << " — " << a.error_message;
                std::cout << "\n";
            }
        }
        std::cout << "\nStatus    : " << (r.target_unlocked ? "UNLOCKED" : "STILL LOCKED") << "\n";
    }
}

void PrintOccupancyHuman(const unlocker::OccupancyReport& r, const std::string& groupMode) {
    std::cout << "Target    : " << r.target_path << "\n";
    if (!r.canonical_path.empty() && r.canonical_path != r.target_path) {
        std::cout << "Canonical : " << r.canonical_path << "\n";
    }
    std::cout << "Status    : " << (r.is_locked ? "LOCKED" : "FREE")
              << " (" << r.by_process.size() << " program(s), "
              << r.by_file.size() << " file(s), "
              << r.locks.size() << " lock(s)) | Elapsed: " << r.elapsed_ms << " ms\n";
    for (const auto& w : r.warnings) {
        std::cout << "[WARN] " << w << "\n";
    }

    auto joinVec = [](const std::vector<std::string>& v) {
        std::string s;
        for (size_t i = 0; i < v.size(); ++i) {
            if (i) s += ", ";
            s += v[i];
        }
        return s;
    };

    if (groupMode == "both" || groupMode == "process") {
        std::cout << "\nLocking Programs (" << r.by_process.size() << "):\n";
        if (r.by_process.empty()) {
            std::cout << "  (none)\n";
        } else {
            for (const auto& p : r.by_process) {
                std::cout << "  PID " << std::setw(7) << std::left << p.pid
                          << p.process_name
                          << (p.is_critical_process ? " [CRITICAL]" : "")
                          << (p.has_orphan_mmf ? " [ORPHAN_MMF]" : "")
                          << "  (" << p.lock_count << " lock(s): " << joinVec(p.lock_kinds) << ")\n";
                if (!p.process_path.empty()) {
                    std::cout << "      Exe   : " << p.process_path << "\n";
                }
                for (const auto& f : p.locked_files) {
                    std::cout << "      Locks : " << f << "\n";
                }
            }
        }
    }

    if (groupMode == "both" || groupMode == "file") {
        std::cout << "\nLocked Files (" << r.by_file.size() << "):\n";
        if (r.by_file.empty()) {
            std::cout << "  (none)\n";
        } else {
            for (const auto& f : r.by_file) {
                std::cout << "  " << f.file_path
                          << (f.has_orphan_mmf ? " [ORPHAN_MMF]" : "") << "\n"
                          << "      Held by (" << f.lock_count << " lock(s)): " << joinVec(f.holder_names)
                          << "  [" << joinVec(f.lock_kinds) << "]\n";
            }
        }
    }

    if (groupMode == "raw") {
        std::cout << "\nRaw Lock Entries (" << r.locks.size() << "):\n";
        for (const auto& l : r.locks) {
            std::cout << "  PID " << l.pid << " (" << l.process_name << ") "
                      << (l.is_orphan_mmf ? "ORPHAN_MMF" : unlocker::LockKindName(l.kind))
                      << " " << unlocker::json::Hex64(l.handle_or_address)
                      << " -> " << l.locked_path << "\n";
        }
    }
}

void PrintOpHuman(const unlocker::OperationReport& op) {
    PrintReportHuman(op.unlock_report, false);
    std::cout << "Operation : " << op.operation << " -> " << (op.success ? "SUCCESS" : "FAILED") << "\n";
    if (!op.destination_path.empty()) {
        std::cout << "Dest      : " << op.destination_path << "\n";
    }
    if (!op.error_message.empty()) {
        std::cout << "Error     : " << op.error_message << "\n";
    }
}

std::vector<std::string> GetUtf8Args(int argc, char** argv) {
    std::vector<std::string> args;
#if defined(_WIN32)
    int wargc = 0;
    LPWSTR* wargv = ::CommandLineToArgvW(::GetCommandLineW(), &wargc);
    if (wargv) {
        args.reserve(static_cast<size_t>(wargc));
        for (int i = 0; i < wargc; ++i) {
            args.push_back(unlocker::detail::WideToUtf8(wargv[i]));
        }
        ::LocalFree(wargv);
        return args;
    }
#endif
    args.reserve(static_cast<size_t>(argc));
    for (int i = 0; i < argc; ++i) args.emplace_back(argv[i]);
    return args;
}

bool PathExistsOnDisk(const std::string& s) {
    if (s.empty() || s[0] == '-') return false;
#if defined(_WIN32)
    auto id = unlocker::detail::ResolveTargetWin(s, false);
    return id.exists;
#else
    auto id = unlocker::detail::ResolveTargetPosix(s, false);
    return id.exists;
#endif
}

bool LooksLikePath(const std::string& s) {
    if (s.empty() || s[0] == '-') return false;
    if (s.find('\\') != std::string::npos || s.find('/') != std::string::npos || s.find(':') != std::string::npos) return true;
    if (s == "." || s == "..") return true;
    return PathExistsOnDisk(s);
}

} // namespace

int main(int argc, char** argv) {
#if defined(_WIN32)
    ::SetConsoleOutputCP(CP_UTF8);
    ::SetConsoleCP(CP_UTF8);
#endif

    auto rawArgs = GetUtf8Args(argc, argv);
    std::vector<std::string> tokens;

    // 1. Stdin pipe one-liner mode: `echo 'inspect "C:\a.dat" as json' | unlocker`
    if (rawArgs.size() < 2) {
        if (IsStdinPiped()) {
            std::string line;
            std::string all;
            while (std::getline(std::cin, line)) {
                if (!all.empty()) all += " ";
                all += line;
            }
            all = unlocker::detail::Trim(all);
            if (!all.empty() && ExpandOneLinerExpression(all, tokens)) {
                // proceed with expanded tokens
            } else {
                PrintUsage();
                return 1;
            }
        } else {
            PrintUsage();
            return 1;
        }
    } else {
        for (size_t i = 1; i < rawArgs.size(); ++i) tokens.push_back(rawArgs[i]);
    }

    // Handle top-level --help / --version immediately
    if (tokens.size() == 1 && (tokens[0] == "--help" || tokens[0] == "-h")) {
        PrintUsage();
        return 0;
    }
    if (tokens.size() == 1 && (tokens[0] == "--version" || tokens[0] == "-V")) {
        std::cout << "unlocker " << kVersion << " (" << unlocker::PlatformName() << ")\n";
        return 0;
    }

    // 2. Single-argument natural one-liner expression: `unlocker 'unlock "C:\a.dat" deep as json'`
    if (tokens.size() == 1 && !IsKnownCommand(tokens[0]) && tokens[0][0] != '-') {
        if (tokens[0].find(' ') != std::string::npos && !PathExistsOnDisk(tokens[0])) {
            std::vector<std::string> expanded;
            bool explicitCmd = false;
            if (ExpandOneLinerExpression(tokens[0], expanded, &explicitCmd) && explicitCmd) {
                tokens = std::move(expanded);
            }
        }
    }

    // 3. Parse flags flexibly from anywhere in tokens (supports flags before or after subcommand/path!)
    unlocker::UnlockOptions opts;
    bool jsonOut = false;
    bool verbose = false;
    bool perMachine = false;
    (void)perMachine;
    bool webUi = false;
    bool exitOnLock = false;
    std::string groupMode = "both";
    std::string cmd;
    std::vector<std::string> positional;

    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string& a = tokens[i];
        if (a == "--json" || a == "-J") { jsonOut = true; }
        else if (a == "--dry-run" || a == "-n") { opts.dry_run = true; }
        else if (a == "--kill" || a == "-k") { opts.allow_terminate_process = true; }
        else if (a == "--no-kill-exe") { opts.allow_terminate_exe = false; }
        else if (a == "--force-unmap") { opts.force_unmap_library = true; }
        else if (a == "--raw-close") { opts.fd_close_strategy = unlocker::FdCloseStrategy::RawClose; }
        else if (a == "--no-follow-symlinks") { opts.scan.follow_symlinks = false; }
        else if (a == "--no-parallel") { opts.scan.parallel = false; }
        else if (a == "--exit-on-lock") { exitOnLock = true; }
        else if (a == "--fast" || a == "-f") { opts.scan.mode = unlocker::UnlockMode::Fast; }
        else if (a == "--deep" || a == "-d") { opts.scan.mode = unlocker::UnlockMode::Deep; }
        else if ((a == "--jobs" || a == "-j") && i + 1 < tokens.size()) {
            uint32_t j = static_cast<uint32_t>(std::stoul(tokens[++i]));
            opts.scan.max_concurrency = j;
            if (j == 1) opts.scan.parallel = false;
        } else if (a == "--group" && i + 1 < tokens.size()) {
            groupMode = tokens[++i];
        } else if (a == "--verbose" || a == "-v") { verbose = true; }
        else if (a == "--machine") { perMachine = true; }
        else if (a == "--web") { webUi = true; }
        else if (a == "--mode" && i + 1 < tokens.size()) {
            std::string m = tokens[++i];
            if (m == "fast") opts.scan.mode = unlocker::UnlockMode::Fast;
            else if (m == "deep") opts.scan.mode = unlocker::UnlockMode::Deep;
            else if (m == "auto") opts.scan.mode = unlocker::UnlockMode::Auto;
            else { std::cerr << "Invalid --mode: " << m << "\n"; return 1; }
        } else if (a == "--layer" && i + 1 < tokens.size()) {
            opts.scan.layers_mask = ParseLayersMask(tokens[++i]);
        } else if (a == "--pid" && i + 1 < tokens.size()) {
            std::stringstream ss(tokens[++i]);
            std::string tok;
            while (std::getline(ss, tok, ',')) {
                if (!tok.empty()) opts.target_pids.push_back(static_cast<uint32_t>(std::stoul(tok)));
            }
        } else if (a == "--help" || a == "-h") {
            PrintUsage();
            return 0;
        } else if (a == "--version" || a == "-V") {
            std::cout << "unlocker " << kVersion << " (" << unlocker::PlatformName() << ")\n";
            return 0;
        } else {
            if (cmd.empty() && IsKnownCommand(a)) {
                cmd = a;
            } else {
                positional.push_back(a);
            }
        }
    }

    // 4. Direct path shorthand: `unlocker "C:\path\to\file"` -> safe read-only `inspect`
    if (cmd.empty()) {
        if (!positional.empty() && LooksLikePath(positional[0])) {
            cmd = "inspect";
        } else if (!positional.empty()) {
            // Try interpreting joined tokens as a multi-word one-liner (e.g. `unlocker 深度解锁 "C:\a.dat" json`)
            std::string joined;
            for (size_t i = 0; i < tokens.size(); ++i) {
                if (i) joined += " ";
                if (tokens[i].find(' ') != std::string::npos) joined += "\"" + tokens[i] + "\"";
                else joined += tokens[i];
            }
            std::vector<std::string> expanded;
            bool explicitCmd = false;
            if (ExpandOneLinerExpression(joined, expanded, &explicitCmd) && explicitCmd && !expanded.empty() && IsKnownCommand(expanded[0])) {
                // Re-parse expanded args cleanly
                cmd = expanded[0];
                positional.clear();
                for (size_t i = 1; i < expanded.size(); ++i) {
                    const std::string& e = expanded[i];
                    if (e == "--json") jsonOut = true;
                    else if (e == "--fast") opts.scan.mode = unlocker::UnlockMode::Fast;
                    else if (e == "--deep") opts.scan.mode = unlocker::UnlockMode::Deep;
                    else if (e == "--dry-run") opts.dry_run = true;
                    else if (e == "--force-unmap") opts.force_unmap_library = true;
                    else if (e == "--raw-close") opts.fd_close_strategy = unlocker::FdCloseStrategy::RawClose;
                    else if (e == "--exit-on-lock") exitOnLock = true;
                    else if (e == "--no-parallel") opts.scan.parallel = false;
                    else if (e == "--web") webUi = true;
                    else if (e == "--pid" && i + 1 < expanded.size()) opts.target_pids.push_back(static_cast<uint32_t>(std::stoul(expanded[++i])));
                    else if (e == "--layer" && i + 1 < expanded.size()) opts.scan.layers_mask = ParseLayersMask(expanded[++i]);
                    else if (e == "--jobs" && i + 1 < expanded.size()) opts.scan.max_concurrency = static_cast<uint32_t>(std::stoul(expanded[++i]));
                    else if (e == "--group" && i + 1 < expanded.size()) groupMode = expanded[++i];
                    else if (e == "--mode" && i + 1 < expanded.size()) {
                        std::string m = expanded[++i];
                        if (m == "fast") opts.scan.mode = unlocker::UnlockMode::Fast;
                        else if (m == "deep") opts.scan.mode = unlocker::UnlockMode::Deep;
                        else opts.scan.mode = unlocker::UnlockMode::Auto;
                    } else {
                        positional.push_back(e);
                    }
                }
            } else {
                std::cerr << "Unknown command: " << positional[0] << "\n";
                PrintUsage();
                return 1;
            }
        } else {
            PrintUsage();
            return 1;
        }
    }

    if (verbose && !jsonOut) {
        opts.scan.progress_cb = [](unlocker::UnlockLayer layer, int pct, const std::string& msg) {
            std::cerr << "[" << pct << "%][" << unlocker::UnlockLayerName(layer) << "] " << msg << "\n";
        };
    }

    if (cmd == "ui") {
        std::string initPath = positional.empty() ? "" : positional[0];
        if (webUi) {
            return unlocker::webui::RunEmbeddedWebUiServer(initPath, true);
        }
#if defined(_WIN32)
        std::wstring dir = unlocker::shell_ext::GetExecutableDirW();
        std::wstring gui = dir + L"\\unlocker-gui.exe";
        if (::GetFileAttributesW(gui.c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::wstring wParam = initPath.empty() ? L"" : (L"\"" + unlocker::detail::Utf8ToWide(initPath) + L"\"");
            ::ShellExecuteW(nullptr, L"open", gui.c_str(), wParam.c_str(), nullptr, SW_SHOWNORMAL);
            return 0;
        }
#elif defined(__APPLE__)
        std::string gui = unlocker::macos_shell_ext::ResolveGuiOrCliPathMacOS();
        if (!(gui.size() >= 9 && gui.compare(gui.size() - 9, 9, "/unlocker") == 0)) {
            auto sq = [](const std::string& s) {
                std::string q = "'";
                for (char c : s) { if (c == '\'') q += "'\\''"; else q += c; }
                q += "'";
                return q;
            };
            std::string cmd = sq(gui);
            if (!initPath.empty()) cmd += " " + sq(initPath);
            cmd += " >/dev/null 2>&1 &";
            if (::system(cmd.c_str()) == 0) return 0;
        }
#endif
        return unlocker::webui::RunEmbeddedWebUiServer(initPath, true);
    }

    if (cmd == "shell-ext") {
#if defined(_WIN32)
        std::string sub = positional.empty() ? "status" : positional[0];
        if (sub == "status") {
            auto st = unlocker::shell_ext::QueryStatus();
            if (jsonOut) {
                std::cout << "{\"verb_installed\":" << (st.verb_installed ? "true" : "false")
                          << ",\"com_installed\":" << (st.com_installed ? "true" : "false")
                          << ",\"per_machine\":" << (st.per_machine ? "true" : "false")
                          << ",\"gui_path\":" << unlocker::json::Quote(st.gui_path)
                          << ",\"dll_path\":" << unlocker::json::Quote(st.dll_path) << "}\n";
            } else {
                std::cout << "Explorer Context Menu : " << (st.verb_installed ? "INSTALLED" : "NOT INSTALLED")
                          << (st.verb_installed ? (st.per_machine ? " (All Users / HKLM)" : " (Current User / HKCU)") : "") << "\n"
                          << "COM Shell Ext DLL     : " << (st.com_installed ? "REGISTERED" : "NOT REGISTERED")
                          << (st.dll_path.empty() ? " (DLL not found beside binary)" : (" (" + st.dll_path + ")")) << "\n";
            }
            return 0;
        } else if (sub == "install") {
            std::string err;
            bool ok = unlocker::shell_ext::Install(perMachine, err);
            if (jsonOut) {
                std::cout << "{\"operation\":\"shell_ext_install\",\"success\":" << (ok ? "true" : "false")
                          << ",\"error_message\":" << unlocker::json::Quote(err) << "}\n";
            } else if (ok) {
                std::cout << "Explorer Shell Extension installed successfully (" << (perMachine ? "HKLM" : "HKCU") << ").\n";
            } else {
                std::cerr << "Install failed: " << err << "\n";
            }
            return ok ? 0 : 1;
        } else if (sub == "uninstall") {
            std::string err;
            bool ok = unlocker::shell_ext::Uninstall(perMachine, err);
            if (jsonOut) {
                std::cout << "{\"operation\":\"shell_ext_uninstall\",\"success\":" << (ok ? "true" : "false")
                          << ",\"error_message\":" << unlocker::json::Quote(err) << "}\n";
            } else {
                std::cout << "Explorer Shell Extension uninstalled (" << (perMachine ? "HKLM" : "HKCU") << ").\n";
            }
            return ok ? 0 : 1;
        }
        std::cerr << "Usage: unlocker shell-ext <install|uninstall|status> [--machine]\n";
        return 1;
#elif defined(__APPLE__)
        std::string sub = positional.empty() ? "status" : positional[0];
        if (sub == "status") {
            auto st = unlocker::macos_shell_ext::QueryStatus();
            if (jsonOut) {
                std::cout << "{\"verb_installed\":" << (st.installed ? "true" : "false")
                          << ",\"per_machine\":" << (st.per_machine ? "true" : "false")
                          << ",\"workflow_path\":" << unlocker::json::Quote(st.workflow_path)
                          << ",\"gui_path\":" << unlocker::json::Quote(st.gui_path) << "}\n";
            } else {
                std::cout << "Finder Quick Action   : " << (st.installed ? "INSTALLED" : "NOT INSTALLED")
                          << (st.installed ? (st.per_machine ? " (All Users /Library/Services)" : " (Current User ~/Library/Services)") : "") << "\n"
                          << "Workflow Bundle       : " << st.workflow_path << "\n"
                          << "Target Binary         : " << st.gui_path << "\n";
            }
            return 0;
        } else if (sub == "install") {
            std::string err;
            bool ok = unlocker::macos_shell_ext::Install(perMachine, err);
            if (jsonOut) {
                std::cout << "{\"operation\":\"shell_ext_install\",\"success\":" << (ok ? "true" : "false")
                          << ",\"error_message\":" << unlocker::json::Quote(err) << "}\n";
            } else if (ok) {
                std::cout << "macOS Finder Quick Action installed (" << unlocker::macos_shell_ext::GetWorkflowPath(perMachine) << ").\n"
                          << "Right-click any file/folder -> Quick Actions / Services -> 解除占用 (Unlocker).\n";
            } else {
                std::cerr << "Install failed: " << err << "\n";
            }
            return ok ? 0 : 1;
        } else if (sub == "uninstall") {
            std::string err;
            bool ok = unlocker::macos_shell_ext::Uninstall(perMachine, err);
            if (jsonOut) {
                std::cout << "{\"operation\":\"shell_ext_uninstall\",\"success\":" << (ok ? "true" : "false")
                          << ",\"error_message\":" << unlocker::json::Quote(err) << "}\n";
            } else if (ok) {
                std::cout << "macOS Finder Quick Action uninstalled.\n";
            } else {
                std::cerr << "Uninstall failed: " << err << "\n";
            }
            return ok ? 0 : 1;
        }
        std::cerr << "Usage: unlocker shell-ext <install|uninstall|status> [--machine]\n";
        return 1;
#else
        std::cerr << "shell-ext is supported on Windows (Explorer) and macOS (Finder Quick Actions).\n";
        return 1;
#endif
    }

    if (positional.empty()) {
        std::cerr << "Error: missing <path> argument.\n";
        return 1;
    }

    const std::string& targetPath = positional[0];

    if (cmd == "inspect" || cmd == "who" || cmd == "check" || cmd == "locks" || cmd == "i" || cmd == "w" || cmd == "c") {
        if (positional.size() == 1) {
            auto occ = unlocker::Inspect(targetPath, opts.scan);
            if (jsonOut) std::cout << unlocker::json::ToJson(occ) << "\n";
            else PrintOccupancyHuman(occ, groupMode);
            return (exitOnLock && occ.is_locked) ? 3 : 0;
        } else {
            auto batch = unlocker::InspectBatch(positional, opts.scan);
            bool anyLocked = false;
            for (const auto& occ : batch) if (occ.is_locked) anyLocked = true;
            if (jsonOut) {
                std::cout << "{\"results\":[";
                for (size_t i = 0; i < batch.size(); ++i) {
                    if (i) std::cout << ",";
                    std::cout << unlocker::json::ToJson(batch[i]);
                }
                std::cout << "],\"any_locked\":" << (anyLocked ? "true" : "false") << "}\n";
            } else {
                for (size_t i = 0; i < batch.size(); ++i) {
                    if (i) std::cout << "\n" << std::string(64, '=') << "\n";
                    PrintOccupancyHuman(batch[i], groupMode);
                }
            }
            return (exitOnLock && anyLocked) ? 3 : 0;
        }
    }

    if (cmd == "scan" || cmd == "list" || cmd == "ls") {
        auto report = unlocker::Scan(targetPath, opts.scan);
        if (jsonOut) std::cout << unlocker::json::ToJson(report) << "\n";
        else PrintReportHuman(report, true);
        return (exitOnLock && (report.initially_locked || !report.discovered_locks.empty())) ? 3 : 0;
    }

    if (cmd == "unlock" || cmd == "u") {
        auto report = unlocker::Unlock(targetPath, opts);
        if (jsonOut) std::cout << unlocker::json::ToJson(report) << "\n";
        else PrintReportHuman(report, false);
        return report.target_unlocked ? 0 : 2;
    }

    if (cmd == "delete" || cmd == "rm" || cmd == "del") {
        auto op = unlocker::ForceDelete(targetPath, opts);
        if (jsonOut) std::cout << unlocker::json::ToJson(op) << "\n";
        else PrintOpHuman(op);
        return op.success ? 0 : 2;
    }

    if (cmd == "move" || cmd == "mv") {
        if (positional.size() < 2) { std::cerr << "Error: move requires <src> <dst>.\n"; return 1; }
        auto op = unlocker::ForceMove(targetPath, positional[1], opts);
        if (jsonOut) std::cout << unlocker::json::ToJson(op) << "\n";
        else PrintOpHuman(op);
        return op.success ? 0 : 2;
    }

    if (cmd == "rename" || cmd == "rn") {
        if (positional.size() < 2) { std::cerr << "Error: rename requires <src> <new_name>.\n"; return 1; }
        auto op = unlocker::ForceRename(targetPath, positional[1], opts);
        if (jsonOut) std::cout << unlocker::json::ToJson(op) << "\n";
        else PrintOpHuman(op);
        return op.success ? 0 : 2;
    }

    if (cmd == "kill") {
        auto op = unlocker::KillLockingProcesses(targetPath, opts);
        if (jsonOut) std::cout << unlocker::json::ToJson(op) << "\n";
        else PrintOpHuman(op);
        return op.success ? 0 : 2;
    }

    std::cerr << "Unknown command: " << cmd << "\n";
    PrintUsage();
    return 1;
}
