/*
  unlocker -- Cross-platform file/folder unlocker library (Windows / Linux / macOS)
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#include <cstdint>
#include <functional>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace unlocker {

enum class Platform {
    Windows,
    Linux,
    MacOS,
    Unknown
};

inline constexpr Platform CurrentPlatform() {
#if defined(_WIN32)
    return Platform::Windows;
#elif defined(__APPLE__)
    return Platform::MacOS;
#elif defined(__linux__)
    return Platform::Linux;
#else
    return Platform::Unknown;
#endif
}

inline const char* PlatformName(Platform p = CurrentPlatform()) {
    switch (p) {
        case Platform::Windows: return "windows";
        case Platform::Linux:   return "linux";
        case Platform::MacOS:   return "macos";
        default:                return "unknown";
    }
}

// Fast = Layer 1 (+ targeted Layer 4)
// Deep = All layers (including full-process orphan MMF / virtual memory scan)
// Auto = Progressive multi-layer escalation with unlock verification between layers
enum class UnlockMode {
    Fast,
    Deep,
    Auto
};

inline const char* UnlockModeName(UnlockMode m) {
    switch (m) {
        case UnlockMode::Fast: return "fast";
        case UnlockMode::Deep: return "deep";
        case UnlockMode::Auto: return "auto";
    }
    return "auto";
}

// Bitmask-capable layer identifiers
enum class UnlockLayer : uint32_t {
    None                 = 0,
    Layer1_FastProbe     = 1u << 0, // Win: Restart Manager + targeted PIDs; Unix: quick same-user FD/CWD scan
    Layer2_HandleScan    = 1u << 1, // Win: Full SystemExtendedHandleInfo + Section handles; Unix: full /proc or libproc FD/CWD/flock
    Layer3_MemoryMapScan = 1u << 2, // Win: Full-process VirtualQueryEx orphan MMF scan; Unix: /proc/pid/maps or PROC_PIDREGIONPATHINFO
    Layer4_ModuleService = 1u << 3, // Win: DLL LdrUnloadDll loop / EXE / .sys SCM; Unix: .so/.dylib dlclose/munmap & running exe
    Layer5_ProcessKill   = 1u << 4, // Graceful close (WM_CLOSE/SIGTERM) -> force terminate (TerminateProcess/SIGKILL)
    All                  = 0x1Fu
};

inline uint32_t operator|(UnlockLayer a, UnlockLayer b) {
    return static_cast<uint32_t>(a) | static_cast<uint32_t>(b);
}
inline uint32_t operator|(uint32_t a, UnlockLayer b) {
    return a | static_cast<uint32_t>(b);
}
inline bool HasLayer(uint32_t mask, UnlockLayer l) {
    return (mask & static_cast<uint32_t>(l)) != 0;
}

inline const char* UnlockLayerName(UnlockLayer l) {
    switch (l) {
        case UnlockLayer::Layer1_FastProbe:     return "layer1_fast_probe";
        case UnlockLayer::Layer2_HandleScan:    return "layer2_handle_scan";
        case UnlockLayer::Layer3_MemoryMapScan: return "layer3_memory_map_scan";
        case UnlockLayer::Layer4_ModuleService: return "layer4_module_service";
        case UnlockLayer::Layer5_ProcessKill:   return "layer5_process_kill";
        default:                                return "none";
    }
}

enum class LockKind {
    FileHandle,        // Open OS file handle / POSIX file descriptor
    MemoryMapSection,  // Windows MMF Section handle (CreateFileMapping)
    MemoryMapView,     // Mapped view (MapViewOfFile / mmap) - including orphan MMF views!
    LoadedModule,      // Loaded DLL / .so / .dylib
    ExecutableImage,   // Running executable image
    CurrentDirectory,  // Process current working directory (CWD) or root
    KernelService,     // Windows .sys kernel driver service
    AdvisoryLock,      // Linux flock / fcntl lock from /proc/locks
    RestartManager     // Reported by Windows Restart Manager
};

inline const char* LockKindName(LockKind k) {
    switch (k) {
        case LockKind::FileHandle:       return "file_handle";
        case LockKind::MemoryMapSection: return "mmf_section";
        case LockKind::MemoryMapView:    return "mmf_view";
        case LockKind::LoadedModule:     return "loaded_module";
        case LockKind::ExecutableImage:  return "executable_image";
        case LockKind::CurrentDirectory: return "current_directory";
        case LockKind::KernelService:    return "kernel_service";
        case LockKind::AdvisoryLock:     return "advisory_lock";
        case LockKind::RestartManager:   return "restart_manager";
    }
    return "unknown";
}

// How the lock was matched against the target path (for accuracy auditing)
enum class MatchMethod {
    ExactInode,     // Matched via (st_dev, st_ino) or Windows (VolumeSerial, FileIndex)
    MountVolume,    // Target is a mount point and lock resides on same mounted st_dev
    CanonicalPath,  // Matched via canonicalized path (symlinks/firmlinks/device paths resolved)
    OverlayLayer,   // Matched via Linux OverlayFS lowerdir/upperdir mapping
    ServiceConfig,  // Matched via Windows SCM service binary path
    RestartManager  // Matched via Windows Restart Manager API
};

inline const char* MatchMethodName(MatchMethod m) {
    switch (m) {
        case MatchMethod::ExactInode:     return "exact_inode";
        case MatchMethod::MountVolume:    return "mount_volume";
        case MatchMethod::CanonicalPath:  return "canonical_path";
        case MatchMethod::OverlayLayer:   return "overlay_layer";
        case MatchMethod::ServiceConfig:  return "service_config";
        case MatchMethod::RestartManager: return "restart_manager";
    }
    return "unknown";
}

// Linux/macOS remote FD close strategy
enum class FdCloseStrategy {
    SafeRedirectDevNull, // dup2(/dev/null, fd) - releases target inode without risking FD number reuse corruption
    RawClose             // close(fd) directly
};

struct LockEntry {
    uint32_t    pid = 0;
    std::string process_name;
    std::string process_path;
    LockKind    kind = LockKind::FileHandle;
    UnlockLayer discovered_by = UnlockLayer::Layer1_FastProbe;
    MatchMethod match_method = MatchMethod::CanonicalPath;
    uint64_t    handle_or_address = 0; // Handle value, POSIX fd, or memory base address
    uint64_t    region_size = 0;       // For mapped views / libraries
    std::string locked_path;           // Matched file or subpath
    std::string detail;                // Extra metadata (e.g. orphan MMF view, access mask, service name)
    bool        is_orphan_mmf = false; // True when MMF view exists after file & section handles were closed
    bool        is_critical_process = false;
};

struct UnlockActionResult {
    LockEntry   entry;
    std::string action; // close_handle, dup2_devnull, unmap_view, unload_module, force_unmap_module, stop_service, terminate_process, skipped_critical, dry_run
    bool        success = false;
    std::string error_message;
};

using ProgressCallback = std::function<void(UnlockLayer layer, int percent, const std::string& message)>;

struct ScanOptions {
    UnlockMode       mode = UnlockMode::Auto;
    uint32_t         layers_mask = static_cast<uint32_t>(UnlockLayer::All);
    bool             include_subpaths = true;
    bool             skip_critical_processes = true;
    bool             follow_symlinks = true;
    bool             parallel = true;          // Parallel C++20 coroutine / worker-pool scanning
    uint32_t         max_concurrency = 0;      // 0 = auto (hardware_concurrency, capped at 16)
    uint32_t         handle_query_timeout_ms = 80;
    ProgressCallback progress_cb;
};

struct UnlockOptions {
    ScanOptions     scan;
    bool            allow_terminate_process = false; // Layer 5 fallback kill
    bool            allow_terminate_exe = true;      // Terminate running target .exe if unlocking the exe itself
    bool            force_unmap_library = false;     // Aggressive munmap / NtUnmapViewOfSection if dlclose/LdrUnloadDll leaves lib mapped
    bool            stop_on_file_unlocked = true;    // Multi-layer early exit when target is verified unlocked
    bool            dry_run = false;
    FdCloseStrategy fd_close_strategy = FdCloseStrategy::SafeRedirectDevNull;
    uint32_t        max_unload_passes = 32;          // Bounded loop for refcounted DLL/.so/.dylib unloading
    std::vector<uint32_t> target_pids;               // Optional PID filter (empty = all)
};

struct UnlockReport {
    std::string                     platform = PlatformName();
    std::string                     target_path;
    std::string                     canonical_path;
    bool                            exists = false;
    bool                            is_directory = false;
    bool                            is_mount_point = false;
    bool                            initially_locked = false;
    bool                            target_unlocked = false;
    UnlockMode                      mode_used = UnlockMode::Auto;
    std::vector<UnlockLayer>        layers_executed;
    std::vector<LockEntry>          discovered_locks;
    std::vector<UnlockActionResult> actions;
    uint64_t                        elapsed_ms = 0;
    std::vector<std::string>        warnings;
};

struct OperationReport {
    std::string  operation; // delete, move, rename, kill
    std::string  source_path;
    std::string  destination_path;
    bool         success = false;
    std::string  error_message;
    UnlockReport unlock_report;
};

// Aggregated view: locks grouped by locking program (process / service)
struct ProcessOccupancy {
    uint32_t                 pid = 0;
    std::string              process_name;
    std::string              process_path;
    bool                     is_critical_process = false;
    bool                     has_orphan_mmf = false;
    std::vector<std::string> locked_files;
    std::vector<std::string> lock_kinds;
    uint32_t                 lock_count = 0;
};

// Aggregated view: locks grouped by locked file / subpath
struct FileOccupancy {
    std::string              file_path;
    std::vector<uint32_t>    holder_pids;
    std::vector<std::string> holder_names;
    std::vector<std::string> lock_kinds;
    bool                     has_orphan_mmf = false;
    uint32_t                 lock_count = 0;
};

// Read-only occupancy inspection report (answers: which programs & which files are locking target?)
struct OccupancyReport {
    std::string                   platform = PlatformName();
    std::string                   target_path;
    std::string                   canonical_path;
    bool                          exists = false;
    bool                          is_directory = false;
    bool                          is_mount_point = false;
    bool                          is_locked = false;
    UnlockMode                    mode_used = UnlockMode::Auto;
    uint64_t                      elapsed_ms = 0;
    std::vector<UnlockLayer>      layers_executed;
    std::vector<ProcessOccupancy> by_process;
    std::vector<FileOccupancy>    by_file;
    std::vector<LockEntry>        locks;
    std::vector<std::string>      warnings;
};

// Lightweight zero-dependency JSON serializer for CLI --json & GUI/Agent IPC
namespace json {

inline std::string Escape(const std::string& s) {
    std::ostringstream oss;
    for (unsigned char c : s) {
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b";  break;
            case '\f': oss << "\\f";  break;
            case '\n': oss << "\\n";  break;
            case '\r': oss << "\\r";  break;
            case '\t': oss << "\\t";  break;
            default:
                if (c < 0x20) {
                    oss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c) << std::dec;
                } else {
                    oss << static_cast<char>(c);
                }
        }
    }
    return oss.str();
}

inline std::string Quote(const std::string& s) {
    return "\"" + Escape(s) + "\"";
}

inline std::string Hex64(uint64_t v) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << v;
    return oss.str();
}

inline std::string ToJson(const LockEntry& e) {
    std::ostringstream oss;
    oss << "{"
        << "\"pid\":" << e.pid << ","
        << "\"process_name\":" << Quote(e.process_name) << ","
        << "\"process_path\":" << Quote(e.process_path) << ","
        << "\"kind\":" << Quote(LockKindName(e.kind)) << ","
        << "\"discovered_by\":" << Quote(UnlockLayerName(e.discovered_by)) << ","
        << "\"match_method\":" << Quote(MatchMethodName(e.match_method)) << ","
        << "\"handle_or_address\":" << Quote(Hex64(e.handle_or_address)) << ","
        << "\"handle_or_address_dec\":" << e.handle_or_address << ","
        << "\"region_size\":" << e.region_size << ","
        << "\"locked_path\":" << Quote(e.locked_path) << ","
        << "\"detail\":" << Quote(e.detail) << ","
        << "\"is_orphan_mmf\":" << (e.is_orphan_mmf ? "true" : "false") << ","
        << "\"is_critical_process\":" << (e.is_critical_process ? "true" : "false")
        << "}";
    return oss.str();
}

inline std::string ToJson(const UnlockActionResult& a) {
    std::ostringstream oss;
    oss << "{"
        << "\"pid\":" << a.entry.pid << ","
        << "\"process_name\":" << Quote(a.entry.process_name) << ","
        << "\"kind\":" << Quote(LockKindName(a.entry.kind)) << ","
        << "\"handle_or_address\":" << Quote(Hex64(a.entry.handle_or_address)) << ","
        << "\"action\":" << Quote(a.action) << ","
        << "\"success\":" << (a.success ? "true" : "false") << ","
        << "\"error_message\":" << Quote(a.error_message)
        << "}";
    return oss.str();
}

inline std::string ToJson(const UnlockReport& r) {
    std::ostringstream oss;
    oss << "{"
        << "\"platform\":" << Quote(r.platform) << ","
        << "\"target_path\":" << Quote(r.target_path) << ","
        << "\"canonical_path\":" << Quote(r.canonical_path) << ","
        << "\"exists\":" << (r.exists ? "true" : "false") << ","
        << "\"is_directory\":" << (r.is_directory ? "true" : "false") << ","
        << "\"is_mount_point\":" << (r.is_mount_point ? "true" : "false") << ","
        << "\"initially_locked\":" << (r.initially_locked ? "true" : "false") << ","
        << "\"target_unlocked\":" << (r.target_unlocked ? "true" : "false") << ","
        << "\"mode_used\":" << Quote(UnlockModeName(r.mode_used)) << ","
        << "\"elapsed_ms\":" << r.elapsed_ms << ",";

    oss << "\"layers_executed\":[";
    for (size_t i = 0; i < r.layers_executed.size(); ++i) {
        if (i) oss << ",";
        oss << Quote(UnlockLayerName(r.layers_executed[i]));
    }
    oss << "],";

    oss << "\"discovered_locks\":[";
    for (size_t i = 0; i < r.discovered_locks.size(); ++i) {
        if (i) oss << ",";
        oss << ToJson(r.discovered_locks[i]);
    }
    oss << "],";

    oss << "\"actions\":[";
    for (size_t i = 0; i < r.actions.size(); ++i) {
        if (i) oss << ",";
        oss << ToJson(r.actions[i]);
    }
    oss << "],";

    oss << "\"warnings\":[";
    for (size_t i = 0; i < r.warnings.size(); ++i) {
        if (i) oss << ",";
        oss << Quote(r.warnings[i]);
    }
    oss << "]}";
    return oss.str();
}

inline std::string ToJson(const OperationReport& op) {
    std::ostringstream oss;
    oss << "{"
        << "\"operation\":" << Quote(op.operation) << ","
        << "\"source_path\":" << Quote(op.source_path) << ","
        << "\"destination_path\":" << Quote(op.destination_path) << ","
        << "\"success\":" << (op.success ? "true" : "false") << ","
        << "\"error_message\":" << Quote(op.error_message) << ","
        << "\"unlock_report\":" << ToJson(op.unlock_report)
        << "}";
    return oss.str();
}

inline std::string ToJson(const ProcessOccupancy& p) {
    std::ostringstream oss;
    oss << "{"
        << "\"pid\":" << p.pid << ","
        << "\"process_name\":" << Quote(p.process_name) << ","
        << "\"process_path\":" << Quote(p.process_path) << ","
        << "\"is_critical_process\":" << (p.is_critical_process ? "true" : "false") << ","
        << "\"has_orphan_mmf\":" << (p.has_orphan_mmf ? "true" : "false") << ","
        << "\"lock_count\":" << p.lock_count << ","
        << "\"lock_kinds\":[";
    for (size_t i = 0; i < p.lock_kinds.size(); ++i) {
        if (i) oss << ",";
        oss << Quote(p.lock_kinds[i]);
    }
    oss << "],\"locked_files\":[";
    for (size_t i = 0; i < p.locked_files.size(); ++i) {
        if (i) oss << ",";
        oss << Quote(p.locked_files[i]);
    }
    oss << "]}";
    return oss.str();
}

inline std::string ToJson(const FileOccupancy& f) {
    std::ostringstream oss;
    oss << "{"
        << "\"file_path\":" << Quote(f.file_path) << ","
        << "\"has_orphan_mmf\":" << (f.has_orphan_mmf ? "true" : "false") << ","
        << "\"lock_count\":" << f.lock_count << ","
        << "\"holder_pids\":[";
    for (size_t i = 0; i < f.holder_pids.size(); ++i) {
        if (i) oss << ",";
        oss << f.holder_pids[i];
    }
    oss << "],\"holder_names\":[";
    for (size_t i = 0; i < f.holder_names.size(); ++i) {
        if (i) oss << ",";
        oss << Quote(f.holder_names[i]);
    }
    oss << "],\"lock_kinds\":[";
    for (size_t i = 0; i < f.lock_kinds.size(); ++i) {
        if (i) oss << ",";
        oss << Quote(f.lock_kinds[i]);
    }
    oss << "]}";
    return oss.str();
}

inline std::string ToJson(const OccupancyReport& r) {
    std::ostringstream oss;
    oss << "{"
        << "\"platform\":" << Quote(r.platform) << ","
        << "\"target_path\":" << Quote(r.target_path) << ","
        << "\"canonical_path\":" << Quote(r.canonical_path) << ","
        << "\"exists\":" << (r.exists ? "true" : "false") << ","
        << "\"is_directory\":" << (r.is_directory ? "true" : "false") << ","
        << "\"is_mount_point\":" << (r.is_mount_point ? "true" : "false") << ","
        << "\"is_locked\":" << (r.is_locked ? "true" : "false") << ","
        << "\"mode_used\":" << Quote(UnlockModeName(r.mode_used)) << ","
        << "\"elapsed_ms\":" << r.elapsed_ms << ","
        << "\"total_locking_processes\":" << r.by_process.size() << ","
        << "\"total_locked_files\":" << r.by_file.size() << ","
        << "\"total_locks\":" << r.locks.size() << ",";

    oss << "\"layers_executed\":[";
    for (size_t i = 0; i < r.layers_executed.size(); ++i) {
        if (i) oss << ",";
        oss << Quote(UnlockLayerName(r.layers_executed[i]));
    }
    oss << "],\"by_process\":[";
    for (size_t i = 0; i < r.by_process.size(); ++i) {
        if (i) oss << ",";
        oss << ToJson(r.by_process[i]);
    }
    oss << "],\"by_file\":[";
    for (size_t i = 0; i < r.by_file.size(); ++i) {
        if (i) oss << ",";
        oss << ToJson(r.by_file[i]);
    }
    oss << "],\"locks\":[";
    for (size_t i = 0; i < r.locks.size(); ++i) {
        if (i) oss << ",";
        oss << ToJson(r.locks[i]);
    }
    oss << "],\"warnings\":[";
    for (size_t i = 0; i < r.warnings.size(); ++i) {
        if (i) oss << ",";
        oss << Quote(r.warnings[i]);
    }
    oss << "]}";
    return oss.str();
}

} // namespace json

} // namespace unlocker
