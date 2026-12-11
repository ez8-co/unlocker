/*
  unlocker -- Linux Remote Process Operations via ptrace (x86_64 & aarch64)
  Conquers:
    1. Force-closing / neutralizing another process's file descriptors (dup2/dup3 -> /dev/null OR raw close)
    2. Force-unloading another process's shared libraries (.so) via remote dlopen(RTLD_NOLOAD) + dlclose loop
       with optional aggressive munmap fallback for RTLD_NODELETE / DT_NEEDED
    3. Remote munmap of memory-mapped file regions
  Uses zero-patch executable syscall gadgets (libc / [vdso]) so code pages are never mutated!
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#if defined(__linux__)

#include "types.hpp"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace unlocker {
namespace linux_remote {

struct MappedSegment {
    uintptr_t   start = 0;
    uintptr_t   end = 0;
    uint64_t    offset = 0;
    std::string perms;
    std::string path;
};

inline std::vector<MappedSegment> ReadProcMaps(pid_t pid) {
    std::vector<MappedSegment> segs;
    std::ifstream ifs("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    while (std::getline(ifs, line)) {
        std::istringstream iss(line);
        std::string range, perms, offStr, dev, inode;
        if (!(iss >> range >> perms >> offStr >> dev >> inode)) continue;
        size_t dash = range.find('-');
        if (dash == std::string::npos) continue;
        MappedSegment s;
        s.start = static_cast<uintptr_t>(std::stoull(range.substr(0, dash), nullptr, 16));
        s.end   = static_cast<uintptr_t>(std::stoull(range.substr(dash + 1), nullptr, 16));
        s.offset = std::stoull(offStr, nullptr, 16);
        s.perms = perms;
        std::string rest;
        std::getline(iss, rest);
        size_t first = rest.find_first_not_of(" \t");
        if (first != std::string::npos) s.path = rest.substr(first);
        segs.push_back(std::move(s));
    }
    return segs;
}

inline bool ReadRemoteMem(pid_t pid, uintptr_t addr, void* out, size_t len) {
    struct iovec local{ out, len };
    struct iovec remote{ reinterpret_cast<void*>(addr), len };
    ssize_t n = ::process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (n == static_cast<ssize_t>(len)) return true;

    // Fallback: PTRACE_PEEKDATA
    auto* dst = static_cast<uint8_t*>(out);
    size_t pos = 0;
    while (pos < len) {
        errno = 0;
        long word = ::ptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void*>(addr + pos), nullptr);
        if (word == -1 && errno != 0) return false;
        size_t chunk = (len - pos < sizeof(long)) ? (len - pos) : sizeof(long);
        std::memcpy(dst + pos, &word, chunk);
        pos += chunk;
    }
    return true;
}

inline bool WriteRemoteMem(pid_t pid, uintptr_t addr, const void* data, size_t len) {
    struct iovec local{ const_cast<void*>(data), len };
    struct iovec remote{ reinterpret_cast<void*>(addr), len };
    ssize_t n = ::process_vm_writev(pid, &local, 1, &remote, 1, 0);
    if (n == static_cast<ssize_t>(len)) return true;

    // Fallback: PTRACE_POKEDATA
    const auto* src = static_cast<const uint8_t*>(data);
    size_t pos = 0;
    while (pos < len) {
        long word = 0;
        size_t chunk = (len - pos < sizeof(long)) ? (len - pos) : sizeof(long);
        if (chunk < sizeof(long)) {
            errno = 0;
            word = ::ptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void*>(addr + pos), nullptr);
            if (word == -1 && errno != 0) return false;
        }
        std::memcpy(&word, src + pos, chunk);
        if (::ptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void*>(addr + pos), reinterpret_cast<void*>(word)) != 0) {
            return false;
        }
        pos += chunk;
    }
    return true;
}

// Find a clean syscall instruction inside an existing executable mapping (no code patching!)
inline uintptr_t FindSyscallGadget(pid_t pid) {
    auto segs = ReadProcMaps(pid);
    // Prefer [vdso] or libc for guaranteed executable syscall gadget
    auto scanSeg = [&](const MappedSegment& s) -> uintptr_t {
        if (s.perms.size() < 3 || s.perms[0] != 'r' || s.perms[2] != 'x') return 0;
        size_t maxScan = std::min<size_t>(s.end - s.start, 2 * 1024 * 1024);
        std::vector<uint8_t> buf(maxScan);
        if (!ReadRemoteMem(pid, s.start, buf.data(), buf.size())) return 0;
#if defined(__x86_64__)
        for (size_t i = 0; i + 1 < buf.size(); ++i) {
            if (buf[i] == 0x0F && buf[i + 1] == 0x05) { // syscall
                return s.start + i;
            }
        }
#elif defined(__aarch64__)
        for (size_t i = 0; i + 3 < buf.size(); i += 4) {
            uint32_t insn = 0;
            std::memcpy(&insn, buf.data() + i, 4);
            if (insn == 0xD4000001u) { // svc #0
                return s.start + i;
            }
        }
#endif
        return 0;
    };

    for (const auto& s : segs) {
        if (s.path == "[vdso]" || s.path.find("libc.so") != std::string::npos || s.path.find("libc-") != std::string::npos) {
            if (uintptr_t g = scanSeg(s)) return g;
        }
    }
    for (const auto& s : segs) {
        if (uintptr_t g = scanSeg(s)) return g;
    }
    return 0;
}

// Resolve a dynamic symbol (e.g. "dlopen", "dlclose") from an on-disk 64-bit ELF shared object
inline bool FindElfDynSymbolOffset(const std::string& elfPath, const std::string& symName, uintptr_t& outVaddr, uintptr_t& outFirstLoadVaddr) {
    std::ifstream ifs(elfPath, std::ios::binary);
    if (!ifs) return false;
    ifs.seekg(0, std::ios::end);
    std::streamsize sz = ifs.tellg();
    if (sz < static_cast<std::streamsize>(sizeof(Elf64_Ehdr))) return false;
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> data(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(data.data()), sz)) return false;

    const auto* eh = reinterpret_cast<const Elf64_Ehdr*>(data.data());
    if (std::memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64) return false;

    // Lowest PT_LOAD p_vaddr (needed to compute runtime slide)
    outFirstLoadVaddr = UINTPTR_MAX;
    if (eh->e_phoff + static_cast<size_t>(eh->e_phnum) * sizeof(Elf64_Phdr) <= data.size()) {
        const auto* ph = reinterpret_cast<const Elf64_Phdr*>(data.data() + eh->e_phoff);
        for (uint16_t i = 0; i < eh->e_phnum; ++i) {
            if (ph[i].p_type == PT_LOAD && ph[i].p_vaddr < outFirstLoadVaddr) {
                outFirstLoadVaddr = static_cast<uintptr_t>(ph[i].p_vaddr);
            }
        }
    }
    if (outFirstLoadVaddr == UINTPTR_MAX) outFirstLoadVaddr = 0;

    if (eh->e_shoff == 0 || eh->e_shoff + static_cast<size_t>(eh->e_shnum) * sizeof(Elf64_Shdr) > data.size()) return false;
    const auto* sh = reinterpret_cast<const Elf64_Shdr*>(data.data() + eh->e_shoff);

    for (uint16_t i = 0; i < eh->e_shnum; ++i) {
        if (sh[i].sh_type != SHT_DYNSYM) continue;
        if (sh[i].sh_link >= eh->e_shnum) continue;
        const auto& strSec = sh[sh[i].sh_link];
        if (sh[i].sh_offset + sh[i].sh_size > data.size() || strSec.sh_offset + strSec.sh_size > data.size()) continue;
        const char* strtab = reinterpret_cast<const char*>(data.data() + strSec.sh_offset);
        size_t count = sh[i].sh_size / sizeof(Elf64_Sym);
        const auto* syms = reinterpret_cast<const Elf64_Sym*>(data.data() + sh[i].sh_offset);
        for (size_t k = 0; k < count; ++k) {
            if (syms[k].st_value == 0 || syms[k].st_name >= strSec.sh_size) continue;
            if (symName == (strtab + syms[k].st_name)) {
                outVaddr = static_cast<uintptr_t>(syms[k].st_value);
                return true;
            }
        }
    }
    return false;
}

inline uintptr_t ResolveRemoteSymbol(pid_t pid, const std::string& symName) {
    auto segs = ReadProcMaps(pid);
    // Search libdl first, then libc (glibc >= 2.34 merged libdl into libc.so.6)
    const char* candidates[] = { "libdl.so", "libdl-", "libc.so", "libc-" };
    for (const char* needle : candidates) {
        for (const auto& s : segs) {
            if (s.offset != 0 || s.path.empty() || s.path[0] != '/') continue;
            if (s.path.find(needle) == std::string::npos) continue;
            uintptr_t symVaddr = 0, firstLoad = 0;
            if (FindElfDynSymbolOffset(s.path, symName, symVaddr, firstLoad)) {
                return (s.start - firstLoad) + symVaddr;
            }
        }
    }
    return 0;
}

class PtraceSession {
public:
    explicit PtraceSession(pid_t pid) : pid_(pid) {}
    ~PtraceSession() { Detach(); }

    bool Attach(std::string& errOut) {
        if (::ptrace(PTRACE_ATTACH, pid_, nullptr, nullptr) != 0) {
            int e = errno;
            errOut = "ptrace(PTRACE_ATTACH) failed: " + std::string(std::strerror(e));
            if (e == EPERM) {
                errOut += " (check root/CAP_SYS_PTRACE or /proc/sys/kernel/yama/ptrace_scope)";
            }
            return false;
        }
        int status = 0;
        if (::waitpid(pid_, &status, 0) < 0) {
            errOut = "waitpid after PTRACE_ATTACH failed: " + std::string(std::strerror(errno));
            ::ptrace(PTRACE_DETACH, pid_, nullptr, nullptr);
            return false;
        }
        attached_ = true;

        if (!GetRegs(savedRegs_)) {
            errOut = "PTRACE_GETREGSET failed: " + std::string(std::strerror(errno));
            Detach();
            return false;
        }
        regsSaved_ = true;

        gadget_ = FindSyscallGadget(pid_);
        if (!gadget_) {
            errOut = "Unable to locate executable syscall gadget in target process";
            Detach();
            return false;
        }
        return true;
    }

    void Detach() {
        if (!attached_) return;
        if (regsSaved_) {
            SetRegs(savedRegs_);
        }
        ::ptrace(PTRACE_DETACH, pid_, nullptr, nullptr);
        attached_ = false;
        regsSaved_ = false;
    }

    bool RemoteSyscall(long sysno, long a0, long a1, long a2, long a3, long a4, long a5, long& retOut, std::string& errOut) {
#if defined(__x86_64__)
        struct user_regs_struct regs = savedRegs_;
        regs.rax = static_cast<unsigned long long>(sysno);
        regs.orig_rax = static_cast<unsigned long long>(sysno);
        regs.rdi = static_cast<unsigned long long>(a0);
        regs.rsi = static_cast<unsigned long long>(a1);
        regs.rdx = static_cast<unsigned long long>(a2);
        regs.r10 = static_cast<unsigned long long>(a3);
        regs.r8  = static_cast<unsigned long long>(a4);
        regs.r9  = static_cast<unsigned long long>(a5);
        regs.rip = static_cast<unsigned long long>(gadget_);
        if (!SetRegs(regs)) {
            errOut = "SetRegs failed before syscall";
            return false;
        }
        if (::ptrace(PTRACE_SINGLESTEP, pid_, nullptr, nullptr) != 0) {
            errOut = "PTRACE_SINGLESTEP failed: " + std::string(std::strerror(errno));
            return false;
        }
        int status = 0;
        if (::waitpid(pid_, &status, 0) < 0) {
            errOut = "waitpid after SINGLESTEP failed";
            return false;
        }
        struct user_regs_struct after{};
        if (!GetRegs(after)) {
            errOut = "GetRegs failed after syscall";
            return false;
        }
        retOut = static_cast<long>(after.rax);
        return true;
#elif defined(__aarch64__)
        struct user_regs_struct regs = savedRegs_;
        regs.regs[8] = static_cast<unsigned long long>(sysno);
        regs.regs[0] = static_cast<unsigned long long>(a0);
        regs.regs[1] = static_cast<unsigned long long>(a1);
        regs.regs[2] = static_cast<unsigned long long>(a2);
        regs.regs[3] = static_cast<unsigned long long>(a3);
        regs.regs[4] = static_cast<unsigned long long>(a4);
        regs.regs[5] = static_cast<unsigned long long>(a5);
        regs.pc      = static_cast<unsigned long long>(gadget_);
        if (!SetRegs(regs)) {
            errOut = "SetRegs failed before svc #0";
            return false;
        }
        if (::ptrace(PTRACE_SINGLESTEP, pid_, nullptr, nullptr) != 0) {
            errOut = "PTRACE_SINGLESTEP failed: " + std::string(std::strerror(errno));
            return false;
        }
        int status = 0;
        if (::waitpid(pid_, &status, 0) < 0) {
            errOut = "waitpid after SINGLESTEP failed";
            return false;
        }
        struct user_regs_struct after{};
        if (!GetRegs(after)) {
            errOut = "GetRegs failed after svc #0";
            return false;
        }
        retOut = static_cast<long>(after.regs[0]);
        return true;
#else
        (void)sysno; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)retOut;
        errOut = "Remote syscall injection is supported on x86_64 and aarch64";
        return false;
#endif
    }

    // Call an arbitrary C function in the target process (e.g., dlopen / dlclose)
    // Uses return address sentinel 0x0 to trap cleanly on function return via SIGSEGV.
    bool RemoteFunctionCall(uintptr_t fnAddr, uintptr_t a0, uintptr_t a1, uintptr_t& retOut, std::string& errOut) {
#if defined(__x86_64__)
        struct user_regs_struct regs = savedRegs_;
        // Leave 128-byte red zone untouched, align stack to 16 bytes, push return address = 0
        uintptr_t sp = (static_cast<uintptr_t>(savedRegs_.rsp) - 256) & ~static_cast<uintptr_t>(0xF);
        sp -= sizeof(uintptr_t);
        uintptr_t sentinel = 0;
        if (!WriteRemoteMem(pid_, sp, &sentinel, sizeof(sentinel))) {
            errOut = "Failed to write sentinel return address to remote stack";
            return false;
        }
        regs.rsp = static_cast<unsigned long long>(sp);
        regs.rip = static_cast<unsigned long long>(fnAddr);
        regs.rdi = static_cast<unsigned long long>(a0);
        regs.rsi = static_cast<unsigned long long>(a1);
        regs.rax = 0;
        if (!SetRegs(regs)) {
            errOut = "SetRegs failed before remote function call";
            return false;
        }
        if (::ptrace(PTRACE_CONT, pid_, nullptr, nullptr) != 0) {
            errOut = "PTRACE_CONT failed: " + std::string(std::strerror(errno));
            return false;
        }
        while (true) {
            int status = 0;
            if (::waitpid(pid_, &status, 0) < 0) {
                errOut = "waitpid failed during remote function call";
                return false;
            }
            if (WIFSTOPPED(status)) {
                int sig = WSTOPSIG(status);
                struct user_regs_struct after{};
                if (!GetRegs(after)) {
                    errOut = "GetRegs failed after remote function call";
                    return false;
                }
                if (sig == SIGSEGV && after.rip == 0) {
                    retOut = static_cast<uintptr_t>(after.rax);
                    return true;
                }
                if (sig == SIGTRAP || sig == SIGSTOP) {
                    ::ptrace(PTRACE_CONT, pid_, nullptr, nullptr);
                    continue;
                }
                errOut = "Remote call stopped unexpectedly with signal " + std::to_string(sig) + " at RIP=" + json::Hex64(after.rip);
                return false;
            }
            errOut = "Target process exited during remote function call";
            return false;
        }
#elif defined(__aarch64__)
        struct user_regs_struct regs = savedRegs_;
        uintptr_t sp = (static_cast<uintptr_t>(savedRegs_.sp) - 256) & ~static_cast<uintptr_t>(0xF);
        regs.sp      = static_cast<unsigned long long>(sp);
        regs.pc      = static_cast<unsigned long long>(fnAddr);
        regs.regs[0] = static_cast<unsigned long long>(a0);
        regs.regs[1] = static_cast<unsigned long long>(a1);
        regs.regs[30] = 0; // LR = 0 sentinel
        if (!SetRegs(regs)) {
            errOut = "SetRegs failed before remote function call (aarch64)";
            return false;
        }
        if (::ptrace(PTRACE_CONT, pid_, nullptr, nullptr) != 0) {
            errOut = "PTRACE_CONT failed: " + std::string(std::strerror(errno));
            return false;
        }
        while (true) {
            int status = 0;
            if (::waitpid(pid_, &status, 0) < 0) {
                errOut = "waitpid failed during remote function call";
                return false;
            }
            if (WIFSTOPPED(status)) {
                int sig = WSTOPSIG(status);
                struct user_regs_struct after{};
                if (!GetRegs(after)) {
                    errOut = "GetRegs failed after remote function call";
                    return false;
                }
                if (sig == SIGSEGV && after.pc == 0) {
                    retOut = static_cast<uintptr_t>(after.regs[0]);
                    return true;
                }
                if (sig == SIGTRAP || sig == SIGSTOP) {
                    ::ptrace(PTRACE_CONT, pid_, nullptr, nullptr);
                    continue;
                }
                errOut = "Remote call stopped unexpectedly with signal " + std::to_string(sig);
                return false;
            }
            errOut = "Target process exited during remote function call";
            return false;
        }
#else
        (void)fnAddr; (void)a0; (void)a1; (void)retOut;
        errOut = "Remote function call is supported on x86_64 and aarch64";
        return false;
#endif
    }

private:
    bool GetRegs(struct user_regs_struct& r) {
        struct iovec iov{ &r, sizeof(r) };
        return ::ptrace(PTRACE_GETREGSET, pid_, reinterpret_cast<void*>(NT_PRSTATUS), &iov) == 0;
    }
    bool SetRegs(const struct user_regs_struct& r) {
        struct iovec iov{ const_cast<struct user_regs_struct*>(&r), sizeof(r) };
        return ::ptrace(PTRACE_SETREGSET, pid_, reinterpret_cast<void*>(NT_PRSTATUS), &iov) == 0;
    }

    pid_t pid_;
    bool attached_ = false;
    bool regsSaved_ = false;
    uintptr_t gadget_ = 0;
    struct user_regs_struct savedRegs_{};
};

// Conquer Problem 1 (Linux): Force-close or safely redirect a remote FD to /dev/null
inline bool RemoteCloseFdLinux(pid_t pid, int targetFd, FdCloseStrategy strategy, std::string& actionUsed, std::string& errOut) {
    PtraceSession sess(pid);
    if (!sess.Attach(errOut)) return false;

    if (strategy == FdCloseStrategy::SafeRedirectDevNull || targetFd <= 2) {
        actionUsed = "dup2_devnull";
        // Allocate 1 page for "/dev/null\0"
        long scratchAddr = 0;
        if (!sess.RemoteSyscall(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, scratchAddr, errOut) ||
            scratchAddr <= 0 || static_cast<unsigned long>(scratchAddr) >= static_cast<unsigned long>(-4095L)) {
            // Fallback to raw close if mmap denied (e.g. seccomp)
            actionUsed = "close_handle";
            long rc = 0;
            if (!sess.RemoteSyscall(SYS_close, targetFd, 0, 0, 0, 0, 0, rc, errOut)) return false;
            if (rc < 0) { errOut = "Remote close() returned " + std::to_string(rc); return false; }
            return true;
        }

        const char devNull[] = "/dev/null";
        if (!WriteRemoteMem(pid, static_cast<uintptr_t>(scratchAddr), devNull, sizeof(devNull))) {
            long tmp = 0;
            sess.RemoteSyscall(SYS_munmap, scratchAddr, 4096, 0, 0, 0, 0, tmp, errOut);
            errOut = "Failed writing /dev/null string to remote memory";
            return false;
        }

        long nullFd = -1;
        bool ok = sess.RemoteSyscall(SYS_openat, AT_FDCWD, scratchAddr, O_RDWR, 0, 0, 0, nullFd, errOut);
        long tmp = 0;
        sess.RemoteSyscall(SYS_munmap, scratchAddr, 4096, 0, 0, 0, 0, tmp, errOut);

        if (!ok || nullFd < 0) {
            // Fallback to raw close if /dev/null unavailable (e.g. restricted chroot)
            actionUsed = "close_handle";
            long rc = 0;
            if (!sess.RemoteSyscall(SYS_close, targetFd, 0, 0, 0, 0, 0, rc, errOut)) return false;
            if (rc < 0) { errOut = "Remote close() returned " + std::to_string(rc); return false; }
            return true;
        }

        long dupRes = 0;
        if (nullFd != targetFd) {
            if (!sess.RemoteSyscall(SYS_dup3, nullFd, targetFd, 0, 0, 0, 0, dupRes, errOut) || dupRes < 0) {
                sess.RemoteSyscall(SYS_close, nullFd, 0, 0, 0, 0, 0, tmp, errOut);
                errOut = "Remote dup3(/dev/null, fd) failed with " + std::to_string(dupRes);
                return false;
            }
            sess.RemoteSyscall(SYS_close, nullFd, 0, 0, 0, 0, 0, tmp, errOut);
        }
        return true;
    }

    actionUsed = "close_handle";
    long rc = 0;
    if (!sess.RemoteSyscall(SYS_close, targetFd, 0, 0, 0, 0, 0, rc, errOut)) return false;
    if (rc < 0) {
        errOut = "Remote close(" + std::to_string(targetFd) + ") failed: " + std::string(std::strerror(static_cast<int>(-rc)));
        return false;
    }
    return true;
}

inline bool RemoteUnmapRegionLinux(pid_t pid, uintptr_t addr, size_t len, std::string& errOut) {
    PtraceSession sess(pid);
    if (!sess.Attach(errOut)) return false;
    long rc = 0;
    if (!sess.RemoteSyscall(SYS_munmap, static_cast<long>(addr), static_cast<long>(len), 0, 0, 0, 0, rc, errOut)) {
        return false;
    }
    if (rc < 0) {
        errOut = "Remote munmap failed: " + std::string(std::strerror(static_cast<int>(-rc)));
        return false;
    }
    return true;
}

inline bool IsLibraryMappedLinux(pid_t pid, const std::string& libPath) {
    auto segs = ReadProcMaps(pid);
    for (const auto& s : segs) {
        if (s.path == libPath) return true;
    }
    return false;
}

// Conquer Problem 2 (Linux): Force-unload a shared library (.so) from another process
// Stage 1: Clean dynamic linker unload via remote dlopen(path, RTLD_LAZY | RTLD_NOLOAD) + bounded dlclose() loop
// Stage 2 (opt-in forceUnmap): Remote munmap of all segments if RTLD_NODELETE / DT_NEEDED pinned the .so
inline bool RemoteUnloadSharedLibraryLinux(
    pid_t pid,
    const std::string& libPath,
    uint32_t maxPasses,
    bool forceUnmap,
    std::string& actionUsed,
    std::string& errOut)
{
    actionUsed = "unload_module";
    uintptr_t fnDlopen  = ResolveRemoteSymbol(pid, "dlopen");
    uintptr_t fnDlclose = ResolveRemoteSymbol(pid, "dlclose");

    PtraceSession sess(pid);
    if (!sess.Attach(errOut)) return false;

    bool unloaded = false;
    if (fnDlopen && fnDlclose) {
        long scratch = 0;
        if (sess.RemoteSyscall(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, scratch, errOut) &&
            scratch > 0 && static_cast<unsigned long>(scratch) < static_cast<unsigned long>(-4095L)) {
            if (WriteRemoteMem(pid, static_cast<uintptr_t>(scratch), libPath.c_str(), libPath.size() + 1)) {
                uintptr_t handle = 0;
                if (sess.RemoteFunctionCall(fnDlopen, static_cast<uintptr_t>(scratch), RTLD_LAZY | RTLD_NOLOAD, handle, errOut) && handle != 0) {
                    // Undo our RTLD_NOLOAD increment + drain existing refcount
                    for (uint32_t pass = 0; pass <= maxPasses; ++pass) {
                        uintptr_t closeRet = 0;
                        if (!sess.RemoteFunctionCall(fnDlclose, handle, 0, closeRet, errOut)) break;
                        if (pass >= 1 && !IsLibraryMappedLinux(pid, libPath)) {
                            unloaded = true;
                            break;
                        }
                        if (static_cast<int>(closeRet) != 0) break;
                    }
                }
            }
            long tmp = 0;
            sess.RemoteSyscall(SYS_munmap, scratch, 4096, 0, 0, 0, 0, tmp, errOut);
        }
    } else {
        errOut = "Could not resolve dlopen/dlclose in remote libc/libdl";
    }

    if (unloaded || !IsLibraryMappedLinux(pid, libPath)) {
        return true;
    }

    if (forceUnmap) {
        actionUsed = "force_unmap_module";
        auto segs = ReadProcMaps(pid);
        bool anyUnmapped = false;
        for (const auto& s : segs) {
            if (s.path == libPath) {
                long rc = 0;
                if (sess.RemoteSyscall(SYS_munmap, static_cast<long>(s.start), static_cast<long>(s.end - s.start), 0, 0, 0, 0, rc, errOut) && rc == 0) {
                    anyUnmapped = true;
                }
            }
        }
        if (anyUnmapped && !IsLibraryMappedLinux(pid, libPath)) {
            return true;
        }
        errOut = "Aggressive munmap could not unmap all segments of " + libPath;
        return false;
    }

    if (errOut.empty()) {
        errOut = "Library remained mapped after dlclose loop (likely RTLD_NODELETE, STB_GNU_UNIQUE, or DT_NEEDED; pass --force-unmap or --kill)";
    }
    return false;
}

} // namespace linux_remote
} // namespace unlocker

#endif // __linux__
