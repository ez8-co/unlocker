/*
  unlocker -- macOS Remote Process Operations via Mach task_for_pid (arm64 & x86_64)
  Conquers:
    1. Force-closing / redirecting another process's file descriptors (dup2(/dev/null, fd) or close(fd))
    2. Force-unloading another process's dynamic libraries (.dylib) via remote dlopen(RTLD_NOLOAD) + dlclose loop
       (bootstrapped into a valid pthread context for dyld TSD safety) + optional mach_vm_deallocate fallback
    3. Remote mach_vm_deallocate for mmap regions
  Note: Respects macOS SIP & Hardened Runtime; reports clear diagnostic when task_for_pid is denied.
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#if defined(__APPLE__)

#include "types.hpp"

#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <libproc.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/thread_act.h>
#include <pthread.h>
#include <string>
#include <unistd.h>
#include <vector>

namespace unlocker {
namespace macos_remote {

struct RemoteCallArgs {
    uint64_t fn_ptr;     // offset 0
    uint64_t arg0;       // offset 8
    uint64_t arg1;       // offset 16
    uint64_t arg2;       // offset 24
    uint64_t ret_val;    // offset 32
    uint64_t done_flag;  // offset 40 (set to 1 by remote stub when finished)
    uint64_t fn_pthread_set_self; // offset 48 (optional _pthread_set_self for dyld/libc TSD)
};

// Acquire Mach task port with clear SIP / Hardened Runtime diagnostics
inline bool AcquireTaskPort(pid_t pid, task_t& outTask, std::string& errOut) {
    kern_return_t kr = ::task_for_pid(::mach_task_self(), pid, &outTask);
    if (kr != KERN_SUCCESS) {
        errOut = "task_for_pid(" + std::to_string(pid) + ") denied (" + std::string(::mach_error_string(kr)) +
                 "); target is likely protected by macOS SIP or Hardened Runtime (use --kill to terminate process)";
        return false;
    }
    return true;
}

// Execute a single function call fn(arg0, arg1, arg2) in a remote Mach task (x86_64 or arm64).
// Uses dyld shared-cache function addresses (identical across processes of same arch on macOS).
inline bool ExecuteRemoteFunctionMacOS(
    task_t task,
    uintptr_t fnPtr,
    uint64_t arg0,
    uint64_t arg1,
    uint64_t arg2,
    bool initPthreadSelf,
    uint64_t& retOut,
    std::string& errOut)
{
    const mach_vm_size_t kStackSize = 64 * 1024;
    const mach_vm_size_t kPageSize  = 4096;

    mach_vm_address_t remoteStack = 0;
    mach_vm_address_t remoteData  = 0;
    mach_vm_address_t remoteCode  = 0;

    if (::mach_vm_allocate(task, &remoteStack, kStackSize, VM_FLAGS_ANYWHERE) != KERN_SUCCESS ||
        ::mach_vm_allocate(task, &remoteData, kPageSize, VM_FLAGS_ANYWHERE) != KERN_SUCCESS ||
        ::mach_vm_allocate(task, &remoteCode, kPageSize, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
        if (remoteStack) ::mach_vm_deallocate(task, remoteStack, kStackSize);
        if (remoteData)  ::mach_vm_deallocate(task, remoteData, kPageSize);
        if (remoteCode)  ::mach_vm_deallocate(task, remoteCode, kPageSize);
        errOut = "mach_vm_allocate failed in target task";
        return false;
    }

    auto cleanup = [&]() {
        ::mach_vm_deallocate(task, remoteStack, kStackSize);
        ::mach_vm_deallocate(task, remoteData, kPageSize);
        ::mach_vm_deallocate(task, remoteCode, kPageSize);
    };

    RemoteCallArgs args{};
    args.fn_ptr = static_cast<uint64_t>(fnPtr);
    args.arg0 = arg0;
    args.arg1 = arg1;
    args.arg2 = arg2;
    args.ret_val = 0;
    args.done_flag = 0;
    if (initPthreadSelf) {
        void* pss = ::dlsym(RTLD_DEFAULT, "_pthread_set_self");
        args.fn_pthread_set_self = reinterpret_cast<uint64_t>(pss);
    }

    if (::mach_vm_write(task, remoteData, reinterpret_cast<vm_offset_t>(&args), sizeof(args)) != KERN_SUCCESS) {
        cleanup();
        errOut = "mach_vm_write failed for args";
        return false;
    }

#if defined(__x86_64__)
    // rbx = remoteData (pointer to RemoteCallArgs)
    // Optional: if [rbx+48] != 0: xor rdi, rdi; call [rbx+48] (_pthread_set_self(NULL))
    // mov rdi, [rbx+8]; mov rsi, [rbx+16]; mov rdx, [rbx+24]; call [rbx+0]
    // mov [rbx+32], rax; mov qword ptr [rbx+40], 1; loop: pause; jmp loop
    const uint8_t stub[] = {
        0x48, 0x83, 0xEC, 0x08,                         // sub rsp, 8 (16-byte align before call)
        0x48, 0x8B, 0x43, 0x30,                         // mov rax, [rbx+48]
        0x48, 0x85, 0xC0,                               // test rax, rax
        0x74, 0x05,                                     // jz +5
        0x48, 0x31, 0xFF,                               // xor rdi, rdi
        0xFF, 0xD0,                                     // call rax
        0x48, 0x8B, 0x7B, 0x08,                         // mov rdi, [rbx+8]
        0x48, 0x8B, 0x73, 0x10,                         // mov rsi, [rbx+16]
        0x48, 0x8B, 0x53, 0x18,                         // mov rdx, [rbx+24]
        0xFF, 0x13,                                     // call [rbx+0]
        0x48, 0x89, 0x43, 0x20,                         // mov [rbx+32], rax
        0x48, 0xC7, 0x43, 0x28, 0x01, 0x00, 0x00, 0x00, // mov qword ptr [rbx+40], 1
        0xF3, 0x90,                                     // pause
        0xEB, 0xFC                                      // jmp -4
    };
#elif defined(__aarch64__)
    // x19 = remoteData (pointer to RemoteCallArgs)
    // ldr x8, [x19, #48]; cbz x8, +3; mov x0, #0; blr x8
    // ldr x0, [x19, #8]; ldr x1, [x19, #16]; ldr x2, [x19, #24]; ldr x8, [x19, #0]; blr x8
    // str x0, [x19, #32]; mov x9, #1; str x9, [x19, #40]; dmb sy; yield; b -1
    const uint32_t stub[] = {
        0xF9401A68u, // ldr x8, [x19, #48]
        0xB4000068u, // cbz x8, +12 (3 insns)
        0xD2800000u, // mov x0, #0
        0xD63F0100u, // blr x8
        0xF9400660u, // ldr x0, [x19, #8]
        0xF9400A61u, // ldr x1, [x19, #16]
        0xF9400E62u, // ldr x2, [x19, #24]
        0xF9400268u, // ldr x8, [x19, #0]
        0xD63F0100u, // blr x8
        0xF9001260u, // str x0, [x19, #32]
        0xD2800029u, // mov x9, #1
        0xF9001669u, // str x9, [x19, #40]
        0xD5033FBFu, // dmb sy
        0xD503203Fu, // yield
        0x17FFFFFFu  // b -4
    };
#else
    cleanup();
    errOut = "Unsupported macOS CPU architecture";
    return false;
#endif

    if (::mach_vm_write(task, remoteCode, reinterpret_cast<vm_offset_t>(stub), sizeof(stub)) != KERN_SUCCESS) {
        cleanup();
        errOut = "mach_vm_write failed for code stub";
        return false;
    }
    if (::mach_vm_protect(task, remoteCode, kPageSize, FALSE, VM_PROT_READ | VM_PROT_EXECUTE) != KERN_SUCCESS) {
        cleanup();
        errOut = "mach_vm_protect(RX) failed (Hardened Runtime W^X / JIT restriction)";
        return false;
    }

    thread_act_t remoteThread = MACH_PORT_NULL;
    kern_return_t kr = KERN_FAILURE;

#if defined(__x86_64__)
    x86_thread_state64_t state{};
    state.__rip = static_cast<uint64_t>(remoteCode);
    state.__rsp = static_cast<uint64_t>((remoteStack + kStackSize - 64) & ~0xFull);
    state.__rbx = static_cast<uint64_t>(remoteData);
    kr = ::thread_create_running(task, x86_THREAD_STATE64,
        reinterpret_cast<thread_state_t>(&state), x86_THREAD_STATE64_COUNT, &remoteThread);
#elif defined(__aarch64__)
    arm_thread_state64_t state{};
    arm_thread_state64_set_pc_fptr(state, reinterpret_cast<void*>(static_cast<uintptr_t>(remoteCode)));
    arm_thread_state64_set_sp(state, reinterpret_cast<void*>(static_cast<uintptr_t>((remoteStack + kStackSize - 64) & ~0xFull)));
    state.__x[19] = static_cast<uint64_t>(remoteData);
    kr = ::thread_create_running(task, ARM_THREAD_STATE64,
        reinterpret_cast<thread_state_t>(&state), ARM_THREAD_STATE64_COUNT, &remoteThread);
#endif

    if (kr != KERN_SUCCESS) {
        cleanup();
        errOut = "thread_create_running failed: " + std::string(::mach_error_string(kr));
        return false;
    }

    // Poll done_flag with adaptive backoff (200us fast path -> 5ms fallback, up to ~2s)
    bool finished = false;
    RemoteCallArgs result{};
    for (int i = 0; i < 400; ++i) {
        ::usleep(i < 20 ? 200 : 5000);
        mach_vm_size_t outSize = sizeof(result);
        if (::mach_vm_read_overwrite(task, remoteData, sizeof(result),
            reinterpret_cast<mach_vm_address_t>(&result), &outSize) == KERN_SUCCESS) {
            if (result.done_flag == 1) {
                finished = true;
                break;
            }
        }
    }

    ::thread_terminate(remoteThread);
    ::mach_port_deallocate(::mach_task_self(), remoteThread);
    cleanup();

    if (!finished) {
        errOut = "Timed out waiting for remote Mach thread completion";
        return false;
    }
    retOut = result.ret_val;
    return true;
}

// Conquer Problem 1 (macOS): Force-close / safely redirect remote FD to /dev/null
inline bool RemoteCloseFdMacOS(pid_t pid, int targetFd, FdCloseStrategy strategy, std::string& actionUsed, std::string& errOut) {
    task_t task = MACH_PORT_NULL;
    if (!AcquireTaskPort(pid, task, errOut)) return false;

    auto releaseTask = [&]() { ::mach_port_deallocate(::mach_task_self(), task); };

    void* fnOpen  = ::dlsym(RTLD_DEFAULT, "open");
    void* fnDup2  = ::dlsym(RTLD_DEFAULT, "dup2");
    void* fnClose = ::dlsym(RTLD_DEFAULT, "close");

    if ((strategy == FdCloseStrategy::SafeRedirectDevNull || targetFd <= 2) && fnOpen && fnDup2 && fnClose) {
        actionUsed = "dup2_devnull";
        mach_vm_address_t remoteStr = 0;
        if (::mach_vm_allocate(task, &remoteStr, 4096, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
            const char devNull[] = "/dev/null";
            ::mach_vm_write(task, remoteStr, reinterpret_cast<vm_offset_t>(devNull), sizeof(devNull));
            uint64_t nullFd = 0;
            bool openOk = ExecuteRemoteFunctionMacOS(task, reinterpret_cast<uintptr_t>(fnOpen),
                static_cast<uint64_t>(remoteStr), O_RDWR, 0, false, nullFd, errOut);
            ::mach_vm_deallocate(task, remoteStr, 4096);

            if (openOk && static_cast<int64_t>(nullFd) >= 0) {
                uint64_t dupRet = 0;
                bool dupOk = true;
                if (static_cast<int>(nullFd) != targetFd) {
                    dupOk = ExecuteRemoteFunctionMacOS(task, reinterpret_cast<uintptr_t>(fnDup2),
                        nullFd, static_cast<uint64_t>(targetFd), 0, false, dupRet, errOut);
                    uint64_t closeRet = 0;
                    std::string tmpErr;
                    ExecuteRemoteFunctionMacOS(task, reinterpret_cast<uintptr_t>(fnClose), nullFd, 0, 0, false, closeRet, tmpErr);
                }
                releaseTask();
                if (dupOk && static_cast<int64_t>(dupRet) >= 0) return true;
                errOut = "Remote dup2(/dev/null, fd) failed";
                return false;
            }
        }
    }

    actionUsed = "close_handle";
    if (!fnClose) {
        releaseTask();
        errOut = "Failed to resolve close()";
        return false;
    }
    uint64_t closeRet = 0;
    bool ok = ExecuteRemoteFunctionMacOS(task, reinterpret_cast<uintptr_t>(fnClose),
        static_cast<uint64_t>(targetFd), 0, 0, false, closeRet, errOut);
    releaseTask();
    if (!ok) return false;
    if (static_cast<int>(closeRet) != 0) {
        errOut = "Remote close() returned " + std::to_string(static_cast<int>(closeRet));
        return false;
    }
    return true;
}

inline bool RemoteUnmapRegionMacOS(pid_t pid, uint64_t addr, uint64_t size, std::string& errOut) {
    task_t task = MACH_PORT_NULL;
    if (!AcquireTaskPort(pid, task, errOut)) return false;
    kern_return_t kr = ::mach_vm_deallocate(task, static_cast<mach_vm_address_t>(addr), static_cast<mach_vm_size_t>(size));
    ::mach_port_deallocate(::mach_task_self(), task);
    if (kr != KERN_SUCCESS) {
        errOut = "mach_vm_deallocate failed: " + std::string(::mach_error_string(kr));
        return false;
    }
    return true;
}

inline bool IsDylibMappedMacOS(pid_t pid, const std::string& dylibPath) {
    uint64_t addr = 0;
    struct proc_regionwithpathinfo rwpi{};
    while (true) {
        int nb = ::proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, addr, &rwpi, sizeof(rwpi));
        if (nb <= 0) break;
        if (rwpi.prp_vip.vip_path[0] != '\0') {
            if (dylibPath == rwpi.prp_vip.vip_path) return true;
        }
        uint64_t next = rwpi.prp_prinfo.pri_address + rwpi.prp_prinfo.pri_size;
        if (next <= addr) break;
        addr = next;
    }
    return false;
}

// Conquer Problem 2 (macOS): Force-unload a .dylib from another process
// Stage 1: Remote dlopen(path, RTLD_LAZY | RTLD_NOLOAD) + bounded dlclose() loop
// Stage 2 (opt-in forceUnmap): mach_vm_deallocate on mapped regions
inline bool RemoteUnloadDylibMacOS(
    pid_t pid,
    const std::string& dylibPath,
    uint32_t maxPasses,
    bool forceUnmap,
    std::string& actionUsed,
    std::string& errOut)
{
    actionUsed = "unload_module";
    task_t task = MACH_PORT_NULL;
    if (!AcquireTaskPort(pid, task, errOut)) return false;

    void* fnDlopen  = ::dlsym(RTLD_DEFAULT, "dlopen");
    void* fnDlclose = ::dlsym(RTLD_DEFAULT, "dlclose");

    bool unloaded = false;
    if (fnDlopen && fnDlclose) {
        mach_vm_address_t remotePath = 0;
        if (::mach_vm_allocate(task, &remotePath, 4096, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
            ::mach_vm_write(task, remotePath, reinterpret_cast<vm_offset_t>(dylibPath.c_str()), dylibPath.size() + 1);
            uint64_t handle = 0;
            if (ExecuteRemoteFunctionMacOS(task, reinterpret_cast<uintptr_t>(fnDlopen),
                static_cast<uint64_t>(remotePath), RTLD_LAZY | RTLD_NOLOAD, 0, true, handle, errOut) && handle != 0) {
                for (uint32_t pass = 0; pass <= maxPasses; ++pass) {
                    uint64_t ret = 0;
                    if (!ExecuteRemoteFunctionMacOS(task, reinterpret_cast<uintptr_t>(fnDlclose),
                        handle, 0, 0, true, ret, errOut)) {
                        break;
                    }
                    if (pass >= 1 && !IsDylibMappedMacOS(pid, dylibPath)) {
                        unloaded = true;
                        break;
                    }
                    if (static_cast<int>(ret) != 0) break;
                }
            }
            ::mach_vm_deallocate(task, remotePath, 4096);
        }
    }

    if (unloaded || !IsDylibMappedMacOS(pid, dylibPath)) {
        ::mach_port_deallocate(::mach_task_self(), task);
        return true;
    }

    if (forceUnmap) {
        actionUsed = "force_unmap_module";
        uint64_t addr = 0;
        struct proc_regionwithpathinfo rwpi{};
        bool any = false;
        while (true) {
            int nb = ::proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, addr, &rwpi, sizeof(rwpi));
            if (nb <= 0) break;
            uint64_t next = rwpi.prp_prinfo.pri_address + rwpi.prp_prinfo.pri_size;
            if (rwpi.prp_vip.vip_path[0] != '\0' && dylibPath == rwpi.prp_vip.vip_path) {
                if (::mach_vm_deallocate(task, rwpi.prp_prinfo.pri_address, rwpi.prp_prinfo.pri_size) == KERN_SUCCESS) {
                    any = true;
                }
            }
            if (next <= addr) break;
            addr = next;
        }
        ::mach_port_deallocate(::mach_task_self(), task);
        if (any && !IsDylibMappedMacOS(pid, dylibPath)) return true;
        errOut = "mach_vm_deallocate could not unmap all regions of " + dylibPath;
        return false;
    }

    ::mach_port_deallocate(::mach_task_self(), task);
    if (errOut.empty()) {
        errOut = "Dylib remained mapped after dlclose loop (likely RTLD_NODELETE, ObjC classes/dyld-pinned, or statically linked; use --force-unmap or --kill)";
    }
    return false;
}

} // namespace macos_remote
} // namespace unlocker

#endif // __APPLE__
