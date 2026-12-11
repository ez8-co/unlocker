/*
  Helper child process for comprehensive integration tests.
  Modes:
    file             <path> : Opens file exclusively and waits
    multi_handle     <path> : Opens 5 simultaneous handles to the same file and waits
    mmf_active       <path> : Keeps hFile + hMap + pView ALL open simultaneously
    mmf_section_only <path> : Closes hFile, keeps hMap (Section) + pView open
    orphan_mmf       <path> : Closes BOTH hFile & hMap immediately, keeps ONLY pView mapped!
    load_lib         <path> : Loads shared library 3 times (refcount = 3)
    cwd              <dir>  : Sets current working directory to <dir> and waits
*/
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <dlfcn.h>
#  include <fcntl.h>
#  include <sys/mman.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

int main(int argc, char** argv) {
    if (argc < 3) return 1;
    std::string mode = argv[1];
    std::string path = argv[2];

#if defined(_WIN32)
    int wlen = ::MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
    std::wstring wpath(static_cast<size_t>(wlen), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, &wpath[0], wlen);

    if (mode == "file") {
        HANDLE h = ::CreateFileW(wpath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return 2;
        std::cout << "READY\n" << std::flush;
        ::Sleep(30000);
        ::CloseHandle(h);
        return 0;
    }

    if (mode == "file_shared") {
        HANDLE h = ::CreateFileW(wpath.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return 2;
        std::cout << "READY\n" << std::flush;
        ::Sleep(30000);
        ::CloseHandle(h);
        return 0;
    }

    if (mode == "file_ro") {
        HANDLE h = ::CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return 2;
        std::cout << "READY\n" << std::flush;
        ::Sleep(30000);
        ::CloseHandle(h);
        return 0;
    }

    if (mode == "multi_handle") {
        std::vector<HANDLE> handles;
        for (int i = 0; i < 5; ++i) {
            HANDLE h = ::CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) return 2;
            handles.push_back(h);
        }
        std::cout << "READY\n" << std::flush;
        ::Sleep(30000);
        for (HANDLE h : handles) ::CloseHandle(h);
        return 0;
    }

    if (mode == "mmf_active" || mode == "mmf_section_only" || mode == "orphan_mmf") {
        HANDLE hFile = ::CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return 2;
        HANDLE hMap = ::CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!hMap) { ::CloseHandle(hFile); return 3; }
        LPVOID pView = ::MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
        if (!pView) { ::CloseHandle(hMap); ::CloseHandle(hFile); return 4; }

        if (mode == "mmf_section_only") {
            ::CloseHandle(hFile);
            hFile = INVALID_HANDLE_VALUE;
        } else if (mode == "orphan_mmf") {
            ::CloseHandle(hFile);
            ::CloseHandle(hMap);
            hFile = INVALID_HANDLE_VALUE;
            hMap = nullptr;
        }

        volatile char firstByte = *reinterpret_cast<const char*>(pView);
        (void)firstByte;
        std::cout << "READY\n" << std::flush;
        ::Sleep(30000);
        if (hMap) ::CloseHandle(hMap);
        if (hFile != INVALID_HANDLE_VALUE) ::CloseHandle(hFile);
        return 0;
    }

    if (mode == "load_lib") {
        HMODULE h1 = ::LoadLibraryW(wpath.c_str());
        HMODULE h2 = ::LoadLibraryW(wpath.c_str());
        HMODULE h3 = ::LoadLibraryW(wpath.c_str());
        if (!h1 || !h2 || !h3) return 5;
        std::cout << "READY\n" << std::flush;
        ::Sleep(30000);
        return 0;
    }

    if (mode == "cwd") {
        if (!::SetCurrentDirectoryW(wpath.c_str())) return 6;
        std::cout << "READY\n" << std::flush;
        ::Sleep(30000);
        return 0;
    }
#else
    if (mode == "file" || mode == "file_shared") {
        int fd = ::open(path.c_str(), O_RDWR);
        if (fd < 0) return 2;
        std::cout << "READY\n" << std::flush;
        ::sleep(30);
        ::close(fd);
        return 0;
    }

    if (mode == "multi_handle") {
        std::vector<int> fds;
        for (int i = 0; i < 5; ++i) {
            int fd = ::open(path.c_str(), O_RDONLY);
            if (fd < 0) return 2;
            fds.push_back(fd);
        }
        std::cout << "READY\n" << std::flush;
        ::sleep(30);
        for (int fd : fds) ::close(fd);
        return 0;
    }

    if (mode == "mmf_active" || mode == "mmf_section_only" || mode == "orphan_mmf") {
        int fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) return 2;
        struct stat st{};
        ::fstat(fd, &st);
        void* p = ::mmap(nullptr, static_cast<size_t>(st.st_size > 0 ? st.st_size : 4096), PROT_READ, MAP_PRIVATE, fd, 0);
        if (mode != "mmf_active") { ::close(fd); fd = -1; }
        if (p == MAP_FAILED) return 3;
        std::cout << "READY\n" << std::flush;
        ::sleep(30);
        if (fd >= 0) ::close(fd);
        return 0;
    }

    if (mode == "load_lib") {
        void* h1 = ::dlopen(path.c_str(), RTLD_NOW);
        void* h2 = ::dlopen(path.c_str(), RTLD_NOW);
        void* h3 = ::dlopen(path.c_str(), RTLD_NOW);
        if (!h1 || !h2 || !h3) return 5;
        std::cout << "READY\n" << std::flush;
        ::sleep(30);
        return 0;
    }

    if (mode == "cwd") {
        if (::chdir(path.c_str()) != 0) return 6;
        std::cout << "READY\n" << std::flush;
        ::sleep(30);
        return 0;
    }
#endif
    return 10;
}
