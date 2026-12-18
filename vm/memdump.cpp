// memdump.cpp — EIDOLON guest-side tool: full-process memory dump.
//
// Runs INSIDE the Windows VM: dumps the running RobloxPlayerBeta.exe to a
// .dmp file for instance_finder analysis on the host. Uses MiniDumpWriteDump
// with MiniDumpWithFullMemory (the vtable scan needs all pages).
//
// Usage (guest, elevated):  memdump.exe <pid | RobloxPlayerBeta.exe> out.dmp
// Build: cross-compiled with llvm-mingw, links dbghelp (see ../build.sh).

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string>

typedef BOOL (WINAPI *PFN_MiniDumpWriteDump)(HANDLE, DWORD, HANDLE, DWORD,
    void*, void*, void*);

static DWORD find_pid(const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{ sizeof(pe) };
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe))
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    return pid;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) { printf("usage: memdump.exe <pid | RobloxPlayerBeta.exe> <out.dmp>\n"); return 1; }
    DWORD pid = wcstoul(argv[1], nullptr, 10);
    if (!pid) pid = find_pid(argv[1]);
    if (!pid) { printf("[!] process not found\n"); return 1; }
    printf("[*] dumping pid %lu -> %ls\n", pid, argv[2]);

    HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!h) { printf("[!] OpenProcess failed (%lu) — run elevated\n", GetLastError()); return 1; }
    HANDLE f = CreateFileW(argv[2], GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) { printf("[!] CreateFile failed\n"); return 1; }

    HMODULE dbg = LoadLibraryW(L"dbghelp.dll");
    if (!dbg) { printf("[!] no dbghelp\n"); return 1; }
    auto mwd = (PFN_MiniDumpWriteDump)GetProcAddress(dbg, "MiniDumpWriteDump");
    if (!mwd) { printf("[!] no MiniDumpWriteDump\n"); return 1; }

    const DWORD MiniDumpWithFullMemory = 0x2;
    BOOL ok = mwd(h, pid, f, MiniDumpWithFullMemory, nullptr, nullptr, nullptr);
    CloseHandle(f); CloseHandle(h);
    if (!ok) { printf("[!] dump failed (%lu)\n", GetLastError()); return 1; }

    // report size
    HANDLE c = CreateFileW(argv[2], GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (c != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz; GetFileSizeEx(c, &sz); CloseHandle(c);
        printf("[+] dump written: %lld bytes\n", sz.QuadPart);
    }
    return 0;
}
