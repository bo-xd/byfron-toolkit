// spoof_layer.cpp — clean-environment emulation layer for the Roblox client
// (Windows usermode, research skeleton; C++17 + MinHook).
//
// Scope and framing
// -----------------
// Implements the API-response layer documented in BYFRON-ANALYSIS.md §6 and
// bypass-lab/README.md §7: the runtime's enumerations (module lists, debugger
// queries) are answered with data in which this module and debugging state do
// not appear. It is a research instrument for studying what a clean session's
// API surface looks like; applying it against Roblox production servers
// violates the Roblox Terms of Use.
//
// Evidence mapping (every hook corresponds to a verified import):
//   - IsDebuggerPresent            (KERNEL32 static import, verified)  -> 0
//   - NtQueryInformationProcess    (dynamically resolved, §6.2)       ->
//       ProcessDebugPort(7)            -> 0
//       ProcessDebugObjectHandle(30)   -> STATUS_PORT_NOT_SET
//       ProcessDebugFlags(31)          -> 1 (NoDebugInherit cleared)
//   - K32EnumProcessModules        (KERNEL32 static import, verified) ->
//       this module filtered from the result array (cbNeeded fixed)
//   - Module32NextW                (CreateToolhelp32Snapshot family)  ->
//       entries for this module skipped (cross-view consistency: both
//       enumeration views agree, per README §7 rule)
//
// Known detectability (do not skip this): usermode inline hooks are visible
// to code that verifies hook targets or re-resolves APIs and compares bytes;
// the runtime resolves APIs dynamically and could do both. A kernel-layer
// implementation and telemetry-fidelity work are out of scope here. Nothing
// in this file has been executed; verification happens on a Windows build.
//
// Build (Windows, x64):
//   cl /LD /EHsc /O2 spoof_layer.cpp MinHook.x64.lib shlwapi.lib /Fe:SpoofLayer.dll
//   (MinHook: https://github.com/TsudaKageyu/minhook — MIT)
// Inject with any standard loader; the beacon log lands in %TEMP%.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <shlwapi.h>
#include <cstdarg>
#include <string>
#include <vector>
#include <fstream>
#include <MinHook.h>

extern "C" IMAGE_DOS_HEADER __ImageBase;   // linker-provided: our own module

typedef LONG  (NTAPI *PFN_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef BOOL  (WINAPI *PFN_K32EnumProcessModules)(HANDLE, HMODULE*, DWORD, LPDWORD);
typedef BOOL  (WINAPI *PFN_Module32NextW)(HANDLE, LPMODULEENTRY32W);

static PFN_NtQueryInformationProcess g_NtQIP;
static PFN_K32EnumProcessModules     g_EnumMods;
static PFN_Module32NextW             g_Mod32Next;
static wchar_t g_selfName[MAX_PATH];
static FILE*   g_log = nullptr;

static void logf(const char* fmt, ...) {
    if (!g_log) return;
    va_list ap; va_start(ap, fmt); vfprintf(g_log, fmt, ap); va_end(ap);
    fflush(g_log);
}

static bool is_self(const wchar_t* name) {
    return name && _wcsicmp(name, g_selfName) == 0;
}

// ---- IsDebuggerPresent -> always clean --------------------------------------
static BOOL WINAPI Hk_IsDebuggerPresent() {
    logf("[*] IsDebuggerPresent -> 0\n");
    return FALSE;
}

// ---- NtQueryInformationProcess -> clean debug state --------------------------
static LONG NTAPI Hk_NtQueryInformationProcess(HANDLE p, ULONG cls,
        PVOID buf, ULONG len, PULONG ret) {
    LONG st = g_NtQIP(p, cls, buf, len, ret);
    if (cls == 7 && len >= sizeof(DWORD_PTR)) {            // ProcessDebugPort
        *(DWORD_PTR*)buf = 0; st = 0;
        logf("[*] NtQIP(ProcessDebugPort) -> 0\n");
    } else if (cls == 30 && len >= sizeof(HANDLE)) {       // ProcessDebugObjectHandle
        st = 0xC0000353L;                                   // STATUS_PORT_NOT_SET
        logf("[*] NtQIP(ProcessDebugObjectHandle) -> PORT_NOT_SET\n");
    } else if (cls == 31 && len >= sizeof(DWORD)) {        // ProcessDebugFlags
        *(DWORD*)buf = 1; st = 0;
        logf("[*] NtQIP(ProcessDebugFlags) -> 1\n");
    }
    return st;
}

// ---- K32EnumProcessModules -> filter self from results ----------------------
static BOOL WINAPI Hk_EnumProcessModules(HANDLE h, HMODULE* mods, DWORD cb, LPDWORD need) {
    // first pass with a generous scratch buffer
    std::vector<HMODULE> tmp(cb / sizeof(HMODULE) + 64, nullptr);
    DWORD written = 0;
    if (!g_EnumMods(h, tmp.data(), (DWORD)(tmp.size()*sizeof(HMODULE)), &written))
        return FALSE;
    DWORD count = written / sizeof(HMODULE);
    std::vector<HMODULE> kept;
    for (DWORD i = 0; i < count; ++i) {
        wchar_t name[MAX_PATH];
        if (GetModuleFileNameExW(h, tmp[i], name, MAX_PATH) &&
            is_self(PathFindFileNameW(name))) {
            logf("[*] EnumProcessModules: filtered self\n");
            continue;
        }
        kept.push_back(tmp[i]);
    }
    DWORD out = (DWORD)(kept.size()*sizeof(HMODULE));
    if (mods && cb >= out) memcpy(mods, kept.data(), out);
    if (need) *need = out;
    return TRUE;
}

// ---- Module32NextW -> skip self during snapshot iteration -------------------
static BOOL WINAPI Hk_Module32NextW(HANDLE snap, LPMODULEENTRY32W me) {
    while (g_Mod32Next(snap, me)) {
        if (!is_self(me->szModule)) return TRUE;
        logf("[*] Module32NextW: skipped self\n");
    }
    return FALSE;
}

// ---- install / remove --------------------------------------------------------
static void install() {
    if (MH_Initialize() != MH_OK) return;
    MH_CreateHookApi(L"kernel32", "IsDebuggerPresent",
        (LPVOID)&Hk_IsDebuggerPresent, nullptr);
    MH_CreateHookApi(L"kernel32", "K32EnumProcessModules",
        (LPVOID)&Hk_EnumProcessModules, (LPVOID*)&g_EnumMods);
    MH_CreateHookApi(L"kernel32", "Module32NextW",
        (LPVOID)&Hk_Module32NextW, (LPVOID*)&g_Mod32Next);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");   // dynamic resolution, §6.2
    if (ntdll) {
        g_NtQIP = (PFN_NtQueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess");
        if (g_NtQIP)
            MH_CreateHook((LPVOID)g_NtQIP, (LPVOID)&Hk_NtQueryInformationProcess, (LPVOID*)&g_NtQIP);
    }
    MH_EnableHook(MH_ALL_HOOKS);
}

static DWORD WINAPI worker(LPVOID) {
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wcscat_s(tmp, L"byfron_lab_spoof.log");
    g_log = _wfopen(tmp, L"a");
    GetModuleFileNameW((HMODULE)&__ImageBase, g_selfName, MAX_PATH);  // our DLL path
    logf("[+] spoof layer active in PID %lu (self: %ls)\n",
         GetCurrentProcessId(), g_selfName);
    install();
    // Beacon: prove execution. The Luau-integration point (locating the
    // script scheduler) is documented as the unbuilt milestone in README §6.
    for (;;) { Sleep(30000); }
    return 0;
}

extern "C" __declspec(dllexport)
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        static HANDLE t = nullptr;
        t = CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);  // avoid loader lock
    } else if (reason == DLL_PROCESS_DETACH) {
        MH_DisableHook(MH_ALL_HOOKS);
        MH_Uninitialize();
        if (g_log) { fclose(g_log); g_log = nullptr; }
    }
    return TRUE;
}
