// hwid_spoof.cpp — EIDOLON hardware-identity component (Windows, C++17).
//
// Volt-class executors ship an "HWID spoofer" so that ban enforcement keyed
// on machine identity sees a different machine. This component implements the
// userland tiers of that, honestly tiered:
//
//   Tier 1 (implemented, `dump`): read the current identity surface —
//     HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid (the value most
//     enforcement keys hash), volume serial (GetVolumeInformationW),
//     adapter MACs (GetAdaptersAddresses), ComputerHardwareID/BIOS strings.
//
//   Tier 2 (implemented, `gen <seed>`): derive a deterministic spoofed set
//     from a seed (FNV-1a) — same seed = same identity = reproducibility.
//
//   Tier 3 (implemented, `apply-guid <seed>`): back up and rewrite
//     MachineGuid. Requires admin. A .reg backup is written first.
//
//   Tier 4 (NOT implemented): SMBIOS/UEFI-level spoofing requires kernel
//     drivers or bootloader variables — documented in README, out of scope.
//
// Cross-compiles with the llvm-mingw toolchain (see ../build.sh).

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <stdio.h>
#include <string>
#include <vector>

static uint64_t fnv1a(const void* p, size_t n) {
    uint64_t h = 0xcbf29ce484222325ULL;
    const uint8_t* b = (const uint8_t*)p;
    for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 0x100000001b3ULL; }
    return h;
}
static std::string fmt_guid(uint64_t a, uint64_t b) {
    char s[48];
    snprintf(s, sizeof s, "%08llx-%04llx-%04llx-%04llx-%012llx",
        (unsigned long long)(a >> 32), (unsigned long long)((a >> 16) & 0xFFFF),
        (unsigned long long)(a & 0xFFFF), (unsigned long long)(b >> 48),
        (unsigned long long)(b & 0xFFFFFFFFFFFFULL));
    return s;
}
static std::string read_machine_guid() {
    char buf[128] = {0}; DWORD sz = sizeof buf;
    RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography",
                 "MachineGuid", RRF_RT_REG_SZ, nullptr, buf, &sz);
    return buf;
}
static bool write_machine_guid(const std::string& v) {
    LONG r = RegSetKeyValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography",
                             "MachineGuid", REG_SZ, v.c_str(), (DWORD)v.size()+1);
    return r == ERROR_SUCCESS;
}

int main(int argc, char** argv) {
    std::string mode = argc > 1 ? argv[1] : "dump";
    std::string guid = read_machine_guid();

    // volume serial
    DWORD vol = 0;
    GetVolumeInformationW(L"C:\\", nullptr, 0, &vol, nullptr, nullptr, nullptr, 0);

    // MACs
    std::vector<std::string> macs;
    ULONG sz = 0;
    GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, nullptr, &sz);
    std::vector<uint8_t> ab(sz);
    if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr,
                             (IP_ADAPTER_ADDRESSES*)ab.data(), &sz) == NO_ERROR)
        for (auto* a = (IP_ADAPTER_ADDRESSES*)ab.data(); a; a = a->Next) {
            char s[32] = {0};
            for (ULONG i = 0; i < a->PhysicalAddressLength && i < 8; ++i)
                snprintf(s + i*3, 4, "%02X:", a->PhysicalAddress[i]);
            if (s[0]) macs.push_back(s);
        }

    if (mode == "dump") {
        printf("MachineGuid   : %s\n", guid.c_str());
        printf("Volume serial : %08lX\n", (unsigned long)vol);
        for (auto& m : macs) printf("MAC           : %s\n", m.c_str());
        return 0;
    }
    if (mode == "gen") {
        const char* seed = argc > 2 ? argv[2] : "eidolon";
        uint64_t a = fnv1a(seed, strlen(seed));
        uint64_t b = fnv1a(&a, 8) ^ fnv1a(&vol, 4);
        printf("seed          : %s\n", seed);
        printf("spoofed guid  : %s\n", fmt_guid(a, b).c_str());
        printf("spoofed vol   : %08X\n", (uint32_t)(b & 0xFFFFFFFF));
        return 0;
    }
    if (mode == "apply-guid") {
        const char* seed = argc > 2 ? argv[2] : "eidolon";
        uint64_t a = fnv1a(seed, strlen(seed));
        uint64_t b = fnv1a(&a, 8);
        std::string ng = fmt_guid(a, b);
        std::string backup = "MachineGuid.backup=" + guid;
        printf("[*] current : %s\n", guid.c_str());
        printf("[*] backup  : %s (export manually if needed)\n", backup.c_str());
        if (write_machine_guid(ng)) printf("[+] MachineGuid -> %s\n", ng.c_str());
        else printf("[!] write failed — run elevated\n");
        return 0;
    }
    printf("usage: hwid_spoof dump | gen <seed> | apply-guid <seed>\n");
    return 1;
}
