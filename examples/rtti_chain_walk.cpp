// rtti_chain_walk.cpp — minimal MSVC RTTI chain walk, the core of vm_locator.
//
// MSVC x64 layout:
//   type descriptor: [vptr][spare][name string ".?AVClass@Ns@@"]
//   COL:  [sig=1][off][cdOff][typeDescriptor RVA][classDesc RVA][self RVA]
//   vftable: [-1] = COL VA ... [0..n] = virtual function pointers
//
// walk: find the ".?AV" name string -> its descriptor RVA -> scan for a COL
// pointing at it (with pSelf sanity) -> scan for a qword holding the COL VA
// -> that qword + 8 is the vtable.
//
// build: g++ -std=c++17 -O2 -o rtti_chain_walk rtti_chain_walk.cpp
// run:   ./rtti_chain_walk <any.exe> <ClassNameSubstring>
// example: ./rtti_chain_walk RobloxPlayerBeta.exe ScriptContext

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <algorithm>

int main(int argc, char** argv) {
    if (argc < 3) { printf("usage: %s <exe> <ClassNameSubstring>\n", argv[0]); return 1; }
    std::ifstream in(argv[1], std::ios::binary);
    std::vector<char> d((std::istreambuf_iterator<char>(in)), {});
    uint32_t pe = *(uint32_t*)&d[0x3c], opt = pe+24;
    uint64_t base = *(uint64_t*)&d[opt+24];
    uint16_t nsec = *(uint16_t*)&d[pe+6];
    struct Sec { uint32_t va, vsz, raw, rsz; };
    std::vector<Sec> secs;
    for (int i = 0; i < nsec; ++i) {
        size_t o = opt+240+i*40;
        secs.push_back({ *(uint32_t*)&d[o+12], *(uint32_t*)&d[o+8],
                         *(uint32_t*)&d[o+20], *(uint32_t*)&d[o+16] });
    }
    auto rd32 = [&](uint64_t va)->uint32_t {
        for (auto& s : secs) {
            uint32_t span = std::max(s.vsz, s.rsz);
            if (va >= s.va && va+4 <= va+span) {
                size_t off = s.raw + (va - s.va);
                if (off+4 <= d.size()) return *(uint32_t*)&d[off];
            }
        }
        return 0;
    };

    // 1. find the ".?AV...<needle>...@@" type descriptor name in .data
    std::string needle = std::string(".?AV") + argv[2];
    long name_off = -1;
    for (size_t o = 0; o + needle.size() + 2 < d.size(); ++o)
        if (!memcmp(d.data()+o, needle.c_str(), needle.size()) &&
            (d[o+needle.size()] == '@' || d[o+needle.size()] == 0))
            { name_off = (long)o; break; }
    if (name_off < 0) { printf("no .?AV%s descriptor found\n", argv[2]); return 1; }
    long desc_off = name_off - 16;              // [vptr][spare] before the name
    uint32_t desc_rva = (uint32_t)(base + desc_off - 0); // RVA == file-adjacent here
    // descriptor RVA from its position in the mapped image:
    for (auto& s : secs)
        if ((size_t)s.raw <= (size_t)desc_off && (size_t)desc_off < (size_t)s.raw + s.rsz)
            desc_rva = s.va + (uint32_t)(desc_off - s.raw);
    printf("[*] type descriptor rva %#x ('%s')\n", desc_rva, argv[2]);

    // 2. COLs pointing at the descriptor (signature==1, pSelf sanity)
    std::vector<uint32_t> cols;
    for (auto& s : secs) {
        for (size_t o = s.raw; o + 24 <= s.raw + s.rsz; o += 4) {
            uint32_t sig = *(uint32_t*)&d[o];
            uint32_t tdrva = *(uint32_t*)&d[o+12];
            uint32_t self = *(uint32_t*)&d[o+20];
            uint32_t colrva = s.va + (uint32_t)(o - s.raw);
            if (sig == 1 && tdrva == desc_rva && self == colrva)
                cols.push_back(colrva);
        }
    }
    printf("[*] %zu COLs\n", cols.size());

    // 3. vftables: qword == base + col_rva; vtable starts right after
    for (uint32_t col : cols) {
        uint64_t want = base + col;
        for (auto& s : secs) {
            for (size_t o = s.raw; o + 16 <= s.raw + s.rsz; o += 8) {
                uint64_t v; memcpy(&v, &d[o], 8);
                if (v != want) continue;
                uint32_t vft_rva = s.va + (uint32_t)(o - s.raw) + 8;
                printf("[+] vftable rva %#x\n", vft_rva);
            }
        }
    }
    return 0;
}
