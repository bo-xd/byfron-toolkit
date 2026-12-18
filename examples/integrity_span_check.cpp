// integrity_span_check.cpp — condensed checksum-model demo: hash every
// function span declared in .pdata, flip one byte inside a function, and
// watch exactly one span flag. This is the "why naive patching gets caught"
// mechanism, in ~60 lines.
//
// build: g++ -std=c++17 -O2 -o integrity_span_check integrity_span_check.cpp
// run:   ./integrity_span_check <any.byfron.exe> --tamper

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <algorithm>

int main(int argc, char** argv) {
    if (argc < 2) { printf("usage: %s <exe> [--tamper]\n", argv[0]); return 1; }
    std::ifstream in(argv[1], std::ios::binary);
    std::vector<char> img((std::istreambuf_iterator<char>(in)), {});

    uint32_t pe = *(uint32_t*)&img[0x3c], opt = pe+24;
    uint32_t pdata_rva = *(uint32_t*)&img[opt+112+3*8];
    uint32_t pdata_sz  = *(uint32_t*)&img[opt+112+3*8+4];

    struct Sec { uint32_t va, vsz, raw, rsz; };
    std::vector<Sec> secs;
    for (int i = 0; i < *(uint16_t*)&img[pe+6]; ++i) {
        size_t o = opt+240+i*40;
        secs.push_back({ *(uint32_t*)&img[o+12], *(uint32_t*)&img[o+8],
                         *(uint32_t*)&img[o+20], *(uint32_t*)&img[o+16] });
    }
    auto rva2off = [&](uint32_t rva)->size_t {
        for (auto& s : secs) {
            uint32_t span = std::max(s.vsz, s.rsz);
            if (rva >= s.va && rva < s.va+span) return s.raw + (rva - s.va);
        }
        return SIZE_MAX;
    };

    size_t poff = rva2off(pdata_rva);
    if (poff == SIZE_MAX || !pdata_sz) { printf("no .pdata\n"); return 1; }

    auto fnv = [&](const char* p, size_t n) {
        uint64_t h = 0xcbf29ce484222325ULL;
        for (size_t i = 0; i < n; ++i) { h ^= (uint8_t)p[i]; h *= 0x100000001b3ULL; }
        return h;
    };

    // spans + baseline hashes
    std::vector<uint32_t> s0, e0;
    std::vector<uint64_t> hash;
    for (uint32_t o = 0; o+12 <= pdata_sz; o += 12) {
        uint32_t s = *(uint32_t*)&img[poff+o], e = *(uint32_t*)&img[poff+o+4];
        if (e <= s) continue;
        size_t so = rva2off(s);
        if (so == SIZE_MAX) continue;
        s0.push_back(s); e0.push_back(e);
        hash.push_back(fnv(img.data()+so, e-s));
    }
    printf("[*] %zu integrity spans hashed\n", hash.size());

    if (argc > 2 && std::string(argv[2]) == "--tamper" && !hash.empty()) {
        size_t patch = rva2off(s0[0]);
        printf("[*] flipping 1 byte at file offset %#zx (function %#x..%#x)\n",
               patch, s0[0], e0[0]);
        img[patch] ^= 1;

        int changed = 0;
        for (size_t i = 0; i < hash.size(); ++i) {
            size_t so = rva2off(s0[i]);
            if (so == SIZE_MAX) continue;
            if (fnv(img.data()+so, e0[i]-s0[i]) != hash[i]) ++changed;
        }
        printf("[*] 1 byte flipped -> %d of %zu spans flag as changed\n",
               changed, hash.size());
    }
    return 0;
}
