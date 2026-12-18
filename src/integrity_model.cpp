// integrity_model.cpp — Layer-3 research tool: the integrity checksum model.
//
// Companion to ../BYFRON-ANALYSIS.md and README.md in this folder.
//
// What it does (offline, static):
//   1. parses the x64 exception directory (.pdata) of a PE image,
//   2. hashes EVERY declared function span with FNV-1a (the same
//      "cheap whole-region checksum" family real protection layers use),
//   3. with --tamper-demo: flips a single byte inside the first function and
//      re-verifies, demonstrating exactly how little a bypass can change
//      before the integrity surface flags it.
//
// Why this matters for a bypass: any modification must either leave every
// hashed span byte-identical (work in data regions, unhashed areas, or out of
// process), or also patch the verifier — which becomes new telemetry evidence.
//
// Note: the shipped RobloxPlayerBeta.exe carries 273,577 spans. The runtime
// DLL (RobloxPlayerBeta.dll) carries only 1,840 for a 16 MB module — most of
// its code intentionally has no unwind info (self-managed, SEH-obfuscated
// control flow), so file-level checksumming covers far less of it.
//
// Build:  g++ -std=c++17 -O2 -o integrity_model integrity_model.cpp
// Usage:  ./integrity_model <exe> [--tamper-demo]

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

struct Section { std::string name; uint32_t va, vsize, raw, rawsize; };
struct Span { uint32_t start_rva, end_rva, unwind_rva; uint64_t hash; };

static std::vector<uint8_t> g_img;
static std::vector<Section> g_secs;

static uint16_t rd16(size_t o){ uint16_t v; memcpy(&v,g_img.data()+o,2); return v; }
static uint32_t rd32(size_t o){ uint32_t v; memcpy(&v,g_img.data()+o,4); return v; }

static size_t rva2off(uint32_t rva) {
    for (auto& s : g_secs) {
        uint32_t span = s.vsize > s.rawsize ? s.vsize : s.rawsize;
        if (rva >= s.va && rva < s.va + span) return s.raw + (rva - s.va);
    }
    return SIZE_MAX;
}

static uint64_t fnv1a(const uint8_t* p, size_t n) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ULL; }
    return h;
}

static bool build_ledger(std::vector<Span>& ledger, size_t* bad) {
    uint32_t pe = rd32(0x3c), opt = pe+24;
    if (rd16(opt) != 0x20b) return false;
    uint16_t nsec = rd16(pe+6);
    for (int i = 0; i < nsec; ++i) {
        size_t o = opt+240+i*40;
        Section s;
        s.name.assign((const char*)g_img.data()+o, strnlen((const char*)g_img.data()+o, 8));
        s.va = rd32(o+12); s.vsize = rd32(o+8); s.raw = rd32(o+20); s.rawsize = rd32(o+16);
        g_secs.push_back(s);
    }
    uint32_t pdata_rva = rd32(opt+112+3*8), pdata_sz = rd32(opt+112+3*8+4);
    if (!pdata_rva || !pdata_sz) return false;          // no exception directory
    size_t poff = rva2off(pdata_rva);
    if (poff == SIZE_MAX) return false;

    *bad = 0;
    for (uint32_t o = 0; o+12 <= pdata_sz; o += 12) {
        Span sp;
        sp.start_rva = rd32(poff+o); sp.end_rva = rd32(poff+o+4); sp.unwind_rva = rd32(poff+o+8);
        if (sp.end_rva <= sp.start_rva) { ++*bad; continue; }
        size_t so = rva2off(sp.start_rva);
        if (so == SIZE_MAX) { ++*bad; continue; }
        sp.hash = fnv1a(g_img.data()+so, sp.end_rva - sp.start_rva);
        ledger.push_back(sp);
    }
    return true;
}

static int detect_tamper(const std::vector<Span>& a, const std::vector<Span>& b) {
    if (a.size() != b.size()) return -1;
    int changed = 0;
    for (size_t i = 0; i < a.size(); ++i)
        if (a[i].hash != b[i].hash) {
            if (changed < 5)
                printf("  span[%zu] %#x..%#x CHANGED (hash %016llx -> %016llx)\n", i,
                       a[i].start_rva, a[i].end_rva,
                       (unsigned long long)a[i].hash, (unsigned long long)b[i].hash);
            ++changed;
        }
    return changed;
}

int main(int argc, char** argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <exe> [--tamper-demo]\n", argv[0]); return 1; }
    std::ifstream in(argv[1], std::ios::binary);
    g_img.assign(std::istreambuf_iterator<char>(in), {});

    std::vector<Span> baseline, current;
    size_t bad = 0;
    if (!build_ledger(baseline, &bad)) {
        printf("no usable .pdata exception directory (e.g. the runtime DLL):\n"
               "its integrity model is self-contained and cannot be read statically.\n");
        return 2;
    }
    printf("integrity ledger: %zu function spans hashed (%zu malformed)\n",
           baseline.size(), bad);

    if (argc > 2 && std::string(argv[2]) == "--tamper-demo" && !baseline.empty()) {
        current = baseline;
        size_t patch_off = rva2off(current[0].start_rva);
        printf("tamper demo: flipping 1 byte at file offset %#zx (function %#x..%#x)\n",
               patch_off, current[0].start_rva, current[0].end_rva);
        g_img[patch_off] ^= 0x01;
        for (auto& sp : current) {
            size_t so = rva2off(sp.start_rva);
            if (so == SIZE_MAX) continue;
            sp.hash = fnv1a(g_img.data()+so, sp.end_rva - sp.start_rva);
        }
        int changed = detect_tamper(baseline, current);
        printf("tamper demo: 1 byte flipped -> %d of %zu spans flag as changed\n",
               changed, baseline.size());
        printf("=> a bypass must restore bytes before verification windows,\n"
               "   or patch the verifier (which itself becomes new telemetry evidence).\n");
    }
    return 0;
}
