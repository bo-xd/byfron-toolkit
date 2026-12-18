// impfix_rebuild.cpp — Layer-1 bypass research tool (static, offline).
//
// Target: a Hyperion-decrypted RobloxPlayerBeta.exe (see ../BYFRON-ANALYSIS.md).
//
// Hyperion moved the PE import directory out of .rdata into its own section
// (.impfix) and routes imports through "shadow" thunks placed in the
// .byfron/.impfix region, with a mapping table tying each shadow thunk to its
// real IAT slot in .rdata. Most PE tooling either chokes on that layout or
// silently trusts it.
//
// This tool:
//   1. parses the standard import directory wherever it lives,
//   2. scans .impfix for dword RVAs pointing at real IAT slots and records
//      their {prev, next} context (the shadow-thunk mapping pattern),
//   3. cross-references each real IAT slot back to dll!function,
//   4. writes imports.json — a clean import manifest for re-dumping tooling.
//
// Build:  g++ -std=c++17 -O2 -o impfix_rebuild impfix_rebuild.cpp
// Usage:  ./impfix_rebuild <exe> [out.json]

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <algorithm>

struct Section { std::string name; uint32_t va, vsize, raw, rawsize, chars; };
struct ImportFunc { std::string dll, func; uint32_t iat_rva; bool ordinal; };
struct ImpfixHit { uint32_t off, iat_rva, prev, next; };

static std::vector<uint8_t> g_img;
static std::vector<Section> g_secs;
static uint64_t g_base;

static uint16_t rd16(size_t off) {
    if (off + 2 > g_img.size()) return 0;
    uint16_t v; memcpy(&v, g_img.data() + off, 2); return v;
}
static uint32_t rd32(size_t off) {
    if (off + 4 > g_img.size()) return 0;
    uint32_t v; memcpy(&v, g_img.data() + off, 4); return v;
}
static uint64_t rd64(size_t off) {
    if (off + 8 > g_img.size()) return 0;
    uint64_t v; memcpy(&v, g_img.data() + off, 8); return v;
}
static std::string cstr_at_rva(uint32_t rva) {
    for (auto& s : g_secs) {
        uint32_t span = std::max(s.vsize, s.rawsize);
        if (rva >= s.va && rva < s.va + span) {
            size_t off = s.raw + (rva - s.va);
            size_t end = off;
            while (end < g_img.size() && end - off < 256 && g_img[end]) ++end;
            return std::string((const char*)g_img.data() + off, end - off);
        }
    }
    return {};
}
static size_t rva2off(uint32_t rva, std::string* sec = nullptr) {
    for (auto& s : g_secs) {
        uint32_t span = std::max(s.vsize, s.rawsize);
        if (rva >= s.va && rva < s.va + span) {
            if (sec) *sec = s.name;
            return s.raw + (rva - s.va);
        }
    }
    if (sec) *sec = "?";
    return SIZE_MAX;
}
static const Section* find_sec(const std::string& n) {
    for (auto& s : g_secs) if (s.name == n) return &s;
    return nullptr;
}

int main(int argc, char** argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <exe> [out.json]\n", argv[0]); return 1; }
    std::ifstream in(argv[1], std::ios::binary);
    if (!in) { fprintf(stderr, "cannot open %s\n", argv[1]); return 1; }
    g_img.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());

    // ---- headers ----
    uint32_t pe = rd32(0x3c);
    if (pe + 6 > g_img.size() || memcmp(g_img.data() + pe, "PE\0\0", 4) != 0) {
        fprintf(stderr, "not a PE file\n"); return 1;
    }
    uint16_t nsec = rd16(pe + 6);
    uint32_t opt = pe + 24;
    if (rd16(opt) != 0x20b) { fprintf(stderr, "not PE32+ (x64)\n"); return 1; }
    g_base = rd64(opt + 24);
    uint32_t dd = opt + 112;
    uint32_t imp_rva = rd32(dd + 1 * 8), imp_sz = rd32(dd + 1 * 8 + 4);
    uint32_t iat_rva = rd32(dd + 12 * 8), iat_sz = rd32(dd + 12 * 8 + 4);

    for (int i = 0; i < nsec; ++i) {
        size_t o = opt + 240 + i * 40;
        Section s;
        s.name = std::string((const char*)g_img.data() + o,
                             strnlen((const char*)g_img.data() + o, 8));
        s.va      = rd32(o + 12);
        s.vsize   = rd32(o + 8);
        s.raw     = rd32(o + 20);
        s.rawsize = rd32(o + 16);
        s.chars   = rd32(o + 36);
        g_secs.push_back(s);
    }

    printf("image base      : %#llx\n", (unsigned long long)g_base);
    printf("import dir RVA  : %#x (%s)  size %#x\n", imp_rva,
           [&]{ std::string s; rva2off(imp_rva, &s); return s; }().c_str(), imp_sz);
    printf("IAT dir RVA     : %#x (%s)  size %#x\n", iat_rva,
           [&]{ std::string s; rva2off(iat_rva, &s); return s; }().c_str(), iat_sz);

    // ---- 1. walk the import directory ----
    std::vector<ImportFunc> funcs;
    for (uint32_t d = 0; ; d += 20) {
        size_t o = rva2off(imp_rva + d);
        if (o == SIZE_MAX) break;
        uint32_t oft = rd32(o), namerva = rd32(o + 12), ftrva = rd32(o + 16);
        if (!oft && !namerva && !ftrva) break;
        std::string dll = cstr_at_rva(namerva);
        // walk both the ILT (names) and the IAT (slots)
        uint32_t thunk = oft ? oft : ftrva;
        int idx = 0;
        for (;; ++idx) {
            size_t t = rva2off(thunk + (uint32_t)idx * 8);
            if (t == SIZE_MAX) break;
            uint64_t v = rd64(t);
            if (!v) break;
            ImportFunc f; f.dll = dll; f.iat_rva = ftrva + (uint32_t)idx * 8;
            if (v >> 63) { f.func = "#ord" + std::to_string(v & 0xffff); f.ordinal = true; }
            else         { f.func = cstr_at_rva((uint32_t)(v & 0x7fffffff) + 2); f.ordinal = false; }
            funcs.push_back(f);
        }
    }
    printf("imports         : %zu functions\n", funcs.size());

    // ---- 2. scan .impfix for real-IAT references ----
    // Pattern observed in BYFRON-ANALYSIS.md §4.2: dwords in the IAT range
    // appear inside .impfix flanked by RVAs of shadow thunks / name records.
    const Section* fix = find_sec(".impfix");
    std::vector<ImpfixHit> hits;
    uint32_t iat_lo = iat_rva, iat_hi = iat_rva + iat_sz;
    if (fix) {
        for (uint32_t o = 4; o + 12 <= fix->rawsize; o += 4) {
            size_t off = fix->raw + o;
            uint32_t v = rd32(off);
            if (v >= iat_lo && v < iat_hi) {
                hits.push_back({ o, v, rd32(off - 4), rd32(off + 4) });
            }
        }
    }
    printf("impfix IAT refs : %zu (of %u IAT bytes = %llu slots)\n", hits.size(),
           iat_sz, (unsigned long long)iat_sz / 8);

    // ---- 3. cross-reference: which dll!function owns each IAT slot ----
    auto owner_of = [&](uint32_t iat) -> const ImportFunc* {
        for (auto& f : funcs) if (f.iat_rva == iat) return &f;
        return nullptr;
    };

    // ---- 4. emit manifest ----
    std::string out = argc >= 3 ? argv[2] : "imports.json";
    std::ofstream js(out);
    js << "{\n  \"image_base\": " << g_base << ",\n  \"imports\": [\n";
    for (size_t i = 0; i < funcs.size(); ++i) {
        auto& f = funcs[i];
        js << "    {\"dll\": \"" << f.dll << "\", \"func\": \"" << f.func
           << "\", \"iat_rva\": " << f.iat_rva << "}"
           << (i + 1 < funcs.size() ? "," : "") << "\n";
    }
    js << "  ],\n  \"impfix_iat_refs\": [\n";
    for (size_t i = 0; i < hits.size(); ++i) {
        auto& h = hits[i];
        const ImportFunc* f = owner_of(h.iat_rva);
        js << "    {\"impfix_off\": " << h.off << ", \"iat_rva\": " << h.iat_rva
           << ", \"prev_rva\": " << h.prev << ", \"next_rva\": " << h.next
           << ", \"resolves_to\": \""
           << (f ? f->dll + "!" + f->func : "(not in import dir)") << "\"}"
           << (i + 1 < hits.size() ? "," : "") << "\n";
    }
    js << "  ]\n}\n";

    // ---- console summary ----
    printf("\n-- sample import table --\n");
    int shown = 0;
    for (auto& f : funcs) {
        if (f.dll == "RobloxPlayerBeta.dll" || shown < 8) {
            printf("  %-24s %-32s IAT %#x\n", f.dll.c_str(), f.func.c_str(), f.iat_rva);
            if (++shown >= 12) break;
        }
    }
    printf("\n-- impfix -> IAT mapping (first 12) --\n");
    for (size_t i = 0; i < hits.size() && i < 12; ++i) {
        auto& h = hits[i];
        const ImportFunc* f = owner_of(h.iat_rva);
        printf("  impfix+%#06x  IAT %#x  (ctx %#x .. %#x)  -> %s\n", h.off, h.iat_rva,
               h.prev, h.next, f ? (f->dll + "!" + f->func).c_str() : "(not in import dir)");
    }
    printf("\nwrote %s\n", out.c_str());
    return 0;
}
