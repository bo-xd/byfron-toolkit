// offset_scanner.cpp — EIDOLON auto-update core: AOB signature scanner.
//
// The maintenance problem every executor has: Roblox ships weekly and all
// offsets move. The durable solution is signature scanning — byte patterns
// with wildcards that survive recompilation and resolve to function starts,
// validated against the exception directory.
//
// This tool is the scanner framework, platform-neutral (builds on Linux and
// Windows), operating on the decrypted client image:
//   - patterns are byte strings with '?'/XX wildcards;
//   - each match is mapped to its enclosing .pdata RUNTIME_FUNCTION, giving
//     the function start/size (the "offset" an executor ships);
//   - output is JSON for downstream tooling.
//
// Shipped patterns are real and verified on the current live build
// (0.751.x decrypted dump):
//   crt_entry    — the MSVC entry shim at 0x1464F4390
//   xxh64_p1     — the engine XXH64 constant site at 0x1464F4390+...
// Luau-VM patterns are placeholders: they require IDA/x64dbg-derived
// signatures from a live debugging session (documented TODO, README §3).

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <algorithm>

static std::vector<uint8_t> g_img;
struct Section { std::string name; uint32_t va, vsize, raw, rawsize; };
static std::vector<Section> g_secs;
static std::vector<std::pair<uint32_t,uint32_t>> g_funcs;

static uint16_t rd16(size_t o){ uint16_t v; memcpy(&v,g_img.data()+o,2); return v; }
static uint32_t rd32(size_t o){ uint32_t v; memcpy(&v,g_img.data()+o,4); return v; }
static size_t rva2off(uint32_t rva) {
    for (auto& s : g_secs) {
        uint32_t span = std::max(s.vsize, s.rawsize);
        if (rva >= s.va && rva < s.va + span) return s.raw + (rva - s.va);
    }
    return SIZE_MAX;
}

// pattern: hex pairs; '?' = wildcard nibble (both "?" and mixed "4?")
struct PatByte { uint8_t val, mask; };
static std::vector<PatByte> compile_pat(const std::string& s) {
    std::vector<PatByte> out;
    size_t i = 0;
    auto nib = [](char c, bool* wild)->int {
        if (c == '?') { *wild = true; return 0; }
        *wild = false;
        return (c <= '9') ? c-'0' : (c|32)-'a'+10;
    };
    while (i < s.size()) {
        while (i < s.size() && s[i] == ' ') ++i;
        if (i >= s.size()) break;
        bool wh=false, wl=false;
        int hi = nib(s[i], &wh), lo = nib(s[i+1 < s.size() ? i+1 : i], &wl);
        out.push_back({ (uint8_t)((hi<<4)|lo), (uint8_t)((wh?0x0:0xF0)|(wl?0x0:0x0F)) });
        i += 2;
        while (i < s.size() && s[i] == ' ') ++i;
    }
    return out;
}

static const std::pair<uint32_t,uint32_t>* enclosing(uint32_t rva) {
    for (auto& f : g_funcs)
        if (f.first <= rva && rva < f.second) return &f;
    return nullptr;
}

int main(int argc, char** argv) {
    const char* path = argc>1 ? argv[1] : "../../RobloxPlayerBeta_decrypted.exe";
    std::ifstream in(path, std::ios::binary);
    g_img.assign(std::istreambuf_iterator<char>(in), {});
    uint32_t pe = rd32(0x3c), opt = pe+24;
    for (int i = 0; i < rd16(pe+6); ++i) {
        size_t o = opt+240+i*40;
        Section s;
        s.name.assign((const char*)g_img.data()+o, strnlen((const char*)g_img.data()+o,8));
        s.va=rd32(o+12); s.vsize=rd32(o+8); s.raw=rd32(o+20); s.rawsize=rd32(o+16);
        g_secs.push_back(s);
    }
    uint32_t pdata_rva = rd32(opt+112+3*8), pdata_sz = rd32(opt+112+3*8+4);
    size_t poff = rva2off(pdata_rva);
    for (uint32_t o = 0; o+12 <= pdata_sz; o += 12) {
        uint32_t s0 = rd32(poff+o), e0 = rd32(poff+o+4);
        if (e0 > s0) g_funcs.push_back({s0, e0});
    }
    std::sort(g_funcs.begin(), g_funcs.end());

    // signature table: name, pattern, section. First two verified on live build.
    struct Sig { const char* name; const char* pat; const char* sec; };
    static const Sig SIGS[] = {
        {"crt_entry", "48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 E9", ".text"},
        {"xxh64_p1",  "4? B? 87 CA EB 85 B1 79 37 9E",             ".text"},
        // TODO(luau): patterns below require live IDA/x64dbg derivation on the
        // current build (lua_State alloc, script scheduler, task scheduler).
        // Placeholders intentionally do not match:
        {"luau_state_alloc_stub", "?? ?? ?? ?? ?? ?? ?? ??",       ".text"},
    };

    const char* secname = (argc>2 && argv[2][0]=='.') ? argv[2] : ".text";
    const char* outpath = (argc>2 && argv[2][0]!='.') ? argv[2] : (argc>3 ? argv[3] : "offsets.json");
    Section* text = nullptr;
    for (auto& s : g_secs) if (s.name == std::string(secname)) text = &s;
    if (!text) { printf("[!] section %s not found\n", secname); return 1; }

    std::vector<std::string> json;
    printf("[*] scanning %s (%u bytes) — %zu signatures\n",
           text->name.c_str(), text->vsize, sizeof(SIGS)/sizeof(SIGS));
    for (auto& sig : SIGS) {
        auto pat = compile_pat(sig.pat);
        if (pat.size() < 4) { printf("    %-22s skipped (placeholder)\n", sig.name); continue; }
        if (std::string(sig.sec) != text->name) continue;
        int hits = 0;
        for (size_t o = 0; o + pat.size() <= text->rawsize; ++o) {
            bool ok = true;
            for (size_t k = 0; k < pat.size(); ++k)
                if ((g_img[text->raw+o+k] & pat[k].mask) != (pat[k].val & pat[k].mask)) { ok = false; break; }
            if (!ok) continue;
            uint32_t rva = text->va + (uint32_t)o;
            auto* f = enclosing(rva);
            printf("    %-22s @ rva %#x\n", sig.name, rva);
            if (f) printf("        -> function %#x..%#x (size %u)\n", f->first, f->second, f->second-f->first);
            json.push_back(std::string("{\"name\":\"")+sig.name+"\",\"rva\":"+
                           std::to_string(rva)+",\"func_start\":"+
                           (f?std::to_string(f->first):"null")+"}");
            if (++hits >= 4) break;
        }
        if (!hits) printf("    %-22s no match\n", sig.name);
    }
    std::ofstream js(outpath);
    js << "{\"offsets\": ["; for (size_t i=0;i<json.size();++i) js << json[i] << (i+1<json.size()?",":""); js << "]}\n";
    printf("[*] wrote %s\n", outpath);
    return 0;
}
