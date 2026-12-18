// loader_dll_map.cpp — Layer-0 research tool: map the Hyperion runtime DLL.
//
// Target: RobloxPlayerBeta.dll from a Roblox player install (see
// ../BYFRON-ANALYSIS.md §10). Internally this module is named "loader.dll";
// it is the Byfron/Hyperion runtime that the packed EXE loads and calls via
// its single export, `run`.
//
// Key property this tool documents: unlike the shipped EXE (whose .text is
// encrypted at rest), the DLL's 15.9 MB `.byfron` section is PLAINTEXT code.
// The whole protection runtime is statically analyzable — this tool produces
// the map: sections, exports, TLS callbacks, entry code, imports, the
// dynamically-resolved API name set, and a code/data decodability survey of
// `.byfron`, plus a census of runtime-populated (zero-at-rest) regions.
//
// Build:  g++ -std=c++17 -O2 -o loader_dll_map loader_dll_map.cpp -lcapstone
// Usage:  ./loader_dll_map <RobloxPlayerBeta.dll>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>
#include <fstream>
#include <map>
#include <algorithm>
#include <capstone/capstone.h>

struct Section { std::string name; uint32_t va, vsize, raw, rawsize; };

static std::vector<uint8_t> g_img;
static std::vector<Section> g_secs;
static uint64_t g_base;
static csh g_cs;

static uint16_t rd16(size_t o){ uint16_t v; memcpy(&v,g_img.data()+o,2); return v; }
static uint32_t rd32(size_t o){ uint32_t v; memcpy(&v,g_img.data()+o,4); return v; }
static uint64_t rd64(size_t o){ uint64_t v; memcpy(&v,g_img.data()+o,8); return v; }

static size_t rva2off(uint32_t rva, std::string* sec=nullptr) {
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
static const Section* sec(const std::string& n) {
    for (auto& s : g_secs) if (s.name == n) return &s;
    return nullptr;
}
static double entropy(const uint8_t* p, size_t n) {
    if (!n) return 0;
    int freq[256] = {0};
    for (size_t i = 0; i < n; ++i) freq[p[i]]++;
    double e = 0;
    for (int f : freq) if (f) { double q = (double)f/n; e -= q*std::log2(q); }
    return e;
}
static std::string cstr_rva(uint32_t rva) {
    size_t o = rva2off(rva);
    if (o == SIZE_MAX) return {};
    size_t e = o;
    while (e < g_img.size() && e-o < 256 && g_img[e]) ++e;
    return { (const char*)g_img.data()+o, e-o };
}
static void disasm(uint64_t va, const uint8_t* p, size_t n, int max) {
    cs_insn* ins; size_t cnt = cs_disasm(g_cs, p, n, va, max, &ins);
    for (size_t i = 0; i < cnt; ++i)
        printf("    %#llx  %-8s %s\n", (unsigned long long)ins[i].address,
               ins[i].mnemonic, ins[i].op_str);
    cs_free(ins, cnt);
}

int main(int argc, char** argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <RobloxPlayerBeta.dll>\n", argv[0]); return 1; }
    std::ifstream in(argv[1], std::ios::binary);
    g_img.assign(std::istreambuf_iterator<char>(in), {});
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &g_cs) != CS_ERR_OK) return 1;

    uint32_t pe = rd32(0x3c), opt = pe+24;
    if (rd16(opt) != 0x20b) { fprintf(stderr, "not PE32+\n"); return 1; }
    g_base = rd64(opt+24);
    uint16_t nsec = rd16(pe+6);
    for (int i = 0; i < nsec; ++i) {
        size_t o = opt+240+i*40;
        Section s;
        s.name.assign((const char*)g_img.data()+o, strnlen((const char*)g_img.data()+o, 8));
        s.va = rd32(o+12); s.vsize = rd32(o+8); s.raw = rd32(o+20); s.rawsize = rd32(o+16);
        g_secs.push_back(s);
    }
    printf("module: RobloxPlayerBeta.dll  base=%#llx  size=%zu\n",
           (unsigned long long)g_base, g_img.size());

    // ---- sections + entropy ----
    printf("\n== sections ==\n");
    for (auto& s : g_secs) {
        double e = entropy(g_img.data()+s.raw, std::min<size_t>(s.rawsize, 4<<20));
        // zero census: fraction of zero bytes (runtime-populated regions)
        size_t zeros = 0, sample = std::min<size_t>(s.rawsize, 4<<20);
        for (size_t i = 0; i < sample; ++i) zeros += (g_img[s.raw+i] == 0);
        printf("  %-9s va=%#09x vs=%#09x ent=%5.2f zero=%4.1f%%\n",
               s.name.c_str(), s.va, s.vsize, e, 100.0*zeros/sample);
    }

    // ---- exports ----
    uint32_t exp_rva = rd32(opt+112);
    if (exp_rva) {
        size_t eo = rva2off(exp_rva);
        uint32_t name_rva = rd32(eo+12), nfun = rd32(eo+20), nnames = rd32(eo+24);
        uint32_t afn = rd32(eo+28), anames = rd32(eo+32);
        printf("\n== exports (module name '%s') ==\n", cstr_rva(name_rva).c_str());
        for (uint32_t i = 0; i < nnames && i < 16; ++i) {
            uint32_t nrva = rd32(rva2off(anames+i*4));
            std::string nm = cstr_rva(nrva);
            uint16_t ord_ = rd16(rva2off(afn+i*4));
            uint32_t frva = rd32(rva2off(afn+ord_*4));
            std::string secn; size_t fo = rva2off(frva, &secn);
            printf("  '%s' rva=%#x (%s)%s\n", nm.c_str(), frva, secn.c_str(),
                   frva == 0 ? "  <- zero at rest; runtime-filled" : "");
            if (fo != SIZE_MAX && frva) {
                printf("    first instructions:\n");
                disasm(g_base+frva, g_img.data()+fo, 48, 8);
            }
        }
    }

    // ---- TLS callbacks ----
    uint32_t tls_rva = rd32(opt+112+9*8);
    if (tls_rva) {
        size_t to = rva2off(tls_rva);
        uint64_t cbs = rd64(to+24);
        printf("\n== TLS ==\n  AddressOfCallbacks=%#llx\n", (unsigned long long)cbs);
        if (cbs) {
            size_t co = rva2off((uint32_t)(cbs-g_base));
            for (int i = 0; ; ++i) {
                uint64_t cb = rd64(co+i*8);
                if (!cb) { printf("  [%d] terminator\n", i); break; }
                std::string secn; size_t o = rva2off((uint32_t)(cb-g_base), &secn);
                printf("  [%d] %#llx (%s)\n", i, (unsigned long long)cb, secn.c_str());
                if (o != SIZE_MAX) disasm(cb, g_img.data()+o, 64, 10);
            }
        }
    }

    // ---- entry point ----
    uint32_t ep = rd32(opt+16);
    { std::string secn; size_t o = rva2off(ep, &secn);
      printf("\n== entry point %#llx (%s) — DllMain ==\n", (unsigned long long)(g_base+ep), secn.c_str());
      disasm(g_base+ep, g_img.data()+o, 96, 16); }

    // ---- imports ----
    uint32_t imp_rva = rd32(opt+112+1*8);
    if (imp_rva) {
        printf("\n== imports ==\n");
        for (uint32_t d = 0; ; d += 20) {
            size_t o = rva2off(imp_rva+d);
            uint32_t oft = rd32(o), nmr = rd32(o+12), ftr = rd32(o+16);
            if (!oft && !nmr && !ftr) break;
            std::string dll = cstr_rva(nmr);
            uint32_t thunk = oft ? oft : ftr; int idx = 0;
            printf("  %s: ", dll.c_str());
            bool first = true;
            for (;; ++idx) {
                uint64_t v = rd64(rva2off(thunk+(uint32_t)idx*8));
                if (!v) break;
                std::string fn = (v>>63) ? "#ord"+std::to_string(v&0xffff)
                                         : cstr_rva((uint32_t)(v&0x7fffffff)+2);
                printf("%s%s", first?"":", ", fn.c_str()); first = false;
            }
            printf("\n");
        }
    }

    // ---- dynamically-resolved API name harvest (.rdata) ----
    // These name strings have NO static xrefs: the resolver builds its table
    // at runtime (results land in the zero-at-rest .data). Harvesting them
    // tells you which APIs the runtime can use without importing them.
    if (auto* rd = sec(".rdata")) {
        printf("\n== dynamic-API name strings in .rdata (no static xrefs) ==\n");
        static const char* pfx[] = {"Nt","Zw","Rtl","Get","Set","Is","Create","Open","Close",
            "Find","Virtual","Load","Free","Read","Write","Query","Terminate","Unhandled",
            "Check","Encode","Decode","Allocate","Reallocate","MessageBeep","Fls","CriticalSection"};
        auto match = [&](const std::string& s) {
            if (s.size() < 6) return false;
            for (auto p : pfx) if (s.rfind(p,0) == 0) return true;
            return false;
        };
        int shown = 0;
        for (size_t o = rd->raw; o+64 < rd->raw+rd->rawsize; ) {
            if (g_img[o] >= 'A' && g_img[o] <= 'Z') {
                size_t e = o; while (e < rd->raw+rd->rawsize && g_img[e]) ++e;
                std::string s((const char*)g_img.data()+o, e-o);
                if (match(s) && s.find_first_not_of(
                    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") ==
                    std::string::npos) {
                    if (shown < 40) printf("  %s\n", s.c_str());
                    ++shown;
                }
                o = e+1; continue;
            }
            ++o;
        }
        printf("  (%d total)\n", shown);
    }

    // ---- .byfron decodability survey (code vs data) ----
    if (auto* bf = sec(".byfron")) {
        printf("\n== .byfron decodability survey (16 x 2KB linear windows) ==\n");
        for (int k = 0; k < 16; ++k) {
            uint32_t rva = bf->va + (uint32_t)((uint64_t)bf->vsize * k / 16);
            size_t o = rva2off(rva);
            cs_insn* ins; size_t cnt = cs_disasm(g_cs, g_img.data()+o, 2048, g_base+rva, 0, &ins);
            double cov = 0;
            if (cnt) cov = (double)(ins[cnt-1].address - (g_base+rva) + ins[cnt-1].size) / 2048;
            printf("  %+3.0f%%  rva %#09x  %5.1f%% decodable\n",
                   100.0*k/16 - 50.0, rva, cov*100);
            if (cnt) cs_free(ins, cnt);
        }
    }
    cs_close(&g_cs);
    return 0;
}
