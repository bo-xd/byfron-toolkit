// vm_locator.cpp — EIDOLON Luau-VM locator (offline, RTTI-based).
//
// Locates the script-engine class anchors in the decrypted client without a
// live process, via the MSVC RTTI chain:
//
//   type descriptor (".?AVScriptContext@RBX@@" in .data)
//     <- _RTTICompleteObjectLocator.pTypeDescriptor (COL, x64: RVA fields)
//        <- vftable[-1] holds the COL VA; vftable = hit + 8
//
// A vtable RVA is the executor-side anchor: live instances are found by
// scanning process memory for the vtable pointer (data-level, checksum-safe —
// the same policy as the rbxoffsets integration).
//
// Also surveys Luau runtime strings to bound the Lua library code region.
//
// Output: data/vm_map.json + console report.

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
static uint64_t g_base;

static uint16_t rd16(size_t o){ uint16_t v; memcpy(&v,g_img.data()+o,2); return v; }
static uint32_t rd32(size_t o){ uint32_t v; memcpy(&v,g_img.data()+o,4); return v; }
static uint64_t rd64(size_t o){ uint64_t v; memcpy(&v,g_img.data()+o,8); return v; }
static size_t rva2off(uint32_t rva) {
    for (auto& s : g_secs) {
        uint32_t span = std::max(s.vsize, s.rawsize);
        if (rva >= s.va && rva < s.va + span) return s.raw + (rva - s.va);
    }
    return SIZE_MAX;
}

struct VmClass { const char* name; const char* rtti; const char* note; };
static const VmClass TARGETS[] = {
    {"ScriptContext",         ".?AVScriptContext@RBX@@",         "script scheduling root"},
    {"ScriptContextProvider", ".?AVScriptContextProvider@RBX@@", "holds all contexts"},
    {"LuaSourceContainer",    ".?AVLuaSourceContainer@RBX@@",    "script base class"},
    {"ModuleScript",          ".?AVModuleScript@RBX@@",          "module source holder"},
    {"Script",                ".?AVScript@RBX@@",                "script source"},
    {"DataModel",             ".?AVDataModel@RBX@@",             "game tree root"},
    {"Workspace",             ".?AVWorkspace@RBX@@",             "physics/live root"},
    {"LocalPlayer",           ".?AVPlayer@RBX@@",                "player anchor"},
};

int main(int argc, char** argv) {
    const char* path = argc>1 ? argv[1] : "../../RobloxPlayerBeta_decrypted.exe";
    std::ifstream in(path, std::ios::binary);
    g_img.assign(std::istreambuf_iterator<char>(in), {});
    uint32_t pe = rd32(0x3c), opt = pe+24;
    g_base = rd64(opt+24);
    for (int i = 0; i < rd16(pe+6); ++i) {
        size_t o = opt+240+i*40;
        Section s;
        s.name.assign((const char*)g_img.data()+o, strnlen((const char*)g_img.data()+o,8));
        s.va=rd32(o+12); s.vsize=rd32(o+8); s.raw=rd32(o+20); s.rawsize=rd32(o+16);
        g_secs.push_back(s);
    }
    printf("[*] %s (base %#llx)\n", path, (unsigned long long)g_base);

    // ---- 1. locate type descriptors by name in .data ----
    std::vector<std::pair<std::string, uint32_t>> descs; // rtti-name, descriptor rva
    for (auto& s : g_secs) {
        if (s.name != ".data") continue;
        for (size_t o = s.raw; o + 16 < s.raw + s.rawsize; ++o) {
            if (memcmp(g_img.data()+o, ".?AV", 4) != 0) continue;
            size_t e = o; while (e < s.raw+s.rawsize && g_img[e]) ++e;
            std::string nm((const char*)g_img.data()+o, e-o);
            descs.push_back({nm, s.va + (uint32_t)(o - s.raw) - 16}); // descriptor start
        }
    }
    printf("[*] %zu RTTI type descriptors in .data\n", descs.size());

    // ---- 2. COLs referencing each target descriptor ----
    Section* rdata = nullptr;
    for (auto& s : g_secs) if (s.name == ".rdata") rdata = &s;
    auto find_cols = [&](uint32_t desc_rva, int limit) {
        std::vector<uint32_t> cols;
        for (size_t o = rdata->raw; o + 24 <= rdata->raw + rdata->rawsize; o += 4) {
            if (rd32(o + 12) == desc_rva && rd32(o) == 1) {   // x64 COL signature
                uint32_t col_rva = rdata->va + (uint32_t)(o - rdata->raw);
                // pSelf sanity: COL stores its own RVA at +20
                if (rd32(o + 20) == col_rva) {
                    cols.push_back(col_rva);
                    if ((int)cols.size() >= limit) break;
                }
            }
        }
        return cols;
    };
    // vftable: qword == BASE + col_rva immediately before the vtable
    auto find_vftables = [&](uint32_t col_rva, int limit) {
        std::vector<uint32_t> vfts;
        uint64_t want = g_base + col_rva;
        for (auto& s : g_secs) {
            if (s.name != ".rdata") continue;
            for (size_t o = s.raw; o + 16 <= s.raw + s.rawsize; o += 8) {
                if (rd64(o) == want) {
                    vfts.push_back(s.va + (uint32_t)(o - s.raw) + 8);
                    if ((int)vfts.size() >= limit) return vfts;
                }
            }
        }
        return vfts;
    };
    // vtable size: count consecutive .text pointers
    auto vtable_size = [&](uint32_t vft_rva) -> uint32_t {
        size_t o = rva2off(vft_rva);
        if (o == SIZE_MAX) return 0;
        uint32_t n = 0;
        while (o + 8 <= g_img.size()) {
            uint64_t p = rd64(o);
            uint32_t r = (uint32_t)(p - g_base);
            if (p < g_base || rva2off(r) == SIZE_MAX) break;
            // must point into a code section
            bool code = false;
            for (auto& s : g_secs)
                if (s.name == ".text" && r >= s.va && r < s.va + s.vsize) code = true;
            if (!code) break;
            ++n; o += 8;
        }
        return n;
    };

    std::vector<std::string> json;
    printf("\n== class anchors ==\n");
    for (auto& t : TARGETS) {
        uint32_t desc = 0;
        for (auto& d : descs)
            if (d.first.rfind(t.rtti, 0) == 0) { desc = d.second; break; }
        if (!desc) { printf("  %-22s RTTI not found\n", t.name); continue; }
        auto cols = find_cols(desc, 4);
        if (cols.empty()) { printf("  %-22s desc @%#x, no COLs\n", t.name, desc); continue; }
        auto vfts = find_vftables(cols[0], 3);
        if (vfts.empty()) { printf("  %-22s desc @%#x, %zu COLs, no vftables\n", t.name, desc, cols.size()); continue; }
        uint32_t vsz = vtable_size(vfts[0]);
        printf("  %-22s vftable rva %#x (%d virtuals)  [desc %#x, %zu COLs]  %s\n",
               t.name, vfts[0], vsz, desc, cols.size(), t.note);
        json.push_back(std::string("{\"class\":\"")+t.name+"\",\"vftable_rva\":"+
                       std::to_string(vfts[0])+",\"virtuals\":"+
                       std::to_string(vsz)+",\"type_descriptor_rva\":"+
                       std::to_string(desc)+"}");
    }

    // ---- 3. Luau library region survey ----
    printf("\n== Luau library strings ==\n");
    const char* lstrs[] = {"not enough memory", "stack overflow", "attempt to index",
                           "luaL_error", "Luau", "luau"};
    for (auto* ls : lstrs) {
        int hits = 0; size_t first = 0;
        for (auto& s : g_secs) {
            if (s.name != ".rdata") continue;
            for (size_t o = s.raw; o + strlen(ls) < s.raw + s.rawsize; ++o)
                if (!memcmp(g_img.data()+o, ls, strlen(ls))) {
                    if (!hits) first = s.va + (o - s.raw);
                    ++hits;
                    if (hits >= 3) break;
                }
            if (hits >= 3) break;
        }
        if (hits) printf("  %-20s %d+ hits, first rva %#llx\n", ls, hits,
                         (unsigned long long)first);
    }

    std::ofstream js(argc>2 ? argv[2] : "data/vm_map.json");
    js << "{\"vm_map\": ["; for (size_t i=0;i<json.size();++i) js << json[i] << (i+1<json.size()?",":"");
    js << "]}\n";
    printf("\n[*] wrote data/vm_map.json\n");
    return 0;
}
