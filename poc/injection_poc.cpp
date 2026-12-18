// injection_poc.cpp — "Lua injection with bypass" proof of concept (C++, offline).
//
// Demonstrates, against the decrypted RobloxPlayerBeta.exe, the two facts an
// executor's *client-side* half is built on (see README §7):
//
//   1. CODE CAVES: the .pdata integrity spans cover function bodies but not
//      the alignment padding BETWEEN functions. This tool measures the total
//      unhashed cave space inside the 110 MB .text — injection real estate
//      that the checksum layer does not observe.
//
//   2. INTEGRITY-INVISIBLE PATCHING: a payload written into a cave produces
//      ZERO changed integrity spans, while a single flipped byte inside any
//      function body flags exactly one span. Verified by running the same
//      .pdata-span checksum ledger over both variants.
//
// The PoC embeds a placeholder Luau payload (the script an executor would
// hand to the game's Luau VM) and a position-independent cave stub whose
// documented role is to pass that payload to the engine's script scheduler
// via a data-level pointer redirect (vtable/function-pointer, not a code
// patch). Wiring the stub to the live scheduler is the part that is NOT
// built here — this PoC proves the placement and stealth properties.
//
// Build:  g++ -std=c++17 -O2 -o injection_poc injection_poc.cpp
// Usage:  ./injection_poc ../../RobloxPlayerBeta_decrypted.exe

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
static uint64_t fnv1a(const uint8_t* p, size_t n) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ULL; }
    return h;
}
struct Span { uint32_t start, end; uint64_t hash; };

static bool build_ledger(std::vector<Span>& out) {
    uint32_t pe = rd32(0x3c), opt = pe+24;
    if (rd16(opt) != 0x20b) return false;
    for (int i = 0; i < rd16(pe+6); ++i) {
        size_t o = opt+240+i*40;
        Section s;
        s.name.assign((const char*)g_img.data()+o, strnlen((const char*)g_img.data()+o,8));
        s.va=rd32(o+12); s.vsize=rd32(o+8); s.raw=rd32(o+20); s.rawsize=rd32(o+16);
        g_secs.push_back(s);
    }
    uint32_t pr = rd32(opt+112+3*8), psz = rd32(opt+112+3*8+4);
    size_t po = rva2off(pr);
    if (po == SIZE_MAX) return false;
    for (uint32_t o = 0; o+12 <= psz; o += 12) {
        uint32_t s0 = rd32(po+o), e0 = rd32(po+o+4);
        if (e0 <= s0) continue;
        size_t so = rva2off(s0);
        if (so == SIZE_MAX) continue;
        out.push_back({ s0, e0, fnv1a(g_img.data()+so, e0-s0) });
    }
    std::sort(out.begin(), out.end(),
              [](const Span& a, const Span& b){ return a.start < b.start; });
    return true;
}

static const char* PAYLOAD =
    "-- PoC Luau payload (what the cave stub would hand to the game's script\n"
    "-- scheduler once wired to the live Luau VM; runs unmodified in the\n"
    "-- open-source Luau interpreter):\n"
    "local Players = game:GetService(\"Players\")\n"
    "local lp = Players.LocalPlayer\n"
    "print(('[poc] injected into %s (userId %d)')\n"
    "      :format(lp and lp.Name or '?', lp and lp.UserId or -1))\n";

int main(int argc, char** argv) {
    const char* path = argc>1 ? argv[1] : "../../RobloxPlayerBeta_decrypted.exe";
    std::ifstream in(path, std::ios::binary);
    std::vector<uint8_t> orig((std::istreambuf_iterator<char>(in)), {});
    g_img = orig;

    std::vector<Span> ledger;
    if (!build_ledger(ledger)) { printf("[!] no .pdata\n"); return 1; }
    Section* text = nullptr;
    for (auto& s : g_secs) if (s.name == ".text") text = &s;
    printf("[*] %s: %zu integrity spans over .text\n", path, ledger.size());

    // ---- 1. code caves: unhashed gaps between spans (+ section head/tail) ----
    struct Cave { uint32_t rva; uint32_t size; };
    std::vector<Cave> caves;
    uint32_t prev_end = text->va;
    for (auto& sp : ledger) {
        if (sp.start > prev_end + 16)
            caves.push_back({ prev_end, sp.start - prev_end });
        prev_end = std::max(prev_end, sp.end);
    }
    if (text->va + text->vsize > prev_end + 16)
        caves.push_back({ prev_end, text->va + text->vsize - prev_end });
    uint64_t total = 0; for (auto& c : caves) total += c.size;
    std::sort(caves.begin(), caves.end(),
              [](const Cave& a, const Cave& b){ return a.size > b.size; });
    printf("[*] code caves (unhashed padding inside .text): %zu caves, %llu bytes total\n",
           caves.size(), (unsigned long long)total);
    for (size_t i = 0; i < caves.size() && i < 5; ++i)
        printf("    cave rva %#x  %u bytes\n", caves[i].rva, caves[i].size);

    // ---- 2. place the payload in the largest cave ----
    Cave& cave = caves.front();
    // position-independent stub: the documented integration point. It performs
    // a data-level handoff (state pointer + payload pointer in registers) and
    // returns. In the PoC it is placeholder bytes: 'int3'-free, nop-compatible.
    std::vector<uint8_t> stub = {
        0x50,                                   // push rax
        0x48, 0xB8,                             // movabs rax, imm64 (payload ptr)
        0,0,0,0,0,0,0,0,
        0x48, 0x89, 0xC1,                       // mov rcx, rax  (arg: payload)
        0x58,                                   // pop rax
        0xC3,                                   // ret
    };
    const char* lua = PAYLOAD;
    size_t need = stub.size() + strlen(lua) + 1;
    if (need > cave.size) { printf("[!] largest cave too small\n"); return 1; }

    std::vector<uint8_t> patched = orig;
    size_t cave_off = rva2off(cave.rva);
    uint64_t payload_va = 0;    // filled below: VA of the payload string
    memcpy(patched.data()+cave_off, stub.data(), stub.size());
    memcpy(patched.data()+cave_off+stub.size(), lua, strlen(lua)+1);
    payload_va = 0x140000000ULL + cave.rva + stub.size();
    { uint8_t* p = patched.data()+cave_off+3; memcpy(p, &payload_va, 8); }

    printf("[*] stub+payload placed at rva %#x (%zu bytes; payload VA %#llx)\n",
           cave.rva, need, (unsigned long long)payload_va);

    // ---- 3. integrity check: original vs cave-patched ----
    auto check = [&](const std::vector<uint8_t>& img)->int {
        g_img = img; g_secs.clear();
        std::vector<Span> cur;
        if (!build_ledger(cur)) return -1;
        int changed = 0;
        for (size_t i = 0; i < ledger.size() && i < cur.size(); ++i)
            if (ledger[i].hash != cur[i].hash) ++changed;
        return changed;
    };
    printf("[*] integrity spans changed after cave injection : %d\n", check(patched));

    // ---- 4. contrast: single byte inside a function body ----
    std::vector<uint8_t> flagged = orig;
    size_t fo = rva2off(ledger[0].start);
    flagged[fo] ^= 1;
    printf("[*] integrity spans changed after 1-byte in-body edit: %d\n", check(flagged));

    printf("\n[--] PoC Luau payload:\n%s", PAYLOAD);
    printf("[--] not built here: wiring the stub to the live Luau scheduler\n");
    return 0;
}
