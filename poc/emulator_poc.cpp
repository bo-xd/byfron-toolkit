// emulator_poc.cpp — "emulate Byfron" proof of concept (C++, offline).
//
// Locates xxHash64-based checksum routines inside Roblox PE images and runs
// them headless in a Unicorn x86-64 CPU, validating their output against a
// reference XXH64 implemented from the public algorithm spec.
//
// Method
//   1. Find all xxHash64 prime-constant sites (P1 0x9E3779B185EBCA87,
//      P2 0xC2B2AE3D27D4EB4F) in the image's code sections.
//   2. Map each site to its enclosing function via the PE exception directory
//      (binary search over RUNTIME_FUNCTIONs).
//   3. Score candidate functions (contains P1+P2, size >= 256 bytes) and
//      emulate them with the canonical XXH64 ABI: rcx=input, rdx=len,
//      r8=seed, r9=context page (Hyperion's obfuscated wrapper derives an
//      internal state pointer from r9; engine code ignores it).
//   4. The candidate whose emulated return value equals the reference is the
//      image's real checksum routine. Sensitivity demo: one flipped input
//      byte changes the emulated hash — the exact property integrity layers
//      depend on, now executing under our control, fully offline.
//
// Verified behavior (see README §6):
//   ./emulator_poc ../../RobloxPlayerBeta_decrypted.exe --exe
//     -> finds and validates the engine's XXH64 at the matched candidate;
//   ./emulator_poc ../../install/files/RobloxPlayerBeta.dll
//     -> locates the Hyperion runtime's obfuscated 85,904-byte XXH64 wrapper
//        (rva 0x2baba0..0x2cfb30); it executes under emulation but needs more
//        live runtime state (heap/inner context) than the PoC provides — the
//        documented limitation in README §6.
//
// Build:
//   g++ -std=c++17 -O2 -o emulator_poc emulator_poc.cpp \
//     -I .venv/lib/python3.14/site-packages/unicorn/include \
//     -I .venv/lib/python3.14/site-packages/capstone/include \
//     .venv/lib/python3.14/site-packages/unicorn/lib/libunicorn.a \
//     .venv/lib/python3.14/site-packages/capstone/lib/libcapstone.so -lpthread
// Usage:
//   ./emulator_poc <image> [--exe]

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <algorithm>
#include <unicorn/unicorn.h>
#include <capstone/capstone.h>

using std::size_t;
static std::vector<uint8_t> g_img;
struct Section { std::string name; uint32_t va, vsize, raw, rawsize; };
static std::vector<Section> g_secs;
static const uint64_t BASE = 0x180000000;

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

// ---- reference XXH64 (public algorithm spec) ----
static const uint64_t P1=0x9E3779B185EBCA87ULL, P2=0xC2B2AE3D27D4EB4FULL,
                      P3=0x165667B19E3779F9ULL, P4=0x85EBCA77C2B2AE63ULL,
                      P5=0x27D4EB2F165667C5ULL;
static inline uint64_t rotl(uint64_t x,int r){ return (x<<r)|(x>>(64-r)); }
static inline uint64_t rnd(uint64_t a,uint64_t v){ a+=v*P2; a=rotl(a,31); return a*P1; }
static inline uint64_t mrg(uint64_t a,uint64_t v){ a^=rnd(0,v); return a*P1+P4; }
static uint64_t xxh64(const uint8_t* p, size_t len, uint64_t seed) {
    const uint8_t* end = p+len; uint64_t h;
    if (len >= 32) {
        uint64_t v1=seed+P1+P2, v2=seed+P2, v3=seed, v4=seed-P1;
        const uint8_t* lim = end-32;
        do { v1=rnd(v1,*(const uint64_t*)p); p+=8; v2=rnd(v2,*(const uint64_t*)p); p+=8;
             v3=rnd(v3,*(const uint64_t*)p); p+=8; v4=rnd(v4,*(const uint64_t*)p); p+=8;
        } while (p<=lim);
        h = rotl(v1,1)+rotl(v2,7)+rotl(v3,12)+rotl(v4,18);
        h=mrg(h,v1); h=mrg(h,v2); h=mrg(h,v3); h=mrg(h,v4);
    } else h = seed+P5;
    h += len;
    while (p+8<=end){ h^=rnd(0,*(const uint64_t*)p); h=rotl(h,27)*P1+P4; p+=8; }
    if (p+4<=end){ h^=(uint64_t)(*(const uint32_t*)p)*P1; h=rotl(h,23)*P2+P3; p+=4; }
    while (p<end){ h^=(*p)*P5; h=rotl(h,11)*P1; ++p; }
    h^=h>>33; h*=P2; h^=h>>29; h*=P3; h^=h>>32;
    return h;
}

// ---- unicorn scaffolding ----
static const uint64_t STACK=0x7FF000000000, STACK_SZ=0x400000;
static const uint64_t ARENA=0x400000;              // TLS segment + ctx + scratch
static const uint64_t SCRATCH=0x480000, CTX=0x490000, MAGIC=0x600000;
static long g_insns; static std::string g_fault;
static uint64_t g_trace[32]; static int g_tn;
static void code_hook(uc_engine*, uint64_t a, uint32_t, void*){
    ++g_insns; g_trace[g_tn++ % 32] = a;
}
static bool mem_hook(uc_engine* u, uc_mem_type, uint64_t a, int, int64_t, void*){
    uint64_t rip=0; uc_reg_read(u, UC_X86_REG_RIP, &rip);
    uint8_t code[16]={0}; uc_mem_read(u, rip, code, 16);
    csh cs;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs)==CS_ERR_OK) {
        cs_insn* ins=nullptr; size_t n=cs_disasm(cs, code, 16, rip, 1, &ins);
        char b[192];
        if (n) {
            snprintf(b,sizeof b,"unmapped @ %#llx by RIP %#llx: %s %s",
                (unsigned long long)a,(unsigned long long)rip,ins[0].mnemonic,ins[0].op_str);
            g_fault = b;
            char tb[420]; int off=0;
            for (int k=0;k<32 && off<400;++k){ uint64_t ad=g_trace[(g_tn+k)%32];
                if (ad) off+=snprintf(tb+off,sizeof(tb)-off,"%#llx ",(unsigned long long)ad); }
            g_fault += " |recent: "+std::string(tb);
            cs_free(ins,n);
        }
        cs_close(&cs);
    }
    return false;
}
struct RunResult { uint64_t rax=0; std::string err; long insns=0; };
static RunResult emu_at(uint64_t func_va, const uint8_t* buf, size_t len, uint64_t seed) {
    uc_engine* u = nullptr;
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &u)) return {0,"uc_open failed",0};
    for (auto& s : g_secs) {
        if (!s.rawsize) continue;
        uint64_t msz = ((uint64_t)std::max(s.vsize,s.rawsize)+0xFFF) & ~0xFFFULL;
        uc_mem_map(u, BASE+s.va, msz, UC_PROT_ALL);
        uc_mem_write(u, BASE+s.va, g_img.data()+s.raw, s.rawsize);
    }
    uc_mem_map(u, STACK, STACK_SZ, UC_PROT_ALL);
    uc_mem_map(u, ARENA, 0x100000, UC_PROT_ALL);   // TLS seg + ctx + scratch arena
    uc_mem_map(u, MAGIC & ~0xFFFULL, 0x1000, UC_PROT_ALL);
    uc_mem_write(u, SCRATCH, buf, std::min<size_t>(len, 0x1000));
    uint64_t rsp = STACK+STACK_SZ-0x1000, ret = MAGIC;
    uc_mem_write(u, rsp, &ret, 8);
    uint64_t seg=ARENA, rcx=SCRATCH, rdx=len, r8=seed, r9=CTX;
    uc_reg_write(u, UC_X86_REG_FS_BASE, &seg);
    uc_reg_write(u, UC_X86_REG_GS_BASE, &seg);
    uc_reg_write(u, UC_X86_REG_RCX, &rcx);
    uc_reg_write(u, UC_X86_REG_RDX, &rdx);
    uc_reg_write(u, UC_X86_REG_R8,  &r8);
    uc_reg_write(u, UC_X86_REG_R9,  &r9);
    uc_reg_write(u, UC_X86_REG_RSP, &rsp);
    uc_hook h1,h2; g_insns=0; g_tn=0; g_fault.clear();
    memset(g_trace,0,sizeof g_trace);
    uc_hook_add(u,&h1,UC_HOOK_CODE,(void*)code_hook,nullptr,1,0);
    uc_hook_add(u,&h2,UC_HOOK_MEM_INVALID,(void*)mem_hook,nullptr,1,0);
    uc_err e = uc_emu_start(u, func_va, MAGIC, 0, 30000000);
    RunResult r; r.insns=g_insns;
    if (e != UC_ERR_OK) r.err = std::string(uc_strerror(e))+" ("+g_fault+")";
    else { uint64_t v=0; uc_reg_read(u, UC_X86_REG_RAX, &v); r.rax=v; }
    uc_close(u);
    return r;
}

int main(int argc, char** argv) {
    const char* path = argc>1 ? argv[1] : "../install/files/RobloxPlayerBeta.dll";
    bool exe_mode = argc>2 && std::string(argv[2])=="--exe";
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
    printf("[*] %s (%zu bytes, mode: %s)\n", path, g_img.size(), exe_mode?"engine .text":"runtime .byfron");

    Section* code = nullptr;
    for (auto& s : g_secs) if (s.name == (exe_mode ? ".text" : ".byfron")) code = &s;

    // 1. prime sites
    uint8_t P1b[8],P2b[8]; memcpy(P1b,&P1,8); memcpy(P2b,&P2,8);
    std::vector<uint32_t> p1rva, p2rva;
    for (size_t o=code->raw; o+8<=code->raw+code->rawsize; ++o) {
        if (!memcmp(g_img.data()+o,P1b,8)) p1rva.push_back(code->va+(uint32_t)(o-code->raw));
        if (!memcmp(g_img.data()+o,P2b,8)) p2rva.push_back(code->va+(uint32_t)(o-code->raw));
    }
    if (p1rva.empty()) { printf("[!] no xxHash64 constants found\n"); return 1; }

    // 2. exception directory -> enclosing functions (binary search)
    uint32_t pdata_rva=rd32(opt+112+3*8), pdata_sz=rd32(opt+112+3*8+4);
    size_t poff=rva2off(pdata_rva);
    std::vector<std::pair<uint32_t,uint32_t>> funcs;
    for (uint32_t o=0; o+12<=pdata_sz; o+=12) {
        uint32_t s0=rd32(poff+o), e0=rd32(poff+o+4);
        if (e0>s0) funcs.push_back({s0,e0});
    }
    std::sort(funcs.begin(), funcs.end());
    std::vector<uint32_t> starts; for (auto& f : funcs) starts.push_back(f.first);
    auto enclosing = [&](uint32_t rva)->const std::pair<uint32_t,uint32_t>* {
        size_t k = (size_t)(std::upper_bound(starts.begin(), starts.end(), rva) - starts.begin()) - 1;
        if (k == SIZE_MAX) return nullptr;
        if (funcs[k].first <= rva && rva < funcs[k].second) return &funcs[k];
        return nullptr;
    };

    // 3. score candidates: contains P1 and P2, size >= 256
    std::vector<uint32_t> cands;
    std::vector<std::pair<int,uint32_t>> scored;
    for (uint32_t rva : p1rva) {
        auto* f = enclosing(rva);
        if (!f) continue;
        bool hasP2 = any_of(p2rva.begin(), p2rva.end(),
                            [&](uint32_t x){ return x>=f->first && x<f->second; });
        if (!hasP2 || f->second-f->first < 256) continue;
        if (std::find(cands.begin(), cands.end(), f->first) == cands.end()) {
            cands.push_back(f->first);
            scored.push_back({ (int)(f->second-f->first), f->first });
        }
    }
    std::sort(scored.begin(), scored.end());
    printf("[*] %zu prime sites -> %zu candidate functions (sorted by size)\n",
           p1rva.size(), scored.size());

    // 4. emulate until one matches the reference
    std::vector<uint8_t> test(1024);
    for (size_t i=0;i<test.size();++i) test[i]=(uint8_t)i;
    uint64_t ref = xxh64(test.data(), test.size(), 0);
    printf("[*] reference XXH64 = %016llx\n", (unsigned long long)ref);
    uint64_t winner = 0;
    for (auto it = scored.rbegin(); it != scored.rend(); ++it) {   // smallest first
        uint64_t va = BASE + it->second;
        RunResult r = emu_at(va, test.data(), test.size(), 0);
        printf("    cand %#x (%u B): ", it->second, it->first);
        if (!r.err.empty()) { printf("%s (%ld insns)\n", r.err.c_str(), r.insns); continue; }
        printf("%016llx (%ld insns)%s\n", (unsigned long long)r.rax, r.insns,
               r.rax==ref ? "  <== MATCHES reference XXH64" : "");
        if (r.rax == ref) { winner = it->second; break; }
    }
    if (!winner) { printf("[!] no candidate validated (see README §6 limitation)\n"); return 2; }

    // 5. sensitivity demo
    std::vector<uint8_t> mod = test; mod[512] ^= 1;
    RunResult r2 = emu_at(BASE+winner, mod.data(), mod.size(), 0);
    printf("[+] checksum routine at rva %#x validated\n", winner);
    printf("[+] 1 byte flipped -> %016llx (was %016llx): %s\n",
           (unsigned long long)r2.rax, (unsigned long long)ref,
           r2.rax!=ref ? "CHANGED (checksum tripwire behavior confirmed)" : "unchanged");
    RunResult r3 = emu_at(BASE+winner, test.data(), test.size(), 0x1234);
    printf("[+] seed=0x1234  -> %016llx (ref %016llx, match=%d)\n",
           (unsigned long long)r3.rax,
           (unsigned long long)xxh64(test.data(), test.size(), 0x1234),
           (int)(r3.rax == xxh64(test.data(), test.size(), 0x1234)));
    return 0;
}
