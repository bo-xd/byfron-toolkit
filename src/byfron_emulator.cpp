// byfron_emulator.cpp — Byfron emulation harness (C++17, offline, Unicorn).
//
// Purpose: automate the emulation of the Hyperion runtime's own code
// (RobloxPlayerBeta.dll, .byfron section) and map what a complete emulator
// must model. Built directly on the evidence in BYFRON-ANALYSIS.md §10:
//
//   - 1,840 exception-dir functions form the runtime's analyzable surface;
//   - the xxHash64 integrity wrapper (rva 0x2BABA0..0x2CFB30) derives an
//     internal state pointer from r9 (mov r13,r9), initializes state fields
//     (mov [r13+0x3B0],1) and calls inner routines with derived arguments —
//     i.e. it requires a live context object, not just (input,len,seed);
//   - engine data references cluster around zero-at-rest regions (.data,
//     .fptable), so context spraying (filling the context page with valid
//     self-referential pointers) is the evidence-based first approximation.
//
// Modes:
//   byfron_emulator <dll> survey [N]   — execute N sampled runtime functions
//                                        under ABI/context presets; report
//                                        completion/fault classification.
//   byfron_emulator <dll> xxh          — deep-run the known xxHash64 wrapper;
//                                        report completion, input sensitivity,
//                                        determinism across runs.
//
// This is the harness for the remaining milestone in README §5: full semantic
// validation of the runtime's checksum routine.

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
static std::vector<std::pair<uint32_t,uint32_t>> g_funcs;   // runtime functions
static const uint64_t BASE = 0x180000000;

static uint16_t rd16(size_t o){ uint16_t v; memcpy(&v,g_img.data()+o,2); return v; }
static uint32_t rd32(size_t o){ uint32_t v; memcpy(&v,g_img.data()+o,4); return v; }
static size_t rva2off(uint32_t rva) {
    for (auto& s : g_secs) {
        uint32_t span = std::max(s.vsize, s.rawsize);
        if (rva >= s.va && rva < s.va + span) return s.raw + (rva - s.va);
    }
    return SIZE_MAX;
}

// environment layout
static const uint64_t STACK=0x7FF000000000, STACK_SZ=0x400000;
static const uint64_t ARENA_LO=0x400000, ARENA_SZ=0x100000;  // TLS+ctx+heap spray
static const uint64_t SCRATCH=0x480000, CTX=0x490000, MAGIC=0x600000;

static long g_insns; static std::string g_fault;
static uint64_t g_trace[32]; static int g_tn;
static void code_hook(uc_engine*, uint64_t a, uint32_t, void*){ ++g_insns; g_trace[g_tn++%32]=a; }
static bool mem_hook(uc_engine* u, uc_mem_type, uint64_t a, int, int64_t, void*){
    uint64_t rip=0; uc_reg_read(u, UC_X86_REG_RIP, &rip);
    char b[96]; snprintf(b,sizeof b,"RIP %#llx: unmapped %#llx",
        (unsigned long long)rip,(unsigned long long)a);
    g_fault=b; return false;
}

struct Env {
    bool spray_ctx = false;     // fill ctx page with self-referential pointers
    uint64_t rcx=0, rdx=0, r8=0, r9=0;
    uint64_t input_va=0, input_len=0, seed=0;
};

struct RunResult { bool completed=false; uint64_t rax=0; long insns=0; std::string err; };

static RunResult run(uint64_t entry, const Env& env) {
    uc_engine* u = nullptr;
    RunResult r;
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &u)) { r.err="uc_open"; return r; }
    for (auto& s : g_secs) {
        if (!s.rawsize) continue;
        uint64_t msz = ((uint64_t)std::max(s.vsize,s.rawsize)+0xFFF)&~0xFFFULL;
        uc_mem_map(u, BASE+s.va, msz, UC_PROT_ALL);
        uc_mem_write(u, BASE+s.va, g_img.data()+s.raw, s.rawsize);
    }
    uc_mem_map(u, STACK, STACK_SZ, UC_PROT_ALL);
    uc_mem_map(u, ARENA_LO, ARENA_SZ, UC_PROT_ALL);
    uc_mem_map(u, MAGIC & ~0xFFFULL, 0x1000, UC_PROT_ALL);

    // input buffer + context initialization
    if (env.input_va && env.input_len)
        uc_mem_write(u, env.input_va, g_img.data()+rva2off(0x10000), 0); // placeholder
    uint8_t zero[0x1000] = {0};
    uc_mem_write(u, CTX, zero, 0x1000);
    if (env.spray_ctx) {
        // fill the context page with pointers to itself and the arena: every
        // pointer-shaped field dereferences into mapped memory
        for (uint64_t off = 0; off < 0x1000; off += 8) {
            uint64_t p = CTX + (off % 0x800);
            uc_mem_write(u, CTX+off, &p, 8);
        }
    }
    uint64_t seg = ARENA_LO, rsp = STACK+STACK_SZ-0x1000, ret = MAGIC;
    uc_mem_write(u, rsp, &ret, 8);
    uc_reg_write(u, UC_X86_REG_FS_BASE, &seg);
    uc_reg_write(u, UC_X86_REG_GS_BASE, &seg);
    uc_reg_write(u, UC_X86_REG_RCX, (uint64_t*)&env.rcx);
    uc_reg_write(u, UC_X86_REG_RDX, (uint64_t*)&env.rdx);
    uc_reg_write(u, UC_X86_REG_R8,  (uint64_t*)&env.r8);
    uc_reg_write(u, UC_X86_REG_R9,  (uint64_t*)&env.r9);
    uc_reg_write(u, UC_X86_REG_RSP, &rsp);
    uc_hook h1,h2; g_insns=0; g_tn=0; g_fault.clear(); memset(g_trace,0,sizeof g_trace);
    uc_hook_add(u,&h1,UC_HOOK_CODE,(void*)code_hook,nullptr,1,0);
    uc_hook_add(u,&h2,UC_HOOK_MEM_INVALID,(void*)mem_hook,nullptr,1,0);
    uc_err e = uc_emu_start(u, entry, MAGIC, 0, 5000000);
    if (e == UC_ERR_OK) { r.completed = true; uint64_t v=0; uc_reg_read(u,UC_X86_REG_RAX,&v); r.rax=v; }
    else r.err = std::string(uc_strerror(e))+" @ "+g_fault;
    r.insns = g_insns;
    uc_close(u);
    return r;
}

static void load_image(const char* path) {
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
}

int main(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s <dll> survey [N] | xxh | init\n", argv[0], argv[0]); return 1; }
    load_image(argv[1]);
    printf("[*] %s: %zu runtime functions mapped from exception dir\n", argv[1], g_funcs.size());
    std::string mode = argv[2];


    if (mode == "init") {
        // Init-chain replay scaffold (README §5 next milestone):
        // stage 1: TLS callback 0xCCAF30 (reason = DLL_PROCESS_ATTACH)
        // stage 2: DllMain 0x2E2F910 — SAME uc instance, state persists.
        const uint64_t TLS_CB = BASE + 0xCCAF30, DLLMAIN = BASE + 0x2E2F910;
        uc_engine* u = nullptr;
        if (uc_open(UC_ARCH_X86, UC_MODE_64, &u)) return 1;
        for (auto& s : g_secs) {
            if (!s.rawsize) continue;
            uint64_t msz = ((uint64_t)std::max(s.vsize,s.rawsize)+0xFFF)&~0xFFFULL;
            uc_mem_map(u, BASE+s.va, msz, UC_PROT_ALL);
            uc_mem_write(u, BASE+s.va, g_img.data()+s.raw, s.rawsize);
        }
        uc_mem_map(u, STACK, STACK_SZ, UC_PROT_ALL);
        uc_mem_map(u, ARENA_LO, ARENA_SZ, UC_PROT_ALL);
        uc_mem_map(u, MAGIC & ~0xFFFULL, 0x1000, UC_PROT_ALL);
        uint64_t seg = ARENA_LO, rsp = STACK+STACK_SZ-0x10000, ret = MAGIC;
        uc_mem_write(u, rsp, &ret, 8);
        // TEB/PEB model (x64): gs -> TEB; TEB+0x08 StackBase, +0x10 StackLimit,
        // +0x30 Self, +0x60 PEB; PEB+0x10 ImageBaseAddress
        uint64_t TEB = ARENA_LO + 0x20000, PEB = ARENA_LO + 0x30000;
        uint64_t sb = STACK+STACK_SZ, sl = STACK, ib = BASE;
        uc_mem_write(u, TEB+0x08, &sb, 8);
        uc_mem_write(u, TEB+0x10, &sl, 8);
        uc_mem_write(u, TEB+0x30, &TEB, 8);
        uc_mem_write(u, TEB+0x60, &PEB, 8);
        uc_mem_write(u, PEB+0x10, &ib, 8);
        uc_reg_write(u, UC_X86_REG_FS_BASE, &seg);
        uc_reg_write(u, UC_X86_REG_GS_BASE, &seg);
        uc_reg_write(u, UC_X86_REG_GS_BASE, &TEB);
        uc_hook h1,h2;
        uc_hook_add(u,&h1,UC_HOOK_CODE,(void*)code_hook,nullptr,1,0);
        uc_hook_add(u,&h2,UC_HOOK_MEM_INVALID,(void*)mem_hook,nullptr,1,0);
        struct Stage { const char* name; uint64_t entry; uint64_t rcx, rdx, r8; };
        Stage stages[] = {
            {"TLS callback", TLS_CB,  BASE, 1, 0},
            {"DllMain",      DLLMAIN, BASE, 1, 0},
        };
        for (auto& st : stages) {
            uint64_t rcx=st.rcx, rdx=st.rdx, r8=st.r8;
            uc_reg_write(u, UC_X86_REG_RCX, &rcx);
            uc_reg_write(u, UC_X86_REG_RDX, &rdx);
            uc_reg_write(u, UC_X86_REG_R8,  &r8);
            uc_reg_write(u, UC_X86_REG_RSP, &rsp);
            g_insns=0; g_tn=0; g_fault.clear(); memset(g_trace,0,sizeof g_trace);
            uc_err e = uc_emu_start(u, st.entry, MAGIC, 0, 50000000);
            if (e == UC_ERR_OK)
                printf("[+] %-14s COMPLETED (%ld insns)\n", st.name, g_insns);
            else
                printf("[!] %-14s FAULT after %ld insns: %s\n", st.name, g_insns, g_fault.c_str());
            // state (registers/memory) persists into the next stage by design
        }
        uc_close(u);
        printf("[*] init-chain scaffold done — each FAULT names the next environment\n"
               "    requirement the full emulator must model (README §5).\n");
        return 0;
    }

    if (mode == "xxh") {
        // known wrapper rva 0x2BABA0: presets from the evidence trail
        const uint64_t F = BASE + 0x2BABA0;
        struct Preset { const char* name; Env e; };
        std::vector<Preset> presets = {
            {"plain (rcx=in,rdx=len,r8=seed,r9=ctx)",
             {false, SCRATCH, (uint64_t)1024, 0, CTX, SCRATCH, 1024, 0}},
            {"sprayed ctx (same regs)",
             {true,  SCRATCH, (uint64_t)1024, 0, CTX, SCRATCH, 1024, 0}},
        };
        for (auto& p : presets) {
            RunResult a = run(F, p.e);
            printf("[*] %-40s: %s (%ld insns)%s%s\n", p.name,
                   a.completed ? "COMPLETED" : "FAULT", a.insns,
                   a.completed ? "" : " — ", a.completed ? "" : a.err.c_str());
            if (a.completed) {
                RunResult b = run(F, p.e);  // determinism
                // sensitivity: different input length in rdx
                Env e2 = p.e; e2.rdx = 2048;
                RunResult c = run(F, e2);
                printf("    rax=%016llx  deterministic=%d  len-sensitive=%d\n",
                       (unsigned long long)a.rax,
                       (int)(a.rax == b.rax), (int)(a.rax != c.rax));
            }
        }
        return 0;
    }

    // survey mode: sample N functions, classify outcomes per preset
    size_t N = argc > 3 ? (size_t)atoll(argv[3]) : 60;
    size_t step = std::max<size_t>(1, g_funcs.size() / N);
    int completed_plain = 0, completed_spray = 0, faulted = 0, total = 0;
    std::vector<std::string> fault_kinds;
    for (size_t i = 0; i < g_funcs.size() && total < (int)N; i += step, ++total) {
        auto [f0, f1] = g_funcs[i];
        if (f1 - f0 < 16) continue;
        Env plain{false, SCRATCH, (uint64_t)256, 0, CTX, SCRATCH, 256, 0};
        RunResult a = run(BASE+f0, plain);
        bool done = a.completed;
        if (done) ++completed_plain;
        else {
            Env spray{true, SCRATCH, (uint64_t)256, 0, CTX, SCRATCH, 256, 0};
            RunResult b = run(BASE+f0, spray);
            if (b.completed) ++completed_spray;
            else {
                ++faulted;
                if (fault_kinds.size() < 8) fault_kinds.push_back(b.err.substr(0,60));
            }
        }
        if (total % 10 == 0)
            printf("    [%zu/%zu] done=%d spray-rescued=%d faulted=%d\n",
                   total, N, completed_plain, completed_spray, faulted);
    }
    printf("\n[=] survey: %d functions sampled\n", total);
    printf("    completed with plain env      : %d\n", completed_plain);
    printf("    completed with sprayed ctx    : %d\n", completed_spray);
    printf("    faulted (needs richer model)  : %d\n", faulted);
    printf("    sample faults:\n");
    for (auto& f : fault_kinds) printf("      %s\n", f.c_str());
    return 0;
}
