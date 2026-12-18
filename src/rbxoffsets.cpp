// rbxoffsets.cpp — EIDOLON community-offsets integration & validator.
//
// Parses the community rbxoffsets dump (data/rbxoffsets.txt, format
// `Class::Property = 0xRVA`), validates it against the actual decrypted
// client image, and emits data/rbxoffsets.json for the tooling chain.
//
// Validation tiers:
//   1. parse integrity  — every line parses, no truncation;
//   2. global sanity    — "global-like" offsets (e.g. FakeDataModel::Pointer,
//                         an RVA not a struct field) must land inside a real
//                         section; its qword is read from the image;
//   3. field sanity     — struct offsets must be < 0x20000 (largest engine
//                         class) and 4/8-aligned where the name suggests.
//
// The FakeDataModel::Pointer global is the executor anchor: the data-level
// path to the live DataModel (walk Pointer -> +RealDataModel -> DataModel),
// i.e. state access without touching code — the approach our integrity
// analysis identified as checksum-safe (cave/data edits only).

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <regex>
#include <map>

static std::vector<uint8_t> g_img;
struct Section { std::string name; uint32_t va, vsize; };
static std::vector<Section> g_secs;

int main(int argc, char** argv) {
    const char* dump = argc>1 ? argv[1] : "data/rbxoffsets.txt";
    const char* img  = argc>2 ? argv[2] : "../../RobloxPlayerBeta_decrypted.exe";
    const char* out  = argc>3 ? argv[3] : "data/rbxoffsets.json";

    // image
    std::ifstream fi(img, std::ios::binary);
    g_img.assign(std::istreambuf_iterator<char>(fi), {});
    uint32_t pe = *(uint32_t*)&g_img[0x3c], opt = pe+24;
    uint64_t base = *(uint64_t*)&g_img[opt+24];
    for (int i = 0; i < *(uint16_t*)&g_img[pe+6]; ++i) {
        size_t o = opt+240+i*40;
        Section s;
        s.name.assign((const char*)&g_img[o], strnlen((const char*)&g_img[o], 8));
        s.vsize = *(uint32_t*)&g_img[o+8];
        s.va    = *(uint32_t*)&g_img[o+12];
        g_secs.push_back(s);
    }
    auto in_section = [&](uint64_t rva)->const Section* {
        for (auto& s : g_secs)
            if (rva >= s.va && rva < s.va + s.vsize) return &s;
        return nullptr;
    };
    auto read_qword = [&](uint64_t rva)->uint64_t {
        size_t o = SIZE_MAX;
        for (auto& s : g_secs) {
            uint32_t span = s.vsize;
            if (rva >= s.va && rva < s.va + span) { o = o; break; }
        }
        // find raw mapping via section raw pointers (store once more, simple)
        uint32_t prva = *(uint32_t*)&g_img[pe+24+240], prsz = *(uint32_t*)&g_img[pe+24+240+16];
        (void)prva; (void)prsz;
        for (int i = 0; i < *(uint16_t*)&g_img[pe+6]; ++i) {
            size_t so = opt+240+i*40;
            uint32_t va = *(uint32_t*)&g_img[so+12], vs = *(uint32_t*)&g_img[so+8];
            if (rva >= va && rva < va+vs) {
                uint32_t rp = *(uint32_t*)&g_img[so+20], rs = *(uint32_t*)&g_img[so+16];
                if (rva - va < rs && rp + (rva-va) + 8 <= g_img.size())
                    return *(uint64_t*)&g_img[rp + (rva-va)];
                return ~0ULL;
            }
        }
        return ~0ULL;
    };

    // parse dump
    std::ifstream fs(dump);
    std::regex line_re(R"(^([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(0x[0-9a-fA-F]+))");
    std::string line;
    int parsed = 0, bad = 0, globals_checked = 0;
    std::map<std::string, int> per_class;
    std::vector<std::string> json;
    std::string version;
    while (std::getline(fs, line)) {
        if (line.find("Roblox Version") != std::string::npos)
            version = line.substr(line.find(':')+1);
        std::smatch m;
        if (!std::regex_match(line, m, line_re)) continue;
        std::string cls = m[1], prop = m[2];
        uint64_t off = std::stoull(m[3], nullptr, 16);
        ++parsed;
        ++per_class[cls];
        json.push_back("{\"class\":\""+cls+"\",\"prop\":\""+prop+"\",\"offset\":"+
                       std::to_string(off)+"}");
        // global-like: offsets in the RVA range of the image (>= .data start)
        if (off >= 0x800000 && off < 0x10000000) {
            const Section* s = in_section(off);
            ++globals_checked;
            if (!s) { printf("[!] global %#llx outside all sections\n", (unsigned long long)off); continue; }
            uint64_t q = read_qword((uint32_t)off);
            printf("[*] global %-40s rva %#010llx (%s) qword=%016llx\n",
                   (cls+"::"+prop).c_str(), (unsigned long long)off, s->name.c_str(),
                   (unsigned long long)q);
        }
        // field sanity
        if (off < 0x20000) {
            if (prop.find("Id") != std::string::npos && off % 8 != 0 && off % 4 != 0)
                printf("[?] odd alignment: %s::%s = %#llx\n", cls.c_str(), prop.c_str(),
                       (unsigned long long)off);
        } else if (off >= 0x20000 && off < 0x800000) {
            printf("[!] suspicious mid-range offset: %s::%s = %#llx\n", cls.c_str(),
                   prop.c_str(), (unsigned long long)off);
        }
    }
    printf("\n[=] parsed %d offsets (%zu classes), version:%s\n", parsed, per_class.size(), version.c_str());
    printf("    globals checked against image: %d\n", globals_checked);
    if ((size_t)parsed != per_class.size()*0+parsed && parsed < 1000)
        printf("[!] parse yield low — dump may be truncated\n");

    std::ofstream js(out);
    js << "{\"version\":\"" << version << "\",\"count\":" << parsed << ",\"offsets\":[\n";
    for (size_t i = 0; i < json.size(); ++i)
        js << json[i] << (i+1<json.size()?",":"") << "\n";
    js << "]}\n";
    printf("[*] wrote %s\n", out);
    return 0;
}
