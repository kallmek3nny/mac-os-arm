#include "libdecomp.hh"
#include "funcdata.hh"
#include "jumptable.hh"
#include "printlanguage.hh"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

using namespace ghidra;

namespace {

// RawLoadImage uses a signed long for the address adjustment. Cache images
// live above 4 GiB, even on Windows where long is 32 bits.
class TextImage final : public LoadImage {
    uintb base;
    vector<uint1> bytes;

public:
    TextImage(const string& path, uintb address) : LoadImage(path), base(address) {
        ifstream file(path, ios::binary | ios::ate);
        const auto size = file.tellg();
        if (size <= 0 || size > 512 * 1024 * 1024) throw LowlevelError("invalid text section size");
        bytes.resize(size);
        file.seekg(0);
        if (!file.read(reinterpret_cast<char*>(bytes.data()), size)) throw LowlevelError("short text section");
    }

    void loadFill(uint1* out, int4 count, const Address& address) override {
        const auto offset = address.getOffset() - base;
        if (offset >= bytes.size()) throw DataUnavailError("outside image text");
        const auto n = std::min<size_t>(count, bytes.size() - offset);
        std::memcpy(out, bytes.data() + offset, n);
        std::memset(out + n, 0, count - n);
    }
    void adjustVma(long delta) override { base += delta; }
    string getArchType() const override { return "AARCH64:LE:64:v8A:default"; }
    uintb end() const { return base + bytes.size(); }

    void mark_tail_calls(Funcdata& func, AddrSpace* ram, uintb first, uintb limit) const {
        for (auto pc = first; pc + 4 <= limit; pc += 4) {
            const auto* b = bytes.data() + (pc - base);
            if ((b[3] & 0xfc) != 0x14) continue; // B imm26, excluding BL
            const int64_t imm = b[0] | (b[1] << 8) | (b[2] << 16) | ((b[3] & 3) << 24);
            const auto target = pc + ((imm ^ 0x2000000) - 0x2000000) * 4;
            if (target < first || target >= limit) {
                func.getOverride().insertFlowOverride(Address(ram, pc), Override::CALL_RETURN);
            }
        }
    }
    bool is_branch_register(uintb pc) const {
        if ((pc & 3) || pc < base || pc >= end() || end() - pc < 4) return false;
        const auto* b = bytes.data() + (pc - base);
        return b[3] == 0xd6 && b[2] == 0x1f && (b[1] & 0xfc) == 0 && (b[0] & 31) == 0;
    }

    // Count distinct instruction addresses. A call may be duplicated when
    // structuring blocks, and a tail branch can introduce a synthetic call.
    void audit_calls(const Funcdata& func, uintb first, uintb limit, ostream& out) const {
        std::set<uintb> live;
        for (auto it = func.beginOpAlive(); it != func.endOpAlive(); ++it) {
            if ((*it)->code() == CPUI_CALL || (*it)->code() == CPUI_CALLIND)
                live.insert((*it)->getAddr().getOffset());
        }
        size_t direct = 0, indirect = 0, missing = 0;
        for (auto pc = first; pc < limit; pc += 4) {
            const auto* b = bytes.data() + (pc - base);
            const uint32_t w = uint32_t(b[0]) | (uint32_t(b[1]) << 8) | (uint32_t(b[2]) << 16) | (uint32_t(b[3]) << 24);
            const auto reg = w & 0xfffffc1fU;
            if ((w >> 26) == 37) ++direct;
            else if (reg == 0xd63f0000 || reg == 0xd63f081f || reg == 0xd63f0c1f || (w & 0xfffff800) == 0xd73f0800) ++indirect;
            else continue;
            if (!live.count(pc)) {
                if (missing++ == 0) out << "// WARNING: incomplete instruction flow, missing call sites";
                out << " 0x" << hex << pc;
            }
        }
        if (missing) out << '\n';
        out << "// ARM64 call audit: " << dec << direct << " direct, " << indirect << " indirect, " << missing << " missing\n";
    }
};

class CacheArchitecture final : public SleighArchitecture {
    uintb base;
    void buildLoader(DocumentStorage&) override {
        collectSpecFiles(*errorstream);
        loader = new TextImage(getFilename(), base);
    }
public:
    CacheArchitecture(const string& file, uintb address)
        : SleighArchitecture(file, "AARCH64:LE:64:v8A:default", &std::cerr), base(address) {}
};

struct Entry {
    uintb address;
    uintb end;
    string name;
};

int run(char** argv, bool light) {
    startDecompilerLibrary(vector<string>{argv[1]});
    ifstream table(argv[3]);
    uintb base;
    if (!(table >> hex >> base)) throw LowlevelError("missing text address");
    CacheArchitecture arch(argv[2], base);
    DocumentStorage store;
    arch.init(store);
    if (light) {
        // Materializing a separate stack variable at each load/store makes
        // the alias analysis impractical on some large generated functions.
        arch.allacts.cloneGroup("decompile", "metal-light");
        if (!arch.allacts.removeFromGroup("metal-light", "stackvars"))
            throw LowlevelError("missing stackvars action group");
        arch.allacts.setCurrent("metal-light");
    }
    auto* ram = arch.getDefaultCodeSpace();
    auto* scope = arch.symboltab->getGlobalScope();
    arch.symboltab->addRange(scope, ram, 0, ram->getHighest());
    const auto& image = *static_cast<const TextImage*>(arch.loader);
    vector<Entry> functions;
    Entry entry;
    while (table >> entry.address >> entry.end >> entry.name) {
        string metadata;
        std::getline(table, metadata);
        if (entry.end && ((entry.address | entry.end) & 3 || entry.address < base || entry.address >= entry.end || entry.end > image.end() ||
                (!functions.empty() && functions.back().end > entry.address))) throw LowlevelError("invalid range");
        if (entry.end) functions.push_back(entry);
        auto* symbol = scope->addFunction(Address(ram, entry.address), entry.name);
        if (metadata == "\tnoreturn") symbol->getFunction()->getFuncProto().setNoReturn(true);
        if (metadata.rfind("\ttail-br\t", 0) == 0) {
            istringstream sites(metadata.substr(9));
            uintb pc;
            bool any = false;
            while (sites >> hex >> pc) {
                if (pc < entry.address || pc >= entry.end || !image.is_branch_register(pc))
                    throw LowlevelError("invalid indirect tail site");
                symbol->getFunction()->getOverride().insertFlowOverride(Address(ram, pc), Override::CALL_RETURN);
                any = true;
            }
            if (!any || !sites.eof()) throw LowlevelError("malformed indirect tail list");
        }
    }
    if (!table.eof()) throw LowlevelError("malformed function table");
    const auto start = std::stoull(argv[4]);
    const auto stop = std::stoull(argv[5]);
    if (start >= stop || stop > functions.size()) throw LowlevelError("invalid function interval");
    if (argv[6]) {
        ifstream switches(argv[6]);
        uintb owner, branch, address;
        size_t count;
        if (!switches) throw LowlevelError("missing switch overrides");
        while (switches >> hex >> owner >> branch >> count) {
            const auto it = std::lower_bound(functions.begin(), functions.end(), owner,
                [](const Entry& e, uintb a) { return e.address < a; });
            if (it == functions.end() || it->address != owner || branch < owner || branch >= it->end ||
                (branch & 3) || count == 0 || count > 65536) throw LowlevelError("invalid switch override");
            vector<Address> targets;
            for (size_t i = 0; i < count; ++i) {
                if (!(switches >> address) || (address & 3) || address < owner || address >= it->end)
                    throw LowlevelError("switch target outside function");
                targets.emplace_back(ram, address);
            }
            auto* func = scope->findFunction(Address(ram, owner));
            func->installJumpTable(Address(ram, branch))->setOverride(targets, Address(), 0, 0);
        }
        if (!switches.eof()) throw LowlevelError("malformed switch overrides");
    }
    for (auto n = start; n < stop; ++n) {
        const auto& item = functions[n];
        auto* func = scope->findFunction(Address(ram, item.address));
        if (!func) throw LowlevelError("function registration failed");
        ostringstream body;
        string failure;
        try {
            image.mark_tail_calls(*func, ram, item.address, item.end);
            auto* action = arch.allacts.getCurrent();
            action->reset(*func);
            // Precompute the blocks with inclusive byte bounds. startProcessing
            // reuses them instead of following a fallthrough into the next start.
            func->followFlow(Address(ram, item.address), Address(ram, item.end - 1));
            if (action->perform(*func) < 0 || !func->isProcComplete()) throw LowlevelError("analysis incomplete");
            if (light) {
                body << "// WARNING: Stack variable recovery disabled for large function. Verify stack arguments.\n";
                image.audit_calls(*func, item.address, item.end, body);
            }
            if (func->hasBadData() || func->hasUnimplemented()) body << "// WARNING: incomplete instruction flow\n";
            arch.print->setOutputStream(&body);
            arch.print->docFunction(func);
            if (body.str().empty()) throw LowlevelError("empty result");
        } catch (const LowlevelError& e) {
            failure = e.explain;
        } catch (const std::exception& e) {
            failure = e.what();
        }
        const auto text = failure.empty() ? body.str() : failure;
        std::cout << hex << item.address << ' ' << dec << failure.empty() << ' ' << text.size() << '\n'
                  << text << '\n' << std::flush;
        arch.print->clear();
        arch.clearAnalysis(func);
    }
    return 0;
}
} // namespace

int main(int argc, char** argv) {
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    const bool light = argc > 1 && string(argv[1]) == "--light";
    if (light) { --argc; ++argv; }
    if (argc != 6 && argc != 7) {
        std::cerr << "usage: metal-decompile [--light] LANGUAGES TEXT TABLE FIRST STOP [SWITCHES]\n";
        return 2;
    }
    try {
        return run(argv, light);
    } catch (const LowlevelError& e) {
        std::cerr << e.explain << '\n';
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
    }
    return 1;
}
