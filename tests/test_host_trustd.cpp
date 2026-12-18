#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/host_keychain.hpp"
#include "macosarm/host_trustd.hpp"
#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/mach_trap.hpp"
#include "test_x509_fixtures.h"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {

using namespace macosarm;

std::vector<std::byte> to_bytes(const unsigned char* data, std::size_t len) {
    std::vector<std::byte> out(len);
    std::memcpy(out.data(), data, len);
    return out;
}

std::vector<std::byte> str_bytes(std::string_view s) {
    std::vector<std::byte> out(s.size());
    std::memcpy(out.data(), s.data(), s.size());
    return out;
}

void write_u32(std::vector<std::byte>& b, std::size_t off, std::uint32_t v) {
    b[off + 0] = static_cast<std::byte>(v & 0xffU);
    b[off + 1] = static_cast<std::byte>((v >> 8U) & 0xffU);
    b[off + 2] = static_cast<std::byte>((v >> 16U) & 0xffU);
    b[off + 3] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

std::uint32_t read_u32(std::span<const std::byte> b, std::size_t off) {
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 1])) << 8U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 2])) << 16U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 3])) << 24U);
}

bool test_fips_hashes() {
    const auto abc = str_bytes("abc");
    const auto h256 = sha256_bytes(abc);
    const std::array<std::uint8_t, 32> want256 = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    if (h256 != want256) return false;

    const auto h384 = sha384_bytes(abc);
    const std::array<std::uint8_t, 48> want384 = {
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
        0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
        0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
    };
    if (h384 != want384) return false;

    const auto h512 = sha512_bytes(abc);
    const std::array<std::uint8_t, 64> want512 = {
        0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
        0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
        0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
        0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
    };
    return h512 == want512;
}

bool test_crypto_signatures() {
    const auto root = to_bytes(kRootCaDer, sizeof(kRootCaDer));
    const auto inter = to_bytes(kInterCaDer, sizeof(kInterCaDer));
    const auto leaf = to_bytes(kLeafCertDer, sizeof(kLeafCertDer));
    const auto ss_p256 = to_bytes(kSelfSignedP256Der, sizeof(kSelfSignedP256Der));
    const auto rsa512 = to_bytes(kRsaSha512Der, sizeof(kRsaSha512Der));
    const auto evil = to_bytes(kEvilChildDer, sizeof(kEvilChildDer));

    // RSA-2048 SHA-256 self-sig & Root -> Inter sig.
    if (!verify_x509_certificate_signature(root, root)) return false;
    if (!verify_x509_certificate_signature(inter, root)) return false;
    // ECDSA P-384 SHA-384 Inter -> Leaf sig.
    if (!verify_x509_certificate_signature(leaf, inter)) return false;
    // ECDSA P-256 SHA-256 self-sig & Leaf -> Evil sig.
    if (!verify_x509_certificate_signature(ss_p256, ss_p256)) return false;
    if (!verify_x509_certificate_signature(evil, leaf)) return false;
    // RSA-2048 SHA-512 self-sig.
    if (!verify_x509_certificate_signature(rsa512, rsa512)) return false;

    // Cross-issuer mismatch must fail.
    if (verify_x509_certificate_signature(leaf, root)) return false;
    if (verify_x509_certificate_signature(inter, ss_p256)) return false;

    // 1-bit tamper in ECDSA P-384 signature must fail.
    auto bad_leaf = leaf;
    bad_leaf[bad_leaf.size() - 5U] ^= std::byte{0x01};
    if (verify_x509_certificate_signature(bad_leaf, inter)) return false;

    // 1-bit tamper in RSA-2048 signature must fail.
    auto bad_inter = inter;
    bad_inter[bad_inter.size() - 10U] ^= std::byte{0x80};
    if (verify_x509_certificate_signature(bad_inter, root)) return false;

    return true;
}

bool test_chain_and_policy_evaluation() {
    const auto root = to_bytes(kRootCaDer, sizeof(kRootCaDer));
    const auto inter = to_bytes(kInterCaDer, sizeof(kInterCaDer));
    const auto leaf = to_bytes(kLeafCertDer, sizeof(kLeafCertDer));
    const auto evil = to_bytes(kEvilChildDer, sizeof(kEvilChildDer));

    // Mid-2026 Unix timestamp (inside 2020..2040 validity window).
    constexpr double kValidUnixTime = 1780000000.0;

    // 1. Valid 3-cert chain (RSA-2048 Root -> P-384 Inter -> P-256 Leaf) for localhost, wildcard, IPv4, IPv6.
    for (const std::string host : {"localhost", "LOCALHOST.", "api.test.local", "127.0.0.1", "::1", "[::1]"}) {
        TrustEvaluationRequest req{};
        req.certificates = {leaf, inter};
        req.anchors = {root};
        req.anchors_only = true;
        req.verify_unix_time = kValidUnixTime;
        req.expected_hostname = host;
        req.use_host_system_roots = false;
        const auto res = evaluate_x509_trust(req);
        if (res.trust_result != kSecTrustResultUnspecified || res.verified_chain.size() != 3U) {
            std::cerr << "expected trusted for host=" << host << " got=" << res.trust_result
                      << " reason=" << res.failure_reason << "\n";
            return false;
        }
    }

    // 2. Hostname mismatch (including multi-level wildcard and bare wildcard suffix) must reject.
    for (const std::string bad_host : {"wrong.example.com", "test.local", "a.b.test.local", "127.0.0.2"}) {
        TrustEvaluationRequest req{};
        req.certificates = {leaf, inter};
        req.anchors = {root};
        req.anchors_only = true;
        req.verify_unix_time = kValidUnixTime;
        req.expected_hostname = bad_host;
        req.use_host_system_roots = false;
        const auto res = evaluate_x509_trust(req);
        if (res.trust_result != kSecTrustResultRecoverableTrustFailure) {
            std::cerr << "expected hostname rejection for " << bad_host << "\n";
            return false;
        }
    }

    // 3. Untrusted root (no anchor) must reject with recoverable trust failure.
    {
        TrustEvaluationRequest req{};
        req.certificates = {leaf, inter};
        req.anchors_only = true;
        req.verify_unix_time = kValidUnixTime;
        req.expected_hostname = "localhost";
        req.use_host_system_roots = false;
        const auto res = evaluate_x509_trust(req);
        if (res.trust_result != kSecTrustResultRecoverableTrustFailure) return false;
    }

    // 4. Expired (2045) and not-yet-valid (2015) must reject.
    for (double bad_time : {1420070400.0, 2366841600.0}) {
        TrustEvaluationRequest req{};
        req.certificates = {leaf, inter};
        req.anchors = {root};
        req.anchors_only = true;
        req.verify_unix_time = bad_time;
        req.expected_hostname = "localhost";
        req.use_host_system_roots = false;
        const auto res = evaluate_x509_trust(req);
        if (res.trust_result != kSecTrustResultRecoverableTrustFailure) return false;
    }

    // 5. Tampered leaf signature must produce fatal trust failure (6).
    {
        auto bad_leaf = leaf;
        bad_leaf[bad_leaf.size() - 4U] ^= std::byte{0x04};
        TrustEvaluationRequest req{};
        req.certificates = {bad_leaf, inter};
        req.anchors = {root};
        req.anchors_only = true;
        req.verify_unix_time = kValidUnixTime;
        req.expected_hostname = "localhost";
        req.use_host_system_roots = false;
        const auto res = evaluate_x509_trust(req);
        if (res.trust_result != kSecTrustResultFatalTrustFailure) return false;
    }

    // 6. Non-CA leaf attempting to sign a child (BasicConstraints CA=FALSE) must be rejected.
    {
        TrustEvaluationRequest req{};
        req.certificates = {evil, leaf, inter};
        req.anchors = {root};
        req.anchors_only = true;
        req.verify_unix_time = kValidUnixTime;
        req.expected_hostname = "evil.local";
        req.use_host_system_roots = false;
        const auto res = evaluate_x509_trust(req);
        if (res.trust_result != kSecTrustResultRecoverableTrustFailure) return false;
    }

    return true;
}

bool test_trustd_xpc_mach_service() {
    MachContext ctx;
    install_host_bootstrap(ctx);
    GuestAddressSpace mem;
    constexpr std::uint64_t kBufBase = 0x200000ULL;
    constexpr std::uint64_t kPortOutAddr = 0x203f00ULL;
    if (!mem.map(kBufBase, 0x4000ULL, Protection::read | Protection::write)) return false;

    const auto mach_trap = [&](std::int64_t number, std::initializer_list<std::uint64_t> args) -> std::uint32_t {
        CpuState state{};
        state.x[16] = static_cast<std::uint64_t>(number);
        std::size_t idx = 0;
        for (std::uint64_t v : args) state.x[idx++] = v;
        const auto r = dispatch_mach_trap(
            state, mem, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, ctx);
        return r ? static_cast<std::uint32_t>(state.x[0]) : 0xffffffffU;
    };

    const auto alloc_recv = [&]() -> std::uint32_t {
        if (mach_trap(kMachTrapPortAllocate, {ctx.task_self_port(), 1U, kPortOutAddr}) != 0U) return 0U;
        std::array<std::byte, 4> raw{};
        if (!mem.read(kPortOutAddr, raw)) return 0U;
        return read_u32(raw, 0U);
    };

    // 1. Lookup com.apple.trustd.agent via host bootstrap.
    const auto trustd_port = ctx.lookup_host_service("com.apple.trustd.agent");
    if (!trustd_port || *trustd_port == 0U) return false;

    // 2. Simulate libxpc XPC_W00T handshake transferring a peer server port.
    const std::uint32_t peer_port = alloc_recv();
    if (peer_port == 0U) return false;
    std::vector<std::byte> w00t(40U, std::byte{0});
    write_u32(w00t, 0U, kMachMsgBitsComplex | kMachMsgTypeCopySend);
    write_u32(w00t, 4U, 40U);
    write_u32(w00t, 8U, *trustd_port);
    write_u32(w00t, 20U, kXpcMessageIdW00t);
    write_u32(w00t, 24U, 1U); // 1 descriptor
    write_u32(w00t, 28U, peer_port);
    w00t[38] = std::byte{kMachMsgTypeMoveReceive};
    w00t[39] = std::byte{0}; // MACH_MSG_PORT_DESCRIPTOR
    if (!mem.write(kBufBase, w00t)) return false;
    if (mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg, 40U, 0U, 0U, 0U, 0U}) != kMachMsgSuccess) {
        return false;
    }

    // 3. Send Security.framework trust evaluation XPC request (operation=8) to adopted peer_port.
    XpcDictionary req_dict{};
    XpcValue op{XpcValue::Kind::uint64};
    op.uint64_value = kSecXpcOpTrustEvaluate;
    req_dict.entries.push_back({"operation", op});

    XpcValue certs{XpcValue::Kind::array};
    XpcValue c0{XpcValue::Kind::data};
    c0.data_value = to_bytes(kLeafCertDer, sizeof(kLeafCertDer));
    XpcValue c1{XpcValue::Kind::data};
    c1.data_value = to_bytes(kInterCaDer, sizeof(kInterCaDer));
    certs.array_value.push_back(std::move(c0));
    certs.array_value.push_back(std::move(c1));
    req_dict.entries.push_back({"certificates", std::move(certs)});

    XpcValue anchors{XpcValue::Kind::array};
    XpcValue a0{XpcValue::Kind::data};
    a0.data_value = to_bytes(kRootCaDer, sizeof(kRootCaDer));
    anchors.array_value.push_back(std::move(a0));
    req_dict.entries.push_back({"anchors", std::move(anchors)});

    XpcValue ao{XpcValue::Kind::boolean};
    ao.bool_value = true;
    req_dict.entries.push_back({"anchorsOnly", ao});

    // verifyDate as CFAbsoluteTime (mid-2026 = 1780000000 - 978307200 = 801692800.0)
    XpcValue vdate{XpcValue::Kind::double_value};
    vdate.uint64_value = std::bit_cast<std::uint64_t>(801692800.0);
    req_dict.entries.push_back({"verifyDate", vdate});

    XpcValue pol_opts{XpcValue::Kind::dictionary};
    pol_opts.dict_value = std::make_shared<XpcDictionary>();
    XpcValue hval{XpcValue::Kind::string};
    hval.string_value = "localhost";
    pol_opts.dict_value->entries.push_back({"SSLHostname", std::move(hval)});
    XpcValue pol_pair{XpcValue::Kind::array};
    XpcValue oid_s{XpcValue::Kind::string};
    oid_s.string_value = "1.2.840.113635.100.1.3";
    pol_pair.array_value.push_back(std::move(oid_s));
    pol_pair.array_value.push_back(std::move(pol_opts));
    XpcValue policies{XpcValue::Kind::array};
    policies.array_value.push_back(std::move(pol_pair));
    req_dict.entries.push_back({"policies", std::move(policies)});

    const std::uint32_t reply_port = alloc_recv();
    if (reply_port == 0U) return false;

    std::vector<std::uint32_t> out_ports;
    const auto payload = serialize_xpc_dictionary(req_dict, out_ports);
    std::vector<std::byte> msg(kMachMsgHeaderSize + payload.size(), std::byte{0});
    write_u32(msg, 0U, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    write_u32(msg, 4U, static_cast<std::uint32_t>(msg.size()));
    write_u32(msg, 8U, peer_port);
    write_u32(msg, 12U, reply_port);
    write_u32(msg, 20U, kXpcMessageIdRequest);
    std::memcpy(msg.data() + kMachMsgHeaderSize, payload.data(), payload.size());

    if (!mem.write(kBufBase, msg)) return false;
    const auto rc = mach_trap(
        kMachTrapMessageOverwrite,
        {kBufBase, kMachSendMsg | kMachRcvMsg, msg.size(), 0x3800U, reply_port, 0U, 0U});
    if (rc != kMachMsgSuccess) return false;

    std::vector<std::byte> reply_buf(0x3800U, std::byte{0});
    if (!mem.read(kBufBase, reply_buf)) return false;
    const std::uint32_t reply_size = read_u32(reply_buf, 4U);
    if (reply_size <= kMachMsgHeaderSize || reply_size > reply_buf.size()) return false;
    const auto reply_dict = parse_xpc_dictionary(
        std::span<const std::byte>(reply_buf.data() + kMachMsgHeaderSize, reply_size - kMachMsgHeaderSize));
    if (!reply_dict) return false;
    if (reply_dict->get_int64("result") != kSecTrustResultUnspecified) return false;
    const auto* chain = reply_dict->find("chain");
    if (!chain || chain->kind != XpcValue::Kind::array || chain->array_value.size() != 3U) return false;
    return true;
}

bool test_keychain_xpc_service() {
    // 1. Verify ASN.1 DER Plist codec round-trip across all supported types.
    DerPlistValue sample{DerPlistValue::Kind::dictionary};
    sample.dict_val = std::make_shared<DerPlistDict>();
    {
        DerPlistValue s{DerPlistValue::Kind::string}; s.str_val = "genp";
        sample.dict_val->entries.emplace_back("class", std::move(s));
        DerPlistValue b{DerPlistValue::Kind::boolean}; b.bool_val = true;
        sample.dict_val->entries.emplace_back("r_Data", std::move(b));
        DerPlistValue n{DerPlistValue::Kind::integer}; n.int_val = -25300;
        sample.dict_val->entries.emplace_back("code", std::move(n));
        DerPlistValue d{DerPlistValue::Kind::data}; d.data_val = str_bytes("secret-bytes");
        sample.dict_val->entries.emplace_back("v_Data", std::move(d));
    }
    const auto encoded = encode_der_plist(sample);
    const auto decoded = parse_der_plist(encoded);
    if (!decoded || !decoded->equals(sample)) return false;

    // 2. End-to-end Mach XPC_W00T + SecItemAdd / Duplicate / CopyMatching / Update / Delete / NotFound.
    MachContext ctx;
    install_host_bootstrap(ctx);
    GuestAddressSpace mem;
    constexpr std::uint64_t kBufBase = 0x300000ULL;
    constexpr std::uint64_t kPortOutAddr = 0x303f00ULL;
    if (!mem.map(kBufBase, 0x4000ULL, Protection::read | Protection::write)) return false;

    const auto mach_trap = [&](std::int64_t number, std::initializer_list<std::uint64_t> args) -> std::uint32_t {
        CpuState state{};
        state.x[16] = static_cast<std::uint64_t>(number);
        std::size_t idx = 0;
        for (std::uint64_t v : args) state.x[idx++] = v;
        const auto r = dispatch_mach_trap(
            state, mem, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, ctx);
        return r ? static_cast<std::uint32_t>(state.x[0]) : 0xffffffffU;
    };
    const auto alloc_recv = [&]() -> std::uint32_t {
        if (mach_trap(kMachTrapPortAllocate, {ctx.task_self_port(), 1U, kPortOutAddr}) != 0U) return 0U;
        std::array<std::byte, 4> raw{};
        if (!mem.read(kPortOutAddr, raw)) return 0U;
        return read_u32(raw, 0U);
    };

    const auto secd_port = ctx.lookup_host_service("com.apple.securityd.xpc");
    if (!secd_port || *secd_port == 0U) return false;

    const std::uint32_t peer_port = alloc_recv();
    if (peer_port == 0U) return false;
    std::vector<std::byte> w00t(40U, std::byte{0});
    write_u32(w00t, 0U, kMachMsgBitsComplex | kMachMsgTypeCopySend);
    write_u32(w00t, 4U, 40U);
    write_u32(w00t, 8U, *secd_port);
    write_u32(w00t, 20U, kXpcMessageIdW00t);
    write_u32(w00t, 24U, 1U);
    write_u32(w00t, 28U, peer_port);
    w00t[38] = std::byte{kMachMsgTypeMoveReceive};
    w00t[39] = std::byte{0};
    if (!mem.write(kBufBase, w00t)) return false;
    if (mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg, 40U, 0U, 0U, 0U, 0U}) != kMachMsgSuccess) {
        return false;
    }

    const auto xpc_rpc = [&](std::uint64_t op, const DerPlistValue& query,
                             const DerPlistValue* upd = nullptr) -> std::optional<XpcDictionary> {
        XpcDictionary req{};
        XpcValue ov{XpcValue::Kind::uint64}; ov.uint64_value = op;
        req.entries.push_back({"operation", ov});
        XpcValue qv{XpcValue::Kind::data}; qv.data_value = encode_der_plist(query);
        req.entries.push_back({"query", std::move(qv)});
        if (upd) {
            XpcValue uv{XpcValue::Kind::data}; uv.data_value = encode_der_plist(*upd);
            req.entries.push_back({"attributesToUpdate", std::move(uv)});
        }
        const std::uint32_t reply_port = alloc_recv();
        if (reply_port == 0U) return std::nullopt;
        std::vector<std::uint32_t> out_ports;
        const auto payload = serialize_xpc_dictionary(req, out_ports);
        std::vector<std::byte> msg(kMachMsgHeaderSize + payload.size(), std::byte{0});
        write_u32(msg, 0U, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
        write_u32(msg, 4U, static_cast<std::uint32_t>(msg.size()));
        write_u32(msg, 8U, peer_port);
        write_u32(msg, 12U, reply_port);
        write_u32(msg, 20U, kXpcMessageIdRequest);
        std::memcpy(msg.data() + kMachMsgHeaderSize, payload.data(), payload.size());
        if (!mem.write(kBufBase, msg)) return std::nullopt;
        if (mach_trap(kMachTrapMessageOverwrite,
                      {kBufBase, kMachSendMsg | kMachRcvMsg, msg.size(), 0x3800U, reply_port, 0U, 0U}) != kMachMsgSuccess) {
            return std::nullopt;
        }
        std::vector<std::byte> rbuf(0x3800U, std::byte{0});
        if (!mem.read(kBufBase, rbuf)) return std::nullopt;
        const std::uint32_t rsz = read_u32(rbuf, 4U);
        if (rsz <= kMachMsgHeaderSize || rsz > rbuf.size()) return std::nullopt;
        return parse_xpc_dictionary(std::span<const std::byte>(rbuf.data() + kMachMsgHeaderSize, rsz - kMachMsgHeaderSize));
    };

    const auto mk_str = [](std::string s) { DerPlistValue v{DerPlistValue::Kind::string}; v.str_val = std::move(s); return v; };
    const auto mk_bool = [](bool b) { DerPlistValue v{DerPlistValue::Kind::boolean}; v.bool_val = b; return v; };
    const auto mk_data = [](std::string_view s) { DerPlistValue v{DerPlistValue::Kind::data}; v.data_val = str_bytes(s); return v; };

    DerPlistValue add_q{DerPlistValue::Kind::dictionary};
    add_q.dict_val = std::make_shared<DerPlistDict>();
    add_q.dict_val->entries.emplace_back("class", mk_str("genp"));
    add_q.dict_val->entries.emplace_back("svce", mk_str("svc.test"));
    add_q.dict_val->entries.emplace_back("acct", mk_str("alice"));
    add_q.dict_val->entries.emplace_back("v_Data", mk_data("pass-v1"));

    // Add -> ok
    auto r = xpc_rpc(kSecXpcOpItemAdd, add_q);
    if (!r || r->find("error") != nullptr) return false;
    // Duplicate add -> errSecDuplicateItem (-25299)
    r = xpc_rpc(kSecXpcOpItemAdd, add_q);
    if (!r || !r->find("error") || !r->find("error")->dict_value ||
        r->find("error")->dict_value->get_int64("code") != kErrSecDuplicateItem) {
        return false;
    }
    // CopyMatching -> returns "pass-v1"
    DerPlistValue find_q{DerPlistValue::Kind::dictionary};
    find_q.dict_val = std::make_shared<DerPlistDict>();
    find_q.dict_val->entries.emplace_back("class", mk_str("genp"));
    find_q.dict_val->entries.emplace_back("svce", mk_str("svc.test"));
    find_q.dict_val->entries.emplace_back("acct", mk_str("alice"));
    find_q.dict_val->entries.emplace_back("r_Data", mk_bool(true));
    r = xpc_rpc(kSecXpcOpItemCopyMatching, find_q);
    if (!r || r->find("error") != nullptr || !r->get_data("status")) return false;
    auto st = parse_der_plist(*r->get_data("status"));
    if (!st || st->kind != DerPlistValue::Kind::data || st->data_val != str_bytes("pass-v1")) return false;

    // Update -> change secret to "pass-v2"
    DerPlistValue upd_q{DerPlistValue::Kind::dictionary};
    upd_q.dict_val = std::make_shared<DerPlistDict>();
    upd_q.dict_val->entries.emplace_back("v_Data", mk_data("pass-v2"));
    r = xpc_rpc(kSecXpcOpItemUpdate, find_q, &upd_q);
    if (!r || r->find("error") != nullptr) return false;
    r = xpc_rpc(kSecXpcOpItemCopyMatching, find_q);
    if (!r || !r->get_data("status")) return false;
    st = parse_der_plist(*r->get_data("status"));
    if (!st || st->kind != DerPlistValue::Kind::data || st->data_val != str_bytes("pass-v2")) return false;

    // Delete -> ok, then CopyMatching -> errSecItemNotFound (-25300)
    r = xpc_rpc(kSecXpcOpItemDelete, find_q);
    if (!r || r->find("error") != nullptr) return false;
    r = xpc_rpc(kSecXpcOpItemCopyMatching, find_q);
    if (!r || !r->find("error") || !r->find("error")->dict_value ||
        r->find("error")->dict_value->get_int64("code") != kErrSecItemNotFound) {
        return false;
    }
    return true;
}

} // namespace

int main() {
    if (!test_fips_hashes()) {
        std::cerr << "FAIL: test_fips_hashes\n";
        return 1;
    }
    if (!test_crypto_signatures()) {
        std::cerr << "FAIL: test_crypto_signatures\n";
        return 2;
    }
    if (!test_chain_and_policy_evaluation()) {
        std::cerr << "FAIL: test_chain_and_policy_evaluation\n";
        return 3;
    }
    if (!test_trustd_xpc_mach_service()) {
        std::cerr << "FAIL: test_trustd_xpc_mach_service\n";
        return 4;
    }
    if (!test_keychain_xpc_service()) {
        std::cerr << "FAIL: test_keychain_xpc_service\n";
        return 5;
    }
    std::cout << "All host trustd + keychain X.509/crypto/XPC tests passed\n";
    return 0;
}
