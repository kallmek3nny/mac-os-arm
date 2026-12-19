#include "macosarm/host_keychain.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace macosarm {
namespace {

struct DerTlv {
    std::uint8_t tag{};
    std::span<const std::uint8_t> content{};
};

[[nodiscard]] bool read_der_tlv(std::span<const std::uint8_t>& cur, DerTlv& out) noexcept {
    if (cur.size() < 2U) return false;
    const std::uint8_t tag = cur[0];
    if ((tag & 0x1fU) == 0x1fU) return false;
    std::size_t hdr_len = 2U;
    std::size_t len = 0U;
    const std::uint8_t l0 = cur[1];
    if ((l0 & 0x80U) == 0U) {
        len = l0;
    } else {
        const std::size_t n = static_cast<std::size_t>(l0 & 0x7fU);
        if (n == 0U || n > 4U || cur.size() < 2U + n) return false;
        if (cur[2] == 0U) return false;
        for (std::size_t i = 0U; i < n; ++i) len = (len << 8U) | cur[2U + i];
        if (len < 128U) return false;
        hdr_len = 2U + n;
    }
    if (len > cur.size() - hdr_len) return false;
    out.tag = tag;
    out.content = cur.subspan(hdr_len, len);
    cur = cur.subspan(hdr_len + len);
    return true;
}

void append_der_tlv(std::vector<std::byte>& out, std::uint8_t tag, std::span<const std::byte> content) {
    out.push_back(static_cast<std::byte>(tag));
    const std::size_t len = content.size();
    if (len < 128U) {
        out.push_back(static_cast<std::byte>(len));
    } else if (len <= 0xffU) {
        out.push_back(std::byte{0x81});
        out.push_back(static_cast<std::byte>(len));
    } else if (len <= 0xffffU) {
        out.push_back(std::byte{0x82});
        out.push_back(static_cast<std::byte>((len >> 8U) & 0xffU));
        out.push_back(static_cast<std::byte>(len & 0xffU));
    } else if (len <= 0xffffffU) {
        out.push_back(std::byte{0x83});
        out.push_back(static_cast<std::byte>((len >> 16U) & 0xffU));
        out.push_back(static_cast<std::byte>((len >> 8U) & 0xffU));
        out.push_back(static_cast<std::byte>(len & 0xffU));
    } else {
        out.push_back(std::byte{0x84});
        out.push_back(static_cast<std::byte>((len >> 24U) & 0xffU));
        out.push_back(static_cast<std::byte>((len >> 16U) & 0xffU));
        out.push_back(static_cast<std::byte>((len >> 8U) & 0xffU));
        out.push_back(static_cast<std::byte>(len & 0xffU));
    }
    out.insert(out.end(), content.begin(), content.end());
}

[[nodiscard]] bool parse_der_plist_impl(std::span<const std::uint8_t>& cur, DerPlistValue& out, int depth) {
    if (depth > 16) return false;
    DerTlv tlv{};
    if (!read_der_tlv(cur, tlv)) return false;
    switch (tlv.tag) {
    case 0x05U: // NULL
        if (!tlv.content.empty()) return false;
        out = {DerPlistValue::Kind::null_val};
        return true;
    case 0x01U: // BOOLEAN
        if (tlv.content.size() != 1U) return false;
        out = {DerPlistValue::Kind::boolean};
        out.bool_val = (tlv.content[0] != 0U);
        return true;
    case 0x02U: { // INTEGER (signed two's complement big-endian)
        if (tlv.content.empty() || tlv.content.size() > 8U) return false;
        std::uint64_t acc = (tlv.content[0] & 0x80U) != 0U ? UINT64_MAX : 0ULL;
        for (std::uint8_t b : tlv.content) acc = (acc << 8U) | b;
        out = {DerPlistValue::Kind::integer};
        out.int_val = static_cast<std::int64_t>(acc);
        return true;
    }
    case 0x04U: // OCTET STRING (CFData)
        out = {DerPlistValue::Kind::data};
        out.data_val.resize(tlv.content.size());
        if (!tlv.content.empty()) std::memcpy(out.data_val.data(), tlv.content.data(), tlv.content.size());
        return true;
    case 0x0cU: // UTF8String
    case 0x13U: // PrintableString
    case 0x16U: // IA5String
        out = {DerPlistValue::Kind::string};
        out.str_val.assign(reinterpret_cast<const char*>(tlv.content.data()), tlv.content.size());
        return true;
    case 0x17U: // UTCTime
    case 0x18U: // GeneralizedTime
        out = {DerPlistValue::Kind::date};
        out.str_val.assign(reinterpret_cast<const char*>(tlv.content.data()), tlv.content.size());
        return true;
    case 0x30U: { // SEQUENCE (CFArray)
        out = {DerPlistValue::Kind::array};
        std::span<const std::uint8_t> inner = tlv.content;
        while (!inner.empty()) {
            DerPlistValue elem{};
            if (!parse_der_plist_impl(inner, elem, depth + 1)) return false;
            out.array_val.push_back(std::move(elem));
            if (out.array_val.size() > 1024U) return false;
        }
        return true;
    }
    case 0x31U: { // SET of SEQUENCE { key, val } (CFDictionary)
        out = {DerPlistValue::Kind::dictionary};
        out.dict_val = std::make_shared<DerPlistDict>();
        std::span<const std::uint8_t> inner = tlv.content;
        while (!inner.empty()) {
            DerTlv pair_tlv{};
            if (!read_der_tlv(inner, pair_tlv) || pair_tlv.tag != 0x30U) return false;
            std::span<const std::uint8_t> pair_cur = pair_tlv.content;
            DerPlistValue k{}, v{};
            if (!parse_der_plist_impl(pair_cur, k, depth + 1) ||
                !parse_der_plist_impl(pair_cur, v, depth + 1) || !pair_cur.empty()) {
                return false;
            }
            std::string kstr;
            if (k.kind == DerPlistValue::Kind::string) kstr = std::move(k.str_val);
            else if (k.kind == DerPlistValue::Kind::integer) kstr = std::to_string(k.int_val);
            else return false;
            out.dict_val->entries.emplace_back(std::move(kstr), std::move(v));
            if (out.dict_val->entries.size() > 512U) return false;
        }
        return true;
    }
    default:
        return false;
    }
}

void encode_der_plist_impl(const DerPlistValue& v, std::vector<std::byte>& out) {
    switch (v.kind) {
    case DerPlistValue::Kind::null_val:
        append_der_tlv(out, 0x05U, {});
        break;
    case DerPlistValue::Kind::boolean: {
        const std::byte b = v.bool_val ? std::byte{0xff} : std::byte{0x00};
        append_der_tlv(out, 0x01U, std::span<const std::byte>(&b, 1U));
        break;
    }
    case DerPlistValue::Kind::integer: {
        std::array<std::byte, 8> buf{};
        const auto uv = static_cast<std::uint64_t>(v.int_val);
        for (std::size_t i = 0U; i < 8U; ++i) {
            buf[7U - i] = static_cast<std::byte>((uv >> (i * 8U)) & 0xffU);
        }
        std::size_t start = 0U;
        while (start < 7U) {
            const auto b0 = std::to_integer<std::uint8_t>(buf[start]);
            const auto b1 = std::to_integer<std::uint8_t>(buf[start + 1U]);
            if ((b0 == 0x00U && (b1 & 0x80U) == 0U) || (b0 == 0xffU && (b1 & 0x80U) != 0U)) {
                ++start;
            } else {
                break;
            }
        }
        append_der_tlv(out, 0x02U, std::span<const std::byte>(buf.data() + start, 8U - start));
        break;
    }
    case DerPlistValue::Kind::data:
        append_der_tlv(out, 0x04U, v.data_val);
        break;
    case DerPlistValue::Kind::string:
        append_der_tlv(out, 0x0cU,
                       std::span<const std::byte>(reinterpret_cast<const std::byte*>(v.str_val.data()), v.str_val.size()));
        break;
    case DerPlistValue::Kind::date:
        append_der_tlv(out, 0x18U,
                       std::span<const std::byte>(reinterpret_cast<const std::byte*>(v.str_val.data()), v.str_val.size()));
        break;
    case DerPlistValue::Kind::array: {
        std::vector<std::byte> body;
        for (const auto& elem : v.array_val) encode_der_plist_impl(elem, body);
        append_der_tlv(out, 0x30U, body);
        break;
    }
    case DerPlistValue::Kind::dictionary: {
        std::vector<std::vector<std::byte>> encoded_pairs;
        if (v.dict_val) {
            encoded_pairs.reserve(v.dict_val->entries.size());
            for (const auto& [k, val] : v.dict_val->entries) {
                std::vector<std::byte> pair_body;
                DerPlistValue kv{DerPlistValue::Kind::string};
                kv.str_val = k;
                encode_der_plist_impl(kv, pair_body);
                encode_der_plist_impl(val, pair_body);
                std::vector<std::byte> pair_tlv;
                append_der_tlv(pair_tlv, 0x30U, pair_body);
                encoded_pairs.push_back(std::move(pair_tlv));
            }
        }
        // Canonical DER SET ordering: lexicographical comparison of encoded elements.
        std::sort(encoded_pairs.begin(), encoded_pairs.end(),
                  [](const std::vector<std::byte>& a, const std::vector<std::byte>& b) {
                      return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
                  });
        std::vector<std::byte> body;
        for (const auto& p : encoded_pairs) body.insert(body.end(), p.begin(), p.end());
        append_der_tlv(out, 0x31U, body);
        break;
    }
    }
}

[[nodiscard]] std::uint32_t read_le32(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 4U > b.size()) return 0U;
    std::uint32_t v = 0U;
    for (std::size_t i = 0U; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + i])) << (i * 8U);
    }
    return v;
}

[[nodiscard]] bool is_query_control_key(std::string_view key) noexcept {
    return key == "class" || key == "v_Data" || key == "v_Ref" || key == "v_PersistentRef" ||
           key == "r_Data" || key == "r_Attributes" || key == "r_Ref" || key == "r_PersistentRef" ||
           key == "m_Limit" || key == "m_MatchCaseInsensitive" || key == "nleg" ||
           key == "u_AuthUI" || key == "u_NoUI" || key == "u_Client" || key == "u_CredRef" ||
           key == "u_OpPrompt" || key == "u_SkipUI" || key == "m_SearchList" ||
           key == "m_ItemList" || key == "u_DataProtectionKeychain" || key == "sysb";
}

[[nodiscard]] std::vector<std::byte> make_persistent_ref(std::string_view item_class, std::uint64_t row_id) {
    std::vector<std::byte> ref(12U, std::byte{0});
    for (std::size_t i = 0U; i < std::min<std::size_t>(4U, item_class.size()); ++i) {
        ref[i] = static_cast<std::byte>(item_class[i]);
    }
    for (std::size_t i = 0U; i < 8U; ++i) {
        ref[4U + i] = static_cast<std::byte>((row_id >> (i * 8U)) & 0xffU);
    }
    return ref;
}

[[nodiscard]] std::optional<std::uint64_t> parse_persistent_ref_id(std::span<const std::byte> ref) noexcept {
    if (ref.size() != 12U) return std::nullopt;
    std::uint64_t id = 0ULL;
    for (std::size_t i = 0U; i < 8U; ++i) {
        id |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(ref[4U + i])) << (i * 8U);
    }
    return id;
}

struct KeychainItem {
    std::uint64_t row_id{};
    std::string item_class;
    std::vector<std::pair<std::string, DerPlistValue>> attrs;
    std::vector<std::byte> value_data;

    [[nodiscard]] const DerPlistValue* find_attr(std::string_view key) const noexcept {
        for (const auto& [k, v] : attrs) {
            if (k == key) return &v;
        }
        return nullptr;
    }

    void set_attr(std::string key, DerPlistValue val) {
        for (auto& [k, v] : attrs) {
            if (k == key) {
                v = std::move(val);
                return;
            }
        }
        attrs.emplace_back(std::move(key), std::move(val));
    }
};

struct HostKeychainState {
    std::vector<KeychainItem> items;
    std::uint64_t next_row_id{1ULL};

    [[nodiscard]] static bool attr_eq_opt(const KeychainItem& a, const KeychainItem& b, std::string_view key) noexcept {
        const auto* va = a.find_attr(key);
        const auto* vb = b.find_attr(key);
        if (!va && !vb) return true;
        if (!va || !vb) return false;
        return va->equals(*vb);
    }

    [[nodiscard]] bool is_duplicate(const KeychainItem& cand) const noexcept {
        for (const auto& ex : items) {
            if (ex.item_class != cand.item_class) continue;
            if (cand.item_class == "genp") {
                if (attr_eq_opt(ex, cand, "acct") && attr_eq_opt(ex, cand, "svce")) return true;
            } else if (cand.item_class == "inet") {
                if (attr_eq_opt(ex, cand, "acct") && attr_eq_opt(ex, cand, "srvr") &&
                    attr_eq_opt(ex, cand, "ptcl") && attr_eq_opt(ex, cand, "port") &&
                    attr_eq_opt(ex, cand, "path")) {
                    return true;
                }
            } else if (cand.item_class == "keys") {
                if (attr_eq_opt(ex, cand, "klbl") && attr_eq_opt(ex, cand, "atag") &&
                    attr_eq_opt(ex, cand, "kcls") && attr_eq_opt(ex, cand, "type")) {
                    return true;
                }
            } else if (cand.item_class == "cert") {
                if (!cand.value_data.empty() && ex.value_data == cand.value_data) return true;
            }
        }
        return false;
    }

    [[nodiscard]] static bool matches_query(const KeychainItem& item, const DerPlistValue& query) noexcept {
        if (const auto* pref = query.find("v_PersistentRef");
            pref && pref->kind == DerPlistValue::Kind::data) {
            const auto rid = parse_persistent_ref_id(pref->data_val);
            return rid && *rid == item.row_id;
        }
        if (const auto* cls = query.find("class");
            cls && cls->kind == DerPlistValue::Kind::string && !cls->str_val.empty()) {
            if (item.item_class != cls->str_val) return false;
        }
        if (query.dict_val) {
            for (const auto& [k, v] : query.dict_val->entries) {
                if (is_query_control_key(k)) continue;
                // Ignore access-group / keychain-domain metadata defaults added by Security.framework.
                if (k == "agrp" || k == "musr" || k == "sync" || k == "pdmn" || k == "tomb") continue;
                const auto* iv = item.find_attr(k);
                if (!iv || !iv->equals(v)) return false;
            }
        }
        return true;
    }

    [[nodiscard]] static DerPlistValue format_item_result(
        const KeychainItem& item, bool ret_data, bool ret_attrs, bool ret_pref) {
        if (ret_data && !ret_attrs && !ret_pref) {
            DerPlistValue d{DerPlistValue::Kind::data};
            d.data_val = item.value_data;
            return d;
        }
        if (ret_pref && !ret_attrs && !ret_data) {
            DerPlistValue d{DerPlistValue::Kind::data};
            d.data_val = make_persistent_ref(item.item_class, item.row_id);
            return d;
        }
        DerPlistValue dict{DerPlistValue::Kind::dictionary};
        dict.dict_val = std::make_shared<DerPlistDict>();
        DerPlistValue cls{DerPlistValue::Kind::string};
        cls.str_val = item.item_class;
        dict.dict_val->entries.emplace_back("class", std::move(cls));
        for (const auto& [k, v] : item.attrs) {
            dict.dict_val->entries.emplace_back(k, v);
        }
        if (ret_data) {
            DerPlistValue d{DerPlistValue::Kind::data};
            d.data_val = item.value_data;
            dict.dict_val->entries.emplace_back("v_Data", std::move(d));
        }
        if (ret_pref) {
            DerPlistValue d{DerPlistValue::Kind::data};
            d.data_val = make_persistent_ref(item.item_class, item.row_id);
            dict.dict_val->entries.emplace_back("v_PersistentRef", std::move(d));
        }
        return dict;
    }

    static void set_xpc_error(XpcDictionary& reply, std::int64_t code) {
        XpcValue err_dict{XpcValue::Kind::dictionary};
        err_dict.dict_value = std::make_shared<XpcDictionary>();
        XpcValue dom{XpcValue::Kind::string};
        dom.string_value = "NSOSStatusErrorDomain";
        XpcValue cd{XpcValue::Kind::int64};
        cd.int64_value = code;
        err_dict.dict_value->entries.push_back({"domain", std::move(dom)});
        err_dict.dict_value->entries.push_back({"code", std::move(cd)});
        reply.entries.push_back({"error", std::move(err_dict)});
    }

    static void set_xpc_status_plist(XpcDictionary& reply, const DerPlistValue& val) {
        XpcValue st{XpcValue::Kind::data};
        st.data_value = encode_der_plist(val);
        reply.entries.push_back({"status", std::move(st)});
    }

    std::uint32_t handle(
        MachContext& context,
        const HostMachRequest& req,
        const std::shared_ptr<HostKeychainState>& self) {
        if (req.message_id == kXpcMessageIdW00t || req.message_id == kXpcMessageIdW00tInline) {
            if (req.complex && req.bytes.size() >= 40U && read_le32(req.bytes, 24U) >= 1U) {
                const std::uint32_t peer_server_port = read_le32(req.bytes, 28U);
                (void)context.adopt_host_service_port(
                    peer_server_port,
                    [state = self](MachContext& ctx, const HostMachRequest& sub_req) {
                        return state->handle(ctx, sub_req, state);
                    });
            }
            if (req.message_id == kXpcMessageIdW00t) return kMachMsgSuccess;
        }

        const auto body_off = mach_inline_body_offset(req.bytes, req.complex);
        std::optional<XpcDictionary> dict;
        if (body_off && *body_off < req.bytes.size()) {
            dict = parse_xpc_dictionary(req.bytes.subspan(*body_off));
        }

        XpcDictionary reply_dict{};
        if (dict) {
            const auto op = dict->get_uint64("operation").value_or(UINT64_MAX);
            const auto query_raw = dict->get_data("query");
            const auto query = query_raw ? parse_der_plist(*query_raw) : std::nullopt;

            if (op == kSecXpcOpItemAdd) {
                if (!query || query->kind != DerPlistValue::Kind::dictionary) {
                    set_xpc_error(reply_dict, kErrSecParam);
                } else {
                    KeychainItem item{};
                    item.row_id = next_row_id++;
                    if (const auto* cls = query->find("class"); cls && cls->kind == DerPlistValue::Kind::string) {
                        item.item_class = cls->str_val;
                    } else {
                        item.item_class = "genp";
                    }
                    if (const auto* vd = query->find("v_Data"); vd && vd->kind == DerPlistValue::Kind::data) {
                        item.value_data = vd->data_val;
                    }
                    if (query->dict_val) {
                        for (const auto& [k, v] : query->dict_val->entries) {
                            if (!is_query_control_key(k)) item.set_attr(k, v);
                        }
                    }
                    if (is_duplicate(item)) {
                        set_xpc_error(reply_dict, kErrSecDuplicateItem);
                    } else {
                        items.push_back(item);
                        const bool r_data = query->find("r_Data") && query->find("r_Data")->bool_val;
                        const bool r_attrs = query->find("r_Attributes") && query->find("r_Attributes")->bool_val;
                        const bool r_pref = query->find("r_PersistentRef") && query->find("r_PersistentRef")->bool_val;
                        const bool r_ref = query->find("r_Ref") && query->find("r_Ref")->bool_val;
                        if (r_data || r_attrs || r_pref || r_ref) {
                            set_xpc_status_plist(
                                reply_dict, format_item_result(item, r_data || r_ref, r_attrs || r_ref, r_pref));
                        }
                    }
                }
            } else if (op == kSecXpcOpItemCopyMatching) {
                if (!query || query->kind != DerPlistValue::Kind::dictionary) {
                    set_xpc_error(reply_dict, kErrSecParam);
                } else {
                    const bool r_data = query->find("r_Data") && query->find("r_Data")->bool_val;
                    const bool r_attrs = query->find("r_Attributes") && query->find("r_Attributes")->bool_val;
                    const bool r_pref = query->find("r_PersistentRef") && query->find("r_PersistentRef")->bool_val;
                    const bool r_ref = query->find("r_Ref") && query->find("r_Ref")->bool_val;
                    bool limit_all = false;
                    std::size_t max_results = 1U;
                    if (const auto* lim = query->find("m_Limit")) {
                        if (lim->kind == DerPlistValue::Kind::string && lim->str_val == "m_LimitAll") {
                            limit_all = true;
                            max_results = 512U;
                        } else if (lim->kind == DerPlistValue::Kind::integer && lim->int_val > 1) {
                            limit_all = true;
                            max_results = static_cast<std::size_t>(std::min<std::int64_t>(lim->int_val, 512));
                        }
                    }
                    std::vector<const KeychainItem*> matched;
                    for (const auto& item : items) {
                        if (matches_query(item, *query)) {
                            matched.push_back(&item);
                            if (matched.size() >= max_results) break;
                        }
                    }
                    if (matched.empty()) {
                        set_xpc_error(reply_dict, kErrSecItemNotFound);
                    } else if (limit_all) {
                        DerPlistValue arr{DerPlistValue::Kind::array};
                        arr.array_val.reserve(matched.size());
                        for (const auto* it : matched) {
                            arr.array_val.push_back(
                                format_item_result(*it, r_data || r_ref, r_attrs || r_ref, r_pref));
                        }
                        set_xpc_status_plist(reply_dict, arr);
                    } else {
                        set_xpc_status_plist(
                            reply_dict,
                            format_item_result(*matched[0], r_data || r_ref, r_attrs || r_ref, r_pref));
                    }
                }
            } else if (op == kSecXpcOpItemUpdate) {
                const auto upd_raw = dict->get_data("attributesToUpdate");
                const auto upd = upd_raw ? parse_der_plist(*upd_raw) : std::nullopt;
                if (!query || query->kind != DerPlistValue::Kind::dictionary ||
                    !upd || upd->kind != DerPlistValue::Kind::dictionary) {
                    set_xpc_error(reply_dict, kErrSecParam);
                } else {
                    bool updated_any = false;
                    for (auto& item : items) {
                        if (!matches_query(item, *query)) continue;
                        updated_any = true;
                        if (upd->dict_val) {
                            for (const auto& [k, v] : upd->dict_val->entries) {
                                if (k == "v_Data" && v.kind == DerPlistValue::Kind::data) {
                                    item.value_data = v.data_val;
                                } else if (!is_query_control_key(k)) {
                                    item.set_attr(k, v);
                                }
                            }
                        }
                    }
                    if (!updated_any) set_xpc_error(reply_dict, kErrSecItemNotFound);
                }
            } else if (op == kSecXpcOpItemDelete) {
                if (!query || query->kind != DerPlistValue::Kind::dictionary) {
                    set_xpc_error(reply_dict, kErrSecParam);
                } else {
                    const std::size_t before = items.size();
                    items.erase(
                        std::remove_if(items.begin(), items.end(),
                                       [&](const KeychainItem& it) { return matches_query(it, *query); }),
                        items.end());
                    if (items.size() == before) set_xpc_error(reply_dict, kErrSecItemNotFound);
                }
            }
        }

        if (req.reply_port != 0U) {
            auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, reply_dict);
            (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
        }
        return kMachMsgSuccess;
    }
};

} // namespace

const DerPlistValue* DerPlistValue::find(std::string_view key) const noexcept {
    if (kind != Kind::dictionary || !dict_val) return nullptr;
    for (const auto& [k, v] : dict_val->entries) {
        if (k == key) return &v;
    }
    return nullptr;
}

bool DerPlistValue::equals(const DerPlistValue& other) const noexcept {
    if (kind != other.kind) return false;
    switch (kind) {
    case Kind::null_val: return true;
    case Kind::boolean: return bool_val == other.bool_val;
    case Kind::integer: return int_val == other.int_val;
    case Kind::data: return data_val == other.data_val;
    case Kind::string:
    case Kind::date: return str_val == other.str_val;
    case Kind::array:
        if (array_val.size() != other.array_val.size()) return false;
        for (std::size_t i = 0U; i < array_val.size(); ++i) {
            if (!array_val[i].equals(other.array_val[i])) return false;
        }
        return true;
    case Kind::dictionary: {
        const std::size_t n1 = dict_val ? dict_val->entries.size() : 0U;
        const std::size_t n2 = other.dict_val ? other.dict_val->entries.size() : 0U;
        if (n1 != n2) return false;
        if (!dict_val) return true;
        for (const auto& [k, v] : dict_val->entries) {
            const auto* ov = other.find(k);
            if (!ov || !v.equals(*ov)) return false;
        }
        return true;
    }
    }
    return false;
}

std::optional<DerPlistValue> parse_der_plist(std::span<const std::byte> bytes) {
    if (bytes.empty() || bytes.size() > 1024U * 1024U) return std::nullopt;
    std::span<const std::uint8_t> cur(reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size());
    DerPlistValue out{};
    if (!parse_der_plist_impl(cur, out, 0) || !cur.empty()) return std::nullopt;
    return out;
}

std::vector<std::byte> encode_der_plist(const DerPlistValue& value) {
    std::vector<std::byte> out;
    encode_der_plist_impl(value, out);
    return out;
}

struct HostKeychainStore {
    std::shared_ptr<HostKeychainState> state;
};

std::shared_ptr<HostKeychainStore> create_host_keychain_store() {
    auto store = std::make_shared<HostKeychainStore>();
    store->state = std::make_shared<HostKeychainState>();
    return store;
}

void install_host_keychain(MachContext& context, std::shared_ptr<HostKeychainStore> store) {
    if (!store || !store->state) return;
    auto state = store->state;
    auto make_handler = [state](MachContext& ctx, const HostMachRequest& req) {
        return state->handle(ctx, req, state);
    };
    (void)context.register_host_service("com.apple.securityd.xpc", make_handler);
    (void)context.register_host_service("com.apple.securityd.systemkeychain", make_handler);
}

void install_host_keychain(MachContext& context) {
    install_host_keychain(context, create_host_keychain_store());
}

} // namespace macosarm
