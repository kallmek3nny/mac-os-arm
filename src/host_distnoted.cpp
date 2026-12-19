#include "macosarm/host_distnoted.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace macosarm {

namespace {

// libxpc normal one-way XPC event message ID (verified from _xpc_connection_mach_event:
// msgh_id == 0x40000000 -> __xpc_connection_unpack_message -> __xpc_connection_call_event_handler).
constexpr std::uint32_t kXpcMessageIdEvent = 0x40000000U;

constexpr std::string_view kAnyName   = "kCFNotificationAnyName";
constexpr std::string_view kAnyObject = "kCFNotificationAnyObject";

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 4U > b.size()) return 0U;
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 0U])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 3U])) << 24U);
}

void write_u32_le(std::span<std::byte> b, std::size_t off, std::uint32_t v) noexcept {
    if (off + 4U > b.size()) return;
    for (std::size_t i = 0U; i < 4U; ++i) {
        b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

[[nodiscard]] XpcValue make_xpc_string(std::string value) {
    XpcValue v{XpcValue::Kind::string};
    v.string_value = std::move(value);
    return v;
}

[[nodiscard]] XpcValue make_xpc_uint64(std::uint64_t value) {
    XpcValue v{XpcValue::Kind::uint64};
    v.uint64_value = value;
    return v;
}

[[nodiscard]] XpcValue make_xpc_data(std::vector<std::byte> bytes) {
    XpcValue v{XpcValue::Kind::data};
    v.data_value = std::move(bytes);
    return v;
}

[[nodiscard]] std::vector<std::byte> build_xpc_event_mach_message(
    std::uint32_t client_port,
    const XpcDictionary& dict) {
    std::vector<std::uint32_t> ports;
    auto payload = serialize_xpc_dictionary(dict, ports);
    const bool complex = !ports.empty();
    const std::size_t header_and_desc = kMachMsgHeaderSize + (complex ? 4U + ports.size() * 12U : 0U);
    std::vector<std::byte> msg(header_and_desc + payload.size(), std::byte{0});
    const std::uint32_t bits =
        (complex ? kMachMsgBitsComplex : 0U) | (static_cast<std::uint32_t>(kMachMsgTypeCopySend) << 8U);
    write_u32_le(msg, 0U, bits);
    write_u32_le(msg, 4U, static_cast<std::uint32_t>(msg.size()));
    write_u32_le(msg, 8U, 0U);
    write_u32_le(msg, 12U, client_port);
    write_u32_le(msg, 20U, kXpcMessageIdEvent);
    if (complex) {
        write_u32_le(msg, 24U, static_cast<std::uint32_t>(ports.size()));
        for (std::size_t i = 0U; i < ports.size(); ++i) {
            const std::size_t off = 28U + i * 12U;
            write_u32_le(msg, off, ports[i]);
            msg[off + 10U] = std::byte{static_cast<std::uint8_t>(kMachMsgTypeMoveSend)};
            msg[off + 11U] = std::byte{0};
        }
    }
    std::copy(payload.begin(), payload.end(), msg.begin() + static_cast<std::ptrdiff_t>(header_and_desc));
    return msg;
}

struct ObserverEntry {
    std::uint64_t token{};
    std::string name;
    std::string object;
    std::uint64_t options{};
};

struct PendingDelivery {
    std::uint32_t client_port{};
    std::uint64_t token{};
    std::string name;
    std::string object;
    std::vector<std::byte> userinfo;
};

struct DistnoteClient {
    std::uint32_t peer_server_port{};
    std::uint32_t client_notify_port{};
    bool suspended{false};
    std::vector<ObserverEntry> observers;
    std::vector<PendingDelivery> held_queue;
};

struct DistnotedState {
    std::mutex mutex;
    std::unordered_map<std::uint32_t, std::shared_ptr<DistnoteClient>> clients;
};

[[nodiscard]] bool matches_observer(
    const ObserverEntry& obs,
    std::string_view post_name,
    std::string_view post_object) noexcept {
    if (!obs.name.empty() && obs.name != kAnyName && obs.name != post_name) {
        return false;
    }
    if (!obs.object.empty() && obs.object != kAnyObject && obs.object != post_object) {
        return false;
    }
    return true;
}

void push_post_token(MachContext& ctx, const PendingDelivery& item) {
    if (item.client_port == 0U || !ctx.is_receive_port(item.client_port)) return;
    XpcDictionary out;
    out.entries.push_back({"method", make_xpc_string("post_token")});
    out.entries.push_back({"version", make_xpc_uint64(1ULL)});
    out.entries.push_back({"token", make_xpc_uint64(item.token)});
    out.entries.push_back({"name", make_xpc_string(item.name)});
    if (!item.object.empty()) {
        out.entries.push_back({"object", make_xpc_string(item.object)});
    }
    if (!item.userinfo.empty()) {
        out.entries.push_back({"userinfo", make_xpc_data(item.userinfo)});
    }
    auto msg = build_xpc_event_mach_message(item.client_port, out);
    (void)ctx.enqueue_host_reply(item.client_port, std::move(msg), 1U);
}

std::uint32_t handle_distnoted_message(
    const std::shared_ptr<DistnotedState>& state,
    std::shared_ptr<DistnoteClient> client,
    MachContext& ctx,
    const HostMachRequest& req) {
    // Handle libxpc xpc_connection_create_mach_service "w00t" / "wINt" handshake:
    //   descriptor 0 (+28): MOVE_RECEIVE peer server port (client -> server messages)
    //   descriptor 1 (+40): COPY_SEND/MAKE_SEND client notify port (server -> client events)
    if (req.message_id == kXpcMessageIdW00t || req.message_id == kXpcMessageIdW00tInline) {
        if (req.complex && req.bytes.size() >= 40U && read_u32_le(req.bytes, 24U) >= 1U) {
            const std::uint32_t peer_server_port = read_u32_le(req.bytes, 28U);
            const std::uint32_t client_notify_port =
                (req.bytes.size() >= 52U && read_u32_le(req.bytes, 24U) >= 2U)
                    ? read_u32_le(req.bytes, 40U)
                    : 0U;
            auto new_client = std::make_shared<DistnoteClient>();
            new_client->peer_server_port = peer_server_port;
            new_client->client_notify_port = client_notify_port;
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                state->clients.insert_or_assign(peer_server_port, new_client);
            }
            client = new_client;
            (void)ctx.adopt_host_service_port(
                peer_server_port,
                [state, new_client](MachContext& sub_ctx, const HostMachRequest& sub_req) {
                    return handle_distnoted_message(state, new_client, sub_ctx, sub_req);
                });
        }
        if (req.message_id == kXpcMessageIdW00t) {
            return kMachMsgSuccess;
        }
    }

    const auto body_off = mach_inline_body_offset(req.bytes, req.complex);
    std::optional<XpcDictionary> dict;
    if (body_off && *body_off < req.bytes.size()) {
        dict = parse_xpc_dictionary(req.bytes.subspan(*body_off));
    }

    std::vector<PendingDelivery> to_deliver;

    if (dict) {
        const std::string_view method = dict->get_string("method").value_or("");
        std::lock_guard<std::mutex> lock(state->mutex);

        if (method == "register" && client) {
            ObserverEntry obs;
            obs.token = dict->get_uint64("token").value_or(0ULL);
            obs.name = std::string(dict->get_string("name").value_or(""));
            obs.object = std::string(dict->get_string("object").value_or(""));
            obs.options = dict->get_uint64("options").value_or(0ULL);
            auto it = std::find_if(client->observers.begin(), client->observers.end(),
                [tok = obs.token](const ObserverEntry& e) { return e.token == tok; });
            if (it != client->observers.end()) {
                *it = std::move(obs);
            } else {
                client->observers.push_back(std::move(obs));
            }
        } else if (method == "unregister" && client) {
            std::vector<std::uint64_t> remove_tokens;
            if (const auto tok = dict->get_uint64("token")) {
                remove_tokens.push_back(*tok);
            }
            if (const XpcValue* arr = dict->find("tokens"); arr && arr->kind == XpcValue::Kind::array) {
                for (const auto& elem : arr->array_value) {
                    if (elem.kind == XpcValue::Kind::uint64) {
                        remove_tokens.push_back(elem.uint64_value);
                    } else if (elem.kind == XpcValue::Kind::int64 && elem.int64_value >= 0) {
                        remove_tokens.push_back(static_cast<std::uint64_t>(elem.int64_value));
                    }
                }
            }
            client->observers.erase(
                std::remove_if(client->observers.begin(), client->observers.end(),
                    [&remove_tokens](const ObserverEntry& e) {
                        return std::find(remove_tokens.begin(), remove_tokens.end(), e.token) != remove_tokens.end();
                    }),
                client->observers.end());
        } else if (method == "restore" && client) {
            client->observers.clear();
            if (const XpcValue* arr = dict->find("registrations"); arr && arr->kind == XpcValue::Kind::array) {
                for (const auto& elem : arr->array_value) {
                    if (elem.kind != XpcValue::Kind::dictionary || !elem.dict_value) continue;
                    ObserverEntry obs;
                    obs.token = elem.dict_value->get_uint64("token").value_or(0ULL);
                    obs.name = std::string(elem.dict_value->get_string("name").value_or(""));
                    obs.object = std::string(elem.dict_value->get_string("object").value_or(""));
                    obs.options = elem.dict_value->get_uint64("options").value_or(0ULL);
                    client->observers.push_back(std::move(obs));
                }
            }
        } else if (method == "suspend" && client) {
            client->suspended = true;
        } else if (method == "unsuspend" && client) {
            client->suspended = false;
            to_deliver.swap(client->held_queue);
        } else if (method == "post") {
            const std::string post_name(dict->get_string("name").value_or(""));
            const std::string post_object(dict->get_string("object").value_or(""));
            const std::uint64_t post_options = dict->get_uint64("options").value_or(0ULL);
            const bool deliver_immediately = (post_options & 1ULL) != 0ULL;
            std::vector<std::byte> userinfo;
            if (const auto data = dict->get_data("userinfo")) {
                userinfo.assign(data->begin(), data->end());
            }
            for (auto& [port, c] : state->clients) {
                static_cast<void>(port);
                if (!c || c->client_notify_port == 0U) continue;
                for (const auto& obs : c->observers) {
                    if (!matches_observer(obs, post_name, post_object)) continue;
                    PendingDelivery item{
                        c->client_notify_port,
                        obs.token,
                        post_name,
                        post_object,
                        userinfo,
                    };
                    if (c->suspended && !deliver_immediately) {
                        // CFNotificationSuspensionBehaviorDrop (1) / Coalesce (2) / Hold (3) / DeliverImmediately (4)
                        const std::uint64_t behavior = (obs.options >> 10U) & 0x3ULL;
                        if (behavior == 3ULL) {
                            to_deliver.push_back(std::move(item));
                        } else if (behavior != 0ULL) {
                            c->held_queue.push_back(std::move(item));
                        }
                    } else {
                        to_deliver.push_back(std::move(item));
                    }
                }
            }
        }
    }

    if (req.reply_port != 0U) {
        XpcDictionary ack{};
        auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, ack);
        (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
    }

    for (const auto& item : to_deliver) {
        push_post_token(ctx, item);
    }

    return kMachMsgSuccess;
}

} // namespace

void install_host_distnoted(MachContext& context) {
    auto state = std::make_shared<DistnotedState>();
    const auto register_endpoint = [&](std::string_view service_name) {
        if (context.lookup_host_service(service_name)) return;
        (void)context.register_host_service(
            std::string(service_name),
            [state](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
                return handle_distnoted_message(state, nullptr, ctx, req);
            });
    };
    register_endpoint(kHostDistnotedUserServiceName);
    register_endpoint(kHostDistnotedSystemServiceName);
}

} // namespace macosarm
