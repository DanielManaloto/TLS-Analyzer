#include "imgui.h"
#include "imgui_impl_sdl2.h"
#include "imgui_impl_opengl3.h"

#include <cstdio>
#include <vector>

#include "Panels.h"
#include "Session.h"
#include "Parser.h"
#include "PanelDetails.h"

static std::string bytes_to_hex(const std::vector<uint8_t> &data, size_t max_bytes = 32)
{
    static const char *hex = "0123456789abcdef";
    size_t n = data.size() < max_bytes ? data.size() : max_bytes;

    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; i++)
    {
        out.push_back(hex[(data[i] >> 4) & 0xF]);
        out.push_back(hex[data[i] & 0xF]);
    }
    if (data.size() > max_bytes)
        out += "...";
    return out;
}

static void BulletCopyableLine(int idx, const std::string &text)
{
    ImGui::PushID(idx);
    ImGui::Bullet();
    ImGui::SameLine();
    CopyableText("line", text);
    ImGui::PopID();
}

static void ShowExtensionList(const char *label, const void *id,
                              const std::vector<TlsExtension> &extensions)
{
    if (extensions.empty()) return;
    if (ImGui::TreeNode(id, "%s (%zu)", label, extensions.size()))
    {
        int i = 0;
        for (const auto &ext : extensions)
        {
            char buf[96];
            if (ext.raw.empty())
                snprintf(buf, sizeof(buf), "%s (0x%04x)", ext.name.c_str(), ext.type);
            else
                snprintf(buf, sizeof(buf), "%s (0x%04x) [%zu raw bytes]",
                         ext.name.c_str(), ext.type, ext.raw.size());
            BulletCopyableLine(i++, buf);
        }
        ImGui::TreePop();
    }
}

static void ShowClientHelloDetails(const ClientHelloInfo &ch)
{
    ImGui::Text("Version: %s (0x%04x)", ch.version_name.c_str(), ch.version);

    ImGui::TextUnformatted("Random:");
    CopyableText("random", bytes_to_hex(ch.random));

    ImGui::TextUnformatted("Session ID:");
    CopyableText("session_id",
                 ch.session_id.empty() ? "(empty)" : bytes_to_hex(ch.session_id));

    if (!ch.server_name.empty())
    {
        ImGui::TextUnformatted("Server Name (SNI):");
        CopyableText("sni", ch.server_name);
    }

    if (!ch.cipher_suite_names.empty() &&
        ImGui::TreeNode((void*)&ch.cipher_suites, "Cipher Suites (%zu)", ch.cipher_suite_names.size()))
    {
        int i = 0;
        for (const auto &name : ch.cipher_suite_names)
            BulletCopyableLine(i++, name);
        ImGui::TreePop();
    }

    if (!ch.supported_groups.empty() &&
        ImGui::TreeNode((void*)&ch.supported_groups, "Supported Groups (%zu)", ch.supported_groups.size()))
    {
        int i = 0;
        for (auto g : ch.supported_groups)
        {
            char buf[64];
            snprintf(buf, sizeof(buf), "%s (0x%04x)", named_group_name(g), g);
            BulletCopyableLine(i++, buf);
        }
        ImGui::TreePop();
    }

    if (!ch.signature_algorithms.empty() &&
        ImGui::TreeNode((void*)&ch.signature_algorithms, "Signature Algorithms (%zu)", ch.signature_algorithms.size()))
    {
        int i = 0;
        for (auto s : ch.signature_algorithms)
        {
            char buf[64];
            snprintf(buf, sizeof(buf), "%s (0x%04x)", sig_alg_name(s), s);
            BulletCopyableLine(i++, buf);
        }
        ImGui::TreePop();
    }

    if (!ch.alpn_protocols.empty() &&
        ImGui::TreeNode((void*)&ch.alpn_protocols, "ALPN Protocols (%zu)", ch.alpn_protocols.size()))
    {
        int i = 0;
        for (const auto &p : ch.alpn_protocols)
            BulletCopyableLine(i++, p);
        ImGui::TreePop();
    }

    if (!ch.supported_versions.empty() &&
        ImGui::TreeNode((void*)&ch.supported_versions, "Supported Versions (%zu)", ch.supported_versions.size()))
    {
        int i = 0;
        for (auto v : ch.supported_versions)
        {
            char buf[64];
            snprintf(buf, sizeof(buf), "%s (0x%04x)", tls_version_name(v), v);
            BulletCopyableLine(i++, buf);
        }
        ImGui::TreePop();
    }

    ShowExtensionList("Extensions", (void*)&ch.extensions, ch.extensions);
}

static void ShowServerHelloDetails(const ServerHelloInfo &sh)
{
    ImGui::Text("Version: %s (0x%04x)", sh.version_name.c_str(), sh.version);
    if (sh.selected_version != sh.version)
        ImGui::Text("Negotiated Version: %s (0x%04x)",
                    sh.selected_version_name.c_str(), sh.selected_version);

    ImGui::TextUnformatted("Random:");
    CopyableText("random", bytes_to_hex(sh.random));

    ImGui::TextUnformatted("Session ID:");
    CopyableText("session_id",
                 sh.session_id.empty() ? "(empty)" : bytes_to_hex(sh.session_id));

    ImGui::Text("Cipher Suite: %s (0x%04x)", sh.cipher_suite_name.c_str(), sh.cipher_suite);
    ImGui::Text("Compression Method: %u", sh.compression_method);

    ShowExtensionList("Extensions", (void*)&sh.extensions, sh.extensions);
}

static void ShowHandshakeMessage(const HandshakeMessage &msg, int idx)
{
    ImGui::PushID(idx);

    std::string label = msg.hs_type_name + "  (len=" + std::to_string(msg.length) + ")";
    if (msg.truncated) label += " [truncated]";

    if (ImGui::TreeNode(label.c_str()))
    {
        if (msg.truncated)
        {
            ImGui::TextColored(ImVec4(1.0f, 0.5f, 0.0f, 1.0f),
                               "Message truncated — not fully captured");
        }
        else if (msg.client_hello)
        {
            ShowClientHelloDetails(*msg.client_hello);
        }
        else if (msg.server_hello)
        {
            ShowServerHelloDetails(*msg.server_hello);
        }
        else if (msg.new_session_ticket)
        {
            ImGui::Text("Lifetime: %u s", msg.new_session_ticket->lifetime_seconds);
            ImGui::Text("Ticket Length: %u bytes", msg.new_session_ticket->ticket_len);
        }
        else if (msg.finished)
        {
            ImGui::TextUnformatted("Verify Data:");
            CopyableText("verify_data", bytes_to_hex(msg.finished->verify_data));
        }
        else if (msg.hs_type == 11 /* Certificate */)
        {
            ImGui::TextDisabled("Certificate chain present (%u bytes) — see Certificates panel for details",
                                msg.length);
        }
        else
        {
            ImGui::TextDisabled("(no detailed parser for this handshake type)");
        }
        ImGui::TreePop();
    }
    ImGui::PopID();
}

void ShowRecordNode(const TlsRecordInfo &rec, int idx)
{
    ImGui::PushID(idx);

    std::string label = "#" + std::to_string(idx + 1) + "  " + rec.content_type_name +
                        "  " + rec.version_name + "  len=" + std::to_string(rec.length);
    if (rec.truncated) label += "  [truncated]";

    if (ImGui::TreeNode(label.c_str()))
    {
        ImGui::Text("Offset in stream: %zu", rec.offset);
        ImGui::Text("Content Type: %s (%u)", rec.content_type_name.c_str(), rec.content_type);
        ImGui::Text("Version: %s (0x%04x)", rec.version_name.c_str(), rec.version);
        ImGui::Text("Length: %u bytes", rec.length);
        if (rec.captured_length != rec.length)
            ImGui::Text("Captured: %u bytes", rec.captured_length);
        if (rec.truncated)
            ImGui::TextColored(ImVec4(1.0f, 0.5f, 0.0f, 1.0f),
                               "Record truncated — not fully captured");

        if (rec.change_cipher_spec)
        {
            ImGui::Text("ChangeCipherSpec value: %u (%s)",
                        rec.change_cipher_spec->value,
                        rec.change_cipher_spec->valid ? "valid" : "invalid");
        }

        if (rec.alert)
        {
            ImGui::Text("Alert Level: %s", rec.alert->level_name.c_str());
            ImGui::Text("Alert Description: %s", rec.alert->description_name.c_str());
        }

        if (rec.application_data)
        {
            /* Payload is intentionally never shown — it's encrypted   */
            /* application data with no diagnostic value here.          */
            ImGui::TextDisabled("Encrypted Application Data (%u bytes) — payload hidden",
                                rec.application_data->encrypted_len);
        }

        if (!rec.handshake_messages.empty())
        {
            int hidx = 0;
            for (const auto &msg : rec.handshake_messages)
                ShowHandshakeMessage(msg, hidx++);
        }

        ImGui::TreePop();
    }
    ImGui::PopID();
}

static const std::vector<TlsStreamParseResult> &
GetParsedStreamsCached(const std::vector<StreamEntry> &entries, const FlowKey &key)
{
    bool same_flow = cached_stream.is_parsed && (cached_stream.key == key);

    if (!same_flow || entries.size() < cached_stream.cache_parse_result.size())
    {
        cached_stream.key = key;
        cached_stream.streams.clear();
        cached_stream.cache_parse_result.clear();
        cached_stream.is_parsed = true;
    }

    size_t already_parsed = cached_stream.cache_parse_result.size();
    if (already_parsed < entries.size())
    {
        cached_stream.cache_parse_result.reserve(entries.size());
        cached_stream.streams.reserve(entries.size());
        for (size_t i = already_parsed; i < entries.size(); i++)
        {
            cached_stream.cache_parse_result.push_back(ParseTlsStream(entries[i].bytes));
            cached_stream.streams.push_back(entries[i]);
        }
    }

    return cached_stream.cache_parse_result;
}

namespace {
struct ParsedStream {
    const StreamEntry          *entry;
    const TlsStreamParseResult *parsed;
};
}

static void ShowStreamDirection(const char *label, const std::vector<ParsedStream> &entries)
{
    if (!ImGui::TreeNodeEx(label, ImGuiTreeNodeFlags_DefaultOpen))
        return;

    if (entries.empty())
    {
        ImGui::TextDisabled("(no data captured for this direction)");
    }
    else
    {
        for (size_t si = 0; si < entries.size(); si++)
        {
            const StreamEntry &se = *entries[si].entry;
            const TlsStreamParseResult &parsed = *entries[si].parsed;

            ImGui::PushID((int)si);
            ImGui::Text("%s:%u -> %s:%u   (%zu bytes reassembled)",
                        fmt_ip(se.ip_src).c_str(), se.port_src,
                        fmt_ip(se.ip_dst).c_str(), se.port_dst,
                        se.bytes.size());

            if (parsed.records.empty())
            {
                ImGui::TextDisabled("(no complete TLS records)");
            }
            else
            {
                for (size_t ri = 0; ri < parsed.records.size(); ri++)
                    ShowRecordNode(parsed.records[ri], (int)ri);
            }

            if (parsed.has_trailing_bytes)
                ImGui::TextDisabled("(%zu trailing bytes — not yet a complete record)",
                                    parsed.total_bytes - parsed.bytes_consumed);

            ImGui::PopID();
            ImGui::Separator();
        }
    }

    ImGui::TreePop();
}

void ShowStreamView(const std::vector<StreamEntry> &stream_entries)
{
    if (stream_entries.empty())
    {
        ShowStreamDirection("Client -> Server", {});
        ShowStreamDirection("Server -> Client", {});
        return;
    }

    const StreamEntry &first = stream_entries.front();
    FlowKey key = canonical_key(first.ip_src, first.ip_dst,
                                first.port_src, first.port_dst);

    const std::vector<TlsStreamParseResult> &parsed =
        GetParsedStreamsCached(stream_entries, key);

    std::vector<ParsedStream> c2s, s2c;
    for (size_t i = 0; i < stream_entries.size(); i++)
    {
        ParsedStream ps{ &stream_entries[i], &parsed[i] };
        if (stream_entries[i].direction == TLS_DIR_C2S) c2s.push_back(ps);
        else                                            s2c.push_back(ps);
    }

    ShowStreamDirection("Client -> Server", c2s);
    ShowStreamDirection("Server -> Client", s2c);
}