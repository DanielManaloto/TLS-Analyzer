#include "imgui.h"
#include "imgui_impl_sdl2.h"
#include "imgui_impl_opengl3.h"

#include <cstdio>
#include <vector>
#include <chrono>
#include <optional>

#include "Panels.h"
#include "Session.h"
#include "PanelDetails.h"
#include "tls_api.h"
#include "IconsFontAwesome6.h"


static std::chrono::steady_clock::time_point start_time;
static std::chrono::steady_clock::time_point end_time;

static ver_stats        VersionStats;
static traffic_stats    TrafficStats;
static handshake_stats  HandshakeStats;

static bool isRunning = false;
static AppContext app;

static TLS_ENGINE_STATS stats;
static std::vector<RecordEntry> records;
static std::optional<RecordEntry> selected_record;
static TlsRecordInfo parsed_record;
static std::vector<StreamEntry> streams;
static std::vector<TlsStreamParseResult> parsed_streams;


static int records_size;
static int prev_size;
static int selected_row = -1;
static int prev_selected = -2;
static int cachedSelection = -1;

static bool new_record = false;

void UpdateData() {
    if (isRunning) {    
        stats = GetStats();
        records = GetRecords();
        records_size = records.size();

        for (int i = prev_size; i < records_size; ++i)
        {
            TrafficStats.bytes_captured += records[i].record_len;
            switch (records[i].tls_version)
            {
            case 0x0304: VersionStats.tls13_count+=1; break;
            case 0x0303: VersionStats.tls12_count+=1; break;
            case 0x0302: VersionStats.tls11_count+=1; break;
            case 0x0301: VersionStats.tls10_count+=1; break;
            case 0x0300: VersionStats.ssl_count+=1;   break;
            default:     VersionStats.unk_count+=1;   break;
            }
        }
        new_record = records_size > prev_size;
        prev_size = records_size;
    }
}

static void reset_counters(){
    VersionStats = {};
    TrafficStats = {};
    HandshakeStats = {};
    prev_size = 0;
    records_size = 0;
}


void ShowCeritficatePanel() {

    ImGui::Begin("Certificates");
    static ImGuiTableFlags flags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable;

    if (ImGui::BeginTable("CertificatesTable", 6, flags)) {
        ImGui::TableSetupColumn("Subject");
        ImGui::TableSetupColumn("Public Key");
        ImGui::TableSetupColumn("Issuer");
        ImGui::TableSetupColumn("Serial No.");
        ImGui::TableSetupColumn("Validity Period");
        ImGui::TableSetupColumn("SAN");
        ImGui::TableHeadersRow();

        int cert_idx = 0;
        for (const auto& cert : GetAllCertificates()) {
            ImGui::PushID(cert_idx++);
            ImGui::TableNextRow();

            ImGui::TableNextColumn();
            WrappedCopyableText("subject", cert.subject);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Right Click to copy");

            ImGui::TableNextColumn();
            WrappedCopyableText("pubkey", cert.publicKeyInfo);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Right Click to copy");

            ImGui::TableNextColumn();
            WrappedCopyableText("issuer", cert.issuer);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Right Click to copy");

            ImGui::TableNextColumn();
            WrappedCopyableText("serial", cert.serial);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Right Click to copy");

            ImGui::TableNextColumn();
            WrappedCopyableText("validity",
                cert.notBefore + " \nTo\n" + cert.notAfter);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Right Click to copy");

            ImGui::TableNextColumn();
            WrappedCopyableText("san", cert.san);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Right Click to copy");

            ImGui::PopID();
        }

        ImGui::EndTable();


    }
    ImGui::End();
}

void ShowServersPanel(){

    ImGui::Begin("Servers");
    static ImGuiTableFlags flags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable;

    if (ImGui::BeginTable("ServersTable", 6, flags)) {
        ImGui::TableSetupColumn("IP");
        ImGui::TableSetupColumn("SNI");
        ImGui::TableSetupColumn("Session Attempts");
        ImGui::TableSetupColumn("Record Count");
        ImGui::TableSetupColumn("Bytes Sent");
        ImGui::TableSetupColumn("Bytes Received");
        ImGui::TableHeadersRow();

        int server_idx = 0;
        for (const auto& server : GetServerList()) {
            ImGui::PushID(server_idx++);
            ImGui::TableNextRow();

            ImGui::TableNextColumn();
            CopyableText("ip", fmt_ip(server.server_ip));

            ImGui::TableNextColumn();
            CopyableText("sni", server.sni);

            ImGui::TableNextColumn();
            ImGui::TextWrapped("%d", server.session_attempts);

            ImGui::TableNextColumn();
            ImGui::TextWrapped("%d", server.record_count);

            ImGui::TableNextColumn();
            ImGui::TextWrapped("%d", server.bytes_sent);

            ImGui::TableNextColumn();
            ImGui::TextWrapped("%d", server.bytes_received);

            ImGui::PopID();
        }

        ImGui::EndTable();


    }
    ImGui::End();

}
void ShowDumpPacketPanel(){}

void ShowStreamsPanel()
{
    ImGui::Begin("Streams");

    if (selected_row < 0 || streams.empty())
    {
        ImGui::TextDisabled("Select a record in the Records window to inspect its stream.");
    }
    else
    {   
        if (ImGui::Button("Copy All"))
            ImGui::LogToClipboard(9);

        ShowStreamView(streams);

        ImGui::LogFinish();

    }

    ImGui::End();
}

void ShowRecordPanel(){

    ImGui::Begin("Record");

    if (selected_row < 0 || !selected_record)
    {
        ImGui::TextDisabled("Select a record in the Records Capture window to inspect its stream.");
    }
    else
    {
        if (ImGui::Button("Copy All"))
            ImGui::LogToClipboard(9);

        const RecordEntry& opt_record = *selected_record;
        if (cachedSelection != selected_row)
        {
            parsed_record =
                ParseTlsRecord(opt_record.bytes.data(),
                            opt_record.bytes.size());

            cachedSelection = selected_row;
        }

        ShowRecordNode(parsed_record,0);

        ImGui::LogFinish(); 
    }
    ImGui::End();
    
}

void ShowRecordCapturePanel()
{
    static bool scroll_to_selected = false;

    ImGui::Begin("Records capture");

    if (ImGui::Button(isRunning ? ICON_FA_STOP : ICON_FA_PLAY, ImVec2(25, 25)))
    {
        if (!isRunning)
        {
            reset_counters();
            Session::Start(app);
            isRunning = true;
            start_time = std::chrono::steady_clock::now();
        }
        else
        {
            Session::Stop();
            isRunning = false;
            end_time = std::chrono::steady_clock::now();
        }
    }

    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("%s", isRunning ? "Stop Capture" : "Start Capture");

    ImGui::SameLine();

    const char* icons[] =
    {
        ICON_FA_ANGLE_LEFT,
        ICON_FA_ANGLE_RIGHT,
        ICON_FA_ANGLE_UP,
        ICON_FA_ANGLE_DOWN
    };

    const char* tooltips[] =
    {
        "Previous Record",
        "Next Record",
        "First Record",
        "Last Record"
    };

    for (int i = 0; i < IM_ARRAYSIZE(icons); i++)
    {
        if (ImGui::Button(icons[i], ImVec2(25, 25)))
        {
            switch (i)
            {
            case 0: // Previous
                if (selected_row > 0)
                {
                    selected_row--;
                    scroll_to_selected = true;
                }
                break;

            case 1: // Next
                if (selected_row < (int)records_size - 1)
                {
                    selected_row++;
                    scroll_to_selected = true;
                }
                break;

            case 2: // First
                if (!records.empty())
                {
                    selected_row = 0;
                    scroll_to_selected = true;
                }
                break;

            case 3: // Last
                if (!records.empty())
                {
                    selected_row = (int)records_size - 1;
                    scroll_to_selected = true;
                }
                break;
            }

            // Update streams after changing selection
            if (!records.empty() && prev_selected != selected_row )
            {
                streams = FindStreamsFor(records[selected_row]);
                selected_record = FindRecordFor(records[selected_row]);
                prev_selected = selected_row;
            }
            
            prev_selected = selected_row;
        }

        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("%s", tooltips[i]);

        if (i != IM_ARRAYSIZE(icons) - 1)
            ImGui::SameLine();
    }
    ImGuiTableFlags table_flags =
        ImGuiTableFlags_Borders |
        ImGuiTableFlags_RowBg |
        ImGuiTableFlags_Resizable |
        ImGuiTableFlags_ScrollY |
        ImGuiTableFlags_ScrollX;

    if (ImGui::BeginTable("table1", 6, table_flags))
    {
        ImGui::TableSetupColumn("No.", ImGuiTableColumnFlags_WidthFixed, 80.0f);
        ImGui::TableSetupColumn("Destination", ImGuiTableColumnFlags_WidthFixed, 275.0f);
        ImGui::TableSetupColumn("TLS Type", ImGuiTableColumnFlags_WidthFixed, 100.0f);
        ImGui::TableSetupColumn("Version", ImGuiTableColumnFlags_WidthFixed, 80.0f);
        ImGui::TableSetupColumn("Len", ImGuiTableColumnFlags_WidthFixed, 80.0f);
        ImGui::TableSetupColumn("Info", ImGuiTableColumnFlags_WidthFixed, 300.0f);

        ImGui::TableHeadersRow();

        for (int i = 0; i < records_size; i++)
        {
            const auto& rec = records[i];

            bool selected = (selected_row == (int)i);

            ImGui::TableNextRow();

            if (selected)
            {
                ImGui::TableSetBgColor(
                    ImGuiTableBgTarget_RowBg0,
                    ImGui::GetColorU32(ImGuiCol_Header));
            }

            ImGui::TableSetColumnIndex(0);

            if (ImGui::Selectable(
                    ("##row" + std::to_string(i)).c_str(),
                    selected,
                    ImGuiSelectableFlags_SpanAllColumns))
            {
                selected_row = (int)i;
                scroll_to_selected = true;

                if (!records.empty() && prev_selected != selected_row )
                {
                    streams = FindStreamsFor(records[selected_row]);
                    selected_record = FindRecordFor(records[selected_row]);
                    prev_selected = selected_row;
                }
                
                prev_selected = selected_row;
            }


            if (selected && scroll_to_selected)
            {
                ImGui::SetScrollHereY(0.5f);
                scroll_to_selected = false;
            }

            ImGui::SameLine();

            ImGui::TableSetColumnIndex(0);
            ImGui::Text("%u", i + 1);

            ImGui::TableSetColumnIndex(1);
            ImGui::Text("%s -> %s",
                fmt_ip(rec.ip_src).c_str(),
                fmt_ip(rec.ip_dst).c_str());

            ImGui::TableSetColumnIndex(2);
            ImGui::Text("%s", tls_content_type(rec.content_type));

            ImGui::TableSetColumnIndex(3);
            ImGui::Text("%s", tls_version_name(rec.tls_version));

            ImGui::TableSetColumnIndex(4);
            ImGui::Text("%u", rec.record_len);

            ImGui::TableSetColumnIndex(5);
            ImGui::Text("[%u -> %u] %s",
                rec.port_src,
                rec.port_dst,
                rec.content_type == 22 ? handshake_type_name(rec.hs_type) : "");
        }

        ImGui::EndTable();
    }

    ImGui::End();
}


void ShowStatisticsPanel()
{
    auto duration = isRunning
        ? std::chrono::steady_clock::now() - start_time
        : end_time - start_time;

    auto seconds = std::chrono::duration_cast<std::chrono::seconds>(duration).count();

    constexpr float VALUE_POS = 420.0f; // X position where all values begin

    ImGui::Begin("Statistics");

    if (ImGui::TreeNode("Traffic Statistics"))
    {
        ImGui::Text("Packets Seen");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%llu", stats.packets_seen);

        ImGui::Text("TLS Records");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%llu", records.size());

        ImGui::Text("Bytes Captured");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%llu", (unsigned long long)TrafficStats.bytes_captured);

        ImGui::Text("Capture Duration");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%lld s", static_cast<long long>(seconds));

        ImGui::TreePop();
    }

    if (ImGui::TreeNode("Version Statistics"))
    {
        ImGui::Text("TLS Count 1.3");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%d", VersionStats.tls13_count);

        ImGui::Text("TLS Count 1.2");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%d", VersionStats.tls12_count);

        ImGui::Text("TLS Count 1.1");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%d", VersionStats.tls11_count);

        ImGui::Text("TLS Count 1.0");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%d", VersionStats.tls10_count);

        ImGui::Text("SSL Count");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%d", VersionStats.ssl_count);

        ImGui::Text("Unknown Count");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%d", VersionStats.unk_count);

        ImGui::TreePop();
    }

    if (ImGui::TreeNode("Session Statistics"))
    {
        ImGui::Text("Active Sessions");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%d", stats.active_sessions);

        ImGui::Text("Completed Sessions");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%d", stats.completed_sessions);

        ImGui::Text("Successful Handshakes");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%d", stats.handshake_success);

        ImGui::Text("Failed Handshakes");
        ImGui::SameLine(VALUE_POS);
        ImGui::Text("%d", stats.handshake_fail);

        ImGui::TreePop();
    }

    ImGui::End();
}