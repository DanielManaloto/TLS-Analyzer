#pragma once
#include <string>
#include <cfloat>
#include "imgui.h"
#include "tls_api.h"

// Copy Text Helpers
static inline void CopyableText(const char *id, const std::string &value)
{
    ImGui::PushID(id);
    ImGui::PushStyleColor(ImGuiCol_FrameBg, ImVec4(0, 0, 0, 0));
    ImGui::PushItemWidth(-FLT_MIN);
    ImGui::InputText("##val",
                      const_cast<char *>(value.c_str()),
                      value.size() + 1,
                      ImGuiInputTextFlags_ReadOnly);
    ImGui::PopItemWidth();
    ImGui::PopStyleColor();
    ImGui::PopID();
}

static inline void CopyableTextMultiline(const char *id, const std::string &value,
                                          float height = 60.0f)
{
    ImGui::PushID(id);
    ImGui::PushStyleColor(ImGuiCol_FrameBg, ImVec4(0, 0, 0, 0));
    ImGui::InputTextMultiline("##val",
                               const_cast<char *>(value.c_str()),
                               value.size() + 1,
                               ImVec2(-FLT_MIN, height),
                               ImGuiInputTextFlags_ReadOnly);
    ImGui::PopStyleColor();
    ImGui::PopID();
}

static inline void WrappedCopyableText(const char *id, const std::string &value)
{
    ImGui::PushID(id);
    ImGui::TextWrapped("%s", value.c_str());
    if (ImGui::BeginPopupContextItem("##copy_ctx"))
    {
        if (ImGui::MenuItem("Copy"))
            ImGui::SetClipboardText(value.c_str());
        ImGui::EndPopup();
    }
    ImGui::PopID();
}

struct traffic_stats {
    uint32_t packets_captured;
    uint32_t packets_dropped;
    uint32_t bytes_captured;
    uint32_t ave_bw;
    uint32_t peak_bw;
};

struct ver_stats {
    uint32_t tls13_count;
    uint32_t tls12_count;
    uint32_t tls11_count;
    uint32_t tls10_count;
    uint32_t ssl_count;
    uint32_t unk_count;
};

struct handshake_stats {
    uint32_t succ_count;
    uint32_t fail_count;
    uint32_t sess_count;
    uint32_t rene_count;
    uint32_t ave_dur;
};


void UpdateData();
void ShowCeritficatePanel();
void ShowDumpPacketPanel();
void ShowRecordPanel();
void ShowRecordCapturePanel();
void ShowServersPanel();
void ShowStreamsPanel();
void ShowStatisticsPanel();