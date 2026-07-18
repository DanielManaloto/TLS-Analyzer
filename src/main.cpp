#include "imgui.h"
#include "imgui_impl_sdl2.h"
#include "imgui_impl_opengl3.h"
#include "imgui_internal.h"

#include <SDL.h>
#include <SDL2/SDL_image.h>

#if defined(IMGUI_IMPL_OPENGL_ES2)
#include <SDL_opengles2.h>
#else
#include <SDL_opengl.h>
#endif

#include <cstdio>
#include <cmath>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

#include "Panels/Panels.h"
#include "IconsFontAwesome6.h"
#include "Session.h"

const int TARGET_FPS = 60;
const Uint32 FRAME_DELAY = 1000 / TARGET_FPS;

Uint32 frameStart;
Uint32 frameTime;

static bool show_certificate_panel     = true;
static bool show_dump_packet_panel     = false;
static bool show_record_panel          = true;
static bool show_record_capture_panel  = true;
static bool show_servers_panel         = true;
static bool show_streams_panel         = true;
static bool show_statistics_panel      = true;
static bool show_settings_panel        = false;

static bool done = false;
static bool layout_initialized = true;
static bool reset_layout = false;

static AppContext g_app_context;

static char g_bpf_filter[256]    = "port 443";
static char g_adapter_name[256]  = "";           // empty => auto-pick
static int  g_snaplen             = 65536;
static bool g_promisc             = true;
static int  g_read_timeout_ms     = 1000;
static bool g_prefer_wifi         = true;
static int  g_traffic_probe_secs  = 5;
static char g_save_dir[256]      = "./data/";
static bool g_save_to_disk        = false;

static void ApplySettingsAndStartCapture()
{
    TLS_ENGINE_CONFIG cfg = TLS_ENGINE_CONFIG_DEFAULTS;

    cfg.bpf_filter         = g_bpf_filter;
    cfg.adapter_name       = g_adapter_name[0] ? g_adapter_name : nullptr;
    cfg.snaplen            = g_snaplen;
    cfg.promisc            = g_promisc ? 1 : 0;
    cfg.read_timeout_ms    = g_read_timeout_ms;
    cfg.prefer_wifi        = g_prefer_wifi ? 1 : 0;
    cfg.traffic_probe_secs = g_traffic_probe_secs;
    cfg.save_dir           = g_save_dir;
    cfg.save_to_disk       = g_save_to_disk ? 1 : 0;

    Session::Start(g_app_context, cfg);
}

static void ShowSettingsWindow()
{
    if (!show_settings_panel)
        return;

    ImGui::SetNextWindowSize(ImVec2(440, 0), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Capture Settings", &show_settings_panel,
                      ImGuiWindowFlags_AlwaysAutoResize))
    {
        bool running = Session::IsRunning();

        if (running)
            ImGui::TextColored(ImVec4(0.35f, 0.85f, 0.35f, 1.0f),
                                "Capture running - stop to edit settings");

        ImGui::BeginDisabled(running);

        ImGui::InputText("BPF Filter", g_bpf_filter, sizeof(g_bpf_filter));
        ImGui::InputText("Adapter Name (blank = auto)", g_adapter_name,
                          sizeof(g_adapter_name));
        ImGui::InputInt("Snap Length", &g_snaplen);
        ImGui::Checkbox("Promiscuous Mode", &g_promisc);
        ImGui::InputInt("Read Timeout (ms)", &g_read_timeout_ms);
        ImGui::Checkbox("Prefer Wi-Fi", &g_prefer_wifi);
        ImGui::InputInt("Traffic Probe (secs)", &g_traffic_probe_secs);
        ImGui::InputText("Save Directory", g_save_dir, sizeof(g_save_dir));
        ImGui::Checkbox("Save Streams To Disk", &g_save_to_disk);

        ImGui::EndDisabled();

        ImGui::Separator();

        if (!running)
        {
            if (ImGui::Button("Start Capture"))
                ApplySettingsAndStartCapture();
        }
        else
        {
            if (ImGui::Button("Stop Capture"))
                Session::Stop();
        }

        ImGui::SameLine();
        if (ImGui::Button("Close"))
            show_settings_panel = false;
    }
    ImGui::End();
}

static void SetupDefaultDockLayout()
{
    ImGuiID dockspace_id = ImGui::GetID("MyDockSpace");

    ImGui::DockBuilderRemoveNode(dockspace_id);

    ImGui::DockBuilderAddNode(
        dockspace_id,
        ImGuiDockNodeFlags_DockSpace);

    ImGui::DockBuilderSetNodeSize(
        dockspace_id,
        ImGui::GetMainViewport()->WorkSize);

    ImGuiID dock_top, dock_bottom;

    ImGui::DockBuilderSplitNode(
        dockspace_id,
        ImGuiDir_Up,
        0.60f,
        &dock_top,
        &dock_bottom);

    ImGuiDockNode* node = ImGui::DockBuilderGetNode(dock_top);
    if (node)
    {
        node->LocalFlags |=
            ImGuiDockNodeFlags_HiddenTabBar |
            ImGuiDockNodeFlags_NoTabBar |
            ImGuiDockNodeFlags_NoDockingOverMe;
    }

    ImGui::DockBuilderDockWindow("Records capture", dock_top);

    ImGui::DockBuilderDockWindow("Certificates", dock_bottom);
    ImGui::DockBuilderDockWindow("Servers", dock_bottom);
    ImGui::DockBuilderDockWindow("Statistics", dock_bottom);
    ImGui::DockBuilderDockWindow("Streams", dock_bottom);
    ImGui::DockBuilderDockWindow("Record", dock_bottom);

    ImGui::DockBuilderFinish(dockspace_id);
}

static void ShowDockSpace()
{
    ImGuiWindowFlags window_flags =
        ImGuiWindowFlags_MenuBar |
        ImGuiWindowFlags_NoDocking;

    const ImGuiViewport* viewport = ImGui::GetMainViewport();

    ImGui::SetNextWindowPos(viewport->WorkPos);
    ImGui::SetNextWindowSize(viewport->WorkSize);
    ImGui::SetNextWindowViewport(viewport->ID);

    window_flags |= ImGuiWindowFlags_NoTitleBar;
    window_flags |= ImGuiWindowFlags_NoCollapse;
    window_flags |= ImGuiWindowFlags_NoResize;
    window_flags |= ImGuiWindowFlags_NoMove;
    window_flags |= ImGuiWindowFlags_NoBringToFrontOnFocus;
    window_flags |= ImGuiWindowFlags_NoNavFocus;

    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);

    ImGui::Begin("DockSpace", nullptr, window_flags);

    ImGui::PopStyleVar(2);

    ImGuiID dockspace_id = ImGui::GetID("MyDockSpace");

    ImGui::DockSpace(dockspace_id, ImVec2(0.0f, 0.0f));

    if (layout_initialized)
    {
        layout_initialized = false;
        SetupDefaultDockLayout();
    }

    if (reset_layout)
    {
        reset_layout = false;
        ImGui::ClearIniSettings();

        SetupDefaultDockLayout();
    }

    if (ImGui::BeginMenuBar())
    {
        if (ImGui::BeginMenu("File"))
        {
            ImGui::MenuItem("Open...", "Ctrl+O");
            ImGui::MenuItem("Save", "Ctrl+S");

            if (ImGui::MenuItem("Close", "Ctrl+W"))
                done = true;

            ImGui::EndMenu();
        }

        if (ImGui::BeginMenu("View"))
        {
            ImGui::MenuItem("Certificates", nullptr, &show_certificate_panel);
            ImGui::MenuItem("Stream", nullptr, &show_streams_panel);
            ImGui::MenuItem("Statistics", nullptr, &show_statistics_panel);
            ImGui::MenuItem("Records", nullptr, &show_record_panel);
            ImGui::MenuItem("Servers", nullptr, &show_servers_panel);
            

            if (ImGui::MenuItem("Reset Layout"))
                reset_layout = true;

            ImGui::EndMenu();
        }

        if (ImGui::BeginMenu("Capture"))
        {
            if (ImGui::MenuItem("Settings..."))
                show_settings_panel = true;

            ImGui::Separator();

            bool running = Session::IsRunning();

            if (ImGui::MenuItem("Start Capture", nullptr, false, !running))
                ApplySettingsAndStartCapture();

            if (ImGui::MenuItem("Stop Capture", nullptr, false, running))
                Session::Stop();

            ImGui::EndMenu();
        }

        ImGui::EndMenuBar();
    }

    ImGui::End();
}


int main(int, char**)
{
    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER | SDL_INIT_GAMECONTROLLER) != 0)
    {
        printf("Error: %s\n", SDL_GetError());
        return 1;
    }


    const char* glsl_version = "#version 130";

    SDL_GL_SetAttribute(SDL_GL_CONTEXT_FLAGS, 0);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK,
                        SDL_GL_CONTEXT_PROFILE_CORE);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 0);

    SDL_GL_SetAttribute(SDL_GL_DOUBLEBUFFER, 1);
    SDL_GL_SetAttribute(SDL_GL_DEPTH_SIZE, 24);
    SDL_GL_SetAttribute(SDL_GL_STENCIL_SIZE, 8);

    float main_scale =
        ImGui_ImplSDL2_GetContentScaleForDisplay(0);

    SDL_WindowFlags window_flags =
        (SDL_WindowFlags)(
            SDL_WINDOW_OPENGL |
            SDL_WINDOW_RESIZABLE |
            SDL_WINDOW_ALLOW_HIGHDPI);

    SDL_Window* window =
        SDL_CreateWindow(
            "TLS Analyzer",
            SDL_WINDOWPOS_CENTERED,
            SDL_WINDOWPOS_CENTERED,
            (int)(920 * main_scale),
            (int)(600 * main_scale),
            window_flags);

    if (!(IMG_Init(IMG_INIT_PNG) & IMG_INIT_PNG))
    {
        printf("SDL_image initialization failed: %s\n", IMG_GetError());
    }

    SDL_Surface* icon = IMG_Load("assets/TLS_ANALYZER_LOGO.png");
    if (icon)
    {
        SDL_SetWindowIcon(window, icon);
        SDL_FreeSurface(icon);
    }
    else
    {
        printf("Failed to load icon: %s\n", IMG_GetError());
    }

    if (!window)
    {
        printf("Error: %s\n", SDL_GetError());
        return 1;
    }

    SDL_GLContext gl_context =
        SDL_GL_CreateContext(window);

    SDL_GL_MakeCurrent(window, gl_context);
    SDL_GL_SetSwapInterval(0);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();

    ImGuiIO& io = ImGui::GetIO();

    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;

    ImGui::StyleColorsDark();

    ImGuiStyle& style = ImGui::GetStyle();
    style.ScaleAllSizes(main_scale);
    style.FontScaleDpi = main_scale;

    ImGui_ImplSDL2_InitForOpenGL(window, gl_context);
    ImGui_ImplOpenGL3_Init(glsl_version);

    ImVec4 clear_color =
        ImVec4(0.45f, 0.55f, 0.60f, 1.00f);

    io.Fonts->AddFontFromFileTTF("fonts/Roboto-Regular.ttf", 17.0f);

    ImFontConfig config;
    config.MergeMode = true;
    config.PixelSnapH = true;

    static const ImWchar icon_ranges[] =
    {
    ICON_MIN_FA,
    ICON_MAX_FA,
    0
    };

    io.Fonts->AddFontFromFileTTF(
    "fonts/fa-solid-900.ttf",
    18.0f,
    &config,
    icon_ranges
    );


while (!done)
    {

        frameStart = SDL_GetTicks();

        SDL_Event event;
        while (SDL_PollEvent(&event))
        {
            ImGui_ImplSDL2_ProcessEvent(&event);

            if (event.type == SDL_QUIT)
                done = true;

            if (event.type == SDL_WINDOWEVENT &&
                event.window.event == SDL_WINDOWEVENT_CLOSE &&
                event.window.windowID == SDL_GetWindowID(window))
            {
                done = true;
            }
        }

        if (SDL_GetWindowFlags(window) & SDL_WINDOW_MINIMIZED)
        {
            SDL_Delay(10);
            continue;
        }

        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplSDL2_NewFrame();
        ImGui::NewFrame();

        if (ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_W))
        {
            done = true;
        }

        ShowDockSpace();
        UpdateData();
        if (show_certificate_panel)    ShowCeritficatePanel();
        if (show_dump_packet_panel)    ShowDumpPacketPanel();
        if (show_record_panel)         ShowRecordPanel();
        if (show_record_capture_panel) ShowRecordCapturePanel();
        if (show_servers_panel)        ShowServersPanel();
        if (show_streams_panel)        ShowStreamsPanel();
        if (show_statistics_panel)     ShowStatisticsPanel();
        ShowSettingsWindow();

        ImGui::Render();

        glViewport(
            0,
            0,
            (int)io.DisplaySize.x,
            (int)io.DisplaySize.y);

        glClearColor(
            clear_color.x * clear_color.w,
            clear_color.y * clear_color.w,
            clear_color.z * clear_color.w,
            clear_color.w);

        glClear(GL_COLOR_BUFFER_BIT);

        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());

        SDL_GL_SwapWindow(window);

        frameTime = SDL_GetTicks() - frameStart;
        if (FRAME_DELAY > frameTime)
        {
            SDL_Delay(FRAME_DELAY - frameTime);
        }
    }
    
    if (Session::IsRunning())
        Session::Stop();

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplSDL2_Shutdown();
    ImGui::DestroyContext();

    SDL_GL_DeleteContext(gl_context);
    SDL_DestroyWindow(window);
    SDL_Quit();

    return 0;
}