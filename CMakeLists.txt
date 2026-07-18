cmake_minimum_required(VERSION 3.18)

project(main LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

# ----------------------------------------------------------
# Directories
# ----------------------------------------------------------

set(NPCAP_DIR "${CMAKE_SOURCE_DIR}/dependencies/npcap-sdk-1.16")
set(IMGUI_DIR "${CMAKE_SOURCE_DIR}/dependencies/imgui-docking")

# ----------------------------------------------------------
# Fetch ImGui (Docking ZIP)
# ----------------------------------------------------------

if(NOT EXISTS "${IMGUI_DIR}/imgui.h")
    message(STATUS "Downloading ImGui docking...")

    file(MAKE_DIRECTORY "${CMAKE_SOURCE_DIR}/dependencies")

    file(DOWNLOAD
        "https://github.com/ocornut/imgui/archive/refs/heads/docking.zip"
        "${CMAKE_SOURCE_DIR}/dependencies/imgui.zip"
        SHOW_PROGRESS
        STATUS DOWNLOAD_STATUS
    )

    list(GET DOWNLOAD_STATUS 0 DOWNLOAD_RESULT)

    if(NOT DOWNLOAD_RESULT EQUAL 0)
        message(FATAL_ERROR "Failed to download ImGui.")
    endif()

    file(ARCHIVE_EXTRACT
        INPUT "${CMAKE_SOURCE_DIR}/dependencies/imgui.zip"
        DESTINATION "${CMAKE_SOURCE_DIR}/dependencies"
    )

    file(REMOVE "${CMAKE_SOURCE_DIR}/dependencies/imgui.zip")
endif()
# ----------------------------------------------------------
# Download Npcap SDK
# ----------------------------------------------------------

if(NOT EXISTS "${NPCAP_DIR}/Include/pcap.h")
    message(STATUS "Downloading Npcap SDK...")

    file(MAKE_DIRECTORY "${NPCAP_DIR}")

    file(DOWNLOAD
        "https://npcap.com/dist/npcap-sdk-1.16.zip"
        "${NPCAP_DIR}/npcap-sdk.zip"
        SHOW_PROGRESS
        STATUS DOWNLOAD_STATUS
    )

    list(GET DOWNLOAD_STATUS 0 DOWNLOAD_RESULT)

    if(NOT DOWNLOAD_RESULT EQUAL 0)
        message(FATAL_ERROR "Failed to download Npcap SDK.")
    endif()

    file(ARCHIVE_EXTRACT
        INPUT "${NPCAP_DIR}/npcap-sdk.zip"
        DESTINATION "${NPCAP_DIR}"
    )

    file(REMOVE "${NPCAP_DIR}/npcap-sdk.zip")
endif()

# ----------------------------------------------------------
# Sources
# ----------------------------------------------------------

set(SOURCES
    src/main.cpp
    src/Session.cpp
    src/Parser.cpp
    src/Panels/Panels.cpp
    src/Panels/PanelDetails.cpp

    src/backend/tls_engine.c
    src/backend/tls_session.c
    src/backend/tls_capture.c

    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui_draw.cpp
    ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp
    ${IMGUI_DIR}/backends/imgui_impl_sdl2.cpp
    ${IMGUI_DIR}/backends/imgui_impl_opengl3.cpp
)

add_executable(main ${SOURCES})

# ----------------------------------------------------------
# Include Directories
# ----------------------------------------------------------

target_include_directories(main PRIVATE
    include
    src
    src/backend

    ${IMGUI_DIR}
    ${IMGUI_DIR}/backends

    ${NPCAP_DIR}/Include
)

# ----------------------------------------------------------
# Compiler Options
# ----------------------------------------------------------

target_compile_options(main PRIVATE
    -Wall
    -g
)

# ----------------------------------------------------------
# Dependencies (MSYS2)
# ----------------------------------------------------------

find_package(PkgConfig REQUIRED)

pkg_check_modules(SDL2 REQUIRED sdl2)
pkg_check_modules(SDL2_IMAGE REQUIRED SDL2_image)
pkg_check_modules(OPENSSL REQUIRED openssl)

target_include_directories(main PRIVATE
    ${SDL2_INCLUDE_DIRS}
    ${SDL2_IMAGE_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)

target_link_directories(main PRIVATE
    ${SDL2_LIBRARY_DIRS}
    ${SDL2_IMAGE_LIBRARY_DIRS}
    ${OPENSSL_LIBRARY_DIRS}

    ${NPCAP_DIR}/Lib/x64
)

target_link_libraries(main PRIVATE
    ${SDL2_LIBRARIES}
    ${SDL2_IMAGE_LIBRARIES}
    ${OPENSSL_LIBRARIES}

    wpcap
    Packet

    opengl32
    gdi32
    imm32
    ws2_32
)

# ----------------------------------------------------------
# Output Directory
# ----------------------------------------------------------

set_target_properties(main PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/debug"
)