PROJECT = main

CXX = g++
CC  = gcc

IMGUI_DIR   = dependencies/imgui-docking
NPCAP_DIR   = dependencies/npcap-sdk-1.16
BACKEND_DIR = src/backend

NPCAP_DIR = dependencies/npcap-sdk-1.16
NPCAP_URL = https://npcap.com/dist/npcap-sdk-1.16.zip

SRC = \
    src/main.cpp \
    src/Session.cpp \
    src/Parser.cpp \
    src/Panels/Panels.cpp \
    src/Panels/PanelDetails.cpp \
    $(BACKEND_DIR)/tls_engine.c \
    $(BACKEND_DIR)/tls_session.c \
    $(BACKEND_DIR)/tls_capture.c \
    $(IMGUI_DIR)/imgui.cpp \
    $(IMGUI_DIR)/imgui_draw.cpp \
    $(IMGUI_DIR)/imgui_tables.cpp \
    $(IMGUI_DIR)/imgui_widgets.cpp \
    $(IMGUI_DIR)/backends/imgui_impl_sdl2.cpp \
    $(IMGUI_DIR)/backends/imgui_impl_opengl3.cpp

BUILD_DIR = build/debug
TARGET = $(BUILD_DIR)/$(PROJECT).exe

CPP_SRCS := $(filter %.cpp,$(SRC))
C_SRCS   := $(filter %.c,$(SRC))

OBJS := \
    $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(CPP_SRCS)) \
    $(patsubst %.c,$(BUILD_DIR)/%.o,$(C_SRCS))

INCLUDES = \
    -Iinclude \
    -Isrc \
    -Isrc/backend \
    -I$(IMGUI_DIR) \
    -I$(IMGUI_DIR)/backends \
    -I$(NPCAP_DIR)/Include

CXXFLAGS = -std=c++17 -g -Wall $(INCLUDES)
CXXFLAGS += `pkg-config --cflags sdl2 SDL2_image`

CFLAGS = -g -Wall $(INCLUDES)
CFLAGS += `pkg-config --cflags sdl2 SDL2_image`

LIBS = \
    -lgdi32 \
    -lopengl32 \
    -limm32

LIBS += `pkg-config --static --libs sdl2 SDL2_image`

LIBS += \
    -L$(NPCAP_DIR)/Lib/x64 \
    -lwpcap \
    -lPacket \
    -lws2_32 \
    -lssl \
    -lcrypto

all: deps $(TARGET)

#
# Dependencies
#

deps: $(IMGUI_DIR) $(NPCAP_DIR)

$(IMGUI_DIR):
	@echo "Cloning ImGui docking branch..."
	@mkdir -p dependencies
	git clone -b docking https://github.com/ocornut/imgui.git $(IMGUI_DIR)

$(NPCAP_ZIP):
	@echo "Downloading Npcap SDK..."
	@mkdir -p dependencies
	curl -L $(NPCAP_URL) -o $(NPCAP_ZIP)

$(NPCAP_DIR):
	@echo "Installing Npcap SDK..."
	@mkdir -p $(NPCAP_DIR)
	curl -L $(NPCAP_URL) -o $(NPCAP_DIR)/npcap-sdk.zip
	unzip -q -o $(NPCAP_DIR)/npcap-sdk.zip -d $(NPCAP_DIR)
	rm -f $(NPCAP_DIR)/npcap-sdk.zip
    
#
# Build
#

$(TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(CXX) -o $@ $(OBJS) $(LIBS)

$(BUILD_DIR)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -rf build/*

distclean: clean
	rm -rf $(IMGUI_DIR)
	rm -rf $(NPCAP_DIR)
	rm -f $(NPCAP_ZIP)

run: all
	./$(TARGET)

.PHONY: all deps clean distclean run