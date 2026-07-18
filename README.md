<div align="center">

# TLS Analyzer

**A from-scratch, live TLS handshake inspector — built to learn packet capture, protocol
parsing, and systems programming from the wire up.**

![C](https://img.shields.io/badge/backend-C11-3182ce)
![C++](https://img.shields.io/badge/frontend-C%2B%2B17-c05621)
![Dear ImGui](https://img.shields.io/badge/UI-Dear%20ImGui-38a169)
![Build](https://img.shields.io/badge/build-Make%20%7C%20CMake-9c4221)
![Platform](https://img.shields.io/badge/platform-Windows%20%28MSYS2%2FMinGW%29-0078d7)
![Status](https://img.shields.io/badge/status-educational%20%2F%20WIP-e0c15b)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

</div>

<p align="center">
  <img src="assets/Capture1.PNG" alt="TLS Analyzer screenshot placeholder" width="850">
</p>

---

## About this project

This is a personal, educational project. I built it to get hands-on with things that are
easy to *read about* but only really click once you've implemented them yourself:

- how a TLS handshake actually looks on the wire, byte by byte
- how TCP streams get reassembled out of out-of-order, arbitrarily-sized segments
- how to design a clean C API boundary between a low-level capture engine and a
  higher-level application
- how an immediate-mode GUI (Dear ImGui) is structured and driven every frame
- general C/C++ interop, threading, and memory-ownership discipline

It is **not** a production security tool, not a replacement for Wireshark, and it does
**not** decrypt traffic. It only ever looks at what's visible on the wire: handshake
metadata, cipher negotiation, SNI, and — for TLS 1.2 and below — the plaintext
certificate chain. `ApplicationData` payloads are always treated as opaque and are
never inspected.

If you're learning networking or systems programming and want a project to poke at,
fork, or read through, this is meant to be approachable for that.

---

## Features

- **Live packet capture** via libpcap/Npcap, with automatic adapter selection
  (probes candidate adapters for real traffic before committing to one, with a
  configurable preference for Wi-Fi vs. Ethernet)
- **Configurable BPF filter**, snap length, promiscuous mode, and read timeout
- **Per-flow TCP reassembly**, including an out-of-order segment buffer, so TLS
  records that span multiple packets (or arrive out of order) are still parsed correctly
- **Per-record live inspection** — every TLS record is surfaced as it's parsed off the
  wire, before the session even finishes
- **Structured handshake parsing**, including:
  - `ClientHello` — SNI, cipher suites, supported groups, signature algorithms,
    ALPN protocols, supported TLS versions, and raw extension listing
  - `ServerHello` — negotiated cipher suite, session ID, and the *real* negotiated
    version (TLS 1.3's `supported_versions` extension vs. the legacy version field)
  - `NewSessionTicket`, `Finished`, `Alert`, `ChangeCipherSpec`
- **Certificate chain extraction** (TLS ≤ 1.2, where certificates are sent in the
  clear) — subject, issuer, serial number, validity window, public key algorithm/size,
  and Subject Alternative Names, parsed with OpenSSL's X.509 API
- **Server-centric view** — traffic aggregated by server IP with SNI, session attempt
  count, record count, and bytes sent/received per direction
- **Session statistics** — packets seen, TLS records parsed, active/completed sessions
- **Dockable multi-panel GUI** (Certificates, Servers, Records, Record detail, Streams,
  Statistics) built with Dear ImGui + SDL2 + OpenGL3

---

## Architecture

The project is intentionally split into two halves with a narrow, plain-C boundary
between them: a **capture engine** that never leaks pcap/session internals outward,
and a **C++ frontend** that never touches raw packets directly.

<p align="center">
  <img src="assets/architecture-diagram.svg" alt="Architecture diagram" width="900">
</p>

**Pipeline, in order:**

1. `pcap_loop()` hands each raw frame to the packet handler.
2. `tls_handler()` (`tls_capture.c`) strips Ethernet/VLAN headers, validates the IPv4 +
   TCP headers, and builds a canonical flow key.
3. The session table (`tls_session.h`) finds or creates a `TLS_SESSION` for that flow,
   feeds the new bytes into the correct half-stream, and buffers anything that arrived
   out of order.
4. `session_drain()` walks the reassembled bytes and, whenever a *complete* TLS record
   is available, hands it to the record parser.
5. Two callbacks fire independently:
   - **`tls_record_cb`** — once per parsed record, synchronously, for live visibility.
   - **`tls_stream_cb`** — once per direction, when a session tears down (double FIN,
     RST, or explicit flush), with the fully reassembled stream bytes.
6. On the C++ side, `Session.cpp` receives both callbacks and copies the data into
   thread-safe stores (records, streams, servers, certificates) that the render thread
   can safely read.
7. `Parser.cpp` does the "expensive"/structured parsing used purely for display —
   walking the handshake message tree and, separately, scanning reassembled streams
   for `Certificate` messages to decode with OpenSSL.
8. `Panels.cpp` / `PanelDetails.cpp` render everything through Dear ImGui, once per
   frame, entirely decoupled from the capture thread.

---

## Project structure

This is the actual on-disk layout, as wired up by `Makefile` / `CMakeLists.txt`:

```
.
├── include/                        # Extra public include path (-Iinclude)
│
├── src/
│   ├── main.cpp                     # SDL2 + OpenGL3 + ImGui bootstrap, dockspace, main loop
│   ├── Session.cpp / Session.h      # Bridges engine callbacks → thread-safe UI-facing data stores
│   ├── Parser.cpp / Parser.h        # Structured handshake parsing for display + X.509 extraction
│   │
│   ├── Panels/
│   │   ├── Panels.cpp / Panels.h            # Top-level panels: Records, Servers, Certificates, Statistics
│   │   └── PanelDetails.cpp / PanelDetails.h # Drill-down views: parsed record tree, stream view
│   │
│   └── backend/                     # The C capture engine, no C++ in sight
│       ├── tls_api.h                 # Public API surface — the ONLY header the frontend includes
│       ├── tls_engine.c              # Engine lifecycle, adapter auto-pick, the pcap loop itself
│       ├── tls_engine_internal.h     # Internal engine state — never included by the frontend
│       ├── tls_capture.c / .h        # Ethernet → IP → TCP demux, entry point: tls_handler()
│       ├── tls_session.c / .h        # Flow table, TCP reassembly, out-of-order buffering
│       ├── iphdr.h                   # Wire-format structs (Ethernet/VLAN/IPv4/IPv6/TCP/UDP/TLS header)
│       └── misc.h                    # Npcap DLL loader helper (Windows)
│
├── dependencies/                    # Vendored deps — auto-fetched by both Makefile and CMakeLists.txt
│   ├── imgui-docking/                # Dear ImGui, docking branch (not committed; see below)
│   └── npcap-sdk-1.16/               # Vendored Npcap SDK — Include/ and Lib/x64/ (not committed; see below)
│
├── fonts/                           # Roboto-Regular.ttf, fa-solid-900.ttf + their license files (vendored)
├── Makefile                         # Primary build: g++ / gcc + pkg-config, MSYS2/MinGW
├── CMakeLists.txt                   # Equivalent CMake build
└── assets/                          # Images used in this README
```

> `tls_session.c` holds the reassembly/session-table logic declared in `tls_session.h`.

Build output lands in `build/debug/main.exe` either way — `build/debug/` from the
Makefile, `${CMAKE_BINARY_DIR}/debug` from CMake.

---

## Requirements

The build is currently **Windows-only**, targeting an [MSYS2](https://www.msys2.org/)
/ MinGW-w64 environment — both `Makefile` and `CMakeLists.txt` link directly against
`gdi32`, `opengl32`, `imm32`, and `ws2_32`, and resolve `sdl2` / `SDL2_image` /
`openssl` via `pkg-config`.

| Dependency | Used for | How it's resolved |
|---|---|---|
| [MSYS2](https://www.msys2.org/) MinGW-w64 toolchain (`gcc`/`g++`) | Compiler | System install |
| `pkg-config` | Locating SDL2/OpenSSL flags | System install (`mingw-w64-x86_64-pkgconf`) |
| [SDL2](https://www.libsdl.org/) | Windowing, input, GL context | `pkg-config sdl2` |
| [SDL2_image](https://github.com/libsdl-org/SDL_image) | Image loading | `pkg-config SDL2_image` |
| OpenGL 3 | Rendering backend for ImGui | `opengl32` (system) |
| [OpenSSL](https://www.openssl.org/) (`libssl` / `libcrypto`) | X.509 certificate parsing | `pkg-config openssl` in CMake; linked directly as `-lssl -lcrypto` in the Makefile |
| [Npcap SDK](https://npcap.com/#download) (`npcap-sdk-1.16`) | Raw packet capture headers/libs | Vendored under `dependencies/npcap-sdk-1.16/` — auto-downloaded by `make deps` / CMake's configure step if missing |
| [Npcap runtime](https://npcap.com/#download) | Actually capturing packets | Installed separately on the machine you run on |
| [Dear ImGui](https://github.com/ocornut/imgui) (**docking** branch) | GUI | Vendored under `dependencies/imgui-docking/` — auto-downloaded by `make deps` / CMake's configure step if missing |
| `curl` + `unzip` | Fetching/unpacking the Npcap SDK automatically | Only needed by the Makefile's `deps` target — CMake's `file(DOWNLOAD)`/`file(ARCHIVE_EXTRACT)` are self-contained |
| TTF fonts (`Roboto-Regular.ttf`, `fa-solid-900.ttf`) | UI text + [Font Awesome 6](https://fontawesome.com/) icons | Vendored under `fonts/` with their license files ([Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) for Roboto, [SIL OFL 1.1](https://openfontlicense.org/) for Font Awesome) |

> ⚠️ Packet capture requires elevated privileges — run the built `.exe` as
> **Administrator**.

---

## Getting started

### 1. Set up MSYS2

Install [MSYS2](https://www.msys2.org/), then open an **MSYS2 MinGW64** shell and pull
in the toolchain and libraries:

```bash
pacman -S --needed \
    mingw-w64-x86_64-toolchain \
    mingw-w64-x86_64-cmake \
    mingw-w64-x86_64-pkgconf \
    mingw-w64-x86_64-SDL2 \
    mingw-w64-x86_64-SDL2_image \
    mingw-w64-x86_64-openssl \
    unzip \
    git \
    wget

# For ucrt64 (Recommended)
pacman -S --needed \
    mingw-w64-ucrt-x86_64-toolchain \
    mingw-w64-ucrt-x86_64-cmake \
    mingw-w64-ucrt-x86_64-pkgconf \
    mingw-w64-ucrt-x86_64-SDL2 \
    mingw-w64-ucrt-x86_64-SDL2_image \
    mingw-w64-ucrt-x86_64-openssl \
    unzip \
    git \
    wget
```

### 2. Vendor the two dependencies that aren't packages

Both `make` and `cmake` will fetch these into `dependencies/` automatically on first
build if they're missing (the Makefile's `deps` target uses `git`/`curl`/`unzip`; CMake
does the equivalent with `file(DOWNLOAD)` / `file(ARCHIVE_EXTRACT)` at configure time),
so this step is optional — skip ahead to **4. Build** if you're happy letting the build
system handle it.

To fetch them manually instead:

**Dear ImGui (docking branch)**, into `dependencies/imgui-docking/`:

```bash
git clone --branch docking --depth 1 https://github.com/ocornut/imgui.git dependencies/imgui-docking
```

**Npcap SDK**, into `dependencies/npcap-sdk-1.16/`: download it from the
[Npcap site](https://npcap.com/#download) and unpack it so that
`dependencies/npcap-sdk-1.16/Include/` and `.../Lib/x64/` exist directly.

Also install the [Npcap **runtime**](https://npcap.com/#download) itself (not just the
SDK) — it's what actually lets `wpcap`/`Packet` open an adapter at runtime.

### 3. Build

Either build system works — they're kept in sync and produce the same
`build/debug/main.exe`.

**Make** (from an MSYS2 MinGW64 shell):

```bash
make          # fetches dependencies/ if missing (deps target), then builds
make run      # build + launch
make clean    # wipe build/
make distclean  # wipe build/ AND the vendored dependencies/ folder
```

**CMake**:

```bash
cmake -S . -B build -G "MinGW Makefiles"
cmake --build build
./build/debug/main.exe
```

### 4. Run

Packet capture needs elevated privileges — right-click `main.exe` → **Run as
administrator**, or launch your MSYS2/terminal shell elevated first. Then pick an
adapter (or leave it on auto-select) and hit **Start Capture**.

### Usage

- Open **Capture → Settings** to set a BPF filter (defaults to `port 443`), pick a
  specific adapter, or leave it on auto-select.
- Hit the ▶ button in **Records capture** to start; TLS records stream in live.
- Select a record to see its parsed handshake tree in **Record**, and its full
  reassembled stream in **Streams**.
- Certificates seen on the wire (TLS ≤ 1.2 only) show up automatically in
  **Certificates**.
- **Servers** aggregates everything by destination IP, including SNI once seen.

---

## Screenshots

<p align="center">
  <img src="assets/Capture2.PNG" alt="Records capture panel placeholder" width="410">
  <img src="assets/Capture4.PNG" alt="Certificate detail panel placeholder" width="410">
  <img src="assets/Capture5.PNG" alt="Certificate detail panel placeholder" width="410">
  <img src="assets/Capture6.PNG" alt="Certificate detail panel placeholder" width="410">
</p>

---

## What this project touches on

A rough map from features to the concepts they exist to practice:

- **TCP/IP fundamentals** — Ethernet/VLAN framing, IPv4 header validation, TCP flags
  and sequence numbers, canonical flow-key construction
- **Stream reassembly** — in-order vs. out-of-order segment handling, and the
  `total_bytes` / `parsed_bytes` bookkeeping needed to parse records that span packets
- **TLS protocol internals** — record layer framing, the handshake message tree,
  extension parsing (SNI, ALPN, `supported_versions`, key share, etc.), and the TLS 1.2
  vs. 1.3 differences in where the "real" negotiated version and certificates live
- **X.509 / ASN.1** — walking a certificate chain and pulling structured fields out
  with OpenSSL rather than treating it as a black box
- **C API design** — an opaque handle (`TLS_ENGINE_HANDLE`), a config struct with
  documented defaults, and a strict boundary so the frontend never needs to know what
  a `pcap_t` or a session table look like
- **Concurrency** — a thread-local "current engine" pointer, atomic stop flags, and
  mutex-guarded stores shared between the capture thread and the render thread
- **Immediate-mode GUI** — driving a whole desktop app's UI from plain per-frame
  function calls instead of a retained widget tree

---

## Limitations & non-goals

- **No decryption.** `ApplicationData` is always shown as an opaque, encrypted blob.
  This tool is about the handshake and metadata, not the payload.
- **TLS 1.3 certificates aren't visible.** In TLS 1.3 the `Certificate` message is
  itself encrypted, so certificate extraction only works for TLS 1.2 and earlier.
- **Parsing is best-effort, not RFC-complete.** Uncommon extensions, DTLS, QUIC/TLS
  over QUIC, and adversarial/malformed input are out of scope for now.
- **IPv4 + TCP only** no IPv6, no UDP-based transports (My ISP only supports IPv4, no way to test for real live capture of IPv6 traffic).
- **Windows-only build, currently.** Both `Makefile` and `CMakeLists.txt` link against
  Windows-specific libraries (`gdi32`, `opengl32`, `imm32`, `ws2_32`, Npcap's `wpcap`/
  `Packet`) and expect an MSYS2/MinGW-w64 shell. The engine's C source has `#ifdef`
  branches for a `libpcap`-based non-Windows path, but nothing currently builds it —
  a Linux/macOS build would need its own `Makefile`/`CMakeLists.txt` target.

---

## Roadmap / ideas

- [ ] Linux/macOS build target (swap the Windows-only libs for a `libpcap` path)
- [ ] IPv6 support
- [ ] JA3 / JA3S TLS fingerprinting
- [ ] Export a session (records + streams + certs) to JSON or a `.pcap`
- [ ] Unit tests for the record/handshake parser against known-good captures
- [ ] Packaged releases with bundled fonts

Contributions, issues, and "hey, this parsing is wrong" notes are welcome — this is a
learning project, and getting corrected is part of the point.

---

## Disclaimer

Only capture traffic on networks and devices you own or are explicitly authorized to
monitor. This tool is for personal learning and legitimate network diagnostics —
not for intercepting traffic you don't have permission to see.

---

## Acknowledgments

- [Dear ImGui](https://github.com/ocornut/imgui) — immediate-mode GUI
- [SDL2](https://www.libsdl.org/) & [SDL2_image](https://github.com/libsdl-org/SDL_image) — windowing, input, GL context, image loading
- [Npcap](https://npcap.com/) — packet capture
- [OpenSSL](https://www.openssl.org/) — X.509 certificate parsing
- [Font Awesome](https://fontawesome.com/) — panel icons
- [Roboto](https://fonts.google.com/specimen/Roboto) — UI text
- [MSYS2](https://www.msys2.org/) — the MinGW-w64 toolchain and package set this builds against
 
## License

This project's own code is MIT licensed.

The vendored fonts under `fonts/` carry their own licenses, included alongside them:
Roboto and Font
Awesome ([SIL OFL 1.1](https://openfontlicense.org/) for the font files).