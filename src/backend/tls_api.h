/*
    tls_api.h  —  Public C interface for the TLS capture engine.

    The C++ frontend #includes only this file.  Everything is plain C
    (extern "C" guards included) so no C++ leaks into the engine and no
    C leaks into the frontend beyond this header.

    Typical usage from C++:

    #include "tls_api.h"

    void on_stream(const TLS_STREAM_EVENT *e, void *ctx) {
        // e->data / e->len contain the raw reassembled TLS bytes
    }

    int main() {
        TLS_ENGINE_HANDLE h = tls_engine_create();
        tls_engine_set_callback(h, on_stream, nullptr);

        TLS_ENGINE_CONFIG cfg = TLS_ENGINE_CONFIG_DEFAULTS;
        cfg.bpf_filter = "port 443";
        tls_engine_configure(h, &cfg);

        tls_engine_start(h);   // blocks until tls_engine_stop() called

        tls_engine_destroy(h);
    }
*/

#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// 
// Forward-declared opaque handle                                                   
// 
typedef struct tls_engine_state *TLS_ENGINE_HANDLE;

// 
// Direction tag delivered with every stream event.                   
// 
typedef enum {
    TLS_DIR_C2S = 0,   // client → server
    TLS_DIR_S2C = 1    // server → client
} TLS_STREAM_DIR;


typedef struct {
    // Flow 4-tuple (host byte order)
    uint32_t ip_src; 
    uint32_t ip_dst;
    uint16_t port_src; 
    uint16_t port_dst;

    TLS_STREAM_DIR direction;

    // Reassembled TLS stream bytes
    const uint8_t *data;
    uint32_t       len;

    // Opaque value forwarded from tls_engine_set_callback()
    void *user_ctx;
} TLS_STREAM_EVENT;

// 
// Callback type.  Called once per direction per session teardown.        
// 
typedef void (*tls_stream_cb)(const TLS_STREAM_EVENT *event, void *ctx);

//
// Event delivered exactly once per session teardown, regardless of   
// how many directions (if any) actually carried data.                
//                                                                     
                    
typedef struct {
    // Flow 4-tuple (host byte order)                                      
    uint32_t ip_src;
    uint32_t ip_dst;
    uint16_t port_src;
    uint16_t port_dst;

    // Opaque value forwarded from tls_engine_set_session_end_callback()
    void *user_ctx;
} TLS_SESSION_END_EVENT;

//
// Session-end callback type.  Called exactly once per session
//

typedef void (*tls_session_end_cb)(const TLS_SESSION_END_EVENT *event, void *ctx);

//
// Per-record event — fired once for every TLS record as it is parsed 
// off the wire, before reassembly.  Use this for live visibility into 
// the handshake / data flow.                                          
//                                                                     
// All pointer fields are valid only for the duration of the callback. 
//

typedef struct {
    // ---- IP / TCP 4-tuple (host byte order) -----------------------
    uint32_t ip_src;
    uint32_t ip_dst;
    uint16_t port_src;
    uint16_t port_dst;

    // ---- TLS record header fields ---------------------------------
    uint8_t          content_type;  // 20-24                          
    uint16_t         tls_version;   // 0x0300 – 0x0304                
    uint16_t         record_len;    // payload bytes after the 5-byte hdr
    int              is_tls13;

    // ---- Handshake sub-header (only when content_type == HANDSHAKE)
    uint8_t     hs_type;            // TLS_HS_NOT_HANDSHAKE otherwise 
    uint32_t    hs_len;             // 0 when not a handshake record  

    // ---- Raw record bytes (header + payload) ----------------------
    const uint8_t *record_data;     // points into the live packet buffer
    uint32_t       record_data_len; // sizeof(TLS_RECORD_HDR) + record_len

    // ---- Opaque value from tls_engine_set_record_callback() -------
    void *user_ctx;
} TLS_RECORD_EVENT;

//
// Per-record callback.  Fired once per TLS record, on the capture
//

typedef void (*tls_record_cb)(const TLS_RECORD_EVENT *event, void *ctx);

// 
// Engine configuration.  Zero-initialise, then override fields you  
// care about.  The macro gives safe defaults.                         
// 
typedef struct {
    const char *bpf_filter;         // pcap BPF string, default "port 443"
    const char *adapter_name;       // explicit adapter or NULL → auto-pick
    int         snaplen;            // capture snap length, 0 → 65536      
    int         promisc;            // 0 = off, 1 = on  (default 1)        
    int         read_timeout_ms;    // pcap read timeout, 0 → 1000 ms      
    int         prefer_wifi;        // 1 = prefer Wi-Fi over Ethernet (default 1)
    int         traffic_probe_secs; // seconds to probe each adapter, 0 → 5
    const char *save_dir;           // directory for .bin files, NULL → "./data/"
    int         save_to_disk;       // 1 = also write files (legacy behaviour)
} TLS_ENGINE_CONFIG;

#define TLS_ENGINE_CONFIG_DEFAULTS \
    { "port 443", NULL, 0, 1, 0, 1, 0, NULL, 0 }

// 
// Lifecycle                                                           
// 

//* Allocate and initialise a new engine instance.  Returns NULL on OOM.
TLS_ENGINE_HANDLE tls_engine_create(void);

//* Apply configuration.  Must be called before tls_engine_start().
int tls_engine_configure(TLS_ENGINE_HANDLE h, const TLS_ENGINE_CONFIG *cfg);

// Register the stream callback
void tls_engine_set_callback(TLS_ENGINE_HANDLE h, tls_stream_cb cb, void *ctx);

// Register the per-record callback.
void tls_engine_set_record_callback(TLS_ENGINE_HANDLE h, tls_record_cb cb, void *ctx);

// Register the session-end callback.

void tls_engine_set_session_end_callback(TLS_ENGINE_HANDLE h, tls_session_end_cb cb, void *ctx);

//
// Open the network adapter and begin the capture loop.
// Blocking variant: returns when tls_engine_stop() is called from
// another thread (or on a fatal pcap error).
//

int tls_engine_start(TLS_ENGINE_HANDLE h);

// Signal the capture loop to stop
void tls_engine_stop(TLS_ENGINE_HANDLE h);

//
// Flush all in-flight sessions (fires the callback for each), then free all memory
//
void tls_engine_destroy(TLS_ENGINE_HANDLE h);

//
// Diagnostics / status                                                
//
typedef struct {
    uint64_t packets_seen;
    uint64_t tls_records;
    uint32_t active_sessions;
    uint32_t completed_sessions;
    uint32_t handshake_success;
    uint32_t handshake_fail;
    uint32_t handshake_sessions;
} TLS_ENGINE_STATS;

// Fill *out with current counters
void tls_engine_get_stats(TLS_ENGINE_HANDLE h, TLS_ENGINE_STATS *out);

//* Return a human-readable string for the last error, or NULL.
const char *tls_engine_last_error(TLS_ENGINE_HANDLE h);

//
// Utility: enumerate available network adapters.                      
// 
typedef struct {
    char name[256];
    char description[512];
    int  is_loopback;
    int  is_wireless;
} TLS_ADAPTER_INFO;

int tls_enumerate_adapters(TLS_ADAPTER_INFO *buf, int buf_count);

#ifdef __cplusplus
}
#endif