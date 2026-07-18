#ifndef TLS_ENGINE_INTERNAL_H
#define TLS_ENGINE_INTERNAL_H

#include <stdint.h>
#include <stddef.h>
#include <pcap.h>
#include "tls_api.h"
#include "tls_session.h"

#ifdef _WIN32
#  include <windows.h>
#  define ENGINE_ATOMIC_FLAG volatile LONG
#  define ENGINE_STORE_STOP(f)  InterlockedExchange(&(f), 1)
#  define ENGINE_LOAD_STOP(f)   InterlockedCompareExchange(&(f), 0, 0)
#else
#  include <stdatomic.h>
#  define ENGINE_ATOMIC_FLAG atomic_int
#  define ENGINE_STORE_STOP(f)  atomic_store(&(f), 1)
#  define ENGINE_LOAD_STOP(f)   atomic_load(&(f))
#endif

#if defined(_MSC_VER)
    #define TLS_THREAD_LOCAL __declspec(thread)
#elif defined(__GNUC__) || defined(__clang__)
    #define TLS_THREAD_LOCAL __thread
#else
    #define TLS_THREAD_LOCAL _Thread_local
#endif

//
// One engine instance
//
typedef struct tls_engine_state {
    // config (set before start)
    TLS_ENGINE_CONFIG cfg;
    char              bpf_filter_buf[256];  // owned copy of cfg.bpf_filter  
    char              adapter_name_buf[256];// owned copy of cfg.adapter_name 
    char              save_dir_buf[256];    // owned copy of cfg.save_dir     

    // stream callback
    tls_stream_cb cb;
    void         *cb_ctx;

    // per-record callback (optional, NULL = disabled)
    tls_record_cb rec_cb;
    void         *rec_cb_ctx;

    // session-end callback (optional, NULL = disabled)
    tls_session_end_cb session_end_cb;
    void               *session_end_cb_ctx;

    // pcap handle
    pcap_t       *pcap;

    // top flag (written from any thread)
    ENGINE_ATOMIC_FLAG stop_flag;

    // stats
    volatile uint64_t stat_packets;
    volatile uint64_t stat_records;
    volatile uint32_t stat_active;
    volatile uint32_t stat_completed;
    volatile uint32_t stat_hs_succ;
    volatile uint32_t stat_hs_fail;
    volatile uint32_t stat_hs_sessions;

    // error string 
    char last_error[512];

    // session table (engine-local; not a global anymore)
    TLS_SESSION session_table[SESSION_TABLE_SIZE];
} tls_engine_state_t;

// 
// Accessor: the tls_capture / tls_session translation units need a   
// pointer to the active engine so they can reach the session table,  
// callback, and stats counters without globals.                        
//                                                                      
// tls_engine_current() returns the engine that is currently running   
// the pcap loop on the calling thread.  A per-thread pointer is the   
// cleanest approach for the mostly-C, single-loop design here.        
// 
#if defined(_MSC_VER)
extern __declspec(thread) tls_engine_state_t *tls_engine_current_ptr;
#else
extern __thread tls_engine_state_t *tls_engine_current_ptr;
#endif

static inline tls_engine_state_t *tls_engine_current(void)
{
    return tls_engine_current_ptr;
}

// Called by session_teardown to fire the frontend stream callback 
void engine_fire_callback(tls_engine_state_t *eng,
                          TLS_SESSION        *sess,
                          int                 direction,   // 0=c2s 1=s2c 
                          const uint8_t      *data,
                          uint32_t            len);

// Called by tls_capture.c once per parsed TLS record 
void engine_fire_record_callback(tls_engine_state_t     *eng,
                                 const TLS_RECORD_EVENT *ev);

// Called by session_teardown_for exactly once per teardown, regardless
// of how much (if any) data either direction carried.                  
void engine_fire_session_end_callback(tls_engine_state_t *eng,
                                      TLS_SESSION         *sess);

#endif // TLS_ENGINE_INTERNAL_H 