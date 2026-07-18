#pragma once
#include <stdint.h>
#include "iphdr.h"   

#define SESSION_TABLE_SIZE  64  
#define MAX_TCP_BUFFER      100

#define TCP_FLAG_FIN  0x001
#define TCP_FLAG_SYN  0x002
#define TCP_FLAG_RST  0x004
#define TCP_FLAG_ACK  0x010

#define TLS_EXT_SUPPORTED_VERSIONS  0x002b
#define TLS_VERSION_1_3             0x0304

typedef enum tls_content_type {
    TLS_CT_CHANGE_CIPHER_SPEC = 20,
    TLS_CT_ALERT              = 21,
    TLS_CT_HANDSHAKE          = 22,
    TLS_CT_APPLICATION_DATA   = 23,
    TLS_CT_HEARTBEAT          = 24
} tls_content_type_t, TLS_CONTENT_TYPE;

typedef enum tls_handshake_type {
    TLS_HS_HELLO_REQUEST          = 0,
    TLS_HS_CLIENT_HELLO           = 1,
    TLS_HS_SERVER_HELLO           = 2,
    TLS_HS_HELLO_VERIFY_REQUEST   = 3,   // DTLS
    TLS_HS_NEW_SESSION_TICKET     = 4,
    TLS_HS_END_OF_EARLY_DATA      = 5,   // TLS 1.3
    TLS_HS_ENCRYPTED_EXTENSIONS   = 8,   // TLS 1.3
    TLS_HS_CERTIFICATE            = 11,
    TLS_HS_SERVER_KEY_EXCHANGE    = 12,
    TLS_HS_CERTIFICATE_REQUEST    = 13,
    TLS_HS_SERVER_HELLO_DONE      = 14,
    TLS_HS_CERTIFICATE_VERIFY     = 15,
    TLS_HS_CLIENT_KEY_EXCHANGE    = 16,
    TLS_HS_FINISHED               = 20,
    TLS_HS_CERTIFICATE_URL        = 21,
    TLS_HS_CERTIFICATE_STATUS     = 22,
    TLS_HS_SUPPLEMENTAL_DATA      = 23,
    TLS_HS_KEY_UPDATE             = 24,  // TLS 1.3
    TLS_HS_COMPRESSED_CERTIFICATE = 25,  // RFC 8879
    TLS_HS_EKT_KEY                = 26,  // RFC 8870
    TLS_HS_MESSAGE_HASH           = 254, // TLS 1.3 synthetic
    TLS_HS_NOT_HANDSHAKE          = 255  // sentinel: record is not a handshake
} tls_handshake_type_t, TLS_HS_TYPE;

//
// 4-tuple key (canonical: lower IP/port pair is always "a")       
//
typedef struct {
    uint32_t ip_a,  ip_b;
    uint16_t port_a, port_b;
} FLOW_KEY;

// 
// Per-session state                                                   
//
typedef enum {
    SESS_IDLE        = 0,
    SESS_TLS_SEEN,        // ClientHello observed        
    SESS_ESTABLISHED,     // ServerHello / handshake done 
    SESS_CLOSING,         // FIN seen, draining          
} SESSION_STATE;

typedef struct tcp_segment {
    uint32_t           seq;
    uint32_t           len;
    uint8_t           *data;
    struct tcp_segment *next;
} TCP_SEGMENT;

//
// One direction of a TCP stream.
//
// total_bytes  — bytes currently in the reassembled 'stream' chain.
//                Incremented each time a segment is attached in-order.
// parsed_bytes — bytes already consumed by session_drain() to produce
//                complete TLS records.  Always <= total_bytes.
//
// This pair is what allows cross-segment TLS records: drain() checks
// (total_bytes - parsed_bytes) to see how many bytes are available and
// only advances parsed_bytes once a complete record is present.
//
typedef struct {
    TCP_SEGMENT  *stream;
    TCP_SEGMENT  *ooo_buf[MAX_TCP_BUFFER];
    uint32_t      total_bytes;   // total bytes attached to 'stream' chain
    uint32_t      parsed_bytes;  // bytes already parsed into TLS records
} HALF_STREAM;

typedef struct tls_session {
    FLOW_KEY        key;
    int             active;
    SESSION_STATE   state;
    uint32_t        fin_count;
    uint32_t        cli_ip;
    uint16_t        cli_port;
    uint32_t        srv_ip;
    uint16_t        srv_port;
    int             cli_known;   // 1 once the above four fields are valid 

    int saw_app_data;      /* ct == TLS_CT_APPLICATION_DATA seen, either direction */
    int saw_fatal_alert;   /* ct == TLS_CT_ALERT with level == 2 (fatal) */

    uint16_t        negotiated_version;   // set once ServerHello is seen   
    int             is_tls13;                                 
    int             client_offers_tls13;  // 1 if ClientHello's own supported_versions listed 1.3

    HALF_STREAM     c2s;         // client → server 
    HALF_STREAM     s2c;         // server → client 

    char            save_path_c2s[256];
    char            save_path_s2c[256];
} TLS_SESSION;


// 
// Per-engine table API
// 

void         session_table_init_for(TLS_SESSION *table);
TLS_SESSION *session_get_or_create_for(TLS_SESSION *table, const FLOW_KEY *key,
                                        const char *save_dir);
TLS_SESSION *session_find_for(TLS_SESSION *table, const FLOW_KEY *key);
void         session_teardown_for(TLS_SESSION *sess);
void         session_teardown_all_for(TLS_SESSION *table);

// 
// Convenience wrappers (delegate to tls_engine_current()'s table)
//
TLS_SESSION *session_get_or_create(const FLOW_KEY *key);
TLS_SESSION *session_find(const FLOW_KEY *key);
void         session_teardown(TLS_SESSION *sess);
void         session_teardown_all(void);

//
// Build a canonical FLOW_KEY from packet fields.
//
void flow_key_build(FLOW_KEY *out,
                    uint32_t ip_src, uint32_t ip_dst,
                    uint16_t port_src, uint16_t port_dst);


void stream_feed(TLS_SESSION  *sess,
                 const u_char *data,
                 uint32_t      seq,
                 uint32_t      len,
                 int           is_c2s);

void session_drain(TLS_SESSION *sess);