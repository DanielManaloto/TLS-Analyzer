#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

static const char *unknown_hex(uint16_t v)
{
    static thread_local char bufs[4][24];
    static thread_local int  idx = 0;

    char *buf = bufs[idx];
    idx = (idx + 1) % 4;

    snprintf(buf, sizeof(bufs[0]), "Unknown (0x%04x)", v);
    return buf;
}


static const char *tls_content_type(uint8_t t)
{
    switch (t)
    {
        case 20: return "ChangeCipherSpec";
        case 21: return "Alert";
        case 22: return "Handshake";
        case 23: return "ApplicationData";
        case 24: return "Heartbeat";
        default: return unknown_hex(static_cast<int16_t>(t));
    }
}

static const char *tls_version_name(uint16_t v)
{
    switch (v) {
        case 0x0300: return "SSL 3.0";
        case 0x0301: return "TLS 1.0";
        case 0x0302: return "TLS 1.1";
        case 0x0303: return "TLS 1.2";
        case 0x0304: return "TLS 1.3";
        default:     return unknown_hex(v);
    }
}

static const char *handshake_type_name(uint8_t t)
{
    switch (t) {
        case   0: return "HelloRequest";
        case   1: return "ClientHello";
        case   2: return "ServerHello";
        case   4: return "NewSessionTicket";
        case   5: return "EndOfEarlyData";
        case   8: return "EncryptedExtensions";
        case  11: return "Certificate";
        case  12: return "ServerKeyExchange";
        case  13: return "CertificateRequest";
        case  14: return "ServerHelloDone";
        case  15: return "CertificateVerify";
        case  16: return "ClientKeyExchange";
        case  20: return "Finished";
        case  24: return "KeyUpdate";
        case 254: return "MessageHash";
        default:  return unknown_hex(static_cast<int16_t>(t));
    }
}

static const char *named_group_name(uint16_t g)
{
    switch (g) {
        case 0x0017: return "secp256r1";
        case 0x0018: return "secp384r1";
        case 0x0019: return "secp521r1";
        case 0x001d: return "x25519";
        case 0x001e: return "x448";
        case 0x0100: return "ffdhe2048";
        case 0x0101: return "ffdhe3072";
        default:     return "Unknown";
    }
}

static const char *sig_alg_name(uint16_t s)
{
    switch (s) {
        case 0x0401: return "rsa_pkcs1_sha256";
        case 0x0501: return "rsa_pkcs1_sha384";
        case 0x0601: return "rsa_pkcs1_sha512";
        case 0x0403: return "ecdsa_secp256r1_sha256";
        case 0x0503: return "ecdsa_secp384r1_sha384";
        case 0x0603: return "ecdsa_secp521r1_sha512";
        case 0x0804: return "rsa_pss_rsae_sha256";
        case 0x0805: return "rsa_pss_rsae_sha384";
        case 0x0806: return "rsa_pss_rsae_sha512";
        case 0x0807: return "ed25519";
        case 0x0808: return "ed448";
        case 0x0809: return "rsa_pss_pss_sha256";
        case 0x080a: return "rsa_pss_pss_sha384";
        case 0x080b: return "rsa_pss_pss_sha512";
        case 0x0201: return "rsa_pkcs1_sha1";
        case 0x0203: return "ecdsa_sha1";
        case 0x0202: return "dsa_sha1";
        default:     return "Unknown";
    }
}

static const char *extension_type_name(uint16_t t)
{
    switch (t) {
        case 0x0000: return "server_name";
        case 0x0001: return "max_fragment_length";
        case 0x0005: return "status_request";
        case 0x000a: return "supported_groups";
        case 0x000b: return "ec_point_formats";
        case 0x000d: return "signature_algorithms";
        case 0x000f: return "heartbeat";
        case 0x0010: return "application_layer_protocol_negotiation";
        case 0x0012: return "signed_certificate_timestamp";
        case 0x0015: return "padding";
        case 0x0017: return "extended_master_secret";
        case 0x001c: return "record_size_limit";
        case 0x001d: return "session_ticket";    // old id
        case 0x0023: return "session_ticket";
        case 0x0029: return "pre_shared_key";
        case 0x002a: return "early_data";
        case 0x002b: return "supported_versions";
        case 0x002c: return "cookie";
        case 0x002d: return "psk_key_exchange_modes";
        case 0x002f: return "certificate_authorities";
        case 0x0031: return "post_handshake_auth";
        case 0x0033: return "key_share";
        case 0xff01: return "renegotiation_info";
        default:     return "Unknown";
    }
}


static const char *alert_level_name(uint8_t l)
{
    switch (l) { case 1: return "warning"; case 2: return "fatal"; default: return "?"; }
}

static const char *alert_desc_name(uint8_t d)
{
    switch (d) {
        case  0: return "close_notify";
        case 10: return "unexpected_message";
        case 20: return "bad_record_mac";
        case 22: return "record_overflow";
        case 40: return "handshake_failure";
        case 42: return "bad_certificate";
        case 44: return "certificate_revoked";
        case 45: return "certificate_expired";
        case 46: return "certificate_unknown";
        case 47: return "illegal_parameter";
        case 48: return "unknown_ca";
        case 49: return "access_denied";
        case 50: return "decode_error";
        case 51: return "decrypt_error";
        case 70: return "protocol_version";
        case 71: return "insufficient_security";
        case 80: return "internal_error";
        case 86: return "inappropriate_fallback";
        case 90: return "user_canceled";
        case 100: return "no_renegotiation";
        case 110: return "unsupported_extension";
        case 112: return "unrecognized_name";
        case 116: return "bad_certificate_status_response";
        case 120: return "unknown_psk_identity";
        case 121: return "certificate_required";
        case 122: return "no_application_protocol";
        default: return  "unknown_alert";
    }
}

struct ParsedCertificate {
    std::string subject;
    std::string issuer;
    std::string serial;
    std::string notBefore;
    std::string notAfter;
    std::string publicKeyInfo;
    std::string san;
};
std::string fmt_ip(uint32_t ip);

std::vector<ParsedCertificate> ParseCertificateHandshakeBody(
    const uint8_t *body, size_t body_len, bool is_tls13);


std::vector<ParsedCertificate> ExtractCertificatesFromStream(
    const std::vector<uint8_t> &stream_bytes);

struct TlsExtension {
    uint16_t type = 0;
    std::string name;          // e.g. "server_name", "key_share"     
    std::vector<uint8_t> raw;  // populated only for extensions with  
                                // no dedicated field below, and only  
                                // when small (<= 64 bytes)            
};

// Handshake type 1 — the single most-inspected message in TLS. 
struct ClientHelloInfo {
    uint16_t version = 0;
    std::string version_name;

    std::vector<uint8_t> random;       // 32 bytes 
    std::vector<uint8_t> session_id;

    std::vector<uint16_t>   cipher_suites;
    std::vector<std::string> cipher_suite_names;

    std::vector<uint8_t> compression_methods;

    std::string            server_name;          // SNI, if present   
    std::vector<uint16_t>  supported_groups;      // ext 0x000a        
    std::vector<uint16_t>  signature_algorithms;  // ext 0x000d        
    std::vector<std::string> alpn_protocols;      // ext 0x0010        
    std::vector<uint16_t>  supported_versions;    // ext 0x002b        

    std::vector<TlsExtension> extensions;
};

// Handshake type 2 — the server's reply to ClientHello. 
struct ServerHelloInfo {
    uint16_t version = 0;
    std::string version_name;

    std::vector<uint8_t> random;       // 32 bytes 
    std::vector<uint8_t> session_id;

    uint16_t    cipher_suite = 0;
    std::string cipher_suite_name;

    uint8_t compression_method = 0;

    // TLS 1.3 negotiates the real version via the supported_versions   
    // extension rather than the legacy `version` field above.          
    uint16_t    selected_version = 0;
    std::string selected_version_name;

    std::vector<TlsExtension> extensions;
};

// Handshake type 4. 
struct NewSessionTicketInfo {
    uint32_t lifetime_seconds = 0;
    uint16_t ticket_len = 0;
};

// Handshake type 20 — end of the handshake for a given direction. 
struct FinishedInfo {
    std::vector<uint8_t> verify_data;
};

// Content type 20 (ChangeCipherSpec). 
struct ChangeCipherSpecInfo {
    uint8_t value = 0;
    bool    valid = false;
};

// Content type 21 (Alert). 
struct AlertInfo {
    uint8_t     level = 0;
    uint8_t     description = 0;
    std::string level_name;
    std::string description_name;
};

// Content type 23 (ApplicationData) — always opaque/encrypted. 
struct ApplicationDataInfo {
    uint32_t              encrypted_len = 0;    
    std::vector<uint8_t>  preview;             
   
};

// One handshake message pulled out of a content-type-22 record. 
struct HandshakeMessage {
    uint8_t     hs_type = 0;
    std::string hs_type_name;
    uint32_t    length = 0;
    bool        truncated = false;   // record ended mid-message 
                                      
    std::optional<ClientHelloInfo>      client_hello;
    std::optional<ServerHelloInfo>      server_hello;
    std::optional<NewSessionTicketInfo> new_session_ticket;
    std::optional<FinishedInfo>         finished;
};

// One TLS record (5-byte header + payload). 
struct TlsRecordInfo {
    size_t   offset = 0;
    uint8_t  content_type = 0;
    std::string content_type_name;
    uint16_t version = 0;
    std::string version_name;
    uint16_t length = 0;            // length claimed by the record header 
    uint16_t captured_length = 0;   // bytes actually available/parsed     
    bool     truncated = false;     // capture ended mid-record            

    // Exactly one of these is populated, depending on content_type.   
    std::vector<HandshakeMessage>        handshake_messages; // type 22 
    std::optional<ChangeCipherSpecInfo>  change_cipher_spec; // type 20 
    std::optional<AlertInfo>             alert;              // type 21 
    std::optional<ApplicationDataInfo>   application_data;   // type 23 
};

struct TlsStreamParseResult {
    size_t total_bytes = 0;
    size_t bytes_consumed = 0;
    bool   has_trailing_bytes = false;  // leftover bytes too short for even a record header          
    std::vector<TlsRecordInfo> records;
};


TlsRecordInfo ParseTlsRecord(const uint8_t *record_data, size_t record_data_len);

TlsStreamParseResult ParseTlsStream(const std::vector<uint8_t> &stream_bytes);