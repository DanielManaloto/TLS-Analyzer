#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>
#include <mutex>
#include <optional>
#include <utility>
#include <unordered_map>

#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

#include "Parser.h"

static std::unordered_map<uint16_t, std::string> g_cipherMap;
static std::once_flag g_cipherMapInit;

static void init_cipher_map(SSL_CTX *ctx)
{
    STACK_OF(SSL_CIPHER) *ciphers = SSL_CTX_get_ciphers(ctx);

    for (int i = 0; i < sk_SSL_CIPHER_num(ciphers); ++i)
    {
        const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(ciphers, i);

        uint16_t id = static_cast<uint16_t>(
            SSL_CIPHER_get_id(cipher) & 0xFFFF);

        g_cipherMap.emplace(id, SSL_CIPHER_get_name(cipher));
    }
}

void init_cipher_map_once()
{
    std::call_once(g_cipherMapInit, []()
    {
        SSL_CTX *ctx = SSL_CTX_new(TLS_method());

        if (!ctx)
            return;

        init_cipher_map(ctx);
        SSL_CTX_free(ctx);
    });
}

static const char *cipher_suite_name(uint16_t cs)
{
    init_cipher_map_once();

    auto it = g_cipherMap.find(cs);
    return (it != g_cipherMap.end()) ? it->second.c_str() : unknown_hex(cs);
}

std::vector<ParsedCertificate> g_ParsedCerts;
static std::mutex g_parsed_certs_mutex;

std::string fmt_ip(uint32_t ip)
{   char buf[16];
    snprintf(buf, 16, "%u.%u.%u.%u",
             (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
             (ip >>  8) & 0xFF,  ip        & 0xFF);

    return std::string(buf);
}

// Helper function to extract time strings from ASN1_TIME
std::string GetAsn1TimeStr(const ASN1_TIME* time) {
    BIO* bio = BIO_new(BIO_s_mem());
    ASN1_TIME_print(bio, time);
    char buffer[128] = {0};
    BIO_read(bio, buffer, sizeof(buffer) - 1);
    BIO_free(bio);
    return std::string(buffer);
}

// Subject Alternative Names, comma-separated. DNS + IP entries only —
// other GENERAL_NAME types (email, URI, etc.) are rare on TLS server
// certs and are skipped rather than mis-rendered.
static std::string ExtractSAN(X509* cert)
{
    std::string result;
    GENERAL_NAMES* names = static_cast<GENERAL_NAMES*>(
        X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    if (!names) return result;

    for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
        GENERAL_NAME* gen = sk_GENERAL_NAME_value(names, i);
        if (!gen) continue;

        std::string entry;
        if (gen->type == GEN_DNS) {
            ASN1_STRING* s = gen->d.dNSName;
            entry.assign(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)),
                         ASN1_STRING_length(s));
        } else if (gen->type == GEN_IPADD) {
            ASN1_OCTET_STRING* s = gen->d.iPAddress;
            if (ASN1_STRING_length(s) == 4) {
                const unsigned char* d = ASN1_STRING_get0_data(s);
                char buf[16];
                snprintf(buf, sizeof(buf), "%u.%u.%u.%u", d[0], d[1], d[2], d[3]);
                entry = buf;
            }
        }

        if (!entry.empty()) {
            if (!result.empty()) result += ", ";
            result += entry;
        }
    }

    GENERAL_NAMES_free(names);
    return result;
}

// Shared field-extraction logic used by both the legacy global sink
// (ParseAndStoreCertificate) and the new stream-scanning detector.
static ParsedCertificate BuildParsedCertificateFromX509(X509* cert)
{
    ParsedCertificate certData;
    char buffer[1024];

    // Subject
    X509_NAME_oneline(X509_get_subject_name(cert), buffer, sizeof(buffer));
    certData.subject = buffer;

    // Issuer
    X509_NAME_oneline(X509_get_issuer_name(cert), buffer, sizeof(buffer));
    certData.issuer = buffer;

    // Serial
    ASN1_INTEGER* serial = X509_get_serialNumber(cert);
    char serialBuf[256] = {0};
    int offset = 0;
    for (int i = 0; i < serial->length && offset < (int)sizeof(serialBuf) - 3; i++) {
        offset += snprintf(serialBuf + offset, sizeof(serialBuf) - offset, "%02X", serial->data[i]);
    }
    certData.serial = serialBuf;

    // Validity
    certData.notBefore = GetAsn1TimeStr(X509_get0_notBefore(cert));
    certData.notAfter = GetAsn1TimeStr(X509_get0_notAfter(cert));

    // Public Key
    EVP_PKEY* pkey = X509_get_pubkey(cert);
    if (pkey) {
        int bits = EVP_PKEY_bits(pkey);
        std::string algo = "Unknown";
        switch (EVP_PKEY_base_id(pkey)) {
            case EVP_PKEY_RSA: algo = "RSA"; break;
            case EVP_PKEY_EC:  algo = "EC"; break;
            case EVP_PKEY_DSA: algo = "DSA"; break;
        }
        certData.publicKeyInfo = algo + " (" + std::to_string(bits) + " bits)";
        EVP_PKEY_free(pkey);
    }

    // Subject Alternative Names
    certData.san = ExtractSAN(cert);

    return certData;
}

void ParseAndStoreCertificate(X509* cert) {
    ParsedCertificate certData = BuildParsedCertificateFromX509(cert);

    std::lock_guard<std::mutex> lock(g_parsed_certs_mutex);
    g_ParsedCerts.push_back(std::move(certData));
}

/* ------------------------------------------------------------------ */
/* Certificate-list parsing (RFC 5246 §7.4.2 / RFC 8446 §4.4.2)        */
/* ------------------------------------------------------------------ */

// Walk a Certificate(s) list — `data`/`list_len` is everything after
// the 3-byte (TLS ≤1.2) cert_chain_length field. For TLS 1.3 each
// entry additionally carries a 2-byte extensions block after the DER
// bytes, which is skipped rather than interpreted.
static std::vector<ParsedCertificate> ParseCertificateEntries(
    const uint8_t *data, size_t list_len, bool is_tls13)
{
    std::vector<ParsedCertificate> out;
    size_t p = 0;

    while (p + 3 <= list_len)
    {
        uint32_t cert_len = (uint32_t(data[p]) << 16) |
                            (uint32_t(data[p + 1]) << 8) |
                             uint32_t(data[p + 2]);
        p += 3;

        if (p + cert_len > list_len)
            break; // truncated certificate entry — stop

        const unsigned char *der = data + p;
        p += cert_len;

        if (is_tls13)
        {
            if (p + 2 > list_len) break;
            uint16_t ext_len = (uint16_t(data[p]) << 8) | data[p + 1];
            p += 2;
            if (p + ext_len > list_len) break;
            p += ext_len;
        }

        const unsigned char *derp = der;
        X509 *cert = d2i_X509(nullptr, &derp, cert_len);
        if (cert)
        {
            out.push_back(BuildParsedCertificateFromX509(cert));
            X509_free(cert);
        }
        // A cert that fails to decode is skipped; the rest of the
        // chain may still parse fine.
    }

    return out;
}

std::vector<ParsedCertificate> ParseCertificateHandshakeBody(
    const uint8_t *body, size_t body_len, bool is_tls13)
{
    if (!body) return {};

    size_t p = 0;

    if (is_tls13)
    {
        // certificate_request_context: uint8 length + opaque bytes
        if (p >= body_len) return {};
        uint8_t ctx_len = body[p];
        p += 1;
        if (p + ctx_len > body_len) return {};
        p += ctx_len;
    }

    if (p + 3 > body_len) return {};

    uint32_t list_len = (uint32_t(body[p]) << 16) |
                        (uint32_t(body[p + 1]) << 8) |
                         uint32_t(body[p + 2]);
    p += 3;

    if (p + list_len > body_len)
        list_len = static_cast<uint32_t>(body_len - p); // defensive clamp

    return ParseCertificateEntries(body + p, list_len, is_tls13);
}

/* ------------------------------------------------------------------ */
/* Stream-level detection                                               */
/* ------------------------------------------------------------------ */

namespace {
constexpr uint8_t kContentTypeAlert         = 21;
constexpr uint8_t kContentTypeHandshake     = 22;
constexpr uint8_t kHandshakeTypeCertificate = 11;
} // namespace

std::vector<ParsedCertificate> ExtractCertificatesFromStream(
    const std::vector<uint8_t> &stream_bytes)
{
    std::vector<ParsedCertificate> out;

    // Pass 1: walk the record layer, concatenating the payloads of
    // Handshake(22) records into one logical handshake-message stream.
    // A handshake message (e.g. a large Certificate chain) may be
    // split across several TLS records; the record layer itself has
    // no notion of message boundaries, so reassembly happens here.
    std::vector<uint8_t> hs_bytes;
    hs_bytes.reserve(stream_bytes.size());

    size_t offset = 0;
    const size_t total = stream_bytes.size();

    while (offset + 5 <= total)
    {
        uint8_t  content_type = stream_bytes[offset];
        uint16_t record_len   = (uint16_t(stream_bytes[offset + 3]) << 8) |
                                  stream_bytes[offset + 4];
        size_t payload_off = offset + 5;

        if (payload_off + record_len > total)
            break; // incomplete/malformed record — nothing more to read

        if (content_type == kContentTypeHandshake)
        {
            hs_bytes.insert(hs_bytes.end(),
                             stream_bytes.begin() + payload_off,
                             stream_bytes.begin() + payload_off + record_len);
        }
        else if (content_type != kContentTypeAlert)
        {
            // ChangeCipherSpec or ApplicationData: everything from here
            // on is encrypted, so there's nothing further to extract.
            break;
        }

        offset = payload_off + record_len;
    }

    // Pass 2: walk the reassembled handshake-message stream and pull
    // out every Certificate message.
    size_t p = 0;
    while (p + 4 <= hs_bytes.size())
    {
        uint8_t  hs_type = hs_bytes[p];
        uint32_t hs_len  = (uint32_t(hs_bytes[p + 1]) << 16) |
                           (uint32_t(hs_bytes[p + 2]) << 8)  |
                            uint32_t(hs_bytes[p + 3]);

        if (p + 4 + hs_len > hs_bytes.size())
            break; // message not fully captured yet — stop

        if (hs_type == kHandshakeTypeCertificate)
        {
            // Plaintext Certificate messages on the wire are TLS ≤1.2
            // wire format (see ExtractCertificatesFromStream's doc
            // comment for why TLS 1.3's version is never visible here).
            auto certs = ParseCertificateHandshakeBody(
                hs_bytes.data() + p + 4, hs_len, /*is_tls13=*/false);
            out.insert(out.end(), certs.begin(), certs.end());
        }

        p += 4 + hs_len;
    }

    return out;
}

/* ------------------------------------------------------------------ */
/* Structured (non-printing) TLS stream parsing                        */
/*                                                                      */
/* Same record/handshake walk as a classic debug dumper, but every     */
/* field lands in a struct (see Parser.h) instead of going to printf.  */
/* ------------------------------------------------------------------ */

namespace {

constexpr uint8_t kContentTypeChangeCipherSpec = 20;
constexpr uint8_t kContentTypeApplicationData  = 23;

constexpr uint8_t kHandshakeTypeClientHello       = 1;
constexpr uint8_t kHandshakeTypeServerHello       = 2;
constexpr uint8_t kHandshakeTypeNewSessionTicket  = 4;
constexpr uint8_t kHandshakeTypeFinished          = 20;

inline uint8_t  ru8(const uint8_t *p)  { return p[0]; }
inline uint16_t ru16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
inline uint32_t ru24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

// Walk a ClientHello/ServerHello extensions block (2-byte total length,
// then a sequence of type(2)/length(2)/data extensions) and fill in
// whichever of `ch` / `sh` is non-null with the fields we recognise.
// Every extension, recognised or not, also gets a TlsExtension entry.
void ParseExtensions(const uint8_t *p, size_t avail, bool is_server_hello,
                      std::vector<TlsExtension> &out,
                      ClientHelloInfo *ch, ServerHelloInfo *sh)
{
    if (avail < 2) return;
    uint16_t ext_total = ru16(p);
    p += 2;
    avail -= 2;

    uint16_t consumed = 0;
    while (consumed + 4 <= ext_total && (size_t)(consumed + 4) <= avail)
    {
        uint16_t etype = ru16(p);
        uint16_t elen  = ru16(p + 2);
        p += 4;
        consumed += 4;

        if ((size_t)elen > avail - consumed)
            break; // truncated extension — nothing more is trustworthy

        TlsExtension ext;
        ext.type = etype;
        ext.name = extension_type_name(etype);

        switch (etype)
        {
            case 0x0000: // server_name (SNI)
                if (ch && elen >= 5)
                {
                    uint16_t name_len = ru16(p + 3);
                    if ((size_t)(5 + name_len) <= elen)
                        ch->server_name.assign(
                            reinterpret_cast<const char *>(p + 5), name_len);
                }
                break;

            case 0x000a: // supported_groups
                if (ch && elen >= 2)
                {
                    uint16_t grp_len = ru16(p);
                    for (uint16_t i = 0; i + 1 < grp_len && (size_t)(2 + i + 1) < elen; i += 2)
                        ch->supported_groups.push_back(ru16(p + 2 + i));
                }
                break;

            case 0x000d: // signature_algorithms
                if (ch && elen >= 2)
                {
                    uint16_t sal = ru16(p);
                    for (uint16_t i = 0; i + 1 < sal && (size_t)(2 + i + 1) < elen; i += 2)
                        ch->signature_algorithms.push_back(ru16(p + 2 + i));
                }
                break;

            case 0x0010: // application_layer_protocol_negotiation
                if (ch && elen >= 2)
                {
                    uint16_t list_len = ru16(p);
                    uint16_t off = 2;
                    while (off < list_len + 2 && off < elen)
                    {
                        uint8_t slen = ru8(p + off);
                        off += 1;
                        if ((size_t)(off + slen) > elen) break;
                        ch->alpn_protocols.emplace_back(
                            reinterpret_cast<const char *>(p + off), slen);
                        off += slen;
                    }
                }
                break;

            case 0x002b: // supported_versions
                if (is_server_hello && sh && elen >= 2)
                {
                    sh->selected_version = ru16(p);
                    sh->selected_version_name = tls_version_name(sh->selected_version);
                }
                else if (!is_server_hello && ch && elen >= 1)
                {
                    uint8_t vlen = ru8(p);
                    for (uint8_t i = 0; i + 1 < vlen && (size_t)(1 + i + 1) < elen; i += 2)
                        ch->supported_versions.push_back(ru16(p + 1 + i));
                }
                break;

            default:
                // Keep a bounded raw copy for anything without a
                // dedicated field above, so callers can still inspect
                // it without a second parse pass.
                if (elen > 0 && elen <= 64)
                    ext.raw.assign(p, p + elen);
                break;
        }

        out.push_back(std::move(ext));
        p += elen;
        consumed += elen;
    }
}

std::optional<ClientHelloInfo> ParseClientHello(const uint8_t *p, uint32_t len)
{
    if (len < 38) return std::nullopt;
    const uint8_t *end = p + len;

    ClientHelloInfo ch;
    ch.version = ru16(p); p += 2;
    ch.version_name = tls_version_name(ch.version);

    ch.random.assign(p, p + 32);
    p += 32;

    if (p >= end) return ch;
    uint8_t sid_len = ru8(p); p += 1;
    if (p + sid_len > end) return ch;
    ch.session_id.assign(p, p + sid_len);
    p += sid_len;

    if (p + 2 > end) return ch;
    uint16_t cs_len = ru16(p); p += 2;
    for (uint16_t i = 0; i + 1 < cs_len && p + i + 1 < end; i += 2)
    {
        uint16_t cs = ru16(p + i);
        ch.cipher_suites.push_back(cs);
        ch.cipher_suite_names.push_back(cipher_suite_name(cs));
    }
    p += cs_len;

    if (p >= end) return ch;
    uint8_t comp_len = ru8(p); p += 1;
    if (p + comp_len > end) return ch;
    ch.compression_methods.assign(p, p + comp_len);
    p += comp_len;

    ParseExtensions(p, (size_t)(end - p), /*is_server_hello=*/false,
                     ch.extensions, &ch, nullptr);

    return ch;
}

std::optional<ServerHelloInfo> ParseServerHello(const uint8_t *p, uint32_t len)
{
    if (len < 38) return std::nullopt;
    const uint8_t *end = p + len;

    ServerHelloInfo sh;
    sh.version = ru16(p); p += 2;
    sh.version_name = tls_version_name(sh.version);

    sh.random.assign(p, p + 32);
    p += 32;

    if (p >= end) return sh;
    uint8_t sid_len = ru8(p); p += 1;
    if (p + sid_len > end) return sh;
    sh.session_id.assign(p, p + sid_len);
    p += sid_len;

    if (p + 2 > end) return sh;
    sh.cipher_suite = ru16(p); p += 2;
    sh.cipher_suite_name = cipher_suite_name(sh.cipher_suite);

    if (p >= end) return sh;
    sh.compression_method = ru8(p); p += 1;

    // Legacy version field is what TLS 1.3 pins to 0x0303; the real
    // negotiated version comes from supported_versions if present.
    sh.selected_version = sh.version;
    sh.selected_version_name = sh.version_name;

    ParseExtensions(p, (size_t)(end - p), /*is_server_hello=*/true,
                     sh.extensions, nullptr, &sh);

    return sh;
}

NewSessionTicketInfo ParseNewSessionTicket(const uint8_t *p, uint32_t len)
{
    NewSessionTicketInfo t;
    if (len < 6) return t;
    t.lifetime_seconds = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                          ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
    t.ticket_len = ru16(p + 4);
    return t;
}

FinishedInfo ParseFinished(const uint8_t *p, uint32_t len)
{
    FinishedInfo f;
    f.verify_data.assign(p, p + len);
    return f;
}

ChangeCipherSpecInfo ParseChangeCipherSpec(const uint8_t *payload, uint16_t plen)
{
    ChangeCipherSpecInfo ccs;
    if (plen >= 1)
    {
        ccs.value = payload[0];
        ccs.valid = (ccs.value == 1);
    }
    return ccs;
}

AlertInfo ParseAlert(const uint8_t *payload, uint16_t plen)
{
    AlertInfo a;
    if (plen < 2) return a;
    a.level             = payload[0];
    a.description       = payload[1];
    a.level_name        = alert_level_name(a.level);
    a.description_name  = alert_desc_name(a.description);
    return a;
}

// A Handshake(22) record can carry multiple handshake messages back to
// back. Certificate(11) messages are recognised (so their type/length
// still show up) but never decoded here — see the Parser.h comment on
// HandshakeMessage for why.
std::vector<HandshakeMessage> ParseHandshakeRecord(const uint8_t *payload, uint16_t plen)
{
    std::vector<HandshakeMessage> messages;

    const uint8_t *p   = payload;
    uint16_t       rem = plen;

    while (rem >= 4)
    {
        uint8_t  htype = ru8(p);
        uint32_t hlen  = ru24(p + 1);
        p += 4;
        rem -= 4;

        HandshakeMessage msg;
        msg.hs_type      = htype;
        msg.hs_type_name = handshake_type_name(htype);
        msg.length       = hlen;

        if (hlen > rem)
        {
            msg.truncated = true;
            messages.push_back(std::move(msg));
            break;
        }

        switch (htype)
        {
            case kHandshakeTypeClientHello:
                msg.client_hello = ParseClientHello(p, hlen);
                break;
            case kHandshakeTypeServerHello:
                msg.server_hello = ParseServerHello(p, hlen);
                break;
            case kHandshakeTypeNewSessionTicket:
                msg.new_session_ticket = ParseNewSessionTicket(p, hlen);
                break;
            case kHandshakeTypeFinished:
                msg.finished = ParseFinished(p, hlen);
                break;
            default:
                // Includes Certificate(11) — intentionally left as
                // type/length only; see ExtractCertificatesFromStream
                // for the dedicated certificate-extraction path.
                break;
        }

        messages.push_back(std::move(msg));
        p   += hlen;
        rem -= (uint16_t)hlen;
    }

    return messages;
}

// Parse a single TLS record whose 5-byte header starts at data[offset].
// `total` is the length of the buffer `data` points into, used only to
// detect a record whose declared length runs past what's actually been
// captured (i.e. `truncated`).
//
// This is the one-record body shared by:
//   - ParseTlsStream(), which calls it once per record while walking a
//     fully reassembled stream (offset advances, total == stream size)
//   - ParseTlsRecord(), which calls it for a single already-framed
//     record captured straight off the wire (offset == 0, total ==
//     that record's own length)
TlsRecordInfo ParseRecordAt(const uint8_t *data, size_t offset, size_t total)
{
    uint8_t  rtype = data[offset];
    uint16_t ver   = ru16(data + offset + 1);
    uint16_t rlen  = ru16(data + offset + 3);

    TlsRecordInfo rec;
    rec.offset             = offset;
    rec.content_type       = rtype;
    rec.content_type_name  = tls_content_type(rtype);
    rec.version            = ver;
    rec.version_name       = tls_version_name(ver);
    rec.length             = rlen;

    bool truncated = (offset + 5 + rlen > total);
    uint16_t avail_payload = truncated
                              ? (uint16_t)(total - offset - 5)
                              : rlen;
    rec.truncated        = truncated;
    rec.captured_length  = avail_payload;

    const uint8_t *payload = data + offset + 5;

    switch (rtype)
    {
        case kContentTypeChangeCipherSpec:
            rec.change_cipher_spec = ParseChangeCipherSpec(payload, avail_payload);
            break;

        case kContentTypeAlert:
            rec.alert = ParseAlert(payload, avail_payload);
            break;

        case kContentTypeHandshake:
            rec.handshake_messages = ParseHandshakeRecord(payload, avail_payload);
            break;

        case kContentTypeApplicationData:
        {
            ApplicationDataInfo ad;
            ad.encrypted_len = rlen;
            if (avail_payload <= 32)
                ad.preview.assign(payload, payload + avail_payload);
            rec.application_data = std::move(ad);
            break;
        }

        default:
            break; // unknown content type — header fields still recorded
    }

    return rec;
}

} // namespace

TlsStreamParseResult ParseTlsStream(const std::vector<uint8_t> &stream_bytes)
{
    TlsStreamParseResult result;
    const uint8_t *data  = stream_bytes.data();
    const size_t   total = stream_bytes.size();
    result.total_bytes = total;

    size_t off = 0;
    while (off + 5 <= total)
    {
        TlsRecordInfo rec = ParseRecordAt(data, off, total);

        bool     truncated = rec.truncated;
        uint16_t rlen      = rec.length;

        result.records.push_back(std::move(rec));

        if (truncated)
        {
            off = total; // no more complete records possible
            break;
        }
        off += 5 + rlen;
    }

    result.bytes_consumed     = off;
    result.has_trailing_bytes = (off < total);
    return result;
}


TlsRecordInfo ParseTlsRecord(const uint8_t *record_data, size_t record_data_len)
{   
    TlsRecordInfo rec;
    if (!record_data || record_data_len < 5)
    {
        // Not even a full 5-byte record header present — nothing to parse.
        rec.truncated = true;
        return rec;
    }

    return ParseRecordAt(record_data, /*offset=*/0, /*total=*/record_data_len);
}

