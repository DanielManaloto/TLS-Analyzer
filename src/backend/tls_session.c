#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tls_session.h"
#include "tls_engine_internal.h"


// Key utilities                                                        

void flow_key_build(FLOW_KEY *out,
                    uint32_t ip_src,  uint32_t ip_dst,
                    uint16_t port_src, uint16_t port_dst)
{
    if (ip_src < ip_dst ||
        (ip_src == ip_dst && port_src <= port_dst))
    {
        out->ip_a = ip_src;  out->port_a = port_src;
        out->ip_b = ip_dst;  out->port_b = port_dst;
    }
    else
    {
        out->ip_a = ip_dst;  out->port_a = port_dst;
        out->ip_b = ip_src;  out->port_b = port_src;
    }
}

static int key_eq(const FLOW_KEY *a, const FLOW_KEY *b)
{
    return a->ip_a   == b->ip_a   && a->ip_b   == b->ip_b  &&
           a->port_a == b->port_a && a->port_b == b->port_b;
}

static size_t key_hash(const FLOW_KEY *k)
{
    uint32_t h = k->ip_a ^ k->ip_b ^
                 ((uint32_t)k->port_a << 16) ^ k->port_b;
    h ^= (h >> 16);
    h *= 0x45d9f3bU;
    h ^= (h >> 16);
    return (size_t)(h & (SESSION_TABLE_SIZE - 1));
}

//
// Per-engine table operations                                         
//
void session_table_init_for(TLS_SESSION *table)
{
    memset(table, 0, SESSION_TABLE_SIZE * sizeof(TLS_SESSION));
}

TLS_SESSION *session_find_for(TLS_SESSION *table, const FLOW_KEY *key)
{
    size_t start = key_hash(key);
    for (size_t i = 0; i < SESSION_TABLE_SIZE; i++)
    {
        size_t       idx = (start + i) & (SESSION_TABLE_SIZE - 1);
        TLS_SESSION *s   = &table[idx];
        if (s->active && key_eq(&s->key, key))
            return s;
    }
    return NULL;
}

TLS_SESSION *session_get_or_create_for(TLS_SESSION    *table,
                                        const FLOW_KEY *key,
                                        const char     *save_dir)
{
    TLS_SESSION *existing = session_find_for(table, key);
    if (existing) return existing;

    size_t start = key_hash(key);
    for (size_t i = 0; i < SESSION_TABLE_SIZE; i++)
    {
        size_t       idx = (start + i) & (SESSION_TABLE_SIZE - 1);
        TLS_SESSION *s   = &table[idx];
        if (!s->active)
        {
            memset(s, 0, sizeof(*s));
            s->key    = *key;
            s->active = 1;
            s->state  = SESS_IDLE;
            if (!save_dir || save_dir[0] == '\0') save_dir = "./data/";
            snprintf(s->save_path_c2s, sizeof(s->save_path_c2s),
                     "%stls_%08x_%u_%u_c2s.bin",
                     save_dir, key->ip_a, key->port_a, key->port_b);
            snprintf(s->save_path_s2c, sizeof(s->save_path_s2c),
                     "%stls_%08x_%u_%u_s2c.bin",
                     save_dir, key->ip_a, key->port_a, key->port_b);

            tls_engine_state_t *eng = tls_engine_current();
            if (eng) eng->stat_active++;     

            return s;

             
        }
    }
    fprintf(stderr, "[session] table full — dropping new flow\n");
    return NULL;
}

//
// TCP sequence helpers (RFC 1982)
//
#define SEQ_LT(a,b)  ((int32_t)((a) - (b)) <  0)
#define SEQ_GT(a,b)  ((int32_t)((a) - (b)) >  0)

// 
// Half-stream byte reader                                              
//
// Reads 'need' bytes starting at virtual offset 'skip' in the
// reassembled chain.  Returns 1 on success, 0 if not enough data.
//
static int half_read_bytes(const HALF_STREAM *half,
                            uint32_t           skip,
                            uint8_t           *out,
                            uint32_t           need)
{
    uint32_t copied = 0;
    for (const TCP_SEGMENT *seg = half->stream; seg && copied < need; seg = seg->next)
    {
        if (skip >= seg->len) { skip -= seg->len; continue; }
        uint32_t src_off   = skip;
        uint32_t seg_avail = seg->len - src_off;
        uint32_t to_copy   = (seg_avail < need - copied) ? seg_avail : (need - copied);
        memcpy(out + copied, seg->data + src_off, to_copy);
        copied += to_copy;
        skip    = 0;
    }
    return (copied == need) ? 1 : 0;
}

//
// Half-stream TCP reassembly
//
static void half_stream_append(HALF_STREAM  *half,
                                const u_char *data,
                                uint32_t      seq,
                                uint32_t      len)
{
    if (len == 0) return;

    TCP_SEGMENT *seg = calloc(1, sizeof(TCP_SEGMENT));
    if (!seg) return;
    seg->seq  = seq;
    seg->len  = len;
    seg->data = malloc(len);
    if (!seg->data) { free(seg); return; }
    memcpy(seg->data, data, len);

    // Case 1: stream is empty — this segment becomes the head 
    if (half->stream == NULL)
    {
        half->stream       = seg;
        half->total_bytes += seg->len;
        TCP_SEGMENT *tail  = seg;
        // Drain any OOO segments that are now contiguous 
        for (;;)
        {
            int      attached = 0;
            uint32_t expected = tail->seq + tail->len;
            for (size_t i = 0; i < MAX_TCP_BUFFER; i++)
            {
                TCP_SEGMENT *buf = half->ooo_buf[i];
                if (buf && buf->seq == expected)
                {
                    tail->next        = buf;
                    tail              = buf;
                    half->total_bytes += buf->len;
                    half->ooo_buf[i]  = NULL;
                    attached          = 1;
                    break;
                }
            }
            if (!attached) break;
        }
        return;
    }

    // Walk to the tail to find the expected next sequence number
    TCP_SEGMENT *tail = half->stream;
    while (tail->next) tail = tail->next;
    uint32_t expected = tail->seq + tail->len;

    // Case 2: retransmit / overlap — drop 
    if (SEQ_LT(seq, expected))
    {
        free(seg->data); free(seg);
        return;
    }

    // Case 3: in-order — attach, then drain OOO 
    if (seq == expected)
    {
        tail->next        = seg;
        tail              = seg;
        half->total_bytes += seg->len;
        for (;;)
        {
            int      attached = 0;
            uint32_t exp2     = tail->seq + tail->len;
            for (size_t i = 0; i < MAX_TCP_BUFFER; i++)
            {
                TCP_SEGMENT *buf = half->ooo_buf[i];
                if (buf && buf->seq == exp2)
                {
                    tail->next        = buf;
                    tail              = buf;
                    half->total_bytes += buf->len;
                    half->ooo_buf[i]  = NULL;
                    attached          = 1;
                    break;
                }
            }
            if (!attached) break;
        }
        return;
    }

    // Case 4: out-of-order — deduplicate then buffer 
    for (size_t i = 0; i < MAX_TCP_BUFFER; i++)
        if (half->ooo_buf[i] && half->ooo_buf[i]->seq == seq)
        {
            free(seg->data); free(seg);
            return;
        }
    for (size_t i = 0; i < MAX_TCP_BUFFER; i++)
    {
        if (!half->ooo_buf[i]) { half->ooo_buf[i] = seg; return; }
    }
    fprintf(stderr, "[session] OOO buffer full — dropping seq=%u\n", seq);
    free(seg->data); free(seg);
}

void stream_feed(TLS_SESSION  *sess,
                 const u_char *data,
                 uint32_t      seq,
                 uint32_t      len,
                 int           is_c2s)
{
    HALF_STREAM *half = is_c2s ? &sess->c2s : &sess->s2c;
    printf("feed  [%s] seq=%-12u len=%u\n", is_c2s ? "c2s" : "s2c", seq, len);
    half_stream_append(half, data, seq, len);
}

static int find_extension(const uint8_t *ext_data, uint32_t ext_len,
                          uint16_t want_type,
                          const uint8_t **out, uint16_t *out_len)
{
    uint32_t pos = 0;
    while (pos + 4 <= ext_len)
    {
        uint16_t etype = ((uint16_t)ext_data[pos]     << 8) | ext_data[pos + 1];
        uint16_t elen  = ((uint16_t)ext_data[pos + 2] << 8) | ext_data[pos + 3];
        pos += 4;
        if (pos + elen > ext_len) break;   // truncated — bail out

        if (etype == want_type)
        {
            *out     = &ext_data[pos];
            *out_len = elen;
            return 1;
        }
        pos += elen;
    }
    return 0;
}

static int server_hello_extensions(const uint8_t *body, uint32_t body_len,
                                   const uint8_t **ext_data, uint32_t *ext_len)
{
    uint32_t pos = 34;   // legacy_version(2) + random(32)
    if (body_len < pos + 1) return 0;

    uint8_t sid_len = body[pos];
    pos += 1u + sid_len;
    if (body_len < pos + 3) return 0;   // cipher_suite(2) + compression(1)
    pos += 3;

    if (body_len < pos + 2) return 0;
    uint16_t declared = ((uint16_t)body[pos] << 8) | body[pos + 1];
    pos += 2;

    if (pos > body_len) return 0;
    if (declared > body_len - pos) declared = (uint16_t)(body_len - pos);

    *ext_data = &body[pos];
    *ext_len  = declared;
    return 1;
}

/* Same idea for ClientHello, which additionally has variable-length
 * cipher_suites and compression_methods lists ahead of the extensions
 * block.                                                                */
static int client_hello_extensions(const uint8_t *body, uint32_t body_len,
                                   const uint8_t **ext_data, uint32_t *ext_len)
{
    uint32_t pos = 34;   // legacy_version(2) + random(32)
    if (body_len < pos + 1) return 0;

    uint8_t sid_len = body[pos];
    pos += 1u + sid_len;

    if (body_len < pos + 2) return 0;
    uint16_t cs_len = ((uint16_t)body[pos] << 8) | body[pos + 1];
    pos += 2u + cs_len;

    if (body_len < pos + 1) return 0;
    uint8_t cm_len = body[pos];
    pos += 1u + cm_len;

    if (body_len < pos + 2) return 0;
    uint16_t declared = ((uint16_t)body[pos] << 8) | body[pos + 1];
    pos += 2;

    if (pos > body_len) return 0;
    if (declared > body_len - pos) declared = (uint16_t)(body_len - pos);

    *ext_data = &body[pos];
    *ext_len  = declared;
    return 1;
}

// 
// drain_half — parse newly-complete TLS records from one half-stream 
//
static void drain_half(TLS_SESSION *sess, HALF_STREAM *half, int is_c2s)
{
    tls_engine_state_t *eng = tls_engine_current();

    for (;;)
    {
        uint32_t available = half->total_bytes - half->parsed_bytes;

        // Need at least 5 bytes for a TLS record header 
        if (available < 5) break;

        uint8_t hdr[5];
        if (!half_read_bytes(half, half->parsed_bytes, hdr, 5)) break;

        uint8_t  ct   = hdr[0];
        uint16_t ver  = ((uint16_t)hdr[1] << 8) | hdr[2];
        uint16_t rlen = ((uint16_t)hdr[3] << 8) | hdr[4];

        // Sanity checks — bail on anything that isn't a TLS record
        if (ct < 20 || ct > 24)           break;
        if (ver < 0x0300 || ver > 0x0304) break;
        if (rlen == 0 || rlen > 18432)    break;

        uint32_t rec_total = 5u + (uint32_t)rlen;

        if (available < rec_total) break;

        uint8_t *rec_buf = malloc(rec_total);
        if (!rec_buf)
        {
            // OOM — skip this record and keep going
            half->parsed_bytes += rec_total;
            continue;
        }
        half_read_bytes(half, half->parsed_bytes, rec_buf, rec_total);

        // Log + state transitions for Handshake records 
        if (ct == TLS_CT_HANDSHAKE && rlen >= 4)
        {
            uint32_t pos = 0;
            while (pos + 4 <= (uint32_t)rlen)
            {
                uint8_t  ht = rec_buf[5 + pos];
                uint32_t hl = ((uint32_t)rec_buf[5 + pos + 1] << 16)
                            | ((uint32_t)rec_buf[5 + pos + 2] <<  8)
                            |  (uint32_t)rec_buf[5 + pos + 3];

                // Guard against malformed / truncated HS messages
                if (hl > (uint32_t)rlen - pos - 4) break;

                printf("Handshake    : ");
                switch (ht)
                {
                    case TLS_HS_CLIENT_HELLO:
                        printf("ClientHello (hs_len=%u)\n", hl);
                        if (sess->state == SESS_IDLE) sess->state = SESS_TLS_SEEN;
                        if (eng) 
                        {   
                            eng->stat_hs_sessions++; 
                            const uint8_t *ext_data = NULL, *vlist = NULL;
                            uint32_t       ext_len  = 0;
                            uint16_t       vlist_len = 0;

                            if (client_hello_extensions(&rec_buf[5 + pos + 4], hl,
                                                        &ext_data, &ext_len) &&
                                find_extension(ext_data, ext_len,
                                               TLS_EXT_SUPPORTED_VERSIONS,
                                               &vlist, &vlist_len) &&
                                vlist_len >= 1)
                            {
                                uint8_t  list_len = vlist[0];
                                uint32_t i;
                                if ((uint32_t)list_len + 1u > vlist_len)
                                    list_len = (uint8_t)(vlist_len - 1u);

                                for (i = 1; i + 1 < (uint32_t)vlist_len && i <= list_len; i += 2)
                                {
                                    uint16_t v = ((uint16_t)vlist[i] << 8) | vlist[i + 1];
                                    if (v == TLS_VERSION_1_3)
                                    {
                                        sess->client_offers_tls13 = 1;
                                        break;
                                    }
                                }
                            }
                        }
                        break;
                    case TLS_HS_SERVER_HELLO:
                        printf("ServerHello (hs_len=%u)\n", hl);
                        if (sess->state <= SESS_TLS_SEEN)
                            sess->state = SESS_ESTABLISHED;

                        {
                            const uint8_t *ext_data = NULL, *vbytes = NULL;
                            uint32_t       ext_len  = 0;
                            uint16_t       vbytes_len = 0;
                            uint16_t       negotiated = ver;  // fallback: record version

                            if (server_hello_extensions(&rec_buf[5 + pos + 4], hl,
                                                        &ext_data, &ext_len) &&
                                find_extension(ext_data, ext_len,
                                               TLS_EXT_SUPPORTED_VERSIONS,
                                               &vbytes, &vbytes_len) &&
                                vbytes_len == 2)
                            {
                                negotiated = ((uint16_t)vbytes[0] << 8) | vbytes[1];
                            }

                            sess->negotiated_version = negotiated;
                            if (negotiated == TLS_VERSION_1_3)
                            {
                                sess->is_tls13 = 1;
                                printf("             : → TLS 1.3 confirmed "
                                       "(supported_versions ext)\n");
                            }
                        }
                        break;
                    case TLS_HS_CERTIFICATE:
                        printf("Certificate (hs_len=%u)\n", hl); break;
                    case TLS_HS_CERTIFICATE_STATUS:
                        printf("CertificateStatus (hs_len=%u)\n", hl); break;
                    case TLS_HS_SERVER_KEY_EXCHANGE:
                        printf("ServerKeyExchange (hs_len=%u)\n", hl); break;
                    case TLS_HS_SERVER_HELLO_DONE:
                        printf("ServerHelloDone (hs_len=%u)\n", hl); break;
                    case TLS_HS_CERTIFICATE_VERIFY:
                        printf("CertificateVerify (hs_len=%u)\n", hl); break;
                    case TLS_HS_CLIENT_KEY_EXCHANGE:
                        printf("ClientKeyExchange (hs_len=%u)\n", hl); break;
                    case TLS_HS_FINISHED:
                        printf("Finished (hs_len=%u)\n", hl); break;
                    case TLS_HS_ENCRYPTED_EXTENSIONS:
                        printf("EncryptedExtensions (hs_len=%u)\n", hl); break;
                    case TLS_HS_CERTIFICATE_REQUEST:
                        printf("CertificateRequest (hs_len=%u)\n", hl); break;
                    case TLS_HS_NEW_SESSION_TICKET:
                        printf("NewSessionTicket (hs_len=%u)\n", hl); break;
                    case TLS_HS_KEY_UPDATE:
                        printf("KeyUpdate (hs_len=%u)\n", hl); break;
                    case TLS_HS_END_OF_EARLY_DATA:
                        printf("EndOfEarlyData (hs_len=%u)\n", hl); break;
                    default:
                        printf("type=%u (hs_len=%u)\n", ht, hl); break;
                }

                pos += 4 + hl;
            }
        }

        else if (ct == TLS_CT_APPLICATION_DATA) {
            sess->saw_app_data = 1;
        }
        else if (ct == TLS_CT_ALERT && rlen >= 2) {
            uint8_t level = rec_buf[5];       // 1 = warning, 2 = fatal
            //uint8_t desc  = rec_buf[6];     // e.g. 0 = close_notify 
                                              // unused
            if (level == 2) sess->saw_fatal_alert = 1;
            // level==1, desc==0 (close_notify) is a NORMAL successful close — don't count as fail
        }

        // Per-record callback 
        if (eng && eng->rec_cb)
        {
            TLS_RECORD_EVENT ev;
            memset(&ev, 0, sizeof(ev));

            if (sess->cli_known)
            {
                if (is_c2s) {
                    ev.ip_src   = sess->cli_ip;  ev.port_src = sess->cli_port;
                    ev.ip_dst   = sess->srv_ip;  ev.port_dst = sess->srv_port;
                } else {
                    ev.ip_src   = sess->srv_ip;  ev.port_src = sess->srv_port;
                    ev.ip_dst   = sess->cli_ip;  ev.port_dst = sess->cli_port;
                }
            }
            else
            {
                // Fallback before identity is confirmed 
                ev.ip_src   = sess->key.ip_a;  ev.port_src = sess->key.port_a;
                ev.ip_dst   = sess->key.ip_b;  ev.port_dst = sess->key.port_b;
            }

            ev.content_type    = (TLS_CONTENT_TYPE)ct;
            ev.tls_version     = ver;
            ev.record_len      = rlen;
            ev.is_tls13        = sess->is_tls13;
            // Report only the first HS sub-message type for the event 
            if (ct == TLS_CT_HANDSHAKE && rlen >= 4) {
                ev.hs_type = (TLS_HS_TYPE)rec_buf[5];
                ev.hs_len  = ((uint32_t)rec_buf[6] << 16)
                           | ((uint32_t)rec_buf[7] <<  8)
                           |  (uint32_t)rec_buf[8];
            } else {
                ev.hs_type = TLS_HS_NOT_HANDSHAKE;
                ev.hs_len  = 0;
            }
            ev.record_data     = rec_buf;
            ev.record_data_len = rec_total;
            ev.user_ctx        = eng->rec_cb_ctx;

            engine_fire_record_callback(eng, &ev);
            eng->stat_records++;
        }

        free(rec_buf);
        half->parsed_bytes += rec_total;
    }
}

//
// session_drain — public; called from tls_capture.c after stream_feed
//
void session_drain(TLS_SESSION *sess)
{
    drain_half(sess, &sess->c2s, 1);
    drain_half(sess, &sess->s2c, 0);
}

//
// Internal free helpers
//
static void stream_free(TCP_SEGMENT *root)
{
    while (root)
    {
        TCP_SEGMENT *next = root->next;
        free(root->data);
        free(root);
        root = next;
    }
}

static void ooo_free(TCP_SEGMENT **ooo)
{
    for (size_t i = 0; i < MAX_TCP_BUFFER; i++)
    {
        if (ooo[i]) { free(ooo[i]->data); free(ooo[i]); ooo[i] = NULL; }
    }
}

//
// Flatten the reassembled chain into a contiguous buffer.
// Returns malloc'd buffer (caller frees) and sets *out_len.
//
static uint8_t *half_flatten(HALF_STREAM *half, uint32_t *out_len)
{
    uint32_t total = 0;
    for (TCP_SEGMENT *s = half->stream; s; s = s->next)
        total += s->len;

    *out_len = total;
    if (total == 0) return NULL;

    uint8_t *buf = malloc(total);
    if (!buf) return NULL;

    uint32_t off = 0;
    for (TCP_SEGMENT *s = half->stream; s; s = s->next)
    {
        memcpy(buf + off, s->data, s->len);
        off += s->len;
    }
    return buf;
}

void session_teardown_for(TLS_SESSION *sess)
{
    if (!sess || !sess->active) return;

    tls_engine_state_t *eng = tls_engine_current();

    uint32_t c2s_len = 0, s2c_len = 0;
    uint8_t *c2s_buf = half_flatten(&sess->c2s, &c2s_len);
    uint8_t *s2c_buf = half_flatten(&sess->s2c, &s2c_len);

    if (eng)
    {
        if (c2s_buf && c2s_len > 0)
            engine_fire_callback(eng, sess, TLS_DIR_C2S, c2s_buf, c2s_len);
        if (s2c_buf && s2c_len > 0)
            engine_fire_callback(eng, sess, TLS_DIR_S2C, s2c_buf, s2c_len);

        eng->stat_completed++;
        eng->stat_active = eng->stat_active > 0 ? eng->stat_active - 1 : 0;
    }

    // Fire exactly once per teardown
    engine_fire_session_end_callback(eng, sess);

    int save = eng ? eng->cfg.save_to_disk : 0;
    if (save)
    {
        printf("[session] teardown  c2s=%s  s2c=%s\n",
               sess->save_path_c2s, sess->save_path_s2c);

        if (c2s_buf && c2s_len > 0)
        {
            FILE *fp = fopen(sess->save_path_c2s, "wb");
            if (fp) { fwrite(c2s_buf, 1, c2s_len, fp); fclose(fp);
                      printf("[session] wrote %u bytes → %s\n", c2s_len, sess->save_path_c2s); }
            else perror("[session] fopen c2s");
        }
        else printf("[session] no c2s data\n");

        if (s2c_buf && s2c_len > 0)
        {
            FILE *fp = fopen(sess->save_path_s2c, "wb");
            if (fp) { fwrite(s2c_buf, 1, s2c_len, fp); fclose(fp);
                      printf("[session] wrote %u bytes → %s\n", s2c_len, sess->save_path_s2c); }
            else perror("[session] fopen s2c");
        }
        else printf("[session] no s2c data\n");
    }


    if (eng) {
        if (sess->saw_fatal_alert) {
            eng->stat_hs_fail++;
        } else if (sess->state >= SESS_ESTABLISHED && sess->saw_app_data) {
            eng->stat_hs_succ++;   /* ServerHello seen + encrypted data actually flowed */
        } else {
            eng->stat_hs_fail++;   /* RST, abrupt FIN, or never got past ClientHello */
        }
    }

    free(c2s_buf);
    free(s2c_buf);

    stream_free(sess->c2s.stream);
    ooo_free(sess->c2s.ooo_buf);
    stream_free(sess->s2c.stream);
    ooo_free(sess->s2c.ooo_buf);
    memset(sess, 0, sizeof(*sess));
}

void session_teardown_all_for(TLS_SESSION *table)
{
    for (size_t i = 0; i < SESSION_TABLE_SIZE; i++)
        if (table[i].active)
            session_teardown_for(&table[i]);
}

//
// Convenience wrappers 
//
TLS_SESSION *session_get_or_create(const FLOW_KEY *key)
{
    tls_engine_state_t *eng = tls_engine_current();
    if (!eng) return NULL;
    return session_get_or_create_for(eng->session_table, key, eng->cfg.save_dir);
}

TLS_SESSION *session_find(const FLOW_KEY *key)
{
    tls_engine_state_t *eng = tls_engine_current();
    if (!eng) return NULL;
    return session_find_for(eng->session_table, key);
}

void session_teardown(TLS_SESSION *sess)   { session_teardown_for(sess); }

void session_teardown_all(void)
{
    tls_engine_state_t *eng = tls_engine_current();
    if (!eng) return;
    session_teardown_all_for(eng->session_table);
}