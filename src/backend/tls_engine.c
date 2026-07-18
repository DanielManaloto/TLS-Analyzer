#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <pcap.h>

#include "tls_api.h"
#include "tls_engine_internal.h"
#include "tls_capture.h"
#include "tls_session.h"
#include "iphdr.h"
#include "misc.h"

#ifdef _WIN32
#  include <windows.h>
#  include <winsock2.h>
   int LoadNpcapDlls(void);
#endif

//
// Thread-local current-engine pointer (see tls_engine_internal.h)
#if defined(_MSC_VER)
__declspec(thread) tls_engine_state_t *tls_engine_current_ptr = NULL;
#else
__thread tls_engine_state_t *tls_engine_current_ptr = NULL;
#endif

//
// Internal helpers
//

static void set_error(tls_engine_state_t *eng, const char *msg)
{
    strncpy(eng->last_error, msg, sizeof(eng->last_error) - 1);
    eng->last_error[sizeof(eng->last_error) - 1] = '\0';
}

// Probe whether an already-open pcap handle sees any traffic within
// timeout_seconds.  Returns 1 if traffic seen, 0 otherwise.
static int has_traffic(pcap_t *handle, int timeout_seconds)
{
    struct pcap_pkthdr *hdr;
    const u_char       *data;
    int                 res;
    time_t              start = time(NULL);

    while ((time(NULL) - start) < timeout_seconds)
    {
        res = pcap_next_ex(handle, &hdr, &data);
        if (res == 1)  return 1;
        if (res < 0)   return 0;
    }
    return 0;
}

// Pick the best adapter: optionally prefer Wi-Fi, skip loopback and
// virtual adapters, probe for live traffic.
// Returns a malloc'd copy of the adapter name, or NULL on failure. 
static char *pick_adapter(tls_engine_state_t *eng, char errbuf[PCAP_ERRBUF_SIZE])
{
    pcap_if_t *alldevs = NULL;
    char      *result  = NULL;

#ifdef _WIN32
    if (pcap_findalldevs_ex(PCAP_SRC_IF_STRING, NULL, &alldevs, errbuf) == -1)
#else
    if (pcap_findalldevs(&alldevs, errbuf) == -1)
#endif
    {
        set_error(eng, errbuf);
        return NULL;
    }

    pcap_if_t *wifi     = NULL;
    pcap_if_t *ethernet = NULL;

    int probe_secs = eng->cfg.traffic_probe_secs > 0
                     ? eng->cfg.traffic_probe_secs : 5;

    for (pcap_if_t *dev = alldevs; dev != NULL; dev = dev->next)
    {
        if (dev->flags & PCAP_IF_LOOPBACK) continue;
        if (!dev->description)             continue;
        if (strstr(dev->description, "Virtual")) continue;

        if (strstr(dev->description, "Wi-Fi") ||
            strstr(dev->description, "Wireless"))
            wifi = dev;

        if (strstr(dev->description, "Ethernet"))
            ethernet = dev;
    }

    // Probe each candidate for live traffic
    int snaplen = eng->cfg.snaplen > 0 ? eng->cfg.snaplen : 65536;
    int timeout = eng->cfg.read_timeout_ms > 0 ? eng->cfg.read_timeout_ms : 1000;

    if (ethernet)
    {
        pcap_t *t = pcap_open_live(ethernet->name, snaplen, 1, timeout, errbuf);
        if (t)
        {
            if (!has_traffic(t, probe_secs)) ethernet = NULL;
            pcap_close(t);
        }
        else ethernet = NULL;
    }

    if (wifi)
    {
        pcap_t *t = pcap_open_live(wifi->name, snaplen, 1, timeout, errbuf);
        if (t)
        {
            if (!has_traffic(t, probe_secs)) wifi = NULL;
            pcap_close(t);
        }
        else wifi = NULL;
    }

    pcap_if_t *chosen = eng->cfg.prefer_wifi ? (wifi ? wifi : ethernet)
                                              : (ethernet ? ethernet : wifi);

    if (!chosen)
    {
        set_error(eng, "No active Wi-Fi or Ethernet adapter found");
    }
    else
    {
        result = malloc(strlen(chosen->name) + 1);
        if (result) strcpy(result, chosen->name);
        printf("[engine] Selected adapter: %s — %s\n",
               chosen->name, chosen->description ? chosen->description : "");
    }

    pcap_freealldevs(alldevs);
    return result;
}

//
// pcap packet handler — called per-packet inside pcap_loop()
//
static void pcap_packet_handler(u_char                  *user,
                                const struct pcap_pkthdr *header,
                                const u_char             *pkt_data)
{
    tls_engine_state_t *eng = (tls_engine_state_t *)user;

    // Update per-engine stop check — pcap_breakloop may have been called
    if (ENGINE_LOAD_STOP(eng->stop_flag))
    {
        pcap_breakloop(eng->pcap);
        return;
    }

    eng->stat_packets++;

    // Route by EtherType
    if (header->len < sizeof(ETH_HDR)) return;
    const ETH_HDR *eth = (const ETH_HDR *)pkt_data;
    uint16_t eth_type  = ntohs(eth->type);

    switch (eth_type)
    {
        case ETHERTYPE_IPV4:
        case ETHERTYPE_VLAN:   // tls_handler strips VLAN tags itself
            tls_handler(pkt_data, (u_int)header->len);
            break;
        default:
            break;
    }
}

//
// engine_fire_callback — called by session_teardown
//
void engine_fire_callback(tls_engine_state_t *eng,
                          TLS_SESSION        *sess,
                          int                 direction,
                          const uint8_t      *data,
                          uint32_t            len)
{
    if (!eng || !eng->cb || len == 0) return;

    TLS_STREAM_EVENT ev;
    memset(&ev, 0, sizeof(ev));

    ev.ip_src       = sess->key.ip_a;
    ev.ip_dst       = sess->key.ip_b;
    ev.port_src     = sess->key.port_a;
    ev.port_dst     = sess->key.port_b;
    ev.direction    = (TLS_STREAM_DIR)direction;
    ev.data         = data;
    ev.len          = len;
    ev.user_ctx     = eng->cb_ctx;

    eng->cb(&ev, eng->cb_ctx);
}

//
// Public API implementation
//

TLS_ENGINE_HANDLE tls_engine_create(void)
{
    tls_engine_state_t *eng = calloc(1, sizeof(tls_engine_state_t));
    if (!eng) return NULL;

    /* Safe defaults */
    TLS_ENGINE_CONFIG def = TLS_ENGINE_CONFIG_DEFAULTS;
    eng->cfg = def;

    strncpy(eng->bpf_filter_buf, "port 443", sizeof(eng->bpf_filter_buf) - 1);
    eng->cfg.bpf_filter = eng->bpf_filter_buf;

    strncpy(eng->save_dir_buf, "./data/", sizeof(eng->save_dir_buf) - 1);
    eng->cfg.save_dir = eng->save_dir_buf;

    // Point the session functions at this engine's table
    session_table_init_for(eng->session_table);

    return eng;
}

int tls_engine_configure(TLS_ENGINE_HANDLE h, const TLS_ENGINE_CONFIG *cfg)
{
    if (!h || !cfg) return -1;
    tls_engine_state_t *eng = (tls_engine_state_t *)h;

    eng->cfg = *cfg;   // shallow copy; we fixup owned strings below

    if (cfg->bpf_filter)
    {
        strncpy(eng->bpf_filter_buf, cfg->bpf_filter,
                sizeof(eng->bpf_filter_buf) - 1);
        eng->cfg.bpf_filter = eng->bpf_filter_buf;
    }

    if (cfg->adapter_name)
    {
        strncpy(eng->adapter_name_buf, cfg->adapter_name,
                sizeof(eng->adapter_name_buf) - 1);
        eng->cfg.adapter_name = eng->adapter_name_buf;
    }

    if (cfg->save_dir)
    {
        strncpy(eng->save_dir_buf, cfg->save_dir,
                sizeof(eng->save_dir_buf) - 1);
        eng->cfg.save_dir = eng->save_dir_buf;
    }
    else
    {
        strncpy(eng->save_dir_buf, "./data/", sizeof(eng->save_dir_buf) - 1);
        eng->cfg.save_dir = eng->save_dir_buf;
    }

    return 0;
}

void tls_engine_set_callback(TLS_ENGINE_HANDLE h, tls_stream_cb cb, void *ctx)
{
    if (!h) return;
    tls_engine_state_t *eng = (tls_engine_state_t *)h;
    eng->cb     = cb;
    eng->cb_ctx = ctx;
}

void tls_engine_set_record_callback(TLS_ENGINE_HANDLE h, tls_record_cb cb, void *ctx)
{
    if (!h) return;
    tls_engine_state_t *eng = (tls_engine_state_t *)h;
    eng->rec_cb     = cb;
    eng->rec_cb_ctx = ctx;
}

void tls_engine_set_session_end_callback(TLS_ENGINE_HANDLE h, tls_session_end_cb cb, void *ctx)
{
    if (!h) return;
    tls_engine_state_t *eng = (tls_engine_state_t *)h;
    eng->session_end_cb     = cb;
    eng->session_end_cb_ctx = ctx;
}

//
// engine_fire_record_callback
//
void engine_fire_record_callback(tls_engine_state_t     *eng,
                                 const TLS_RECORD_EVENT *ev)
{
    if (!eng || !eng->rec_cb) return;
    eng->rec_cb(ev, eng->rec_cb_ctx);
}

//
// exactly once per teardown, regardless of whether either direction
// had any data (unlike engine_fire_callback, which skips len == 0).
//
void engine_fire_session_end_callback(tls_engine_state_t *eng,
                                      TLS_SESSION         *sess)
{
    if (!eng || !eng->session_end_cb) return;

    TLS_SESSION_END_EVENT ev;
    memset(&ev, 0, sizeof(ev));

    ev.ip_src   = sess->key.ip_a;
    ev.ip_dst   = sess->key.ip_b;
    ev.port_src = sess->key.port_a;
    ev.port_dst = sess->key.port_b;
    ev.user_ctx = eng->session_end_cb_ctx;

    eng->session_end_cb(&ev, eng->session_end_cb_ctx);
}

int tls_engine_start(TLS_ENGINE_HANDLE h)
{
    if (!h) return -1;
    tls_engine_state_t *eng = (tls_engine_state_t *)h;

    // Expose this engine to the packet handler and session layer
    tls_engine_current_ptr = eng;

    ENGINE_STORE_STOP(eng->stop_flag);
    // Reset stop flag to 0 (running)
#ifdef _WIN32
    InterlockedExchange(&eng->stop_flag, 0);
#else
    atomic_store(&eng->stop_flag, 0);
#endif

    char errbuf[PCAP_ERRBUF_SIZE];

#ifdef _WIN32
    if (!LoadNpcapDlls())
    {
        set_error(eng, "Failed to load Npcap DLLs");
        return -1;
    }
#endif

    // Resolve adapter name
    char *adapter_name_alloc = NULL;
    const char *adapter = eng->cfg.adapter_name;

    if (!adapter || adapter[0] == '\0')
    {
        adapter_name_alloc = pick_adapter(eng, errbuf);
        if (!adapter_name_alloc) return -1;
        adapter = adapter_name_alloc;
    }

    int snaplen = eng->cfg.snaplen   > 0 ? eng->cfg.snaplen   : 65536;
    int promisc = eng->cfg.promisc       ? 1                  : 0;
    int timeout = eng->cfg.read_timeout_ms > 0
                  ? eng->cfg.read_timeout_ms : 1000;

    // Open adapter 
#ifdef _WIN32
    eng->pcap = pcap_open(adapter, snaplen,
                          promisc ? PCAP_OPENFLAG_PROMISCUOUS : 0,
                          timeout, NULL, errbuf);
#else
    eng->pcap = pcap_open_live(adapter, snaplen, promisc, timeout, errbuf);
#endif

    free(adapter_name_alloc);

    if (!eng->pcap)
    {
        set_error(eng, errbuf);
        return -1;
    }

    // Compile and install BPF filter
    struct bpf_program fcode;
    uint32_t netmask = 0xffffff00u;

#ifdef _WIN32
    {
        pcap_if_t *alldevs = NULL;
        if (pcap_findalldevs_ex(PCAP_SRC_IF_STRING, NULL, &alldevs, errbuf) == 0)
        {
            for (pcap_if_t *dev = alldevs; dev; dev = dev->next)
            {
                if (dev->addresses && dev->addresses->netmask)
                {
                    netmask = ((struct sockaddr_in *)
                               dev->addresses->netmask)->sin_addr.S_un.S_addr;
                    break;
                }
            }
            pcap_freealldevs(alldevs);
        }
    }
#endif

    if (pcap_compile(eng->pcap, &fcode, eng->cfg.bpf_filter, 1, netmask) < 0)
    {
        set_error(eng, pcap_geterr(eng->pcap));
        pcap_close(eng->pcap);
        eng->pcap = NULL;
        return -1;
    }

    if (pcap_setfilter(eng->pcap, &fcode) < 0)
    {
        set_error(eng, pcap_geterr(eng->pcap));
        pcap_freecode(&fcode);
        pcap_close(eng->pcap);
        eng->pcap = NULL;
        return -1;
    }
    pcap_freecode(&fcode);

    printf("[engine] Capture started — filter: %s\n", eng->cfg.bpf_filter);

    // Blocking capture loop
    int rc = pcap_loop(eng->pcap, 0, pcap_packet_handler, (u_char *)eng);

    pcap_close(eng->pcap);
    eng->pcap = NULL;

    tls_engine_current_ptr = NULL;

    // rc == -2 means pcap_breakloop() was called — that is a clean stop
    return (rc == 0 || rc == -2) ? 0 : -1;
}

void tls_engine_stop(TLS_ENGINE_HANDLE h)
{
    if (!h) return;
    tls_engine_state_t *eng = (tls_engine_state_t *)h;
    ENGINE_STORE_STOP(eng->stop_flag);
    if (eng->pcap)
        pcap_breakloop(eng->pcap);
}

void tls_engine_destroy(TLS_ENGINE_HANDLE h)
{
    if (!h) return;
    tls_engine_state_t *eng = (tls_engine_state_t *)h;

    // Flush remaining sessions — callback fires for each
    session_teardown_all_for(eng->session_table);

    if (eng->pcap)
    {
        pcap_close(eng->pcap);
        eng->pcap = NULL;
    }

    free(eng);
}

void tls_engine_get_stats(TLS_ENGINE_HANDLE h, TLS_ENGINE_STATS *out)
{
    if (!h || !out) return;
    tls_engine_state_t *eng = (tls_engine_state_t *)h;
    out->packets_seen       = eng->stat_packets;
    out->tls_records        = eng->stat_records;
    out->active_sessions    = eng->stat_active;
    out->completed_sessions = eng->stat_completed;
    out->handshake_success  = eng->stat_hs_succ;
    out->handshake_fail     = eng->stat_hs_fail;
    out->handshake_sessions = eng->stat_hs_sessions;
}

const char *tls_engine_last_error(TLS_ENGINE_HANDLE h)
{
    if (!h) return NULL;
    tls_engine_state_t *eng = (tls_engine_state_t *)h;
    return eng->last_error[0] ? eng->last_error : NULL;
}

int tls_enumerate_adapters(TLS_ADAPTER_INFO *buf, int buf_count)
{
    char       errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *alldevs = NULL;
    int        total   = 0;

#ifdef _WIN32
    if (pcap_findalldevs_ex(PCAP_SRC_IF_STRING, NULL, &alldevs, errbuf) == -1)
#else
    if (pcap_findalldevs(&alldevs, errbuf) == -1)
#endif
        return -1;

    for (pcap_if_t *dev = alldevs; dev; dev = dev->next)
    {
        if (buf && total < buf_count)
        {
            TLS_ADAPTER_INFO *ai = &buf[total];
            memset(ai, 0, sizeof(*ai));
            strncpy(ai->name,        dev->name,
                    sizeof(ai->name)        - 1);
            if (dev->description)
                strncpy(ai->description, dev->description,
                        sizeof(ai->description) - 1);
            ai->is_loopback = (dev->flags & PCAP_IF_LOOPBACK) ? 1 : 0;
            ai->is_wireless = (dev->description &&
                               (strstr(dev->description, "Wi-Fi") ||
                                strstr(dev->description, "Wireless"))) ? 1 : 0;
        }
        total++;
    }

    pcap_freealldevs(alldevs);
    return total;
}