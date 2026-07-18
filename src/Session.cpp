#include "backend/tls_api.h"
#include "backend/tls_session.h"
#include "Session.h"
#include "Parser.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>
#include <optional>

static TLS_ENGINE_HANDLE g_engine = nullptr;
static std::thread g_worker;

static std::atomic<bool> g_running{false};

FlowKey canonical_key(uint32_t ip_src, uint32_t ip_dst,
                      uint16_t port_src, uint16_t port_dst)
{
    FlowKey k;
    if (ip_src < ip_dst || (ip_src == ip_dst && port_src <= port_dst)) {
        k.ip_a = ip_src; k.port_a = port_src;
        k.ip_b = ip_dst; k.port_b = port_dst;
    } else {
        k.ip_a = ip_dst; k.port_a = port_dst;
        k.ip_b = ip_src; k.port_b = port_src;
    }
    return k;
}

static std::mutex g_epoch_mutex;
static std::unordered_map<FlowKey, uint32_t, FlowKeyHash> g_flow_epoch;

static uint32_t current_epoch(const FlowKey& key)
{
    std::lock_guard<std::mutex> lock(g_epoch_mutex);
    return g_flow_epoch[key]; // default-constructs to 0 if new
}

static uint32_t bump_epoch(const FlowKey& key)
{
    std::lock_guard<std::mutex> lock(g_epoch_mutex);
    return ++g_flow_epoch[key];
}

// ==================== Servers =====================
static std::mutex g_server_mutex;
static std::vector<ServerEntry> g_server_list;
static std::unordered_map<uint32_t, size_t> g_server_index; // server_ip -> index into g_server_list


static uint32_t server_ip_for_record(const TLS_RECORD_EVENT *ev, bool *is_c2s_out)
{
    bool is_c2s = ev->port_src > ev->port_dst;
    if (is_c2s_out) *is_c2s_out = is_c2s;
    return is_c2s ? ev->ip_dst : ev->ip_src;
}

static void TrackServerRecord(const TLS_RECORD_EVENT *ev)
{
    bool is_c2s = false;
    uint32_t srv_ip = server_ip_for_record(ev, &is_c2s);

    std::lock_guard<std::mutex> lock(g_server_mutex);

    auto it = g_server_index.find(srv_ip);
    size_t idx;
    if (it == g_server_index.end())
    {
        ServerEntry entry{};
        entry.server_ip = srv_ip;
        g_server_list.push_back(std::move(entry));
        idx = g_server_list.size() - 1;
        g_server_index[srv_ip] = idx;
    }
    else
    {
        idx = it->second;
    }

    ServerEntry &stats = g_server_list[idx];
    stats.record_count++;

    if (is_c2s)
        stats.bytes_sent     += ev->record_len;
    else
        stats.bytes_received += ev->record_len;

    if (ev->content_type != TLS_CT_HANDSHAKE || ev->hs_type != TLS_HS_CLIENT_HELLO)
        return;

    // Each ClientHello is a new connection/session attempt at this server.
    stats.session_attempts++;

    if (!stats.sni.empty())
        return; 

    TlsRecordInfo rec = ParseTlsRecord(ev->record_data, ev->record_data_len);
    for (const auto &msg : rec.handshake_messages)
    {
        if (msg.hs_type == TLS_HS_CLIENT_HELLO && msg.client_hello &&
            !msg.client_hello->server_name.empty())
        {
            stats.sni = msg.client_hello->server_name;
            break;
        }
    }
}

std::vector<ServerEntry> GetServerList()
{
    std::lock_guard<std::mutex> lock(g_server_mutex);
    return g_server_list;
}

// ========= Flow / session tracking (bounded) ===========
static std::mutex g_flow_mutex;
static std::deque<FlowKey> g_flow_order;
static std::unordered_set<FlowKey, FlowKeyHash> g_known_flows;

static void EvictFlow(const FlowKey& key);

static void TouchFlow(const FlowKey& key)
{
    FlowKey evict_key{};
    bool need_evict = false;

    {
        std::lock_guard<std::mutex> lock(g_flow_mutex);
        if (!g_known_flows.insert(key).second)
            return; // already tracked

        g_flow_order.push_back(key);
        if (g_flow_order.size() > MAX_TRACKED_FLOWS)
        {
            evict_key = g_flow_order.front();
            g_flow_order.pop_front();
            g_known_flows.erase(evict_key);
            need_evict = true;
        }
    }

    if (need_evict)
        EvictFlow(evict_key);
}

size_t GetTrackedFlowCount()
{
    std::lock_guard<std::mutex> lock(g_flow_mutex);
    return g_known_flows.size();
}


// ==================== Records =====================
static std::mutex g_records_mutex;
static std::unordered_map<FlowKey, std::deque<RecordEntry>, FlowKeyHash> g_records_by_flow;

static std::mutex g_record_list_mutex;
static std::deque<RecordEntry> g_record_list;
static std::atomic<uint64_t> g_record_seq{0};

static void on_record(const TLS_RECORD_EVENT *ev, void*)
{   
    TrackServerRecord(ev);

    FlowKey key = canonical_key(ev->ip_src, ev->ip_dst, ev->port_src, ev->port_dst);
    TouchFlow(key);
    uint64_t seq = g_record_seq.fetch_add(1, std::memory_order_relaxed);

    RecordEntry re;
    re.seq   = seq;
    re.epoch = current_epoch(key);  
    re.ip_src = ev->ip_src;  re.ip_dst = ev->ip_dst;
    re.port_src = ev->port_src; re.port_dst = ev->port_dst;
    re.content_type = ev->content_type;
    if(ev->is_tls13) re.tls_version = 0x0304; 
    else re.tls_version  = ev->tls_version;
    re.record_len   = ev->record_len;
    re.hs_type      = ev->hs_type;
    re.hs_len       = ev->hs_len;
    re.bytes.assign(ev->record_data, ev->record_data + ev->record_data_len);

    RecordEntry summary = re;
    summary.bytes.clear();

    { std::lock_guard<std::mutex> lock(g_records_mutex);
      auto& q = g_records_by_flow[key];
      q.push_back(std::move(re));
      if (q.size() > MAX_RECORDS_PER_FLOW)
          q.pop_front(); }
    { std::lock_guard<std::mutex> lock(g_record_list_mutex);
      g_record_list.push_back(std::move(summary));
      if (g_record_list.size() > MAX_RECORDS)
          g_record_list.pop_front(); }
}

// ============ Streams & Certs =====================

static std::mutex g_streams_mutex;
static std::unordered_map<FlowKey, std::deque<StreamEntry>, FlowKeyHash> g_streams_by_flow;

static std::mutex g_certs_mutex;
static std::unordered_map<FlowKey, std::deque<CertificateEntry>, FlowKeyHash> g_certs_by_flow;


static void EvictFlow(const FlowKey& key)
{
    { std::lock_guard<std::mutex> lock(g_records_mutex); g_records_by_flow.erase(key); }
    { std::lock_guard<std::mutex> lock(g_streams_mutex); g_streams_by_flow.erase(key); }
    { std::lock_guard<std::mutex> lock(g_certs_mutex);   g_certs_by_flow.erase(key);   }
}

static void on_stream(const TLS_STREAM_EVENT *ev, void*)
{
    FlowKey key = canonical_key(ev->ip_src, ev->ip_dst, ev->port_src, ev->port_dst);
    TouchFlow(key);

    StreamEntry se;
    se.epoch = current_epoch(key);   // same epoch the records just used
    se.ip_src = ev->ip_src; se.ip_dst = ev->ip_dst;
    se.port_src = ev->port_src; se.port_dst = ev->port_dst;
    se.direction = ev->direction;
    se.bytes.assign(ev->data, ev->data + ev->len);


    // Certificate detection: scan this direction's reassembled bytes for
    // a Certificate handshake message for TLS ≤1.2 (1.3 is encrypted)
    auto certs = ExtractCertificatesFromStream(se.bytes);
    if (!certs.empty())
    {
        std::lock_guard<std::mutex> lock(g_certs_mutex);
        auto& bucket = g_certs_by_flow[key];
        for (auto& c : certs)
        {
            bucket.push_back(CertificateEntry{se.epoch, std::move(c)});
            if (bucket.size() > MAX_CERTS_PER_FLOW)
                bucket.pop_front();
        }
    }

    { std::lock_guard<std::mutex> lock(g_streams_mutex);
      auto& q = g_streams_by_flow[key];
      q.push_back(std::move(se));
      if (q.size() > MAX_STREAMS_PER_FLOW)
          q.pop_front(); }

}

static void on_session_end(const TLS_SESSION_END_EVENT *ev, void*)
{
    FlowKey key = canonical_key(ev->ip_src, ev->ip_dst, ev->port_src, ev->port_dst);
    bump_epoch(key);
}

// ==================== Engine Statistics =====================
static std::thread g_stats_worker;
static TLS_ENGINE_STATS g_stats{};
static TLS_ENGINE_STATS temp_stats{};
static std::mutex g_stats_mutex;


// ==================== Get data =====================
std::vector<StreamEntry> FindStreamsFor(const RecordEntry& rec)
{
    FlowKey key = canonical_key(rec.ip_src, rec.ip_dst, rec.port_src, rec.port_dst);

    std::vector<StreamEntry> out;
    std::lock_guard<std::mutex> lock(g_streams_mutex);
    auto it = g_streams_by_flow.find(key);
    if (it == g_streams_by_flow.end()) return out;

    for (auto& s : it->second)
        if (s.epoch == rec.epoch) out.push_back(s); // exact session match

    return out;
}


std::optional<RecordEntry> FindRecordFor(const RecordEntry& rec)
{
    FlowKey key = canonical_key(rec.ip_src, rec.ip_dst, rec.port_src, rec.port_dst);

    std::lock_guard<std::mutex> lock(g_records_mutex);
    auto it = g_records_by_flow.find(key);
    if (it == g_records_by_flow.end()) return std::nullopt;

    for (auto& r : it->second)
        if (r.seq == rec.seq) return r; // exact record match

    return std::nullopt;
}

JoinedFlow GetFlow(const FlowKey& key)
{
    JoinedFlow out;
    {
        std::lock_guard<std::mutex> lock(g_records_mutex);
        auto it = g_records_by_flow.find(key);
        if (it != g_records_by_flow.end())
            out.records.assign(it->second.begin(), it->second.end());
    }
    {
        std::lock_guard<std::mutex> lock(g_streams_mutex);
        auto it = g_streams_by_flow.find(key);
        if (it != g_streams_by_flow.end())
            out.streams.assign(it->second.begin(), it->second.end());
    }
    {
        std::lock_guard<std::mutex> lock(g_certs_mutex);
        auto it = g_certs_by_flow.find(key);
        if (it != g_certs_by_flow.end())
            out.certificates.assign(it->second.begin(), it->second.end());
    }
    return out;
}

std::vector<ParsedCertificate> GetCertificatesFor(const FlowKey& key)
{
    std::vector<ParsedCertificate> out;
    std::lock_guard<std::mutex> lock(g_certs_mutex);
    auto it = g_certs_by_flow.find(key);
    if (it == g_certs_by_flow.end()) return out;
    out.reserve(it->second.size());
    for (auto& e : it->second) out.push_back(e.cert);
    return out;
}

std::vector<ParsedCertificate> GetAllCertificates()
{
    std::vector<ParsedCertificate> out;
    std::lock_guard<std::mutex> lock(g_certs_mutex);
    for (auto& kv : g_certs_by_flow)
        for (auto& e : kv.second)
            out.push_back(e.cert);
    return out;
}

TLS_ENGINE_STATS GetStats()
{
    std::lock_guard<std::mutex> lock(g_stats_mutex);
    return g_stats;
}

std::vector<RecordEntry> GetRecords()
{
    std::lock_guard<std::mutex> lock(g_record_list_mutex);
    return std::vector<RecordEntry>(g_record_list.begin(), g_record_list.end());
}

// ==================== Session =====================

static void handle_signal(int)
{
    Session::Stop();
}

namespace Session
{

bool Start(AppContext& app)
{
    TLS_ENGINE_CONFIG cfg = TLS_ENGINE_CONFIG_DEFAULTS;
    return Start(app, cfg);
}

bool Start(AppContext&, TLS_ENGINE_CONFIG& cfg)
{   
    { std::lock_guard<std::mutex> lock(g_records_mutex); g_records_by_flow.clear(); }
    { std::lock_guard<std::mutex> lock(g_streams_mutex); g_streams_by_flow.clear(); }
    { std::lock_guard<std::mutex> lock(g_record_list_mutex); g_record_list.clear(); }
    { std::lock_guard<std::mutex> lock(g_certs_mutex); g_certs_by_flow.clear(); }
    {
        std::lock_guard<std::mutex> lock(g_flow_mutex);
        g_flow_order.clear();
        g_known_flows.clear();
    }
    {
        std::lock_guard<std::mutex> lock(g_server_mutex);
        g_server_list.clear();
        g_server_index.clear();
    }

    if (g_engine != nullptr || g_worker.joinable())
        return false;

    g_engine = tls_engine_create();
    if (!g_engine)
        return false;

    cfg.bpf_filter = "port 443";
    cfg.prefer_wifi = 1;
    cfg.save_to_disk = 0;

    if (tls_engine_configure(g_engine, &cfg) < 0)
    {
        tls_engine_destroy(g_engine);
        g_engine = nullptr;
        return false;
    }

    tls_engine_set_callback(
        g_engine,
        on_stream,
        nullptr);

    tls_engine_set_record_callback(
        g_engine,
        on_record,
        nullptr);

    tls_engine_set_session_end_callback(
        g_engine,
        on_session_end,
        nullptr);

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    g_running = true;

    g_stats_worker = std::thread([]()
    {
        while(g_running){
            std::this_thread::sleep_for(std::chrono::seconds(5));
            tls_engine_get_stats(g_engine, &temp_stats);
            
            std::lock_guard<std::mutex> lock(g_stats_mutex);
            g_stats = temp_stats;
        }
    });


    g_worker = std::thread([]()
    {
        tls_engine_start(g_engine);

        tls_engine_destroy(g_engine);
        g_engine = nullptr;
    });
    

    {
        std::lock_guard<std::mutex> lock(g_epoch_mutex);
        g_flow_epoch.clear();
    }
    return true;
}



void Stop()
{
    if (!g_engine)
        return;

    tls_engine_stop(g_engine);

    g_running = false;

    if (g_stats_worker.joinable())
        g_stats_worker.join();

    if (g_worker.joinable())
        g_worker.join();

}

bool IsRunning()
{
    return g_running;
}

}