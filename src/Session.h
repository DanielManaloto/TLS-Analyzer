#pragma once

#include "backend/tls_api.h"
#include "Parser.h"
#include <vector>
#include <mutex>
#include <atomic>
#include <thread>
#include <string>
#include <unordered_map>
#include <optional>

constexpr size_t MAX_RECORDS          = 50000; // total records kept (flat list, all flows)
constexpr size_t MAX_RECORDS_PER_FLOW = 2000;  // records kept for any single flow
constexpr size_t MAX_STREAMS_PER_FLOW = 500;   // reassembled stream entries per flow
constexpr size_t MAX_CERTS_PER_FLOW   = 64;    // certificates kept per flow
constexpr size_t MAX_TRACKED_FLOWS    = 10000; // distinct TLS sessions/flows tracked at once

struct AppContext {
    std::mutex streams_mtx;
    std::atomic<uint64_t> total_bytes{0};
};



struct RecordEntry {
    uint64_t seq;
    uint32_t epoch;        
    uint32_t ip_src, ip_dst;
    uint16_t port_src, port_dst;
    uint8_t  content_type;
    uint16_t tls_version;
    uint16_t record_len;
    uint8_t  hs_type;
    uint32_t hs_len;
    std::vector<uint8_t> bytes;
};

struct StreamEntry {
    uint32_t       epoch;  
    uint32_t       ip_src, ip_dst;
    uint16_t       port_src, port_dst;
    TLS_STREAM_DIR direction; // 1 = server → client, 0 =  server → client
    std::string    parsed_stream;
    std::vector<uint8_t> bytes;
};

struct ServerEntry {
    std::string sni;                // hostname from ClientHello SNI ext, empty until seen
    uint32_t    server_ip;
    uint32_t    session_attempts;   // number of ClientHellos seen for this server
    uint32_t    record_count;       // total TLS records seen for this server
    uint32_t    bytes_sent;         // client -> server payload bytes
    uint32_t    bytes_received;     // server -> client payload bytes
};

struct CertificateEntry {
    uint32_t          epoch;
    ParsedCertificate cert;
};

struct JoinedFlow {
    std::vector<RecordEntry>      records;
    std::vector<StreamEntry>      streams;
    std::vector<CertificateEntry> certificates;
};

struct FlowKey {
    uint32_t ip_a, ip_b;
    uint16_t port_a, port_b;
    bool operator==(const FlowKey& o) const {
        return ip_a == o.ip_a && ip_b == o.ip_b &&
               port_a == o.port_a && port_b == o.port_b;
    }
};
struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const {
        uint64_t h = (uint64_t)k.ip_a ^ ((uint64_t)k.ip_b << 1) ^
                     ((uint64_t)k.port_a << 32) ^ ((uint64_t)k.port_b << 48);
        return std::hash<uint64_t>{}(h);
    }
};

FlowKey canonical_key(uint32_t ip_src, uint32_t ip_dst,
                      uint16_t port_src, uint16_t port_dst);
TLS_ENGINE_STATS GetStats();
std::vector<RecordEntry> GetRecords();
JoinedFlow GetFlow(const FlowKey& key);
std::vector<StreamEntry> FindStreamsFor(const RecordEntry& rec);
std::optional<RecordEntry> FindRecordFor(const RecordEntry& rec);
std::vector<ParsedCertificate> GetCertificatesFor(const FlowKey& key);
std::vector<ParsedCertificate> GetAllCertificates();
std::vector<ServerEntry> GetServerList();
size_t GetTrackedFlowCount();

namespace Session
{
    bool Start(AppContext& app);
    bool Start(AppContext& app, TLS_ENGINE_CONFIG& cfg);

    void Stop();
    bool IsRunning();
}