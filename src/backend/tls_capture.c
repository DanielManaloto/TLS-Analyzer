#include <pcap.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "iphdr.h"
#include "tls_capture.h"
#include "tls_session.h"
#include "tls_engine_internal.h"

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <arpa/inet.h>
#endif

void tls_handler(const u_char *pkt_data, u_int pkt_len)
{
    u_int offset = 0;
    if (pkt_len < sizeof(ETH_HDR)) return;

    const ETH_HDR *eth_hdr = (const ETH_HDR *)pkt_data;
    offset = sizeof(ETH_HDR);

    uint16_t eth_type = ntohs(eth_hdr->type);

    // Strip 802.1Q / 802.1ad VLAN tags
    while (eth_type == 0x8100 || eth_type == 0x88A8)
    {
        if (offset + sizeof(VLAN_HDR) > pkt_len) return;
        const VLAN_HDR *vlan = (const VLAN_HDR *)(pkt_data + offset);
        eth_type = ntohs(vlan->type);
        offset  += sizeof(VLAN_HDR);
    }

    if (eth_type != ETHERTYPE_IPV4) return;

    if (offset + sizeof(IPV4_HDR) > pkt_len) return;
    const IPV4_HDR *ipv4_hdr = (const IPV4_HDR *)(pkt_data + offset);

    uint8_t version = ipv4_hdr->ver_ihl >> 4;
    uint8_t ihl     = ipv4_hdr->ver_ihl & 0x0F;
    if (version != 4 || ihl < 5) return;
    if (offset + (uint32_t)(ihl * 4) > pkt_len) return;
    if (ipv4_hdr->protocol != IPPROTO_TCP) return;

    uint32_t ip_src = ntohl(ipv4_hdr->src_addr);
    uint32_t ip_dst = ntohl(ipv4_hdr->dst_addr);
    offset += (uint32_t)(ihl * 4);

    if (offset + sizeof(TCP_HDR) > pkt_len) return;
    const TCP_HDR *tcp_hdr = (const TCP_HDR *)(pkt_data + offset);

    uint16_t src_port   = ntohs(tcp_hdr->src_port);
    uint16_t dst_port   = ntohs(tcp_hdr->dst_port);
    uint16_t doff_flags = ntohs(tcp_hdr->data_offset_flags);
    uint8_t  tcp_doff   = (doff_flags >> 12) & 0x0F;
    uint16_t tcp_flags  = doff_flags & 0x01FF;

    if (tcp_doff < 5) return;
    if (offset + (uint32_t)(tcp_doff * 4) > pkt_len) return;
    offset += (uint32_t)(tcp_doff * 4);

    uint32_t payload_offset = offset;
    uint32_t payload_len    = (pkt_len > payload_offset)
                              ? (pkt_len - payload_offset) : 0;
    uint32_t tcp_seq        = ntohl(tcp_hdr->seq_num);

    // Canonical (symmetric) flow key
    FLOW_KEY key;
    flow_key_build(&key, ip_src, ip_dst, src_port, dst_port);

    int is_c2s = (src_port > dst_port) ? 1 : 0;

    //
    // FIN / RST — session teardown (no payload to feed)
    // 
    if (tcp_flags & TCP_FLAG_RST)
    {
        TLS_SESSION *sess = session_find(&key);
        if (sess)
        {
            printf("[tls] RST on session — saving and closing\n");
            session_teardown(sess);
        }
        return;
    }

    if (tcp_flags & TCP_FLAG_FIN)
    {
        TLS_SESSION *sess = session_find(&key);
        if (sess)
        {
            sess->fin_count++;
            printf("[tls] FIN #%u on session\n", sess->fin_count);
            if (sess->fin_count >= 2)
                session_teardown(sess);
        }
        // FIN may carry a payload — fall through if so
        if (payload_len == 0) return;
    }

    if (payload_len == 0) return;


    // Get or create the session for this flow.

    TLS_SESSION *sess = session_get_or_create(&key);
    if (!sess) return;

    if (!sess->cli_known)
    {
        if (is_c2s) {
            sess->cli_ip   = ip_src;  sess->cli_port = src_port;
            sess->srv_ip   = ip_dst;  sess->srv_port = dst_port;
        } else {
            sess->cli_ip   = ip_dst;  sess->cli_port = dst_port;
            sess->srv_ip   = ip_src;  sess->srv_port = src_port;
        }
        sess->cli_known = 1;
    }

    stream_feed(sess, pkt_data + payload_offset, tcp_seq, payload_len, is_c2s);

  
    // session_drain() walks (total_bytes - parsed_bytes) of each half-
    // stream.  If a record header is present but the full record isn't
    // yet available, it returns without advancing parsed_bytes — the
    //  next call (triggered by the next TCP segment) will try again.
    session_drain(sess);
}

