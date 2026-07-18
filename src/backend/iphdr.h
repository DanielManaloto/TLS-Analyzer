#pragma once

#include <stdint.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <arpa/inet.h>
    #include <netinet/in.h>
#endif

#pragma pack(push, 1)

typedef enum EtherType {
    ETHERTYPE_IPV4             = 0x0800,
    ETHERTYPE_ARP              = 0x0806,
    ETHERTYPE_RARP             = 0x8035,

    ETHERTYPE_VLAN             = 0x8100,
    ETHERTYPE_QINQ             = 0x88A8,

    ETHERTYPE_IPV6             = 0x86DD,

    ETHERTYPE_MPLS_UNICAST     = 0x8847,
    ETHERTYPE_MPLS_MULTICAST   = 0x8848,

    ETHERTYPE_PPPOE_DISCOVERY  = 0x8863,
    ETHERTYPE_PPPOE_SESSION    = 0x8864,

    ETHERTYPE_8021X            = 0x888E,
    ETHERTYPE_LLDP             = 0x88CC

} EtherType;

//
// Ethernet Frame Header
//

typedef struct ethernet_header {
    u_char  dst[6];
    u_char  src[6];
    u_short type;
} ETH_HDR;

typedef struct vlan_header {
    uint16_t tci;  // PCP + DEI + VID
    uint16_t type; 
} VLAN_HDR;

typedef struct arp_header {

    uint16_t hardware_type;
    uint16_t protocol_type;

    uint8_t  hardware_len;
    uint8_t  protocol_len;

    uint16_t operation;

    u_char  sh_addr[6];   // Sender Hardware Address (MAC)
    u_char  sp_addr[4];   // Sender Protocol Address (IP)

    u_char  th_addr[6];   // Target Hardware Address (MAC)
    u_char  tp_addr[4];   // Target Protocol Address (IP)

} ARP_HDR;

//
// IPv4 Header (without options)
// Size: 20 bytes
//
typedef struct ipv4_hdr
{
    uint8_t   ver_ihl;          // Version + Internet Header Length
    uint8_t   tos;              // Type of service
    uint16_t  total_length;     // Total packet length
    uint16_t  identification;   // Fragment identification
    uint16_t  flags_fragment;   // Flags + Fragment offset
    uint8_t   ttl;              // Time to live
    uint8_t   protocol;         // Protocol (TCP/UDP/ICMP...)
    uint16_t  checksum;         // Header checksum
    uint32_t  src_addr;         // Source IPv4 address
    uint32_t  dst_addr;         // Destination IPv4 address
} IPV4_HDR;

//
// IPv6 Header
// Size: 40 bytes
//
typedef struct ipv6_hdr
{
    uint32_t        ver_tc_flow;    // Version + Traffic Class + Flow Label
    uint16_t        payload_len;    // Payload length
    uint8_t         next_header;    // Next protocol header
    uint8_t         hop_limit;      // Hop limit (TTL)
    struct in6_addr src_addr;       // Source IPv6 address
    struct in6_addr dst_addr;       // Destination IPv6 address
} IPV6_HDR;

//
// IPv6 Fragment Header
// Size: 8 bytes
//
typedef struct ipv6_fragment_hdr
{
    uint8_t   next_header;
    uint8_t   reserved;
    uint16_t  fragment_offset;
    uint32_t  identification;
} IPV6_FRAGMENT_HDR;

//
// UDP Header
// Size: 8 bytes
//
typedef struct udp_hdr
{
    uint16_t  src_port;
    uint16_t  dst_port;
    uint16_t  length;
    uint16_t  checksum;
} UDP_HDR;

//
// TCP Header (without options)
// Size: 20 bytes
//
typedef struct tcp_hdr
{
    uint16_t  src_port;
    uint16_t  dst_port;
    uint32_t  seq_num;
    uint32_t  ack_num;
    uint16_t  data_offset_flags;
    uint16_t  window_size;
    uint16_t  checksum;
    uint16_t  urgent_ptr;
} TCP_HDR;

#define TCP_FLAG_FIN  0x001
#define TCP_FLAG_RST  0x004

//
// Generic Port Header
// Useful for overlaying TCP/UDP headers
//
typedef struct port_hdr
{
    uint16_t src_port;
    uint16_t dst_port;
} PORT_HDR;

//
// IGMP Header
// Size: 8 bytes
//
typedef struct igmp_hdr
{
    uint8_t   type_version;
    uint8_t   max_resp_time;
    uint16_t  checksum;
    uint32_t  group_addr;
} IGMP_HDR;

typedef struct icmp_header
{
    uint8_t   type;
    uint8_t   code;
    uint16_t   checksum;
} ICMP_HDR;

typedef struct dns_header
{
    uint16_t   id;
    uint16_t   flags;
    uint16_t   QDcount;
    uint16_t   ANcount;
    uint16_t   NScount;
    uint16_t   ARcount;
} DNS_HDR;

typedef struct TLS_RECORD_HDR {
    uint8_t  content_type;
    uint16_t version;
    uint16_t length;
} TLS_RECORD_HDR;

typedef struct nbns_header
{
    uint16_t transaction_id;
    uint16_t flags;
    uint16_t questions;
    uint16_t answer_rrs;
    uint16_t authority_rrs;
    uint16_t additional_rrs;
} NBNS_HDR;


#pragma pack(pop)

//
// Compile-time structure size verification
//

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)

_Static_assert(sizeof(IPV4_HDR) == 20, "IPV4_HDR size invalid");
_Static_assert(sizeof(IPV6_HDR) == 40, "IPV6_HDR size invalid");
_Static_assert(sizeof(UDP_HDR)  == 8,  "UDP_HDR size invalid");
_Static_assert(sizeof(TCP_HDR)  == 20, "TCP_HDR size invalid");

#elif defined(_MSC_VER)

static_assert(sizeof(IPV4_HDR) == 20, "IPV4_HDR size invalid");
static_assert(sizeof(IPV6_HDR) == 40, "IPV6_HDR size invalid");
static_assert(sizeof(UDP_HDR)  == 8,  "UDP_HDR size invalid");
static_assert(sizeof(TCP_HDR)  == 20, "TCP_HDR size invalid");

#endif