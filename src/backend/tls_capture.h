#pragma once

#include <pcap.h>
#include "tls_session.h"

enum {
    SSL3_0_VERSION  =  0x0300,
    TLS1_0_VERSION  =  0x0301,
    TLS1_1_VERSION  =  0x0302,
    TLS1_2_VERSION  =  0x0303,
    TLS1_3_VERSION  =  0x0304
};

void tls_handler(const u_char *pkt_data, u_int pkt_len);