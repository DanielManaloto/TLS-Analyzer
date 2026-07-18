#pragma once

#include "Panels.h"
#include "Session.h"
#include <vector>

struct CachedStreams {
    std::vector<StreamEntry> streams;
    FlowKey key;
    TLS_STREAM_DIR direction;
    std::vector<TlsStreamParseResult> cache_parse_result;
    bool is_parsed;
};
static CachedStreams cached_stream;

void ShowRecordNode(const TlsRecordInfo &rec, int idx);
void ShowStreamView(const std::vector<StreamEntry> &stream_entries);