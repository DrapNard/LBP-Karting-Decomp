#pragma once

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* The nonlocal-return hook is part of the guest control-flow fix. Keep its
 * optional trace out of the hot path unless explicitly requested. */
static inline int lbpk_nonlocal_trace_enabled(void)
{
    static const int enabled = [] {
        const char* value = getenv("PS3_VERBOSE");
        return value && value[0] && value[0] != '0';
    }();
    return enabled;
}

struct LbpkNonlocalJump {
    const void* context;
    uint64_t sp;
    uint32_t lr;
    uint32_t buffer;
};
