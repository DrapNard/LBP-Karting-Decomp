#pragma once

#include <atomic>
#include <stdint.h>

/* A FIFO flip becomes eligible for host presentation only on a later VBlank.
 * The display-clock thread publishes eligible VSYNC frames; the RSX thread
 * consumes them after it returns from the FIFO drain. */
class VsyncPresentationGate {
public:
    void publish_vblank_flip(bool flip_was_pending_at_vblank)
    {
        if (flip_was_pending_at_vblank)
            pending_.fetch_add(1, std::memory_order_release);
    }

    bool take_vblank_flip()
    {
        unsigned pending = pending_.load(std::memory_order_acquire);
        while (pending != 0) {
            if (pending_.compare_exchange_weak(pending, pending - 1,
                                               std::memory_order_acq_rel,
                                               std::memory_order_acquire))
                return true;
        }
        return false;
    }

    /* HSYNC and other non-VSYNC modes retain their immediate flip path. */
    static bool take_immediate_flip(bool is_vsync, bool flip_pending)
    {
        return !is_vsync && flip_pending;
    }

private:
    std::atomic<unsigned> pending_{0};
};
