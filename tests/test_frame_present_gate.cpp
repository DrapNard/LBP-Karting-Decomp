#include "../frame_present_gate.h"

#include <stdio.h>

int main()
{
    VsyncPresentationGate gate;
    int failures = 0;
    auto check = [&](bool ok, const char* message) {
        printf("[%s] %s\n", ok ? "PASS" : "FAIL", message);
        failures += !ok;
    };

    /* A flip may be pending in the FIFO, but it is not display eligible until
     * the display clock publishes the following VBlank. */
    check(!gate.take_vblank_flip(), "VSYNC flip is not presented before a VBlank");
    const bool flip_waiting_for_vblank = true;
    check(!gate.take_vblank_flip(), "pending FIFO flip remains gated before the tick");
    gate.publish_vblank_flip(flip_waiting_for_vblank);
    check(gate.take_vblank_flip(), "VSYNC flip becomes presentable after the tick");
    check(!gate.take_vblank_flip(), "one VBlank permits exactly one presentation");

    /* A subsequent tick with no completed FIFO flip must not manufacture a
     * presentation. Non-VSYNC modes keep their existing immediate path. */
    gate.publish_vblank_flip(false);
    check(!gate.take_vblank_flip(), "VBlank without a flip does not present");
    check(VsyncPresentationGate::take_immediate_flip(false, true),
          "non-VSYNC flip presents immediately when pending");
    check(!VsyncPresentationGate::take_immediate_flip(false, false),
          "non-VSYNC mode does nothing without a pending flip");
    check(!VsyncPresentationGate::take_immediate_flip(true, true),
          "VSYNC cannot use the non-VSYNC immediate path");

    printf("[frame_present_gate] %s (%d failed)\n",
           failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
