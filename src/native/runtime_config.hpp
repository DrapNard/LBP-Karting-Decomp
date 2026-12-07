#pragma once
namespace lbpk::native {
// Must run before HLE, Vulkan, or guest threads. No live environment mutations.
int configure_runtime(bool print_only);
}
