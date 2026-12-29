#pragma once
#include <cstdint>

namespace lbpk::native {

// Signature for a decompiled native C++ PPU function override.
// Receives an opaque PPU thread/context pointer (e.g., ppu_context*).
using PpuOverrideFn = void (*)(void* ppu_ctx);

struct PpuOverride {
    std::uint32_t guest_addr;
    const char* symbol_name;
    const char* module_name;
    PpuOverrideFn fn;
};

// Register a decompiled C++ override at startup before sealing.
// Returns false if sealed, fn is null, or guest_addr is already registered.
bool register_ppu_override(PpuOverride entry);

// Seal the override table after startup registration.
void seal_ppu_overrides(bool enable_overrides);

// Resolve a guest PPU address to its decompiled override, or `fallback` if none/disabled.
PpuOverrideFn select_ppu_override(std::uint32_t guest_addr, PpuOverrideFn fallback);

// Count registered overrides (for diagnostics/tests).
std::uint32_t ppu_override_count();

} // namespace lbpk::native
