#include "ppu_override.hpp"
#include <unordered_map>

namespace lbpk::native {
namespace {

struct PpuOverrideState {
    bool sealed = false;
    bool enabled = false;
    std::unordered_map<std::uint32_t, PpuOverride> entries;
};

PpuOverrideState& state() {
    static PpuOverrideState s;
    return s;
}

} // namespace

bool register_ppu_override(PpuOverride entry) {
    auto& st = state();
    if (st.sealed || entry.fn == nullptr || entry.guest_addr == 0) {
        return false;
    }
    return st.entries.emplace(entry.guest_addr, entry).second;
}

void seal_ppu_overrides(bool enable_overrides) {
    auto& st = state();
    st.enabled = enable_overrides;
    st.sealed = true;
}

PpuOverrideFn select_ppu_override(std::uint32_t guest_addr, PpuOverrideFn fallback) {
    const auto& st = state();
    if (!st.enabled) {
        return fallback;
    }
    auto it = st.entries.find(guest_addr);
    if (it != st.entries.end()) {
        return it->second.fn;
    }
    return fallback;
}

std::uint32_t ppu_override_count() {
    return static_cast<std::uint32_t>(state().entries.size());
}

} // namespace lbpk::native
