#pragma once
#include "../../ps3recomp/runtime/spu/spu_entry_selector.h"
namespace lbpk::native {
enum class Domain { Graphics, Physics, Audio, Media, Other };
enum class Backend { CpuSimd, VulkanCompute, Jolt, PhysX, NativeDecoder, Aot, Interpreter };
enum class Kind : unsigned { RawJob=1, AsyncTask=2 };
// Exact image match, validated ABI. Handler runs inside the existing SPU runner;
// it must honor LS layout, DMA, stop/return, task completion and synchronization.
struct Replacement {
    uint64_t fingerprint;
    uint32_t size;
    int image_id;
    Kind kind;
    Domain domain;
    Backend backend;
    lbpk_spu_entry entry;
};
// Register only on startup; rejected after sealing or for duplicate keys.
bool register_replacement(Replacement replacement);
void seal_dispatcher(bool allow_native, bool profile);
lbpk_spu_entry select_entry(uint64_t fp, uint32_t size, int id, unsigned kind, lbpk_spu_entry original);
void start_dispatcher();
void dump_profile();
}
