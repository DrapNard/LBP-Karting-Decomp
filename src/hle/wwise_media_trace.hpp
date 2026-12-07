#pragma once

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef __linux__
#include <fcntl.h>
#include <unistd.h>

extern "C" uint8_t* vm_base;

namespace lbpk_wwise_trace {

inline bool enabled()
{
    static const bool on = [] {
        const char* e = std::getenv("LBPK_WWISE_MEDIA_TRACE");
        return e && std::strcmp(e, "1") == 0;
    }();

    return on;
}

inline bool read(uint32_t ea, void* dst, unsigned n)
{
    if (!vm_base || !ea || !n ||
        uint64_t(ea) + n > 0x100000000ULL)
        return false;

    int fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;

    ssize_t got = pread(
        fd, dst, n,
        static_cast<off_t>(
            reinterpret_cast<uintptr_t>(vm_base) + ea
        )
    );

    close(fd);
    return got == static_cast<ssize_t>(n);
}

inline void hex(const uint8_t* in, unsigned n, char* out)
{
    const char* digits = "0123456789ABCDEF";

    for (unsigned i = 0; i < n; ++i) {
        out[i * 2] = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 15];
    }

    out[n * 2] = 0;
}

inline void header(
    uint32_t lr, uint32_t ea,
    uint32_t size, uint32_t field)
{
    if (!enabled())
        return;

    if (lr != 0x00B77F50 && lr != 0x00B78C24)
        return;

    if (size < 12 || field < 0x28)
        return;

    static std::atomic<unsigned> counter{0};

    if (counter.load(std::memory_order_relaxed) >= 48)
        return;

    unsigned n = size > 4096 ? 4096 : size;

    uint8_t data[4096];
    char encoded[8193];

    if (!read(ea, data, n))
        return;

    if (std::memcmp(data, "RIFX", 4) != 0 ||
        std::memcmp(data + 8, "WAVE", 4) != 0)
        return;

    uint64_t riff_size =
        (uint32_t(data[4]) << 24) |
        (uint32_t(data[5]) << 16) |
        (uint32_t(data[6]) << 8) |
        uint32_t(data[7]);

    riff_size += 8;

    if (riff_size < n)
        n = static_cast<unsigned>(riff_size);

    if (n < 12)
        return;

    unsigned seq = ++counter;
    if (seq > 48)
        return;

    hex(data, n, encoded);

    std::fprintf(stderr,
        "[wwise-media] OPEN seq=%u "
        "src=%08X lr=%08X ea=%08X "
        "available=%u captured=%u "
        "header=%s\n",
        seq, field - 0x28, lr, ea,
        size, n, encoded);
}

inline void publish(
    uint32_t lr, uint32_t source,
    uint32_t buffer, uint32_t frames,
    uint32_t a6, uint32_t a7, uint32_t a8)
{
    if (!enabled())
        return;

    static std::atomic<unsigned> counter{0};

    if (counter.load(std::memory_order_relaxed) >= 96)
        return;

    unsigned seq = ++counter;
    if (seq > 96)
        return;

    char encoded[129] = {};
    uint8_t data[64];

    unsigned n = frames >= 32 ? 64 : frames * 2;

    if (n && read(buffer, data, n))
        hex(data, n, encoded);

    std::fprintf(stderr,
        "[wwise-media] PUBLISH seq=%u "
        "src=%08X lr=%08X buffer=%08X "
        "frames=%u r6=%08X r7=%08X r8=%08X "
        "data=%s\n",
        seq, source, lr, buffer,
        frames, a6, a7, a8, encoded);
}

}

#else

namespace lbpk_wwise_trace {
inline void header(uint32_t, uint32_t, uint32_t, uint32_t) {}
inline void publish(uint32_t, uint32_t, uint32_t, uint32_t,
                    uint32_t, uint32_t, uint32_t) {}
}

#endif
