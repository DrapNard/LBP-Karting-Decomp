#pragma once

#ifdef __linux__

#include "wwise_media_trace.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace lbpk_pcm {

struct Media {
    uint32_t rate = 0;
    uint32_t frames = 0;
    std::string path;
    uint32_t id = 0;
};

struct Session {
    uint32_t rate = 0;
    uint32_t frames = 0;
    std::vector<uint8_t> pcm;
    bool native_started = false;
    bool native_blocked = false;
    uint32_t next_position = 0;

    // LBPK_PCM_NATIVE_V24
    uint32_t media_id = 0;
    uint64_t native_jobs = 0;

    // LBPK_PCM_NATIVE_V25
    uint64_t native_frames = 0;
    uint64_t loop_wraps = 0;
    bool looping = false;
};

inline std::mutex mutex;
inline std::unordered_map<uint32_t, Session> sessions;

inline int mode()
{
    static int value = [] {
        const char* e = std::getenv("LBPK_AUDIO_PCM_BRIDGE");

        if (!e) return 0;
        if (!std::strcmp(e, "compare")) return 1;
        if (!std::strcmp(e, "replace")) return 2;
        if (!std::strcmp(e, "native")) return 3;

        return 0;
    }();

    return value;
}

// LBPK_PCM_NATIVE_V23

inline bool native_media_allowed(uint32_t id)
{
    const char* value =
        std::getenv("LBPK_AUDIO_NATIVE_MEDIA");

    if (!value || !*value)
        return id == 440940059;

    if (!std::strcmp(value, "all"))
        return true;

    char* end = nullptr;
    unsigned long requested =
        std::strtoul(value, &end, 10);

    return end && *end == '\0' &&
           requested == id;
}

inline uint16_t le16(const uint8_t* p)
{
    return uint16_t(p[0]) |
           (uint16_t(p[1]) << 8);
}

inline uint32_t le32(const uint8_t* p)
{
    return uint32_t(p[0]) |
           (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}

inline uint32_t be32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) |
           (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) |
           uint32_t(p[3]);
}

inline int sample(const uint8_t* p)
{
    unsigned v = (unsigned(p[0]) << 8) | p[1];
    return v >= 32768 ? int(v) - 65536 : int(v);
}

inline const auto& index()
{
    static const auto data = [] {
        std::unordered_map<std::string, Media> result;

        std::ifstream in(
            "cache/audio/pcm-bridge-index.tsv"
        );

        std::string hex;
        Media media;

        while (in >> hex >> media.rate
                  >> media.frames >> media.path >> media.id) {

            if (hex.size() % 2 ||
                hex.size() > 8192)
                continue;

            std::string bytes;

            for (size_t i = 0; i < hex.size(); i += 2)
                bytes.push_back(char(std::strtoul(
                    hex.substr(i, 2).c_str(),
                    nullptr, 16)));

            result.emplace(std::move(bytes), media);
        }

        std::fprintf(stderr,
            "[PCM BRIDGE] Index loaded: %zu\n",
            result.size());

        return result;
    }();

    return data;
}

// LBPK_AUDIO_FLAC_V3

bool decode_flac_mono16(
    const std::string& path,
    uint32_t rate,
    uint32_t frames,
    std::vector<uint8_t>& output
);

inline bool flac_enabled()
{
    static const bool enabled = [] {
        const char* e = std::getenv(
            "LBPK_AUDIO_NATIVE_FLAC"
        );

        return e && !std::strcmp(e, "1");
    }();

    return enabled;
}

inline bool load_wav(const Media& m, Session& out)
{
    std::ifstream f(
        "cache/audio/" + m.path,
        std::ios::binary
    );

    if (!f)
        return false;

    std::vector<uint8_t> b(
        (std::istreambuf_iterator<char>(f)),
        std::istreambuf_iterator<char>()
    );

    if (b.size() < 12 ||
        std::memcmp(b.data(), "RIFF", 4) ||
        std::memcmp(b.data()+8, "WAVE", 4))
        return false;

    bool valid_format = false;

    size_t pcm_offset = 0;
    size_t pcm_size = 0;

    for (size_t p = 12; p + 8 <= b.size();) {
        uint32_t n = le32(b.data() + p + 4);
        size_t start = p + 8;

        if (n > b.size() - start)
            return false;

        if (!std::memcmp(b.data()+p, "fmt ", 4)) {
            if (n < 16)
                return false;

            const uint8_t* fmt = b.data() + start;

            valid_format =
                le16(fmt) == 1 &&
                le16(fmt+2) == 1 &&
                le32(fmt+4) == m.rate &&
                le16(fmt+12) == 2 &&
                le16(fmt+14) == 16;
        }

        if (!std::memcmp(b.data()+p, "data", 4)) {
            pcm_offset = start;
            pcm_size = n;
        }

        p = start + n + (n & 1);
    }

    if (!valid_format ||
        pcm_size != uint64_t(m.frames)*2)
        return false;

    out.media_id = m.id;
    out.rate = m.rate;
    out.frames = m.frames;

    out.pcm.assign(
        b.begin() + pcm_offset,
        b.begin() + pcm_offset + pcm_size
    );

    // Host WAV little-endian -> PS3 PCM big-endian.
    for (size_t i = 0; i < out.pcm.size(); i += 2)
        std::swap(out.pcm[i], out.pcm[i+1]);

    return true;
}

inline bool load_media(
    const Media& m, Session& out)
{
    if (m.path.ends_with(".wav"))
        return load_wav(m, out);

    if (!m.path.ends_with(".flac") ||
        !flac_enabled())
        return false;

    if (!decode_flac_mono16(
            "cache/audio/" + m.path,
            m.rate, m.frames, out.pcm)) {

        std::fprintf(stderr,
            "[PCM FLAC] DECODE_FAILED media=%u\n",
            m.id);

        return false;
    }

    out.media_id = m.id;
    out.rate = m.rate;
    out.frames = m.frames;

    std::fprintf(stderr,
        "[PCM FLAC] DECODED media=%u "
        "frames=%u rate=%u bytes=%zu\n",
        m.id, m.frames, m.rate,
        out.pcm.size());

    return true;
}

inline void open_media(
    uint32_t lr, uint32_t ea,
    uint32_t size, uint32_t field)
{
    if (!mode() || field < 0x28)
        return;

    if (lr != 0x00B77F50 &&
        lr != 0x00B78C24)
        return;

    uint32_t source = field - 0x28;

    std::lock_guard<std::mutex> lock(mutex);

    // Instances can be reused by Wwise.
    sessions.erase(source);

    // Streaming sources retain the original decoder.
    if (lr != 0x00B77F50 || size < 12)
        return;

    uint8_t header[12];

    if (!lbpk_wwise_trace::read(ea, header, 12))
        return;

    if (std::memcmp(header, "RIFX", 4) ||
        std::memcmp(header+8, "WAVE", 4))
        return;

    uint64_t total = uint64_t(be32(header+4)) + 8;

    if (total < 12 || total > size)
        return;

    unsigned n = unsigned(
        std::min<uint64_t>(total, 4096)
    );

    std::string prefix(n, '\0');

    if (!lbpk_wwise_trace::read(ea, prefix.data(), n))
        return;

    const auto& db = index();
    auto it = db.find(prefix);

    if (it == db.end())
        return;

    // Native pilot: only the verified mono test media.
    if (mode() == 3 && !native_media_allowed(it->second.id))
        return;

    Session session;

    if (!load_media(it->second, session))
        return;

    if (sessions.size() >= 256) {
        std::fprintf(stderr,
            "[PCM BRIDGE] CAPACITY: original decoder retained\n");
        return;
    }

    sessions.emplace(source, std::move(session));

    std::fprintf(stderr,
        "[PCM BRIDGE] OPEN source=%08X frames=%u "
        "rate=%u media=%u\n",
        source, it->second.frames,
        it->second.rate, it->second.id);
}

inline void close_media(uint32_t source)
{
    if (!mode())
        return;

    std::lock_guard<std::mutex> lock(mutex);

    auto it = sessions.find(source);

    if (it != sessions.end() &&
        it->second.native_started) {
        std::fprintf(stderr,
            "[PCM NATIVE] CLOSE src=%08X "
            "position=%u total=%u complete=%u "
            "media=%u jobs=%llu wraps=%llu "
            "native_frames=%llu\n",
            source,
            it->second.next_position,
            it->second.frames,
            unsigned(it->second.next_position ==
                     it->second.frames),
            it->second.media_id,
            (unsigned long long)it->second.native_jobs,
            (unsigned long long)it->second.loop_wraps,
            (unsigned long long)it->second.native_frames);
    }

    sessions.erase(source);
}

inline bool write_guest(
    uint32_t ea,
    const uint8_t* replacement,
    const uint8_t* original,
    size_t n)
{
    int fd = ::open("/proc/self/mem", O_RDWR | O_CLOEXEC);

    if (fd < 0)
        return false;

    off_t address = static_cast<off_t>(
        reinterpret_cast<uintptr_t>(vm_base) + ea
    );

    ssize_t written = pwrite(fd, replacement, n, address);

    if (written == static_cast<ssize_t>(n)) {
        close(fd);
        return true;
    }

    // Roll back a partial write.
    if (written > 0) {
        ssize_t restored = pwrite(
            fd, original, size_t(written), address
        );

        if (restored != written) {
            close(fd);
            std::abort();
        }
    }

    close(fd);
    return false;
}


// LBPK_PCM_NATIVE_V2

inline uint16_t be16(const uint8_t* p)
{
    return (uint16_t(p[0]) << 8) | p[1];
}

// 0: original SPU path
// 1: native PCM ready
// -1: native session failed; no unsafe mid-stream fallback
inline bool native_loops_enabled()
{
    static const bool enabled = [] {
        const char* e = std::getenv(
            "LBPK_AUDIO_NATIVE_LOOPS");
        return e && !std::strcmp(e, "1");
    }();

    return enabled;
}

inline int prepare_native(
    uint32_t source,
    uint32_t output,
    uint32_t& buffer,
    uint32_t& frames)
{
    if (mode() != 3)
        return 0;

    std::lock_guard<std::mutex> lock(mutex);

    auto it = sessions.find(source);
    if (it == sessions.end())
        return 0;

    Session& s = it->second;

    if (s.native_blocked)
        return 0;

    auto fail = [&](const char* reason) {
        std::fprintf(stderr,
            "[PCM NATIVE] %s src=%08X reason=%s\n",
            s.native_started ? "FAILED" : "FALLBACK",
            source, reason);

        if (s.native_started)
            return -1;

        s.native_blocked = true;
        return 0;
    };

    uint8_t state[0x140];
    uint8_t request[2];

    if (!lbpk_wwise_trace::read(
            source, state, sizeof(state)) ||
        !lbpk_wwise_trace::read(
            output + 0xC, request, 2))
        return fail("unreadable state");

    uint32_t position = be32(state + 0x14);
    uint32_t total = be32(state + 0x10);
    uint32_t channels = be32(state + 0x50);
    uint32_t rate = be32(state + 0x118);
    uint32_t mask = be32(state + 0xC4);
    uint32_t requested = be16(request);
    uint32_t loops = be16(state + 0x30);
    uint32_t loop_start = be32(state + 0x20);
    uint32_t loop_end = be32(state + 0x24);

    bool looping = loops == 0 &&
                   native_loops_enabled();

    bool full_loop =
        total > 0 &&
        loop_start == 0 &&
        loop_end == total - 1;

    buffer = be32(state + 0xC0);

    if (total != s.frames ||
        rate != s.rate ||
        channels != 1 ||
        mask != 4 ||
        (loops != 1 && !(looping && full_loop)) ||
        state[0x128] != 1)
        {
        std::fprintf(stderr,
            "[PCM NATIVE] STATE src=%08X media=%u "
            "total=%u expected_total=%u "
            "rate=%u expected_rate=%u "
            "channels=%u mask=%08X "
            "loops=%u initialized=%u "
            "position=%u requested=%u\n",
            source, s.media_id,
            total, s.frames,
            rate, s.rate,
            channels, mask,
            unsigned(be16(state + 0x30)),
            unsigned(state[0x128]),
            position, requested);

        return fail("unsupported source state");
    }

    bool wrap =
        looping &&
        full_loop &&
        s.native_started &&
        s.next_position == total &&
        position == 0;

    if (!buffer ||
        !requested || requested > 1024 ||
        position >= total ||
        (position != s.next_position && !wrap))
        return fail("unexpected playback position");

    if (s.native_started && s.looping != looping)
        return fail("loop mode changed");

    if (!s.native_started && looping)
        std::fprintf(stderr,
            "[PCM NATIVE] LOOP_START src=%08X "
            "media=%u start=%u end=%u\n",
            source, s.media_id,
            loop_start, loop_end);

    frames = std::min(requested, total - position);

    unsigned bytes = frames * 2;

    std::vector<uint8_t> original(bytes);

    if (!lbpk_wwise_trace::read(
            buffer, original.data(), bytes))
        return fail("unreadable output buffer");

    const uint8_t* pcm =
        s.pcm.data() + size_t(position) * 2;

    if (!write_guest(
            buffer, pcm, original.data(), bytes))
        return fail("PCM write failed");

    s.native_started = true;
    ++s.native_jobs;
    s.native_frames += frames;
    s.looping = looping;

    if (wrap) {
        ++s.loop_wraps;

        if (s.loop_wraps <= 4 ||
            s.loop_wraps % 64 == 0)
            std::fprintf(stderr,
                "[PCM NATIVE] LOOP_WRAP src=%08X "
                "media=%u wraps=%llu\n",
                source, s.media_id,
                (unsigned long long)s.loop_wraps);
    }
    s.next_position = position + frames;

    if (s.next_position == s.frames &&
        (!s.looping || s.loop_wraps < 4 ||
         s.loop_wraps % 64 == 0))
        std::fprintf(stderr,
            "[PCM NATIVE] %s src=%08X "
            "samples=%u rate=%u media=%u jobs=%llu\n",
            s.looping ? "LOOP_BOUNDARY" : "EOF_READY",
            source, s.frames, s.rate,
            s.media_id,
            (unsigned long long)s.native_jobs);

    static uint64_t jobs_saved = 0;
    ++jobs_saved;

    if (jobs_saved <= 64 ||
        jobs_saved % 1024 == 0)
        std::fprintf(stderr,
            "[PCM NATIVE] BYPASS src=%08X "
            "pos=%u frames=%u jobs_saved=%llu\n",
            source, position, frames,
            (unsigned long long)jobs_saved);

    return 1;
}

inline bool unexpected_collect(uint32_t source)
{
    if (mode() != 3)
        return false;

    std::lock_guard<std::mutex> lock(mutex);

    auto it = sessions.find(source);

    if (it == sessions.end() ||
        !it->second.native_started)
        return false;

    std::fprintf(stderr,
        "[PCM NATIVE] UNEXPECTED_COLLECT src=%08X\n",
        source);

    return true;
}

inline void publish(
    uint32_t lr, uint32_t source,
    uint32_t buffer, uint32_t frames,
    uint32_t rate, uint32_t channels)
{
    if (!mode() || mode() == 3 ||
        lr != 0x00B7763C ||
        channels != 4 ||
        !frames || frames > 4096)
        return;

    std::lock_guard<std::mutex> lock(mutex);

    auto it = sessions.find(source);

    if (it == sessions.end())
        return;

    const Session& s = it->second;

    if (rate != s.rate)
        return;

    uint8_t pos_data[4];

    if (!lbpk_wwise_trace::read(
            source + 0x14, pos_data, 4))
        return;

    uint32_t position = be32(pos_data);

    if (uint64_t(position) + frames > s.frames)
        return;

    unsigned bytes = frames * 2;

    std::vector<uint8_t> original(bytes);

    if (!lbpk_wwise_trace::read(
            buffer, original.data(), bytes))
        return;

    const uint8_t* expected =
        s.pcm.data() + size_t(position)*2;

    unsigned max_error = 0;

    for (unsigned i = 0; i < bytes; i += 2) {
        unsigned error = unsigned(std::abs(
            sample(original.data()+i) -
            sample(expected+i)
        ));

        max_error = std::max(max_error, error);
    }

    // Never replace an unexpectedly different block.
    static uint64_t accepted = 0;
    static uint64_t rejected = 0;

    if (max_error > 32) {
        ++rejected;

        if (rejected <= 16 || rejected % 1024 == 0)
            std::fprintf(stderr,
                "[PCM BRIDGE] FALLBACK src=%08X "
                "pos=%u frames=%u error=%u n=%llu\n",
                source, position, frames, max_error,
                (unsigned long long)rejected);

        return;
    }

    ++accepted;

    bool replaced = false;

    if (mode() == 2)
        replaced = write_guest(
            buffer, expected, original.data(), bytes
        );

    if (accepted <= 32 || accepted % 1024 == 0)
        std::fprintf(stderr,
            "[PCM BRIDGE] %s src=%08X pos=%u "
            "frames=%u error=%u n=%llu\n",
            replaced ? "REPLACED" :
            mode() == 1 ? "MATCH" : "WRITE_FAILED",
            source, position, frames, max_error,
            (unsigned long long)accepted);
}

}

#else

namespace lbpk_pcm {
inline int prepare_native(uint32_t, uint32_t,
                          uint32_t&, uint32_t&) {
    return 0;
}
inline bool unexpected_collect(uint32_t) {
    return false;
}
inline void open_media(uint32_t, uint32_t, uint32_t, uint32_t) {}
inline void close_media(uint32_t) {}
inline void publish(uint32_t, uint32_t, uint32_t,
                    uint32_t, uint32_t, uint32_t) {}
}

#endif
