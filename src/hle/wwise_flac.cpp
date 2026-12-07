#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

extern "C" {
#include <libavformat/avformat.h>
#include <libavcodec/avcodec.h>
#include <libavutil/samplefmt.h>
}

namespace lbpk_pcm {

bool decode_flac_mono16(
    const std::string& path,
    uint32_t rate,
    uint32_t frames,
    std::vector<uint8_t>& output)
{
    if (!frames || frames > 1048576)
        return false;

    AVFormatContext* raw = nullptr;

    if (avformat_open_input(
            &raw, path.c_str(), nullptr, nullptr) < 0)
        return false;

    auto free_format = [](AVFormatContext* p) {
        avformat_close_input(&p);
    };

    std::unique_ptr<
        AVFormatContext, decltype(free_format)
    > format(raw, free_format);

    if (avformat_find_stream_info(
            format.get(), nullptr) < 0)
        return false;

    const AVCodec* codec = nullptr;

    int stream = av_find_best_stream(
        format.get(), AVMEDIA_TYPE_AUDIO,
        -1, -1, &codec, 0
    );

    if (stream < 0 || !codec ||
        codec->id != AV_CODEC_ID_FLAC)
        return false;

    auto* params =
        format->streams[stream]->codecpar;

    if (params->ch_layout.nb_channels != 1 ||
        params->sample_rate != int(rate))
        return false;

    auto free_codec = [](AVCodecContext* p) {
        avcodec_free_context(&p);
    };

    std::unique_ptr<
        AVCodecContext, decltype(free_codec)
    > decoder(
        avcodec_alloc_context3(codec),
        free_codec
    );

    if (!decoder)
        return false;

    if (avcodec_parameters_to_context(
            decoder.get(), params) < 0)
        return false;

    decoder->thread_count = 1;

    if (avcodec_open2(
            decoder.get(), codec, nullptr) < 0)
        return false;

    auto free_frame = [](AVFrame* p) {
        av_frame_free(&p);
    };

    auto free_packet = [](AVPacket* p) {
        av_packet_free(&p);
    };

    std::unique_ptr<
        AVFrame, decltype(free_frame)
    > frame(av_frame_alloc(), free_frame);

    std::unique_ptr<
        AVPacket, decltype(free_packet)
    > packet(av_packet_alloc(), free_packet);

    if (!frame || !packet)
        return false;

    std::vector<uint8_t> pcm;

    const size_t expected_bytes =
        size_t(frames) * 2;

    pcm.reserve(expected_bytes);

    auto drain = [&]() -> int {
        for (;;) {
            int rc = avcodec_receive_frame(
                decoder.get(), frame.get()
            );

            if (rc < 0)
                return rc;

            if (
                frame->ch_layout.nb_channels != 1 ||
                frame->sample_rate != int(rate) ||
                frame->nb_samples <= 0 ||
                !frame->extended_data ||
                !frame->extended_data[0] ||
                (
                    frame->format != AV_SAMPLE_FMT_S16 &&
                    frame->format != AV_SAMPLE_FMT_S16P
                )
            )
                return AVERROR_INVALIDDATA;

            size_t bytes =
                size_t(frame->nb_samples) * 2;

            if (bytes > expected_bytes - pcm.size())
                return AVERROR_INVALIDDATA;

            const uint8_t* src =
                frame->extended_data[0];

            // Host PCM16 -> PS3 big-endian PCM16.
            for (int i = 0; i < frame->nb_samples; ++i) {
                uint16_t value;

                std::memcpy(&value, src + i*2, 2);

                pcm.push_back(uint8_t(value >> 8));
                pcm.push_back(uint8_t(value));
            }

            av_frame_unref(frame.get());
        }
    };

    int rc;

    while ((rc = av_read_frame(
                format.get(), packet.get())) >= 0) {

        if (packet->stream_index == stream) {
            if (avcodec_send_packet(
                    decoder.get(), packet.get()) < 0)
                return false;

            int result = drain();

            if (result != AVERROR(EAGAIN) &&
                result != AVERROR_EOF)
                return false;
        }

        av_packet_unref(packet.get());
    }

    if (rc != AVERROR_EOF)
        return false;

    // Flush delayed decoder output.
    rc = avcodec_send_packet(decoder.get(), nullptr);

    if (rc < 0 && rc != AVERROR_EOF)
        return false;

    if (drain() != AVERROR_EOF)
        return false;

    if (pcm.size() != expected_bytes)
        return false;

    output.swap(pcm);

    return true;
}

}
