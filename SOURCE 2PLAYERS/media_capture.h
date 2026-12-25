#ifndef MEDIA_CAPTURE_H
#define MEDIA_CAPTURE_H

#include <cstdint>
#include <string>

struct MediaCaptureStats {
    bool webcam = false;
    bool microphone = false;
    uint64_t webcam_bytes = 0;
    uint64_t microphone_bytes = 0;
};

MediaCaptureStats capture_media(const std::wstring& out_dir,
                                unsigned microphone_seconds);
bool capture_webcam_only(const std::wstring& out_dir,
                         uint64_t* bytes = nullptr);
bool capture_microphone_only(const std::wstring& out_dir,
                             unsigned seconds,
                             uint64_t* bytes = nullptr);

#endif
