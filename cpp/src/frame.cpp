#include "satcrypt/frame.hpp"

#include <algorithm>

namespace satcrypt {

namespace {

// Écrit `value` sur `n` octets, poids fort en premier (big-endian).
void put_be(Bytes& out, std::uint64_t value, std::size_t n) {
    for (std::size_t i = n; i-- > 0;) {
        out.push_back(static_cast<std::uint8_t>((value >> (8 * i)) & 0xFFU));
    }
}

// Lit `n` octets big-endian à partir de `p`.
std::uint64_t get_be(const std::uint8_t* p, std::size_t n) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < n; ++i) {
        value = (value << 8) | p[i];
    }
    return value;
}

}  // namespace

std::string_view to_string(FrameError e) noexcept {
    switch (e) {
        case FrameError::TooShort:        return "frame too short";
        case FrameError::BadVersion:      return "unsupported version";
        case FrameError::BadReserved:     return "reserved byte not zero";
        case FrameError::PayloadTooLarge: return "payload too large";
        case FrameError::LengthMismatch:  return "length mismatch";
    }
    return "unknown error";
}

Result<Bytes> encode(const Frame& frame) {
    if (frame.payload.size() > kMaxPayload) {
        return FrameError::PayloadTooLarge;
    }

    Bytes out;
    out.reserve(kHeaderSize + frame.payload.size() + kTagSize);

    out.push_back(kFrameVersion);                 // version
    out.push_back(0x00);                          // reserved
    put_be(out, frame.spi, 2);                    // SPI
    put_be(out, frame.seq, 8);                    // seq
    put_be(out, frame.payload.size(), 2);         // len
    out.insert(out.end(), frame.payload.begin(), frame.payload.end());
    out.insert(out.end(), frame.tag.begin(), frame.tag.end());

    return out;
}

Result<Frame> decode(const std::uint8_t* data, std::size_t size) {
    // Règle 1 : taille minimale (on vérifie AVANT de lire quoi que ce soit)
    if (data == nullptr || size < kMinFrameSize) {
        return FrameError::TooShort;
    }
    // Règles 2 et 3 : version et octet réservé
    if (data[0] != kFrameVersion) {
        return FrameError::BadVersion;
    }
    if (data[1] != 0x00) {
        return FrameError::BadReserved;
    }

    const auto len = static_cast<std::size_t>(get_be(data + 12, 2));
    // Règle 4 : borne sur la charge utile
    if (len > kMaxPayload) {
        return FrameError::PayloadTooLarge;
    }
    // Règle 5 : taille exacte
    if (size != kHeaderSize + len + kTagSize) {
        return FrameError::LengthMismatch;
    }

    Frame frame;
    frame.spi = static_cast<std::uint16_t>(get_be(data + 2, 2));
    frame.seq = get_be(data + 4, 8);

    const std::uint8_t* payload_begin = data + kHeaderSize;
    frame.payload.assign(payload_begin, payload_begin + len);

    const std::uint8_t* tag_begin = payload_begin + len;
    std::copy(tag_begin, tag_begin + kTagSize, frame.tag.begin());

    return frame;
}

}  // namespace satcrypt
