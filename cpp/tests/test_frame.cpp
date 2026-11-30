#include <gtest/gtest.h>

#include "satcrypt/frame.hpp"

using namespace satcrypt;

namespace {

// Vecteur de référence de docs/FRAME_FORMAT.md
const Bytes kPingFrame = {
    0x01, 0x00, 0x00, 0x42,                          // version, reserved, SPI
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,  // seq = 1
    0x00, 0x04,                                      // len = 4
    'P',  'I',  'N',  'G',                           // payload
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  // tag
};

Frame make_ping() {
    Frame f;
    f.spi = 0x0042;
    f.seq = 1;
    f.payload = {'P', 'I', 'N', 'G'};
    return f;
}

}  // namespace

TEST(FrameEncode, MatchesReferenceVector) {
    const auto result = encode(make_ping());
    ASSERT_TRUE(std::holds_alternative<Bytes>(result));
    EXPECT_EQ(std::get<Bytes>(result), kPingFrame);
}

TEST(FrameEncode, RejectsOversizedPayload) {
    Frame f = make_ping();
    f.payload.assign(kMaxPayload + 1, 0xAA);
    const auto result = encode(f);
    ASSERT_TRUE(std::holds_alternative<FrameError>(result));
    EXPECT_EQ(std::get<FrameError>(result), FrameError::PayloadTooLarge);
}

TEST(FrameDecode, ParsesReferenceVector) {
    const auto result = decode(kPingFrame);
    ASSERT_TRUE(std::holds_alternative<Frame>(result));
    const auto& f = std::get<Frame>(result);
    EXPECT_EQ(f.spi, 0x0042);
    EXPECT_EQ(f.seq, 1U);
    EXPECT_EQ(f.payload, (Bytes{'P', 'I', 'N', 'G'}));
}

TEST(FrameDecode, RoundTripMaxValues) {
    Frame f;
    f.spi = 0xFFFF;
    f.seq = 0xFFFFFFFFFFFFFFFFULL;
    f.payload.assign(kMaxPayload, 0x5A);
    f.tag.fill(0xEE);

    const auto bytes = std::get<Bytes>(encode(f));
    const auto back = std::get<Frame>(decode(bytes));
    EXPECT_EQ(back.spi, f.spi);
    EXPECT_EQ(back.seq, f.seq);
    EXPECT_EQ(back.payload, f.payload);
    EXPECT_EQ(back.tag, f.tag);
}

// --- Tests négatifs : une entrée hostile doit toujours être rejetée -------

FrameError decode_error(const Bytes& b) {
    const auto r = decode(b);
    EXPECT_TRUE(std::holds_alternative<FrameError>(r));
    return std::get<FrameError>(r);
}

TEST(FrameDecode, RejectsEmptyAndNull) {
    EXPECT_EQ(decode_error({}), FrameError::TooShort);
    const auto r = decode(nullptr, 100);
    EXPECT_EQ(std::get<FrameError>(r), FrameError::TooShort);
}

TEST(FrameDecode, RejectsTruncated) {
    Bytes b = kPingFrame;
    b.pop_back();
    EXPECT_EQ(decode_error(b), FrameError::LengthMismatch);
}

TEST(FrameDecode, RejectsTrailingBytes) {
    Bytes b = kPingFrame;
    b.push_back(0x00);
    EXPECT_EQ(decode_error(b), FrameError::LengthMismatch);
}

TEST(FrameDecode, RejectsBadVersion) {
    Bytes b = kPingFrame;
    b[0] = 0x02;
    EXPECT_EQ(decode_error(b), FrameError::BadVersion);
}

TEST(FrameDecode, RejectsBadReserved) {
    Bytes b = kPingFrame;
    b[1] = 0x80;
    EXPECT_EQ(decode_error(b), FrameError::BadReserved);
}

TEST(FrameDecode, RejectsLengthFieldTooLarge) {
    Bytes b = kPingFrame;
    b[12] = 0xFF;  // len = 0xFF04
    EXPECT_EQ(decode_error(b), FrameError::PayloadTooLarge);
}
