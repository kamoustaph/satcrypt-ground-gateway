#include <gtest/gtest.h>

#include <string>

#include "satcrypt/crypto.hpp"

using namespace satcrypt;
using namespace satcrypt::crypto;

namespace {

// Convertit une chaîne hexadécimale en octets (pour les vecteurs de test).
Bytes hex(const std::string& s) {
    Bytes out;
    for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
    }
    return out;
}

SecretKey key_from_hex(const std::string& s) {
    const Bytes b = hex(s);
    std::array<std::uint8_t, kKeySize> k{};
    std::copy(b.begin(), b.end(), k.begin());
    return SecretKey(k);
}

Nonce nonce_from_hex(const std::string& s) {
    const Bytes b = hex(s);
    Nonce n{};
    std::copy(b.begin(), b.end(), n.begin());
    return n;
}

Tag tag_from_hex(const std::string& s) {
    const Bytes b = hex(s);
    Tag t{};
    std::copy(b.begin(), b.end(), t.begin());
    return t;
}

// --- Vecteurs de conformité AES-256-GCM ------------------------------------
// Cas de test 13 à 16 de la spécification GCM (McGrew & Viega), repris dans
// la documentation de validation du NIST.
struct Vector {
    const char* name;
    const char* key;
    const char* iv;
    const char* plaintext;
    const char* aad;
    const char* ciphertext;
    const char* tag;
};

const char* kKeyZero = "0000000000000000000000000000000000000000000000000000000000000000";
const char* kKeyFeff = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";

const Vector kVectors[] = {
    {"TC13_empty", kKeyZero, "000000000000000000000000", "", "", "",
     "530f8afbc74536b9a963b4f1c4cb738b"},
    {"TC14_one_block", kKeyZero, "000000000000000000000000",
     "00000000000000000000000000000000", "", "cea7403d4d606b6e074ec5d3baf39d18",
     "d0d1c8a799996bf0265b98b5d48ab919"},
    {"TC15_four_blocks", kKeyFeff, "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
     "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
     "",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
     "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
     "b094dac5d93471bdec1a502270e3cc6c"},
    {"TC16_with_aad", kKeyFeff, "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
     "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
     "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
     "76fc6ece0f4e1768cddf8853bb2d551b"},
};

class GcmVectors : public ::testing::TestWithParam<Vector> {};

}  // namespace

// Chaque vecteur est testé dans les deux sens : chiffrement ET déchiffrement.
TEST_P(GcmVectors, EncryptMatches) {
    const Vector& v = GetParam();
    const auto r = aes256gcm_encrypt(key_from_hex(v.key), nonce_from_hex(v.iv), hex(v.aad),
                                     hex(v.plaintext));
    ASSERT_TRUE(std::holds_alternative<Sealed>(r));
    const auto& s = std::get<Sealed>(r);
    EXPECT_EQ(s.ciphertext, hex(v.ciphertext));
    EXPECT_EQ(s.tag, tag_from_hex(v.tag));
}

TEST_P(GcmVectors, DecryptMatches) {
    const Vector& v = GetParam();
    const auto r = aes256gcm_decrypt(key_from_hex(v.key), nonce_from_hex(v.iv), hex(v.aad),
                                     hex(v.ciphertext), tag_from_hex(v.tag));
    ASSERT_TRUE(std::holds_alternative<Bytes>(r));
    EXPECT_EQ(std::get<Bytes>(r), hex(v.plaintext));
}

INSTANTIATE_TEST_SUITE_P(Spec, GcmVectors, ::testing::ValuesIn(kVectors),
                         [](const auto& p) { return std::string(p.param.name); });

// --- Nonce (ES-03) -------------------------------------------------------------
TEST(Nonce, Layout) {
    const Nonce n = make_nonce(Direction::Uplink, 0x0042, 0x0102030405060708ULL);
    EXPECT_EQ(Bytes(n.begin(), n.end()), hex("010000420102030405060708"));
}

TEST(Nonce, DirectionsNeverCollide) {
    EXPECT_NE(make_nonce(Direction::Uplink, 1, 7), make_nonce(Direction::Downlink, 1, 7));
}

// --- Trames protégées : tests positifs et négatifs ----------------------------
namespace {

SecretKey test_key() {
    std::array<std::uint8_t, kKeySize> k{};
    for (std::size_t i = 0; i < k.size(); ++i) {
        k[i] = static_cast<std::uint8_t>(i);
    }
    return SecretKey(k);
}

const Bytes kCommand = {'S', 'E', 'T', '_', 'M', 'O', 'D', 'E', ' ', 'S', 'A', 'F', 'E'};

}  // namespace

TEST(SealedFrame, RoundTrip) {
    const SecretKey key = test_key();
    const auto wire = std::get<Bytes>(seal_frame(key, Direction::Uplink, 0x0042, 7, kCommand));
    EXPECT_EQ(wire.size(), kHeaderSize + kCommand.size() + kTagSize);

    const auto r = open_frame(key, Direction::Uplink, wire);
    ASSERT_TRUE(std::holds_alternative<Frame>(r));
    const auto& f = std::get<Frame>(r);
    EXPECT_EQ(f.spi, 0x0042);
    EXPECT_EQ(f.seq, 7U);
    EXPECT_EQ(f.payload, kCommand);
}

TEST(SealedFrame, PayloadIsNotInClear) {
    const SecretKey key = test_key();
    const auto wire = std::get<Bytes>(seal_frame(key, Direction::Uplink, 1, 1, kCommand));
    const Bytes on_wire(wire.begin() + static_cast<std::ptrdiff_t>(kHeaderSize),
                        wire.end() - static_cast<std::ptrdiff_t>(kTagSize));
    EXPECT_NE(on_wire, kCommand);
}

// T-01 / T-02 : un seul bit modifié, n'importe où dans la trame (en-tête,
// charge utile ou tag), doit provoquer un rejet.
TEST(SealedFrame, EveryBitFlipIsRejected) {
    const SecretKey key = test_key();
    const auto wire = std::get<Bytes>(seal_frame(key, Direction::Uplink, 0x0042, 7, kCommand));

    for (std::size_t byte = 0; byte < wire.size(); ++byte) {
        for (int bit = 0; bit < 8; ++bit) {
            Bytes tampered = wire;
            tampered[byte] = static_cast<std::uint8_t>(tampered[byte] ^ (1U << bit));
            const auto r = open_frame(key, Direction::Uplink, tampered);
            ASSERT_TRUE(std::holds_alternative<CryptoError>(r))
                << "accepted with bit " << bit << " of byte " << byte << " flipped";
        }
    }
}

TEST(SealedFrame, WrongKeyIsRejected) {
    const auto wire = std::get<Bytes>(seal_frame(test_key(), Direction::Uplink, 1, 1, kCommand));
    std::array<std::uint8_t, kKeySize> other{};
    other.fill(0xAB);
    const auto r = open_frame(SecretKey(other), Direction::Uplink, wire);
    EXPECT_EQ(std::get<CryptoError>(r), CryptoError::AuthenticationFailed);
}

// Une télécommande montante ne peut pas être réinjectée comme télémétrie.
TEST(SealedFrame, WrongDirectionIsRejected) {
    const SecretKey key = test_key();
    const auto wire = std::get<Bytes>(seal_frame(key, Direction::Uplink, 1, 1, kCommand));
    const auto r = open_frame(key, Direction::Downlink, wire);
    EXPECT_EQ(std::get<CryptoError>(r), CryptoError::AuthenticationFailed);
}

TEST(SealedFrame, MalformedIsRejectedBeforeCrypto) {
    const auto r = open_frame(test_key(), Direction::Uplink, Bytes{0x01, 0x00});
    EXPECT_EQ(std::get<CryptoError>(r), CryptoError::MalformedFrame);
}

TEST(SealedFrame, EmptyPayloadIsAuthenticated) {
    const SecretKey key = test_key();
    auto wire = std::get<Bytes>(seal_frame(key, Direction::Uplink, 1, 1, Bytes{}));
    EXPECT_TRUE(std::holds_alternative<Frame>(open_frame(key, Direction::Uplink, wire)));
    wire[5] ^= 0x01;  // on modifie le numéro de séquence
    EXPECT_TRUE(std::holds_alternative<CryptoError>(open_frame(key, Direction::Uplink, wire)));
}
