// SatCrypt — format de trame v1 (voir docs/FRAME_FORMAT.md)
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <variant>
#include <vector>

namespace satcrypt {

// --- Constantes du format -------------------------------------------------
inline constexpr std::uint8_t kFrameVersion = 1;
inline constexpr std::size_t kHeaderSize = 14;
inline constexpr std::size_t kTagSize = 16;
inline constexpr std::size_t kMaxPayload = 1024;
inline constexpr std::size_t kMinFrameSize = kHeaderSize + kTagSize;

using Tag = std::array<std::uint8_t, kTagSize>;
using Bytes = std::vector<std::uint8_t>;

// --- Une trame décodée ----------------------------------------------------
struct Frame {
    std::uint16_t spi = 0;   // identifiant d'association de sécurité
    std::uint64_t seq = 0;   // numéro de séquence
    Bytes payload;           // charge utile
    Tag tag{};               // tag MAC (zéros au Lot 1)
};

// --- Erreurs (pas d'exceptions : on retourne un std::variant) -------------
enum class FrameError {
    TooShort,         // moins de 30 octets
    BadVersion,       // version != 1
    BadReserved,      // octet réservé != 0
    PayloadTooLarge,  // len > 1024
    LengthMismatch,   // taille totale incohérente avec len
};

std::string_view to_string(FrameError e) noexcept;

// Résultat : soit la valeur T, soit une FrameError.
template <typename T>
using Result = std::variant<T, FrameError>;

// Sérialise une trame en octets. Échoue si la charge utile est trop grande.
Result<Bytes> encode(const Frame& frame);

// Analyse des octets reçus. Ne fait AUCUNE confiance à l'entrée.
Result<Frame> decode(const std::uint8_t* data, std::size_t size);

inline Result<Frame> decode(const Bytes& bytes) {
    return decode(bytes.data(), bytes.size());
}

}  // namespace satcrypt
