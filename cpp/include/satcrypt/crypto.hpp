// SatCrypt — chiffrement authentifié AES-256-GCM (OpenSSL 3, API EVP)
//
// Exigences couvertes : EF-03 (AES-256-GCM, en-tête en AAD), ES-01 (OpenSSL EVP),
// ES-03 (nonce déterministe), ES-04 (comparaison du tag en temps constant,
// faite par OpenSSL), ES-05 (effacement des clés).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <variant>

#include "satcrypt/frame.hpp"

namespace satcrypt::crypto {

inline constexpr std::size_t kKeySize = 32;    // AES-256
inline constexpr std::size_t kNonceSize = 12;  // 96 bits, taille recommandée pour GCM

using Nonce = std::array<std::uint8_t, kNonceSize>;

// --- Clé secrète ----------------------------------------------------------
// Non copiable (une clé ne doit pas se dupliquer en mémoire par accident),
// déplaçable, et effacée par OPENSSL_cleanse à la destruction.
class SecretKey {
public:
    explicit SecretKey(const std::array<std::uint8_t, kKeySize>& bytes) noexcept;
    ~SecretKey();

    SecretKey(const SecretKey&) = delete;
    SecretKey& operator=(const SecretKey&) = delete;
    SecretKey(SecretKey&& other) noexcept;
    SecretKey& operator=(SecretKey&& other) noexcept;

    const std::uint8_t* data() const noexcept { return bytes_.data(); }

private:
    std::array<std::uint8_t, kKeySize> bytes_{};
};

// --- Construction du nonce (ES-03) ----------------------------------------
// Sens de la liaison : télécommande montante ou télémétrie descendante.
// Le mettre dans le nonce garantit qu'une même clé ne produit jamais le même
// nonce dans les deux sens, même si les numéros de séquence coïncident.
enum class Direction : std::uint8_t { Uplink = 0x01, Downlink = 0x02 };

// nonce = direction (1) | 0x00 (1) | SPI (2) | seq (8), big-endian
Nonce make_nonce(Direction dir, std::uint16_t spi, std::uint64_t seq) noexcept;

// --- Erreurs ----------------------------------------------------------------
enum class CryptoError {
    InternalError,         // échec d'OpenSSL (allocation, initialisation…)
    InputTooLarge,         // donnée trop grande pour l'API
    MalformedFrame,        // la trame ne respecte pas le format v1
    AuthenticationFailed,  // tag invalide : trame altérée, mauvaise clé ou mauvais nonce
};

std::string_view to_string(CryptoError e) noexcept;

template <typename T>
using CryptoResult = std::variant<T, CryptoError>;

// --- Primitives AEAD --------------------------------------------------------
struct Sealed {
    Bytes ciphertext;
    Tag tag{};
};

CryptoResult<Sealed> aes256gcm_encrypt(const SecretKey& key, const Nonce& nonce,
                                       const Bytes& aad, const Bytes& plaintext);

// Ne renvoie le texte clair QUE si le tag est valide. En cas d'échec, aucun
// octet déchiffré n'est rendu à l'appelant.
CryptoResult<Bytes> aes256gcm_decrypt(const SecretKey& key, const Nonce& nonce,
                                      const Bytes& aad, const Bytes& ciphertext,
                                      const Tag& tag);

// --- Protection des trames --------------------------------------------------
// Construit une trame v1 : en-tête en clair mais authentifié (AAD),
// charge utile chiffrée, tag GCM à la fin.
CryptoResult<Bytes> seal_frame(const SecretKey& key, Direction dir, std::uint16_t spi,
                               std::uint64_t seq, const Bytes& plaintext);

// Vérifie et déchiffre une trame reçue. Le champ payload du résultat contient
// le texte clair.
CryptoResult<Frame> open_frame(const SecretKey& key, Direction dir, const Bytes& wire);

}  // namespace satcrypt::crypto
