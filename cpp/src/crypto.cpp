#include "satcrypt/crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <climits>
#include <memory>

namespace satcrypt::crypto {

namespace {

// --- RAII pour les objets OpenSSL ------------------------------------------
// unique_ptr + suppresseur dédié : la ressource est libérée automatiquement,
// quel que soit le chemin de sortie de la fonction (y compris les erreurs).
struct CipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* ctx) const noexcept { EVP_CIPHER_CTX_free(ctx); }
};
struct CipherDeleter {
    void operator()(EVP_CIPHER* c) const noexcept { EVP_CIPHER_free(c); }
};
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter>;
using CipherPtr = std::unique_ptr<EVP_CIPHER, CipherDeleter>;

// Récupère l'implémentation AES-256-GCM auprès des "providers" OpenSSL 3.
CipherPtr fetch_aes256gcm() {
    return CipherPtr(EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr));
}

// OpenSSL prend des longueurs en `int` : on vérifie avant de convertir.
bool fits_int(std::size_t n) noexcept {
    return n <= static_cast<std::size_t>(INT_MAX);
}

}  // namespace

// --- SecretKey ---------------------------------------------------------------
SecretKey::SecretKey(const std::array<std::uint8_t, kKeySize>& bytes) noexcept
    : bytes_(bytes) {}

SecretKey::~SecretKey() {
    OPENSSL_cleanse(bytes_.data(), bytes_.size());
}

SecretKey::SecretKey(SecretKey&& other) noexcept : bytes_(other.bytes_) {
    OPENSSL_cleanse(other.bytes_.data(), other.bytes_.size());
}

SecretKey& SecretKey::operator=(SecretKey&& other) noexcept {
    if (this != &other) {
        bytes_ = other.bytes_;
        OPENSSL_cleanse(other.bytes_.data(), other.bytes_.size());
    }
    return *this;
}

// --- Nonce -------------------------------------------------------------------
Nonce make_nonce(Direction dir, std::uint16_t spi, std::uint64_t seq) noexcept {
    Nonce n{};
    n[0] = static_cast<std::uint8_t>(dir);
    n[1] = 0x00;
    n[2] = static_cast<std::uint8_t>(spi >> 8);
    n[3] = static_cast<std::uint8_t>(spi & 0xFFU);
    for (std::size_t i = 0; i < 8; ++i) {
        n[4 + i] = static_cast<std::uint8_t>((seq >> (8 * (7 - i))) & 0xFFU);
    }
    return n;
}

std::string_view to_string(CryptoError e) noexcept {
    switch (e) {
        case CryptoError::InternalError:        return "internal crypto error";
        case CryptoError::InputTooLarge:        return "input too large";
        case CryptoError::MalformedFrame:       return "malformed frame";
        case CryptoError::AuthenticationFailed: return "authentication failed";
    }
    return "unknown error";
}

// --- Chiffrement --------------------------------------------------------------
CryptoResult<Sealed> aes256gcm_encrypt(const SecretKey& key, const Nonce& nonce,
                                       const Bytes& aad, const Bytes& plaintext) {
    if (!fits_int(aad.size()) || !fits_int(plaintext.size())) {
        return CryptoError::InputTooLarge;
    }
    const CipherPtr cipher = fetch_aes256gcm();
    const CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!cipher || !ctx) {
        return CryptoError::InternalError;
    }

    // 1. Algorithme + clé + nonce (le nonce de 12 octets est la taille par défaut)
    if (EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key.data(), nonce.data(), nullptr) != 1) {
        return CryptoError::InternalError;
    }

    int outl = 0;
    // 2. Données associées : authentifiées mais pas chiffrées (sortie = nullptr)
    if (!aad.empty() &&
        EVP_EncryptUpdate(ctx.get(), nullptr, &outl, aad.data(), static_cast<int>(aad.size())) != 1) {
        return CryptoError::InternalError;
    }

    // 3. Chiffrement de la charge utile (GCM est un mode flux : même taille)
    Sealed out;
    out.ciphertext.resize(plaintext.size());
    if (!plaintext.empty() &&
        EVP_EncryptUpdate(ctx.get(), out.ciphertext.data(), &outl, plaintext.data(),
                          static_cast<int>(plaintext.size())) != 1) {
        return CryptoError::InternalError;
    }

    // 4. Finalisation (GCM n'y écrit aucun octet), puis lecture du tag
    std::array<std::uint8_t, 16> unused{};
    int finl = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), unused.data(), &finl) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagSize),
                            out.tag.data()) != 1) {
        return CryptoError::InternalError;
    }
    return out;
}

// --- Déchiffrement + vérification ---------------------------------------------
CryptoResult<Bytes> aes256gcm_decrypt(const SecretKey& key, const Nonce& nonce,
                                      const Bytes& aad, const Bytes& ciphertext,
                                      const Tag& tag) {
    if (!fits_int(aad.size()) || !fits_int(ciphertext.size())) {
        return CryptoError::InputTooLarge;
    }
    const CipherPtr cipher = fetch_aes256gcm();
    const CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!cipher || !ctx) {
        return CryptoError::InternalError;
    }
    if (EVP_DecryptInit_ex2(ctx.get(), cipher.get(), key.data(), nonce.data(), nullptr) != 1) {
        return CryptoError::InternalError;
    }

    int outl = 0;
    if (!aad.empty() &&
        EVP_DecryptUpdate(ctx.get(), nullptr, &outl, aad.data(), static_cast<int>(aad.size())) != 1) {
        return CryptoError::InternalError;
    }

    Bytes plaintext(ciphertext.size());
    if (!ciphertext.empty() &&
        EVP_DecryptUpdate(ctx.get(), plaintext.data(), &outl, ciphertext.data(),
                          static_cast<int>(ciphertext.size())) != 1) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        return CryptoError::InternalError;
    }

    // Le tag attendu est fourni AVANT la finalisation. OpenSSL le compare
    // en temps constant (CRYPTO_memcmp) dans EVP_DecryptFinal_ex.
    Tag expected = tag;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagSize),
                            expected.data()) != 1) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        return CryptoError::InternalError;
    }

    std::array<std::uint8_t, 16> unused{};
    int finl = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), unused.data(), &finl) != 1) {
        // Tag invalide : on efface ce qui a été déchiffré et on ne rend rien.
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        return CryptoError::AuthenticationFailed;
    }
    return plaintext;
}

// --- Trames ---------------------------------------------------------------------
CryptoResult<Bytes> seal_frame(const SecretKey& key, Direction dir, std::uint16_t spi,
                               std::uint64_t seq, const Bytes& plaintext) {
    // On encode d'abord une trame "vide" pour obtenir l'en-tête exact,
    // qui sert de données associées (AAD).
    Frame frame;
    frame.spi = spi;
    frame.seq = seq;
    frame.payload.assign(plaintext.size(), 0x00);
    auto encoded = encode(frame);
    if (std::holds_alternative<FrameError>(encoded)) {
        return CryptoError::InputTooLarge;
    }
    Bytes wire = std::get<Bytes>(std::move(encoded));
    const Bytes header(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(kHeaderSize));

    auto sealed = aes256gcm_encrypt(key, make_nonce(dir, spi, seq), header, plaintext);
    if (const auto* err = std::get_if<CryptoError>(&sealed)) {
        return *err;
    }
    const auto& s = std::get<Sealed>(sealed);

    // On remplace la charge utile et le tag par les vraies valeurs.
    std::copy(s.ciphertext.begin(), s.ciphertext.end(),
              wire.begin() + static_cast<std::ptrdiff_t>(kHeaderSize));
    std::copy(s.tag.begin(), s.tag.end(),
              wire.end() - static_cast<std::ptrdiff_t>(kTagSize));
    return wire;
}

CryptoResult<Frame> open_frame(const SecretKey& key, Direction dir, const Bytes& wire) {
    // 1. Vérifications structurelles (peu coûteuses) avant toute crypto
    auto decoded = decode(wire);
    if (std::holds_alternative<FrameError>(decoded)) {
        return CryptoError::MalformedFrame;
    }
    Frame frame = std::get<Frame>(std::move(decoded));

    // 2. L'en-tête tel que reçu sur le réseau est l'AAD
    const Bytes header(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(kHeaderSize));

    // 3. Vérification du tag + déchiffrement
    auto opened = aes256gcm_decrypt(key, make_nonce(dir, frame.spi, frame.seq), header,
                                    frame.payload, frame.tag);
    if (const auto* err = std::get_if<CryptoError>(&opened)) {
        return *err;
    }
    frame.payload = std::get<Bytes>(std::move(opened));
    return frame;
}

}  // namespace satcrypt::crypto
