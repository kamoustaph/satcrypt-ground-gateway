// Outil CLI : construit une trame et l'écrit dans un fichier.
// Usage : encode_frame <spi> <seq> <payload> <fichier_sortie>
// Exemple : encode_frame 66 1 PING frame.bin

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <variant>

#include "satcrypt/frame.hpp"

int main(int argc, char* argv[]) {
    if (argc != 5) {
        std::cerr << "usage: " << argv[0] << " <spi> <seq> <payload> <output>\n";
        return EXIT_FAILURE;
    }

    satcrypt::Frame frame;
    try {
        frame.spi = static_cast<std::uint16_t>(std::stoul(argv[1]));
        frame.seq = std::stoull(argv[2]);
    } catch (const std::exception&) {
        std::cerr << "error: spi and seq must be numbers\n";
        return EXIT_FAILURE;
    }
    const std::string text = argv[3];
    frame.payload.assign(text.begin(), text.end());

    const auto result = satcrypt::encode(frame);
    if (const auto* err = std::get_if<satcrypt::FrameError>(&result)) {
        std::cerr << "error: " << satcrypt::to_string(*err) << '\n';
        return EXIT_FAILURE;
    }
    const auto& bytes = std::get<satcrypt::Bytes>(result);

    std::ofstream out(argv[4], std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
    if (!out) {
        std::cerr << "error: cannot write " << argv[4] << '\n';
        return EXIT_FAILURE;
    }

    std::cout << "wrote " << bytes.size() << " bytes to " << argv[4] << '\n';
    return EXIT_SUCCESS;
}
