# SatCrypt Ground Gateway


[![CI](https://github.com/kamoustaph/satcrypt-ground-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/kamoustaph/satcrypt-ground-gateway/actions/workflows/ci.yml)

Passerelle logicielle sol (C++17 + Rust) qui chiffre et authentifie les télécommandes
envoyées à un satellite simulé et vérifie la télémétrie reçue.

> État : **v0.1 — Lot 1 (socle)**. Format de trame, encodeur C++, parseur Rust, tests, CI.
> Pas encore de cryptographie (Lot 2).

## Arborescence

```
cpp/include/satcrypt/frame.hpp   API C++ du format de trame
cpp/src/frame.cpp                encode / decode C++
cpp/tools/encode_frame.cpp       CLI : écrit une trame dans un fichier
cpp/tests/test_frame.cpp         tests GoogleTest
rust/satcrypt-frame/             crate Rust : parse / encode + CLI decode_frame
docs/FRAME_FORMAT.md             spécification du format de trame v1
docs/THREAT_MODEL.md             modèle de menaces STRIDE
```

## Prérequis (Ubuntu / WSL)

```bash
sudo apt install build-essential cmake clang git libgtest-dev
# Rust : https://rustup.rs
```

## Utilisation

```bash
make build     # compile C++ et Rust
make test      # tests unitaires C++ (GoogleTest) et Rust (cargo test)
make interop   # le C++ écrit une trame, le Rust la relit
make asan      # tests C++ sous AddressSanitizer + UBSan
make lint      # clippy + rustfmt
```

## Licence

MIT
