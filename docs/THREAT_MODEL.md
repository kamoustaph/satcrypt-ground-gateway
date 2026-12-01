# Modèle de menaces — SatCrypt Ground Gateway (v1)

Méthode : **STRIDE** (Spoofing, Tampering, Repudiation, Information disclosure,
Denial of service, Elevation of privilege). Chaque menace est reliée à une
contre-mesure, à une exigence du cahier des charges et à un test.

| Version | Date | Évolution |
|---------|------|-----------|
| v1 | 2026-12 | Première version (Lot 1) |

---

## 1. Système étudié

```mermaid
flowchart LR
    OP[Client opérateur<br/>CLI] -- "TCP 127.0.0.1<br/>(clair)" --> GW
    subgraph HOST["Poste sol (OS durci)"]
        GW[Passerelle C++<br/>+ module Rust]
        HSM[(Module PKCS#11<br/>SoftHSM2)]
        LOG[(Journal d'audit<br/>signé, chaîné)]
        GW -- PKCS#11 --> HSM
        GW --> LOG
    end
    GW == "UDP — liaison HOSTILE<br/>trames chiffrées + authentifiées" ==> SAT[Simulateur<br/>satellite]
    SAT == "télémétrie protégée" ==> GW
```

### Frontières de confiance

| ID | Frontière | Niveau de confiance |
|----|-----------|---------------------|
| FC-1 | Opérateur → passerelle (TCP local) | Confiance partielle : même machine, utilisateur local |
| FC-2 | Passerelle ↔ satellite (UDP) | **Aucune confiance** : l'attaquant contrôle le canal |
| FC-3 | Passerelle → module PKCS#11 | Confiance : les clés maîtres ne sortent pas du module |
| FC-4 | Passerelle → OS hôte | Confiance conditionnée au durcissement (Lot 5) |

### Biens à protéger

| Bien | Propriété requise |
|------|-------------------|
| Télécommandes | Intégrité, authenticité, fraîcheur (anti-rejeu), confidentialité |
| Télémétrie | Intégrité, authenticité, fraîcheur |
| Clés maîtres | Confidentialité absolue (ne quittent jamais le module) |
| Clés de session | Confidentialité, durée de vie limitée, effacement après usage |
| État anti-rejeu | Intégrité, persistance au redémarrage |
| Journal d'audit | Intégrité, non-répudiation |

### Modèle d'attaquant

- **Sur la liaison (FC-2)** : attaquant actif de type Dolev-Yao. Il peut lire,
  modifier, supprimer, injecter et rejouer n'importe quelle trame, et inonder le port UDP.
- **Sur le poste sol** : utilisateur local non privilégié, ou exploitation d'une
  vulnérabilité logicielle de la passerelle.
- **Hors périmètre** : attaques physiques sur le HSM, canaux auxiliaires matériels
  (consommation, électromagnétique), brouillage radio, compromission du satellite lui-même.

---

## 2. Analyse STRIDE

Statut : ✅ implémenté et testé · 🔜 prévu (lot indiqué)

### S — Usurpation d'identité (Spoofing)

| ID | Menace | Contre-mesure | Exigence | Test | Statut |
|----|--------|---------------|----------|------|--------|
| S-01 | Un attaquant forge une télécommande et se fait passer pour la passerelle | Chiffrement authentifié AES-256-GCM ; sans la clé, impossible de produire un tag valide | EF-03, EF-05 | Trame avec tag aléatoire → rejetée | 🔜 Lot 2 |
| S-02 | Un attaquant se fait passer pour le satellite (fausse télémétrie) | Même mécanisme dans le sens descendant | EF-07 | Télémétrie forgée → rejetée | 🔜 Lot 3 |
| S-03 | Un processus local se fait passer pour l'opérateur | Écoute uniquement sur `127.0.0.1`, service dédié. **Limite assumée** : pas d'authentification forte de l'opérateur au MVP | EF-01, ES-09 | Connexion depuis une IP externe → refusée | 🔜 Lot 3 |

### T — Altération (Tampering)

| ID | Menace | Contre-mesure | Exigence | Test | Statut |
|----|--------|---------------|----------|------|--------|
| T-01 | Modification de la charge utile en transit | Tag GCM sur la charge utile chiffrée | EF-03, EF-05 | Bit flip sur chaque octet de la charge utile → rejet | 🔜 Lot 2 |
| T-02 | Modification de l'en-tête (SPI, numéro de séquence) | En-tête authentifié en données associées (AAD) | EF-03 | Bit flip sur chaque octet de l'en-tête → rejet | 🔜 Lot 2 |
| T-03 | Trame malformée (longueur incohérente, version inconnue) | Décodeur strict : 5 règles vérifiées avant toute lecture | EF-02 | `test_frame.cpp`, `lib.rs::tests` (tronquée, octets en trop, mauvaise version, longueur excessive) | ✅ Lot 1 |
| T-04 | Rejeu d'une trame valide capturée | Fenêtre anti-rejeu glissante de 64 trames, persistée | EF-06, ES-07 | Même trame envoyée deux fois → 2ᵉ rejetée ; trame hors fenêtre → rejetée ; redémarrage → état conservé | 🔜 Lot 3 |
| T-05 | Altération ou suppression d'entrées du journal d'audit | Chaînage par hachage SHA-384 + signature Ed25519 | EF-11 | Entrée modifiée ou supprimée → vérification du journal échoue | 🔜 Lot 4 |

### R — Répudiation

| ID | Menace | Contre-mesure | Exigence | Test | Statut |
|----|--------|---------------|----------|------|--------|
| R-01 | Un opérateur nie avoir envoyé une télécommande ou fait une rotation de clé | Journal d'audit horodaté, signé et chaîné | EF-11 | Chaque opération de clé produit une entrée vérifiable | 🔜 Lot 4 |

### I — Divulgation d'information (Information disclosure)

| ID | Menace | Contre-mesure | Exigence | Test | Statut |
|----|--------|---------------|----------|------|--------|
| I-01 | Interception de la liaison | Chiffrement AES-256 de la charge utile | EF-03, ES-02 | Vecteurs NIST CAVP AES-GCM | 🔜 Lot 2 |
| I-02 | Réutilisation d'un nonce GCM (fuite du flux de clé et de la clé d'authentification) | Nonce 96 bits déterministe (identifiant + compteur), rotation forcée avant épuisement | ES-03 | Compteur proche du maximum → rotation forcée ; aucune paire (clé, nonce) répétée | 🔜 Lot 2 |
| I-03 | Vol de clé sur le poste sol | Clés maîtres dans PKCS#11 ; clés de session dérivées (HKDF-SHA-384) ; `OPENSSL_cleanse` / `zeroize` ; `mlock` | EF-09, ES-05 | Revue + test : buffer de clé à zéro après destruction | 🔜 Lot 2 / Lot 4 |
| I-04 | Secret présent dans le code, les logs ou la configuration versionnée | Interdiction, `.gitignore`, revue, scan de secrets en CI | ES-06 | Scan de secrets (ex. gitleaks) en CI | 🔜 Lot 2 |
| I-05 | Fuite par le temps de comparaison du tag | Comparaison en temps constant (`CRYPTO_memcmp`, crate `subtle`) | ES-04 | Revue de code + clippy/clang-tidy | 🔜 Lot 2 |
| I-06 | Oracle d'erreur : l'attaquant déduit des informations des messages de rejet | Rejet silencieux côté réseau ; détail uniquement dans le journal d'audit | ES-08 | Toute trame rejetée → aucune réponse réseau | 🔜 Lot 3 |

### D — Déni de service (Denial of service)

| ID | Menace | Contre-mesure | Exigence | Test | Statut |
|----|--------|---------------|----------|------|--------|
| D-01 | Inondation (flood) du port UDP | Rejets peu coûteux en premier (taille, version, SPI inconnu, fenêtre anti-rejeu) **avant** le déchiffrement ; limitation de débit | ES-07 | Benchmark sous flood : le trafic légitime passe toujours | 🔜 Lot 3 / Lot 5 |
| D-02 | Trame malformée qui fait planter le décodeur | Parseur Rust sans `unsafe` ; tests négatifs ; fuzzing | EF-02 | Test `never_panics_on_any_prefix` ✅ ; libFuzzer + cargo-fuzz 1 h 🔜 | ✅ partiel / 🔜 Lot 4 |
| D-03 | Épuisement du compteur de séquence | Rotation de clé forcée avant la fin du compteur | ES-03, EF-08 | Compteur au seuil → rotation déclenchée | 🔜 Lot 4 |

### E — Élévation de privilèges (Elevation of privilege)

| ID | Menace | Contre-mesure | Exigence | Test | Statut |
|----|--------|---------------|----------|------|--------|
| E-01 | Corruption mémoire exploitable dans le traitement des trames reçues | Parseur en Rust (`#![forbid(unsafe_code)]`) ; C++ avec RAII ; `-Werror` ; ASan/UBSan en CI | ES-01 | CI : jobs `asan` g++ et clang++ | ✅ Lot 1 |
| E-02 | Exploitation de la passerelle pour obtenir root | Service dédié sans root, seccomp, système de fichiers en lecture seule | ES-09 | Vérification de l'utilisateur du service et du profil seccomp | 🔜 Lot 5 |
| E-03 | Compromission de l'OS hôte ou de la chaîne de démarrage | Secure Boot, mesure du boot dans un TPM logiciel (swtpm), durcissement ANSSI | ES-10 | Rapport de durcissement ; boot non signé refusé | 🔜 Lot 5 |
| E-04 | Dépendance compromise (chaîne d'approvisionnement) | `Cargo.lock` versionné, `cargo audit`, SBOM (Syft) | — | `cargo audit` en CI ; SBOM publié avec chaque release | ✅ partiel / 🔜 Lot 5 |

---

## 3. Ordre de traitement d'une trame reçue

L'ordre des vérifications est lui-même une contre-mesure (D-01, I-06) : on
rejette d'abord ce qui ne coûte rien, et on ne met à jour l'état anti-rejeu
qu'**après** l'authentification réussie. Sinon, un attaquant pourrait faire
avancer la fenêtre avec des trames forgées.

```
1. Taille, version, réservé, longueur  (décodeur — coût négligeable)   → rejet silencieux
2. SPI connu et association active                                      → rejet silencieux
3. Numéro de séquence dans la fenêtre et jamais vu (lecture seule)      → rejet silencieux
4. Déchiffrement + vérification du tag GCM                             → rejet silencieux
5. Mise à jour de la fenêtre anti-rejeu, puis traitement               → accepté
   Chaque rejet : une entrée dans le journal d'audit (jamais sur le réseau)
```

---

## 4. Risques résiduels assumés

| Risque | Justification |
|--------|---------------|
| SoftHSM2 n'offre pas la protection physique d'un vrai HSM | Simulation ; l'interface PKCS#11 permet de brancher un HSM réel sans toucher au cœur |
| Pas d'authentification forte de l'opérateur (S-03) | Hors MVP ; piste : socket Unix avec contrôle d'accès, ou mTLS |
| Pas de protection contre les canaux auxiliaires matériels | Hors périmètre logiciel |
| Le format s'inspire de CCSDS SDLS sans en être conforme | Choix assumé du cahier des charges |
