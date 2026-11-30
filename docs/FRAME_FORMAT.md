# Format de trame SatCrypt — v1

Inspiré des principes de CCSDS SDLS (CCSDS 355.0-B), simplifié.
Tous les entiers multi-octets sont en **big-endian** (ordre réseau).

```
 0        1        2        4                        12       14            14+N           14+N+16
 +--------+--------+--------+------------------------+--------+-------------+---------------+
 |version |reserved|  SPI   |   numéro de séquence   |  len   |  payload    |   tag (MAC)   |
 | 1 o    | 1 o    | 2 o    |   8 o                  |  2 o   |  N o        |   16 o        |
 +--------+--------+--------+------------------------+--------+-------------+---------------+
 |<------------------- en-tête : 14 octets (AAD) ------------>|
```

| Champ      | Taille | Rôle |
|------------|--------|------|
| version    | 1      | Toujours `0x01` pour ce format. Toute autre valeur → rejet. |
| reserved   | 1      | Doit valoir `0x00` (réservé pour des flags futurs). |
| SPI        | 2      | Security Parameter Index : identifie l'association de sécurité (donc la clé). |
| seq        | 8      | Numéro de séquence ; sert à l'anti-rejeu (EF-06) et à construire le nonce GCM (ES-03). |
| len        | 2      | Longueur N de la charge utile, 0 ≤ N ≤ 1024. |
| payload    | N      | Télécommande ou télémétrie (chiffrée à partir du Lot 2). |
| tag        | 16     | Tag d'authentification AES-GCM (à zéro au Lot 1). |

Taille totale = 14 + N + 16 octets, donc entre 30 et 1054 octets.

## Règles de décodage (toutes doivent passer, sinon rejet)

1. taille reçue ≥ 30 octets
2. `version == 1`
3. `reserved == 0`
4. `len ≤ 1024`
5. taille reçue == 14 + len + 16 exactement (ni octets manquants, ni octets en trop)

## Vecteur de test de référence

SPI = `0x0042`, seq = `1`, payload = `"PING"`, tag = 16 × `0x00` :

```
01 00 00 42 00 00 00 00 00 00 00 01 00 04 50 49 4e 47
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

Les implémentations C++ et Rust doivent toutes deux produire / accepter exactement ces 34 octets.
