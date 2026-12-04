# coffre — notes de conception et écarts au plan

## Primitives utilisées : OpenSSL partout

Toutes confinées dans `src/primitives.rs` ; aucun autre module n'importe de
crate cryptographique. Backend unique dans le code livré : **OpenSSL 3.5.5
(LTS)**, compilé depuis les sources et lié statiquement (crate `openssl`
0.10.82, feature `vendored`, `openssl-src = "=300.5.5"` épinglé).

| Usage | Primitive | API OpenSSL |
|---|---|---|
| Chiffrement de la DEK et des entrées | AES-256-GCM-SIV (RFC 8452), nonce 96 bits aléatoire | `EVP_CIPHER_fetch("AES-256-GCM-SIV")` (≥ 3.2) |
| Normalisation des facteurs, KEK | HKDF-SHA-512 (RFC 5869) | `EVP_KDF` « HKDF » |
| Étirement phrase de passe / PIN | Argon2id v0x13 (RFC 9106) | `EVP_KDF` « ARGON2ID » (≥ 3.2) |
| Condensat d'identifiants publics | SHA-256 | `SHA256_*` |
| Aléa des secrets (DEK) | — | `RAND_priv_bytes` |
| Aléa public (sels, nonces, identifiants) | — | `RAND_bytes` |
| Effacement mémoire | `Zeroizing` | crate `zeroize` 1.9 (pas de crypto) |

Un test vérifie qu'on lie bien OpenSSL 3.5 (`version_openssl_lts`).

RustCrypto (`aes-gcm-siv` 0.12.1, `hkdf` 0.13, `sha2` 0.11, `argon2` 0.6)
n'est plus qu'en `dev-dependencies` : tests croisés (proptest) qui exigent des
sorties identiques octet pour octet entre OpenSSL et RustCrypto pour
AES-256-GCM-SIV, HKDF-SHA-512, Argon2id et SHA-256. Les vecteurs de la RFC 8452
(annexe C.2) sont aussi vérifiés.

## Choix de l'AEAD : AES-256-GCM-SIV plutôt que XChaCha20-Poly1305

Le plan prévoyait XChaCha20-Poly1305, absent d'OpenSSL (seul ChaCha20-Poly1305
IETF, nonce 96 bits, y existe). Deux équivalents possibles :

1. **AES-256-GCM-SIV** (retenu). Natif dans le fournisseur par défaut
   d'OpenSSL ≥ 3.2, standardisé (RFC 8452), et **résistant à la réutilisation
   de nonce** : si deux nonces aléatoires de 96 bits venaient à coïncider sous
   la même clé, seule l'égalité de deux messages identiques serait révélée,
   sans perte de confidentialité ni forge (contrairement à GCM ou
   ChaCha20-Poly1305). C'est précisément la propriété que le nonce de 192 bits
   de XChaCha apportait. Le volume chiffré sous une même DEK (quelques
   milliers d'entrées au plus) est très loin des bornes de la RFC 8452.
   Accélération matérielle AES-NI / ARMv8-CE sur les trois plateformes.
2. Sous-clé par entrée via HKDF + ChaCha20-Poly1305 IETF : fonctionnel, mais
   construction maison, et toujours vulnérable à une répétition de
   (sous-clé, nonce).

Limites connues, assumées :
- GCM-SIV n'est pas « key-committing ». Ici, un seul détenteur légitime
  produit les chiffrés et la KEK n'est jamais choisie par un adversaire ;
  une mauvaise KEK échoue avec une probabilité écrasante.
- L'implémentation OpenSSL de GCM-SIV n'accepte le message qu'en un seul
  appel (`EVP_CipherUpdate` unique) : c'est ce que fait `primitives`.
- Sous Windows sans NASM, openssl-src construit en `no-asm` (pas d'AES-NI,
  AES en C à tables) : acceptable en CI, **à proscrire pour les binaires
  livrés** (voir CI ci-dessous).

## Écarts par rapport au plan

1. **AEAD** : AES-256-GCM-SIV au lieu de XChaCha20-Poly1305 (voir ci-dessus).
   Le format v1 (jamais publié) a été ajusté : nonce de 12 octets au lieu de 24.
2. **OpenSSL 3.5 LTS épinglé** : sans l'épinglage, `vendored` tirerait la
   dernière 300.x (3.6, non LTS) ; openssl-src 400.x porte OpenSSL 4.0 (non
   LTS). La dépendance `openssl-src` n'est là que pour contraindre la version
   (`use openssl_src as _;` dans `lib.rs` la déclare utilisée).
3. **Pas de tas sécurisé** (`OPENSSL_secure_malloc`, `mlock`) : les secrets
   sont en `Zeroizing` dans le tas Rust et effacés à la destruction, mais
   peuvent être paginés sur disque. OpenSSL copie aussi la clé dans ses
   contextes (`EVP_CIPHER_CTX`, `EVP_KDF_CTX`), qu'il efface à leur libération.
   Le verrouillage mémoire relève de la crate `plateforme`.
4. **Argon2id séquentiel** : le crate `openssl` ne calcule les voies en
   parallèle que si `OSSL_set_max_threads` a été appelé (non fait ici).
5. **Le `SourceVerrou` est un trait minimal local** ; la crate `plateforme`
   l'implémentera (trousseau, TPM, FIDO2, PIV…). `coffre` n'en dépend pas.
6. **Shamir non implémenté** : une part Shamir est vue comme une source qui
   rend un matériau ≥ 32 octets. Le partage/reconstruction viendra ailleurs.
7. **Rotation et changement de verrous** (ajout, retrait, renouvellement de la
   DEK) non implémentés : le format le permettra (nouvel en-tête, même DEK
   réenveloppée), mais l'API n'existe pas encore.

## Construction et CI

- Linux, macOS : il faut `perl`, `make` et un compilateur C (présents sur les
  exécuteurs GitHub). Premier build d'OpenSSL : quelques minutes, puis en cache.
- Windows (MSVC) : le Configure d'OpenSSL exige un Perl Windows natif ; le
  workflow force `OPENSSL_SRC_PERL` vers Strawberry Perl (préinstallé), pour
  éviter le Perl MSYS de Git. NASM n'est pas installé en CI → `no-asm`. Pour
  les binaires livrés, installer NASM (ou fournir une étape dédiée).
- Non vérifié localement : la compilation macOS et Windows (pas de SDK ni de
  chaîne MSVC/MinGW dans le bac à sable). Seul Linux aarch64 a été construit
  et testé.

## Interprétations de la spécification

- **« Cet appareil » obligatoire** : satisfait uniquement par un verrou
  `Trousseau`. TPM et biométrie se déclarent en plus mais comptent dans la même
  compromission (« cet appareil ») ; un coffre sans `Trousseau` est refusé.
- **Biométrie** : déclarable (c'est un secret du trousseau débloqué par
  biométrie, donc un matériau en plus exigé à l'ouverture), mais ne compte
  jamais comme verrou indépendant.
- **PIN de token** : traité comme un secret « ce que tu sais » et étiré par
  Argon2id comme une phrase de passe. Phrase + PIN = 1.
- **Objets physiques** : FIDO2, PIV, téléphone appairé, part Shamir sur un
  second appareil. Chacun porte un `IdSupport` ; deux verrous sur le même
  support (FIDO2 + PIV sur la même clé) comptent pour 1.
- **Part Shamir sous garde séparée** : compte pour 1 par gardien distinct,
  mais **ne remplace pas** l'« autre objet physique » exigé par le plancher.
- **Plancher** : `Trousseau` + un secret + un objet physique + au moins 3
  compromissions distinctes (ou davantage selon la `Politique`). Toutes les
  exigences manquantes sont rapportées dans `ErreurPolitique::PlancherNonAtteint`.
- **Sous-coffres** : un sous-coffre = un `Coffre` distinct (DEK, en-tête,
  `NomGroupe`, `Politique` propres, p. ex. 3 pour Maison, 5 pour Production).
  Les entrées sont liées à l'identifiant de leur coffre. Aucun index de
  sous-coffres n'est encore défini.

## Dérivation (rappel)

```
F_i = HKDF-SHA-512(sel_i, x_i, "mayer/coffre/v1/facteur\0" ‖ id_coffre ‖ type_i ‖ id_i)
      où x_i = Argon2id(m_i, sel_i, params_i) pour un secret mémorisé, m_i sinon
KEK = HKDF-SHA-512(sel_kek, F_1 ‖ … ‖ F_n, "mayer/coffre/v1/kek\0" ‖ corps de l'en-tête)
DEK enveloppée = AES-256-GCM-SIV(KEK, nonce, AAD = "mayer/coffre/v1/enveloppe-dek\0" ‖ corps)
entrée = AES-256-GCM-SIV(DEK, nonce, AAD = "mayer/coffre/v1/entree\0" ‖ magique ‖ version ‖ id_coffre ‖ id_entrée)
```

Ordre canonique des verrous : (code du type, identifiant), strictement
croissant dans l'en-tête ; l'utilisateur fournit ses sources dans n'importe
quel ordre.

## Argon2id

- Création : `RECOMMANDES` = 256 Mio, t = 3, p = 4 (voies calculées en
  séquence, voir plus haut).
- Plancher de production, vérifié à la création **et** à la lecture d'un
  en-tête : 64 Mio, t = 3. Bornes hautes : 4 Gio, t ≤ 64, p ≤ 64 (un en-tête
  ne peut pas faire exploser la mémoire).
- Les tests unitaires (et eux seuls, via `cfg(test)`) abaissent le plancher
  à 8 Kio / t = 1 pour rester rapides ; c'est pourquoi les tests vivent dans
  `src/tests.rs` et non dans `tests/`. Le vecteur de non-régression utilise
  ces paramètres faibles et serait refusé par un binaire de production.

## Formats

En-tête v1 (`MAYERCFR`) et entrée v1 (`MAYERENT`) : voir la documentation de
`src/entete.rs` et `src/entree.rs`. Lecture stricte (ordre canonique, options
cohérentes, plancher, aucun octet superflu). Le test `non_regression_format_v1`
fige les octets et toute la chaîne de dérivation ; le régénérer
(`cargo test -p coffre generer_vecteur -- --ignored --nocapture`) n'est
légitime qu'avec un changement de version de format.
