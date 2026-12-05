# hotes-connus — notes de conception

Lecture, écriture et décision de confiance sur le format OpenSSH
`known_hosts` (sshd(8), section « SSH_KNOWN_HOSTS FILE FORMAT »). La crate ne
dépend pas du moteur SSH : elle reçoit le blob de clé présenté par le
serveur (format fil) et rend une `Decision`.

## Ce qui n'est PAS fait ici (et doit l'être par le moteur SSH)

- **Aucune signature n'est vérifiée.** En particulier, `SigneeParAutorite`
  signifie : « le certificat se dit émis par une autorité déclarée pour cet
  hôte, et ses champs sont valides ». Le moteur doit vérifier la signature
  de l'autorité sur `ClePublique::donnees_signees_certificat()` avant de
  faire confiance. Le test `signature_de_certificat_non_verifiee` fige ce
  comportement pour qu'il ne soit jamais oublié.
- Les points ECDSA ne sont pas vérifiés sur la courbe (seules la longueur et
  la forme non compressée `04‖X‖Y` le sont) ; inutile pour l'empreinte et la
  comparaison, qui portent sur les octets.
- `CheckHostIP` (vérifier aussi l'adresse IP) : à la charge de l'appelant,
  qui peut appeler `decider` une seconde fois avec l'adresse.
- Ancien format RSA1 (`bits e n`), `ssh-dss` : non pris en charge, lignes
  gardées comme invalides.

## Dépendances

| Crate | Version | Pourquoi |
|---|---|---|
| `openssl` (feature `vendored`) | `=0.10.82` | SHA-256 (empreintes), HMAC-SHA1 (noms hachés), `RAND_bytes` (sels, noms de fichiers temporaires). Même version que `coffre`, confinée au module `primitives`. |
| `openssl-src` | `=300.5.5` | Épinglage d'OpenSSL 3.5.5 LTS, comme `coffre` (sinon `vendored` tirerait 3.6). |
| `proptest` (dev) | `=1.12.0` | Propriétés : jamais de panique, conservation exacte, aller-retour. Déjà dans le workspace. |
| `tempfile` (dev) | `=3.27.0` | Dossiers temporaires des tests d'écriture. Déjà dans `Cargo.lock` (dépendance de proptest). |

Le base64 est écrit à la main (`src/base64.rs`, ~80 lignes) : ce n'est pas de
la cryptographie, et le décodage doit être strict (remplissage exact, bits de
fin nuls, aucun blanc) comme `b64_pton` d'OpenSSH ; il est testé contre la
RFC 4648 et croisé avec `openssl::base64`.

## HMAC-SHA1 et SHA-1

Les noms hachés `|1|sel|hmac` sont `HMAC-SHA1(clé = sel de 20 octets, nom)`
où `nom` est `hôte` ou `[hôte]:port`. C'est le format d'OpenSSH ; il n'en
existe pas d'autre. SHA-1 n'y sert qu'à **anonymiser** la liste des hôtes
(qui lit le fichier ne voit pas les noms, sauf à les deviner) ; il
n'intervient dans aucune décision d'authenticité, qui repose sur la
comparaison exacte des clés. Les nouveaux ajouts sont hachés par défaut
(`OptionsAjout::default()`).

## Règles de décision

Sur un ou plusieurs fichiers (`decider(&[&utilisateur, &global], …)`) :

1. **Révocation** : toute ligne `@revoked` dont la clé est la clé présentée,
   la clé certifiée par le certificat présenté, ou l'autorité de ce
   certificat (ou, si la ligne contient un certificat, ce certificat exact)
   donne `Revoquee`. **Écart à OpenSSH (plus strict)** : le champ de noms
   d'une ligne `@revoked` est ignoré ; une clé révoquée l'est pour tous les
   hôtes.
2. **Certificat** dont l'autorité figure dans une ligne `@cert-authority`
   couvrant l'hôte : `SigneeParAutorite` si le certificat est un certificat
   d'hôte, dans sa période (`valide_apres ≤ maintenant < valide_avant`), sans
   option critique, et qu'un principal correspond au nom (sans port ; motifs
   `*`/`?` permis, comme les versions récentes d'OpenSSH) ; sinon `CertificatRefuse` (pas de
   repli sur la clé nue, comme OpenSSH). **Écart (plus strict)** : un
   certificat sans principal est refusé (OpenSSH l'accepte pour tout hôte).
3. Sinon (clé nue, ou certificat d'une autorité inconnue évalué comme sa clé
   nue, comme OpenSSH) : `Connue` si une entrée simple correspondant à
   l'hôte porte cette clé ; `Changee { attendues }` si l'hôte a d'autres
   entrées simples ; `Inconnue { autorites_attendues }` sinon.
   **Écart (plus strict)** : une clé d'un type absent des entrées connues
   donne `Changee` (OpenSSH la traiterait comme nouvelle). Les
   `autorites_attendues` signalent un hôte censé présenter un certificat.

Correspondance des noms, comme `match_hostname` d'OpenSSH : nom en
minuscules ASCII (comme `ssh`), `[hôte]:port` hors port 22 (y compris pour
les lignes `@cert-authority`), liste séparée par des virgules, `!motif`
exclut, insensible à la casse. Le filtrage `*`/`?` est itératif, O(n·m),
sans récursion (pas d'explosion sur un motif hostile).

## Conservation et écriture

- Chaque ligne garde ses octets bruts (non-UTF-8, `\r\n`, blancs, NUL
  compris) ; seules les lignes ajoutées ou modifiées sont rendues. L'absence
  de saut de ligne final est respectée.
- `retirer(hôte)` ne supprime que les entrées simples qui désignent
  exactement l'hôte (nom haché correspondant, ou nom en clair ; un nom au
  milieu d'une liste en est ôté et la ligne réécrite). Les motifs, les
  `@cert-authority` et les `@revoked` ne sont jamais touchés.
- `enregistrer` : fichier temporaire `.<nom>.<aléa>.tmp` créé en
  `create_new` dans le même dossier (0600 sous Unix), droits de l'ancien
  fichier recopiés, `fsync`, renommage, `fsync` du dossier (Unix). Un lien
  symbolique est suivi (sa cible est remplacée, le lien reste). Le
  propriétaire n'est pas recopié. Si le fichier a changé depuis `lire`
  (condensat SHA-256 comparé avant l'écriture et juste avant le renommage),
  `ModifieEntreTemps` et rien n'est écrit ; une fenêtre de course minime
  subsiste (pas de verrou de fichier : `ssh` n'en prend pas non plus).

## Bornes

Fichier ≤ 32 Mio (`TAILLE_MAX_FICHIER`), ligne analysée ≤ 128 Kio
(`LONGUEUR_MAX_LIGNE`, au-delà la ligne est gardée mais ignorée), clé ou
certificat ≤ 64 Kio (`TAILLE_MAX_CLE`, base64 refusé avant décodage
au-delà), RSA de 1024 à 16384 bits (comme OpenSSH). L'autorité d'un
certificat ne peut pas être un certificat (refus avant toute récursion).

## Tests

- `tests/vecteurs.rs` : vecteurs figés produits par `ssh-keygen` d'OpenSSH
  10.0p2 (provenance dans `tests/commun/vecteurs.rs`) : empreintes, tailles,
  noms courts et art visuel des 7 types et de 5 certificats ; champs des
  certificats ; fichier haché par `ssh-keygen -H`.
- `tests/ssh_keygen.rs` : si `ssh-keygen` est installé, clés et certificat
  générés à la volée ; empreintes et art visuel comparés ; un fichier écrit
  par la crate (haché et en clair) relu par `ssh-keygen -F`, un fichier
  haché par `ssh-keygen -H` relu par la crate. Sans `ssh-keygen`, le test le
  signale sur la sortie d'erreur et ne vérifie rien.
- Clés sk-* : pas de jeton FIDO dans le bac à sable ; leurs blobs ont été
  construits à la main puis lus par `ssh-keygen -lv` (vecteurs figés).
- `tests/decision.rs`, `tests/fichier.rs`, `tests/hostiles.rs`,
  `tests/proprietes.rs` (proptest, 512 cas par propriété).
- Seul Linux aarch64 a été construit et testé. `cargo check` pour Windows et
  macOS n'est pas possible ici (openssl-src compile du C) : non vérifié. Le
  code propre à Unix (`mode 0600`, `fsync` du dossier) est sous
  `cfg(unix)` ; sous Windows, `fs::rename` remplace la cible existante.
