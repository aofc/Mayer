# Spike M1 : ce que russh supporte vraiment pour notre plan

- **Bibliothèque évaluée** : `russh 0.65.4` (dernière version stable sur crates.io au 2026-12-04), épinglée `=0.65.4`. Elle dépend de `ssh-key =0.7.0-rc.12`, une **pré-version** épinglée exactement.
- **Serveur de test** : OpenSSH **10.2p1** (Alpine 3.23, OpenSSL 3.5.9), dans Docker, avec 6 instances sshd configurées pour les cas de test (voir `docker/`).
- **Client** : Rust 1.100.1, Linux aarch64. Le code du spike est portable : aucune API propre à un OS. Le seul appel externe est `docker` dans les tests, pour lire les logs sshd et faire `pause` sur un conteneur.
- **Rejouer** : `scripts/run-all.sh`. Le script régénère les clés, l'AC et les certificats, démarre sshd, lance les 12 tests avec **les deux backends** (`aws-lc-rs` puis `ring`) et range les sorties dans `evidence/`. Les 12 tests passent avec chacun des deux backends.

## Tableau de synthèse

| # | Point | Verdict | Preuve (fichier / test) | Action recommandée |
|---|---|---|---|---|
| 1 | Build russh avec OpenSSL 3.x LTS statique | **BLOQUANT** (tel que l'exigence est formulée) | `evidence/p01-build.txt`, `p01_backend_and_openssl`. russh 0.65.4 n'a **aucun** backend OpenSSL. Sans `ring` ni `aws-lc-rs`, la compilation échoue sur `compile_error!("russh requires enabling either the ring or aws-lc-rs feature")`. Le reste de la crypto (KEX, signatures, hachages, AES-CTR, HMAC) est en RustCrypto pur Rust, sans possibilité de le remplacer. OpenSSL 3.5.5 statique **cohabite** dans le même binaire (aucun conflit de symboles, ldd ne montre ni libssl ni libcrypto), mais russh ne l'appelle jamais. | Décision d'architecture à prendre (voir §1) : soit on assouplit l'exigence (aws-lc-rs ou ring + RustCrypto, statiques et épinglés par `Cargo.lock`), soit on change de bibliothèque SSH. Un patch « backend OpenSSL » ne couvrirait que les AEAD. |
| 2 | Auth Ed25519 contre un vrai sshd | **Supporté** | `p02_ed25519_publickey_auth`. `AuthResult::Success`, `id -un` renvoie `spike`. Log sshd : `Accepted publickey for spike ... ED25519 SHA256:mr90…` | Aucune. |
| 3 | Requête publickey sans signature + lecture de PK_OK | **Supporté via l'API publique**, détection de PK_OK indirecte | `p03_probe_without_signature`, `src/probe.rs`. Seule la clé publique est chargée. Clé installée : 7 sondes renvoient PK_OK (ed25519 ×5, sk-ed25519, certificat). Clé inconnue : `Failure`. L'auth signée réussit ensuite, alors que `MaxAuthTries 3` : les sondes ne consomment donc aucune tentative. Log sshd : 8 × `userauth_pubkey: publickey test pkalg …` / `Postponed publickey` | Garder `NeverSign` (environ 40 lignes). Proposer en amont une API `probe_publickey` explicite, plus robuste que l'astuce « le Signer est appelé = PK_OK reçu ». |
| 4 | FIDO2 sk-ssh-ed25519 / sk-ecdsa côté client | **Supporté pour le format et le protocole**. Le vrai token reste à intégrer (hors russh). | `p04_fido2_sk_keys_virtual_authenticator`, `src/sk.rs`. Un authentificateur FIDO2 **virtuel** (logiciel), branché sur `russh::Signer`, passe contre sshd 10.2 : `Accepted publickey … ED25519-SK` et `… ECDSA-SK`. Contre-épreuve : avec flags=0, sshd répond `rejected: user presence (authenticator touch) requirement not met`. | Intégrer CTAP2 (libfido2 via FFI, `ctap-hid-fido2` ou `webauthn-authenticator-rs`) derrière la même interface `Signer`. À faire plus tard : enrôlement, lecture des fichiers `id_*_sk` (key handle), PIN/UV, `verify-required`. |
| 5 | Certificats utilisateur (AC, courte durée) | **Supporté** | `p05_user_certificates`. Un certificat de 11 min signé par l'AC est accepté : `Accepted certificate ID "spike-short-lived" … via /etc/ssh/keys/user_ca.pub`. Sont refusés : certificat expiré (`Certificate invalid: expired`), mauvais principal (`name is not a listed principal`), AC inconnue (`CA … is not listed`), clé nue sans certificat. | Le client ne vérifie pas lui-même l'expiration du certificat : l'appli doit contrôler `valid_before` et renouveler avant d'essayer. |
| 6 | Certificats d'hôte + `@cert-authority` | **Supporté, avec du code applicatif**. Pas de patch russh. | `p06_host_certificates_cert_authority`, `src/policy.rs`. Le serveur présente `ssh-ed25519-cert-v01` et le verdict est `certificat d'hôte valide … principals=["sshd.spike.test"]`. AC non reconnue : `UnknownKey`. Principal absent : refus. | russh négocie les certificats d'hôte seulement si `Preferred::host_key_certificates` est renseigné (**vide par défaut**). Son module `known_hosts` **ignore `@cert-authority` et `@revoked`**. Reprendre `policy.rs` (parseur `ssh_key::known_hosts`, environ 150 lignes) et y ajouter les noms hachés (HMAC-SHA1). |
| 7 | `hostkeys-00@openssh.com` (UpdateHostKeys) : réception + prove | **Supporté** | `p07_update_hostkeys`. Le callback `openssh_ext_host_keys_announced` reçoit 2 clés (ed25519, ecdsa). `Handle::hostkeys_prove` renvoie Ok et sshd logue `server_input_hostkeys_prove: sign ED25519 key …`. La preuve d'une clé étrangère renvoie `Err(RequestDenied)`. | Écrire la mise à jour de known_hosts (ajout et retrait) : c'est à l'appli de le faire. |
| 8a | KEX `mlkem768x25519-sha256` | **Supporté** (premier choix par défaut) | `p08_pq_kex`. Le client négocie `mlkem768x25519-sha256` et sshd logue `kex: algorithm: mlkem768x25519-sha256`. | Aucune. |
| 8b | KEX `sntrup761x25519-sha512` | **Non supporté**, il faudrait un patch | `p08_pq_kex`. `kex::Name::try_from("sntrup761x25519-sha512")` renvoie `Err`. Un sshd configuré seulement en sntrup répond `no matching key exchange method found`. La table `KEXES` est `pub(crate)` : impossible d'ajouter un KEX depuis l'extérieur. | Si on doit garder du post-quantique face à OpenSSH 9.0–9.8, il faut forker russh pour ajouter sntrup (implémentation sntrup761 + `KexType`). Sinon, accepter un repli sur curve25519 pour ces serveurs. |
| 9 | Keepalive | **Supporté** | `p09a/b/c`. Avec `keepalive_interval=1s`, sshd reçoit 3 `keepalive@openssh.com` en 3,6 s. russh répond aux ClientAlive du serveur (`Got 81/N for keepalive`, la session survit à `ClientAliveCountMax 2`). Avec le serveur gelé par `docker pause`, la session est fermée en 3,0–3,1 s avec `KeepaliveTimeout`. | Aucune. Exposer `keepalive_interval` et `keepalive_max` dans les réglages. |
| 10 | Refus de SHA-1 (`ssh-rsa`) et de RSA < 3072 | **Supporté par configuration et code applicatif**. **Les valeurs par défaut ne sont pas sûres.** | `p10_refuse_sha1_and_short_rsa`. Avec la config **par défaut**, russh accepte un serveur `ssh-rsa`/RSA-2048. Avec un `Preferred` durci, la négociation échoue (`no matching host key type`). Le refus SHA-1 dans `kex_done` coupe avant l'auth. RSA-2048 en rsa-sha2-512 : refusé (`clé RSA de 2048 bits refusée`). RSA-3072 : accepté (`rsa-sha2-512`). | Toujours utiliser `hardened_preferred()` et `HostKeyPolicy`. Piège : `check_server_key` reçoit **toujours `hash_alg=None`** ; le contrôle SHA-1 doit se faire dans `kex_done`. Pour les clés utilisateur RSA, forcer `HashAlg::Sha512`. |

## Détail par point

### 1. Backend crypto : pourquoi c'est bloquant

Ce que russh 0.65.4 impose (features publiées : `aws-lc-rs` par défaut, `ring`, `rsa`, `flate2`, `des`, `dsa`, `serde`) :

- **`aws-lc-rs` ou `ring`** n'est utilisé que pour les AEAD `chacha20-poly1305@openssh.com` et `aes*-gcm@openssh.com` (`src/cipher/{gcm,chacha20poly1305,mod}.rs`). Sans l'un des deux, la compilation échoue (`compile_error!`).
- **Tout le reste est en RustCrypto**, que l'on active `ring` ou `aws-lc-rs` : `curve25519-dalek` (X25519), `ml-kem`, `ed25519-dalek`, `p256`/`p384`/`p521`, `rsa 0.10`, `sha1`/`sha2`, `hmac`, `aes` + `ctr`/`cbc`. `ssh-key` (vérification des signatures et des certificats) s'appuie lui aussi sur RustCrypto. La sortie de `cargo tree` est dans `evidence/p01-build.txt`.

Ce que le spike prouve :

- `openssl` avec `vendored`, avec **`openssl-src = "=300.5.5"`** → **OpenSSL 3.5.5** (`OPENSSL_VERSION_NUMBER=0x30500050`), lié statiquement (`ldd` : libc, libm, libgcc_s seulement).
- Le binaire de test contient à la fois les symboles AWS-LC (préfixés `aws_lc_*`, aucun conflit) et OpenSSL. La cohabitation est donc possible, mais **russh n'utilise jamais OpenSSL** (`cargo tree -i openssl-sys` ne passe pas par russh).

Deux constats sur OpenSSL lui-même, à prendre en compte quelle que soit l'option retenue :

- **Piège d'épinglage** : `openssl` avec `vendored` tire maintenant **`openssl-src 400.x` = OpenSSL 4.0.4**, qui n'est pas une LTS. Sans épinglage explicite de `openssl-src`, on sort silencieusement de la branche 3.x LTS.
- **Branche 3.5 LTS non suivie** : `openssl-src` publie la série 3.5 seulement jusqu'à **3.5.5**, puis passe à 3.6.x. L'image Alpine embarque déjà OpenSSL 3.5.9. Pour rester en 3.5 LTS **à jour** des correctifs de sécurité, il faudra fournir nous-mêmes les sources ou une build statique (`OPENSSL_DIR`/`OPENSSL_STATIC`, ou un fork de `openssl-src`).

Ce que coûte le backend imposé :

- **`aws-lc-rs` 1.19 / `aws-lc-sys` 0.47** : bibliothèque C et asm liée statiquement, compilée ici sans cmake (constructeur `cc`). Build release propre de la lib : 11 s, contre 6 s avec `ring` (`evidence/p01-build-cost.txt`, machine à 18 cœurs).
  - Sous Windows x86_64, NASM ou les objets pré-assemblés sont nécessaires : **à vérifier en CI Windows**.
- **`ring` 0.17** : nécessite seulement un compilateur C. Il est plus léger.
- **Coût principal** : le produit embarquerait **trois piles crypto** (OpenSSL pour le reste du produit, AWS-LC ou ring, RustCrypto). Il faudrait donc suivre trois flux d'avis de sécurité, et l'exigence « une crypto OpenSSL épinglée » n'est pas tenue pour SSH.

Les options :

- **(A) Assouplir l'exigence** : accepter aws-lc-rs (ou ring) + RustCrypto pour SSH, statiques et épinglés par `Cargo.lock` + `cargo-deny`/`cargo-audit`. C'est l'option recommandée si l'exigence OpenSSL vient d'un besoin d'auditabilité ou d'épinglage plutôt que d'une contrainte réglementaire.
  - Point à creuser : AWS-LC existe en variante FIPS (`aws-lc-fips-sys`), mais russh ne l'expose pas. Cette piste n'est pas testée.
- **(B) Patcher russh** pour ajouter un backend `openssl` aux deux AEAD, soit environ 300 lignes dans `cipher/`.
  - C'est faisable, mais **insuffisant** : X25519, ML-KEM, Ed25519, ECDSA, RSA, SHA-2, HMAC et AES-CTR resteraient en RustCrypto, dans russh **et** dans `ssh-key`.
  - Une conformité « tout OpenSSL » demanderait un fork de russh **et** de ssh-key. Cela ne me semble pas raisonnable à maintenir.
- **(C) Changer de bibliothèque** si l'exigence est ferme. Par exemple libssh (C, backend OpenSSL, ML-KEM, sk, certificats) via FFI, à évaluer dans un autre spike. Non vérifié ici.

Je n'ai pas évalué `nordisk-russh`, vu sur crates.io : c'est un fork de russh 0.65.4 « sans aws-lc/ring, pur RustCrypto », de provenance inconnue. Il ne résout pas le besoin OpenSSL.

### 3. Sonde sans signature

Dans russh, **toute** authentification publickey commence par une requête `has_signature=false` (`client/encrypted.rs::write_auth_request`, commentaire `// This is a probe`). La signature n'est demandée au `Signer` qu'à la réception de `SSH_MSG_USERAUTH_PK_OK` (code 60).

`authenticate_publickey_with(user, clé_publique, hash, &mut NeverSign)` donne donc :

- `Err(PkOkReceived)` : le serveur a répondu PK_OK, et aucune signature n'est partie ;
- `Ok(Failure)` : le serveur a répondu USERAUTH_FAILURE.

La session reste utilisable : le commentaire russh « leave the PK_OK unanswered, as OpenSSH does » est vérifié par le test, puisque l'auth réelle réussit juste après. Le même mécanisme marche pour un certificat (`authenticate_certificate_with`) et pour une clé sk : aucun toucher de token n'est demandé.

### 4. FIDO2 : ce qui est prouvé, et ce qui ne l'est pas

Prouvé :

- `ssh_key` sait représenter `SkEd25519` et `SkEcdsaSha2NistP256`.
- russh annonce le bon `pkalg` (`sk-ssh-ed25519@openssh.com`) et accepte qu'un `Signer` renvoie une signature sk (`string type | string sig | byte flags | uint32 counter`).
- Le client agent de russh sait d'ailleurs déjà relayer ce format (`agent/client.rs::write_signature`).
- sshd 10.2 vérifie réellement la signature, ainsi que le flag de présence.

Non prouvé, faute de token :

- le transport CTAP2/HID ;
- le PIN/UV ;
- l'enrôlement (équivalent de `ssh-keygen -t ed25519-sk`) ;
- le chargement d'un fichier `id_ed25519_sk` (key handle).

L'authentificateur virtuel de `src/sk.rs` sert de **simulateur pour la CI** : seule `VirtualSk::sign` serait remplacée par l'appel au token, qui reçoit `SHA256(message)` comme clientDataHash.

### 6. Pièges vus sur les certificats d'hôte

- `ssh_key::Certificate::validate_at` vérifie la signature de l'AC, l'empreinte de l'AC et la fenêtre de validité. Il **ne vérifie ni le type (host/user) ni les principals** : `policy.rs` le fait.
- Comme OpenSSH, s'il n'existe aucune `@cert-authority` pour l'hôte, `policy.rs` retombe sur la clé brute du certificat.

### 10. Valeurs par défaut de russh à durcir

- `Preferred::DEFAULT.key` contient `Algorithm::Rsa { hash: None }` (`ssh-rsa`).
- russh n'impose aucune taille minimale pour les clés RSA.
- `PublicKeyOrCertificate::PublicKey.hash_alg` vaut **toujours `None`** dans `check_server_key` (`impl From<PublicKey>`), ce qui empêche d'y détecter l'algorithme négocié. `kex_done` reçoit `Names.key` et s'exécute avant l'authentification : c'est là que se fait le refus SHA-1.
- Les MAC SHA-1 sont déjà exclus par défaut.

## Autres constats utiles pour la suite

- **sshd ≥ 9.8, `PerSourcePenalties`** : les tests négatifs (auths refusées) font bannir temporairement l'IP source (`srclimit_penalise`). Il a fallu `PerSourcePenalties no` dans le sshd de test. Côté produit, prévoir un message clair pour ce cas, car il est vu comme un simple `Disconnected` avant le KEX.
- La doc de `openssh_ext_host_keys_announced` cite `Session::request_hostkeys_prove`, qui est en réalité `pub(crate)`. Il faut utiliser `Handle::hostkeys_prove` depuis une autre tâche.
- La dépendance à `ssh-key 0.7.0-rc.12`, pré-version épinglée exactement, est un risque de maturité : surveiller la sortie de 0.7.0.

## Fichiers

- `Cargo.toml` : features `backend-aws-lc` (par défaut), `backend-ring`, `openssl-static` (OpenSSL 3.5.5 vendored et épinglé).
- `src/lib.rs` : config durcie, handler qui enregistre KEX, clé d'hôte et hostkeys annoncées, helpers exec et logs sshd.
- `src/policy.rs` : politique de clé d'hôte (`@cert-authority`, `@revoked`, RSA ≥ 3072, refus SHA-1).
- `src/probe.rs` : sonde PK_OK (`NeverSign`).
- `src/sk.rs` : authentificateur FIDO2 virtuel (ed25519-sk, ecdsa-sk) + adaptateur `Signer`.
- `src/main.rs` : `russh-spike info` et `russh-spike sk-pubkeys`.
- `tests/m1.rs` : un test par point (p01 à p10). Les tests live tournent avec `SPIKE_LIVE=1` ; sans cette variable, ils affichent « SKIP » et sont comptés comme réussis.
- `docker/` : Dockerfile (Alpine 3.23, OpenSSH 10.2p1), entrypoint, 6 configurations sshd.
- `scripts/gen-fixtures.sh`, `scripts/sshd-up.sh`, `scripts/sshd-down.sh`, `scripts/run-all.sh`.
- `evidence/` : sorties de la dernière exécution (build, tests pour chaque backend, logs sshd).
- `fixtures/` : clés et certificats **de test uniquement**, régénérés à chaque exécution. Le certificat utilisateur expire au bout de 11 min.
- `.src/russh-0.65.4/` : sources de la crate publiée, extraites pour la lecture du code.
