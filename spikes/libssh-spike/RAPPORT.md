# Spike M1-bis : libssh sur OpenSSL 3.5 LTS, ou fork de russh ?

Contrainte posée par l'utilisateur : **toute** la cryptographie de Mayer passe par OpenSSL 3.5 LTS (ou par un équivalent quand OpenSSL n'a pas la primitive). russh 0.65.4 ne le permet pas (voir `spikes/russh-spike/RAPPORT.md`, point 1). Ce spike compare les deux voies restantes :

- **(B) libssh** (C), backend OpenSSL, enveloppé en Rust, dans un processus moteur qui n'a **jamais** les clés. Un coffre, dans un autre processus, signe sur demande.
- **(C) fork de russh + ssh-key** pour les passer sur OpenSSL. Il est mesuré ici, pas écrit.

Ce qui a servi :

- **libssh 0.12.2** (2026-07-28, dernière version stable ; 0.11.5 est la LTS précédente), récupérée sous forme d'archive du tag `libssh-0.12.2` sur le miroir GitLab officiel. www.libssh.org est bloqué par le pare-feu du bac à sable, donc l'archive signée (`.asc`) n'a **pas** été vérifiée.
- **OpenSSL 3.5.10** (2026-12-01, LTS), archive GitHub vérifiée par SHA-256, compilée `no-shared no-module no-legacy`.
- **Serveur** : OpenSSH 10.2p1, la même image Docker que le spike russh (`russh-spike-sshd:openssh10`) et les mêmes six configurations sshd. Ports hôte 230xx.
- **Client** : Rust 1.100.1, Linux aarch64, CMake 4.2.3, Ninja, gcc.
- **Rejouer** : `scripts/run-all.sh` (téléchargement, build, audit `nm`, fixtures, sshd, 13 tests, variante patchée du point 6, journaux sshd copiés dans `evidence/`). Résultat de la dernière exécution : **13/13 tests OK**, plus le point 6 patché OK (`evidence/tests.txt`, `evidence/p06-hostcert-patch.txt`).

## 1. Tableau comparatif (11 points)

Légende : **OK** = supporté tel quel ; **OK+code** = supporté, avec du code applicatif ; **patch** = il faut modifier la bibliothèque ; **BLOQUANT** = impossible sans travail lourd.

| # | Point | libssh 0.12.2 + OpenSSL 3.5.10 (ce spike) | russh 0.65.4 (spike russh) |
|---|---|---|---|
| 1 | Toute la crypto via OpenSSL 3.5, build statique | **OK, avec 2 exceptions internes connues et maîtrisables** : `sntrup761` (pas dans OpenSSL ; on peut le retirer de la liste KEX) et `bcrypt_pbkdf` + Blowfish (déchiffrement des fichiers de clé OpenSSH, jamais appelé par un moteur sans clés). Tout le reste passe par OpenSSL : chacha20-poly1305, Ed25519, X25519, ML-KEM, AES, HMAC, RNG. Prouvé avec `nm`. | **BLOQUANT** : aws-lc-rs ou ring obligatoire, et RustCrypto pour tout le reste |
| 2 | Auth Ed25519 | **OK** (`Accepted publickey … ED25519`) | OK |
| 3 | Sonde sans signature + PK_OK | **OK**, API explicite `ssh_userauth_try_publickey`. 8 sondes PK_OK, puis l'auth réussit malgré `MaxAuthTries 3` | OK, mais indirect (astuce `NeverSign`) |
| 4 | sk-ssh-ed25519 / sk-ecdsa | **OK, signature déléguée** : un authentificateur virtuel dans le coffre passe (`ED25519-SK`, `ECDSA-SK`), et flags=0 est bien refusé par sshd | OK (via `Signer`) |
| 5 | Certificats utilisateur | **OK** : certificat présenté par le coffre. Expiré, mauvais principal et AC inconnue sont refusés | OK |
| 6 | Certificats d'hôte + `@cert-authority` | **patch** : libssh retire lui-même les types `*-cert-v01` de son offre et ignore `@cert-authority`. Un patch de **23 lignes** (`patches/0001`) plus une vérification en Rust/OpenSSL (`src/hostcert.rs`, 104 lignes) suffisent ; c'est prouvé | OK+code |
| 7 | `hostkeys-00@openssh.com` | **patch** : un client compilé sans serveur ne traite aucun `GLOBAL_REQUEST` et répond `UNIMPLEMENTED`. Patch estimé à environ 200–350 lignes de C | OK |
| 8 | mlkem768x25519 / sntrup761x25519 | **OK / OK** : ML-KEM natif d'OpenSSL 3.5, sntrup en code interne | OK / **non supporté** |
| 9 | Keepalive | **OK+code** : les keepalives du serveur reçoivent une réponse. Le keepalive client passe par un symbole **privé** (`ssh_global_request`). Un pair mort est détecté en 3,0 s par timeout, puis c'est à l'appli de fermer | OK |
| 10 | Refus SHA-1 et RSA < 3072 | **OK+config** : `ssh-rsa` est exclu par défaut. RSA minimum à 1024 par défaut, donc forcer `SSH_OPTIONS_RSA_MIN_SIZE=3072` | OK+code (défauts non sûrs) |
| 11 | Signature déléguée, moteur sans clé | **OK, prouvé avec un coffre dans un processus séparé** (protocole agent sur socket Unix), politique de signature côté coffre, extension `publickey-hostbound` | OK en théorie (`Signer`), non testé hors processus |

## 2. libssh, point par point

### 1. Build statique et audit crypto (`evidence/p01-crypto-audit.txt`)

- Build : `scripts/build-deps.sh`. OpenSSL avec `no-shared no-module no-legacy`. libssh avec `BUILD_SHARED_LIBS=OFF WITH_SERVER=OFF WITH_GSSAPI=OFF WITH_ZLIB=OFF WITH_NACL=OFF WITH_PCAP=OFF`.
  - libssh.a fait 4,6 Mo, libcrypto.a 12,4 Mo.
  - Le binaire final ne dépend que de libc et libgcc_s (`ldd`).
  - **Une seule** copie d'OpenSSL est liée : 1 définition de `OPENSSL_init_crypto`. Le crate Rust `openssl` (côté coffre) utilise le **même** `libcrypto.a` (`OPENSSL_DIR`, `.cargo/config.toml`).
  - Compiler libssh prend environ 1 s sur 18 cœurs ; OpenSSL, une à deux minutes.
- CMake détecte `HAVE_OPENSSL_EVP_CHACHA20`, `HAVE_OPENSSL_MLKEM`, `HAVE_MLKEM1024`, `HAVE_OPENSSL_EVP_KDF_CTX` et `HAVE_OPENSSL_ECC` (`evidence/build-deps.txt`).

libssh a-t-il des implémentations internes ? Il en embarque dans `src/external/`, mais avec le backend OpenSSL 3.5, seules celles-ci sont compilées :

| Primitive | Code interne présent dans le source | Compilé avec OpenSSL 3.5 ? | Ce qui est réellement utilisé |
|---|---|---|---|
| chacha20 / poly1305 | `external/chacha.c`, `poly1305.c`, `chachapoly.c` | **Non** (seulement si `EVP_chacha20` est absent) | `EVP_chacha20` + `EVP_MAC_fetch("POLY1305")`. La construction OpenSSH est reconstruite dans `libcrypto.c` (IV = compteur 64 bits ‖ numéro de séquence) |
| Ed25519 | `external/ed25519.c`, `fe/ge/sc25519.c` | **Non** (gcrypt / mbedTLS seulement) | `EVP_PKEY_ED25519`, `EVP_DigestSign` |
| Curve25519 | `external/curve25519_ref.c` | **Non** | `EVP_PKEY_X25519`, `EVP_PKEY_derive` |
| ML-KEM-768/1024 | `external/libcrux_mlkem768_sha3.c` (8 897 lignes) | **Non** (seulement si OpenSSL < 3.5) | `EVP_PKEY_encapsulate` / `decapsulate` (OpenSSL 3.5) |
| **sntrup761** | `external/sntrup761.c` (1 058 lignes, code de référence SUPERCOP, le même que dans OpenSSH) | **OUI, toujours** | Interne. Le hachage (SHA-512) et l'aléa passent par OpenSSL |
| **bcrypt_pbkdf + Blowfish** | `external/bcrypt_pbkdf.c`, `blowfish.c` | **OUI, toujours** | Interne. Ne sert qu'à **déchiffrer des clés privées OpenSSH protégées par phrase de passe** (`pki_container_openssh.c`) |
| AES-CTR/CBC/GCM, 3DES, HMAC-SHA1/2, SHA-*, DH, ECDH/ECDSA NIST, RSA, KDF, RNG | — | — | OpenSSL (141 symboles importés, `evidence/p01-openssl-imports.txt`) |

Conséquences pour l'exigence « tout OpenSSL » :

- **sntrup761** : OpenSSL ne l'a pas, et il n'existe aucun « équivalent OpenSSL ». Deux choix :
  - l'**exclure** de `SSH_OPTIONS_KEY_EXCHANGE`. Face à OpenSSH 9.0–9.8, qui n'a pas ML-KEM, on retombe alors sur curve25519 via OpenSSL, donc sans post-quantique ;
  - l'**accepter** comme exception documentée.

  Le code est compilé dans tous les cas : le retirer du binaire demande un patch CMake de quelques lignes.
- **bcrypt_pbkdf** : le moteur ne lit jamais de clé privée, donc ce code est inerte de son côté. Le **coffre**, lui, aura le même problème s'il doit importer des clés OpenSSH chiffrées : OpenSSL n'a Blowfish que dans le provider `legacy`.

### 2. Auth Ed25519

`p02` : la clé est chargée par le moteur (`ssh_pki_import_privkey_file`). C'est le cas **de référence uniquement**, l'architecture Mayer l'interdit. Résultat : `Accepted publickey for spike … ED25519`, `id -un` renvoie `spike`. KEX négocié `mlkem768x25519-sha256`, chiffrement `chacha20-poly1305@openssh.com`.

### 3. Sonde sans signature

`ssh_userauth_try_publickey(session, NULL, clé_publique)` envoie `has_signature=FALSE`. libssh renvoie `SSH_AUTH_SUCCESS` sur PK_OK et `SSH_AUTH_DENIED` sur FAILURE. C'est une API **explicite**, plus propre que dans russh.

- Clé installée ×5, certificat, sk-ed25519 et sk-ecdsa : 8 PK_OK, puis l'auth signée par le coffre réussit (`MaxAuthTries 3`), donc les sondes PK_OK ne consomment pas de tentative.
- Clé inconnue : `Denied`. sshd logue `Failed publickey`, et **cette tentative compte**.
- sshd : 9 × `Postponed publickey-hostbound-v00@openssh.com`.

### 4. Clés FIDO2 (sk-*)

- libssh 0.12 parse les clés publiques `sk-ssh-ed25519@openssh.com` et `sk-ecdsa-sha2-nistp256@openssh.com`, ainsi que leurs certificats, même compilé `WITH_FIDO2=OFF`. Le blob de signature renvoyé par l'agent est relayé **tel quel** (`ssh_agent_sign_data`), donc le format sk (`sig ‖ flags ‖ counter`) passe sans que libssh ait à le comprendre.
- Prouvé : le coffre contient un authentificateur **virtuel** (graines fixes, Ed25519 et ECDSA P-256 **via OpenSSL**, format `PROTOCOL.u2f`). sshd 10.2 accepte `ED25519-SK` et `ECDSA-SK`. Avec flags=0, il refuse : `user presence (authenticator touch) requirement not met`.
- libssh 0.12 sait aussi parler lui-même à un token : `WITH_FIDO2=ON` + libfido2, ou ses propres `ssh_sk_callbacks` via `SSH_PKI_OPTION_SK_CALLBACKS`. **Non testé**, et inutile dans notre architecture, où c'est le **coffre** qui parle au token.
- **Non prouvé** (même limite que dans le spike russh) : un vrai token CTAP2, le PIN/UV et l'enrôlement.

### 5. Certificats utilisateur

Le coffre annonce le **blob du certificat** comme identité et signe avec la clé nue. Résultats côté sshd :

- certificat valide : `Accepted certificate ID "spike-short-lived" … via /etc/ssh/keys/user_ca.pub` ;
- certificat expiré : `Certificate invalid: expired` ;
- mauvais principal : `name is not a listed principal` ;
- AC inconnue : `CA … is not listed`.

### 6. Certificats d'hôte + `@cert-authority` : patch nécessaire

Trois manques dans libssh 0.12.2, chacun montré par le test :

1. `kex.c:725`, `ssh_client_select_hostkeys` : *« This removes the certificate types, unsupported for now »*. Même avec `SSH_OPTIONS_HOSTKEYS="ssh-ed25519-cert-v01@openssh.com,ssh-ed25519"`, le client n'offre que `ssh-ed25519` (journal libssh : `Order of wanted host keys: "ssh-ed25519"`).
2. `knownhosts.c:284` saute les lignes `@cert-authority` et `@revoked`. Avec un fichier qui ne contient que `@cert-authority`, on obtient `SSH_KNOWN_HOSTS_UNKNOWN`.
3. `ssh_get_server_publickey` échoue (sans message) sur une clé certificat, parce que `pki_key_dup` ne sait pas dupliquer un certificat.

Le patch expérimental `patches/0001-experimental-client-host-certificates.patch` (23 lignes ajoutées ou retirées, dans `kex.c` et `session.c`) corrige 1 et 3. Résultats :

- sshd : `kex: host key algorithm: ssh-ed25519-cert-v01@openssh.com` ;
- libssh vérifie la signature d'échange de clés avec la clé contenue dans le certificat (`Signature verified and valid`) ;
- `src/hostcert.rs` vérifie ensuite, en Rust et via OpenSSL :
  - la signature de l'AC ;
  - que le certificat est bien un certificat d'hôte ;
  - sa fenêtre de validité ;
  - les principals ;
  - que l'AC est listée en `@cert-authority`.
- Une AC non reconnue ou un principal absent sont refusés.

À faire pour la production :

- étendre le vérificateur aux AC ECDSA et RSA (le spike ne gère que les AC ed25519) ;
- gérer `@revoked` et les noms hachés ;
- proposer le patch en amont : manque connu, côté client seulement, puisque le serveur libssh sait déjà présenter des certificats.

### 7. `hostkeys-00@openssh.com` : non supporté

sshd envoie bien les clés (`notify_hostkeys: sent 2 hostkeys`). Côté libssh :

- journal : `Couldn't do anything with packet type 80`, puis envoi de `SSH_MSG_UNIMPLEMENTED` (type 3) ;
- le gestionnaire de `SSH_MSG_GLOBAL_REQUEST` n'est enregistré que dans les builds `WITH_SERVER` (`messages.c`) ;
- il n'existe pas non plus d'API publique pour envoyer une requête globale et lire le contenu de la réponse (nécessaire pour `hostkeys-prove-00`).

Il faut un patch : client global request handler, analyse de la liste, `hostkeys-prove`, vérification des signatures avec `ssh_pki_signature_verify`, puis rappel vers l'appli. Estimation : **200–350 lignes de C**, non écrites. Sinon, on renonce à la rotation automatique des clés d'hôte.

### 8. KEX post-quantiques

| Port sshd | KEX demandé | Négocié | Journal sshd |
|---|---|---|---|
| principal | défaut | `mlkem768x25519-sha256` | `kex: algorithm: mlkem768x25519-sha256` |
| principal | `mlkem768x25519-sha256` | idem | idem |
| sntrup seul | défaut | `sntrup761x25519-sha512` | `kex: algorithm: sntrup761x25519-sha512` |
| sntrup seul | `sntrup761x25519-sha512@openssh.com` | idem (alias) | idem |

L'ordre par défaut de libssh est `mlkem768x25519`, `mlkem768nistp256`, `mlkem1024nistp384`, `sntrup761`, `curve25519`, `ecdh`, puis `dh` 18/16/GEX/14-sha256. Aucun SHA-1 par défaut.

### 9. Keepalive

- **Keepalive du serveur** (`ClientAliveInterval 1`, `CountMax 2`) : une commande de 4 s survit. sshd : `channel 0: request keepalive@openssh.com confirm 1` → `Got 100/6 for keepalive`, la réponse `CHANNEL_FAILURE` de libssh suffisant à OpenSSH.
- **Keepalive client** :
  - `ssh_send_keepalive` n'existe que dans `server.c`, donc pas dans un client `WITH_SERVER=OFF`.
  - Le spike appelle `ssh_global_request(session, "keepalive@openssh.com", NULL, 1)`. Ce symbole est **non public** : présent dans `libssh.a` mais absent des en-têtes, et il ne serait pas exporté par la `.so`/`.dll`.
  - sshd : 3 × `server_input_global_request: rtype keepalive@openssh.com want_reply 1`.
  - libssh renvoie `SSH_ERROR` (« request failed »), mais la session reste vivante : c'est la réponse normale d'OpenSSH.
- **Pair mort** (`docker pause`, `SSH_OPTIONS_TIMEOUT=3`) : l'appel rend `SSH_AGAIN` au bout de **3,00 s**, mais `ssh_is_connected` reste vrai. C'est l'appli qui décide de couper.
- À prévoir : un patch d'une ligne pour exporter `ssh_send_keepalive` côté client (ou rendre `ssh_global_request` public), et une boucle keepalive dans l'enveloppe Rust. libssh n'a **pas** de keepalive automatique.

### 10. SHA-1 et RSA court

| Serveur | Réglage client | Résultat |
|---|---|---|
| `ssh-rsa` seulement | défaut | refusé : `no match for method server host key algo` (sshd : `no matching host key type found`) |
| `ssh-rsa` seulement | `ssh-rsa` réactivé explicitement (contrôle) | connecté |
| RSA-2048, `rsa-sha2-512` | défaut | **connecté** : minimum par défaut à 1024 bits, ce **défaut n'est pas sûr** |
| RSA-2048, `rsa-sha2-512` | `SSH_OPTIONS_RSA_MIN_SIZE=3072` | refusé : `Failed to verify server hostkey signature` (message trompeur) |
| RSA-3072, `rsa-sha2-512` | `SSH_OPTIONS_RSA_MIN_SIZE=3072` | connecté |

- `RSA_MIN_SIZE` s'applique aux clés d'hôte **et** aux clés utilisateur (`ssh_key_size_allowed`).
- MAC par défaut : seulement de l'ETM SHA-2. `hmac-sha1` existe mais n'est pas activé par défaut.

### 11. Signature déléguée : le point crucial

**Prouvé.** Le moteur (le processus de test, pid A) ne charge aucune clé privée. Le coffre (binaire `vault`, pid B) détient les clés, signe avec OpenSSL et parle le protocole agent SSH sur un socket Unix.

```
 moteur (libssh, aucune clé)                 coffre (processus séparé, OpenSSL)
 ─────────────────────────                   ──────────────────────────────────
 UnixStream::connect(sock) ── fd ──► ssh_set_agent_socket(session, fd)
 ssh_userauth_agent(session)
   ├─ REQUEST_IDENTITIES ─────────────────►  liste : [unknown, ed25519]
   ├─ sonde « unknown » → FAILURE (pas de signature demandée)
   ├─ sonde « ed25519 » → PK_OK
   └─ SIGN_REQUEST(blob, données) ────────►  vérifie que les données sont une
                                             USERAUTH_REQUEST (RFC 4252 §7) pour
                                             cette clé, journalise, signe
      ◄──────────────────────────────────── SIGN_RESPONSE
 sshd : Accepted publickey … ED25519
```

Constats (`p11`, `p03`, `p04`, `p05`, `p09`) :

- **Une seule signature** pour deux identités : libssh sonde chaque identité et ne demande de signature qu'après PK_OK.
- libssh 0.12 utilise **`publickey-hostbound-v00@openssh.com`** dès que le serveur l'annonce, ce qui est un vrai **gain de sécurité**.
  - Les données à signer contiennent la **clé d'hôte du serveur**, et le coffre la voit (`hostbound=ssh-ed25519 SHA256:…`).
  - Le coffre peut donc lier sa signature à l'hôte attendu, contrôlé par la politique du coffre et pas par le moteur.
  - Un coffre qui n'accepte que `publickey` casse l'auth : c'est le premier échec rencontré dans ce spike.
- Le coffre **refuse** de signer des données arbitraires (`SIGN_REQUEST` sur « donnees arbitraires » → `SSH_AGENT_FAILURE`, journal `SIGN refusé`). Un moteur compromis ne peut donc pas s'en servir comme oracle générique. Il peut encore demander une signature d'auth pour **un autre serveur** : la politique « hôte attendu » du coffre est indispensable.
- `ssh_set_agent_socket` prend **n'importe quel descripteur déjà connecté**, donc le moteur n'a pas à connaître de chemin. libssh devient propriétaire du descripteur et le ferme. Il garde la connexion **ouverte tant que la session vit** : le coffre doit servir plusieurs connexions en parallèle, sinon il bloque (c'est arrivé pendant le spike).
- Quand le coffre refuse, libssh renvoie l'erreur **« Out of memory »** (`ssh_userauth_agent_publickey`) : message trompeur, à remplacer côté enveloppe.
- **Windows** : `socket_t` est un `SOCKET` et l'agent fait `recv`/`send` dessus. Le tube nommé prévu dans `crates/plateforme/src/ipc.rs` ne convient **pas** tel quel. Il faut :
  - soit un socket `AF_UNIX`, disponible depuis Windows 10 1803, que libssh sait déjà ouvrir sous `_WIN32` ;
  - soit un relais dans le moteur (tube ↔ paire de sockets) ;
  - soit un petit patch : rappel d'E/S pour l'agent.

  Non testé ici.
- Hors agent, libssh n'a pas de « rappel de signature » générique. La seule autre voie de délégation est l'interface sk (`ssh_sk_callbacks.sign`), réservée aux clés sk. Le protocole agent est donc la frontière naturelle, et il est standard (on peut tester le coffre contre `ssh-add -l`, OpenSSH, etc.).

## 3. La frontière C/Rust

Le code est écrit à la main, sans bindgen.

- `src/ffi.rs` (166 lignes) : 42 fonctions `extern "C"`, types opaques et constantes.
  - L'API publique en compte environ 410 (`LIBSSH_API`).
  - `src/ffi_check.c`, compilé par `build.rs`, vérifie par `_Static_assert` que **chaque constante recopiée** correspond aux en-têtes. Si libssh change une valeur d'enum, la build casse.
- `src/ssh.rs` (environ 420 lignes, 44 blocs `unsafe`) : `Session`, `Key`, `Channel`, avec `Drop`, `Result` et des enums Rust (`Auth`, `Probe`, `KnownHost`).
  - `Session` est `Send` mais pas `Sync` : libssh interdit l'usage concurrent d'une même session.
  - Une seule API charge une clé privée, et son nom le dit : `private_from_file_for_reference_only`.

Extrait (le cœur du point 11) :

```rust
pub fn auth_with_vault(&mut self, vault: UnixStream) -> Result<Auth> {
    let fd = vault.into_raw_fd();                     // libssh devient propriétaire
    if unsafe { ffi::ssh_set_agent_socket(self.raw, fd) } != ffi::SSH_OK {
        unsafe { libc::close(fd) };
        bail!("ssh_set_agent_socket : {}", self.error());
    }
    Ok(Auth::from_rc(unsafe { ffi::ssh_userauth_agent(self.raw, ptr::null()) }))
}
```

Pièges rencontrés, à reporter dans la future crate `libssh-sys` :

1. **Le journal libssh est par thread.** `ssh_log_cb` et `ssh_log_level` sont `LIBSSH_THREAD` (`log.c:45-47`). Un rappel posé dans un thread n'est pas vu dans les autres, et ces threads écrivent sur **stderr**. Le spike pose donc le rappel une fois par thread.
2. **L'API est bloquante** par défaut, avec un délai par session (`SSH_OPTIONS_TIMEOUT`). Pour tokio, il faudra un thread par session (`spawn_blocking`), ou le mode non bloquant avec `ssh_event`. Non évalué ici.
3. Il faut **désactiver la lecture implicite** de `~/.ssh/config` et des `known_hosts` système (`SSH_OPTIONS_PROCESS_CONFIG=false`, `KNOWNHOSTS=/dev/null`). Le moteur doit tout recevoir explicitement de l'appli.
4. Les messages d'erreur sont parfois trompeurs (« Out of memory », « Failed to verify server hostkey signature » pour une clé trop courte). Il faut mapper les erreurs en Rust à partir du contexte, pas du texte.
5. Pour garantir **une seule** copie d'OpenSSL, la future `libssh-sys` devra compiler libssh avec CMake (crate `cmake`) contre l'OpenSSL que produit `openssl-sys` (`DEP_OPENSSL_ROOT` / `DEP_OPENSSL_INCLUDE`). C'est ce que fait déjà `crates/coffre`, avec `openssl-src =300.5.5`.

## 4. Sécurité, licence et portabilité de libssh

### Historique des CVE côté client

Sources : changelogs des tags du miroir GitLab, tracker sécurité Debian, CVE Ubuntu (CVSS v3). Les pages de libssh.org, NVD et Red Hat étaient bloquées par le pare-feu : les scores CVSS manquants sont **non vérifiés**.

- **38 CVE de 2018 à aujourd'hui**, dont 37 publiées dans une release.
  - **26 touchent le client** : client seul, deux côtés, client SFTP ou PKI. 12 ne touchent que le serveur.
  - **17 sont des bugs de sûreté mémoire**, dont 9 atteignent le client : 2020-1730, 2021-3634, 2025-4877, 2025-4878, 2025-5351, 2025-8114, 2026-0968, 2026-3731, 2026-59850 (UAF).
- **Le rythme s'accélère** : 10 CVE en 2025, 17 en 2026, dont un lot de 11 en juillet 2026 issu d'audits et de fuzzing.
- Les CVE client se concentrent dans :
  - **ProxyCommand / ProxyJump** : 2023-6004, 2026-59845, 2026-59846. Argument pour `WITH_EXEC=OFF` ;
  - **SCP** : 2019-14889, 2026-0964 ;
  - **analyse SFTP côté client** : 2026-0968, 2026-3731, 2026-59848 ;
  - **analyse de configuration** : 2025-14821 (Windows, chargement de `C:\etc`, CVSS 7,8), 2026-0965, 2026-0967. Argument pour `SSH_OPTIONS_PROCESS_CONFIG=false` ;
  - la **liaison avec le backend OpenSSL** : 2025-5372, 2025-5987 (chacha20-poly1305, CVSS 8,1), **2026-59847 (vérification du tag AES-GCM)**. Le code qui relie libssh à OpenSSL est lui-même une surface de risque.
  - Ce dernier point vaut aussi pour la voie (C) : un fork russh sur OpenSSL réécrirait exactement ce genre de code.
- Pour mémoire : Terrapin (CVE-2023-48795) est corrigé par strict KEX. sshd a bien négocié `kex-strict` dans ce spike (`will use strict KEX ordering`).
- **Version minimale : 0.12.2.** CVE-2026-59843 n'était pas réellement corrigée dans 0.12.1 (« accidentally missed from previous release backports »).
- Rythme des branches :
  - 0.11.x : 4 releases de sécurité entre 2025-06 et 2026-07 ;
  - 0.12.x : 0.12.0 (2026-02-10), 0.12.1 (07-16), 0.12.2 (07-28) ;
  - 0.10.x ne reçoit plus de correctifs depuis 2023-12 (fin de vie officielle non vérifiée).
  - Il faut donc suivre la branche courante et prévoir **3 à 4 mises à jour de sécurité par an**.
- Atténuation propre à l'architecture Mayer : le moteur libssh n'a aucune clé et tourne dans un bac à sable. Une corruption mémoire y donne au pire l'accès à la session en cours et la capacité de demander au coffre des signatures « hostbound », que la politique du coffre doit restreindre.

### Licence : LGPL-2.1-or-later

- La quasi-totalité de libssh est sous **LGPL-2.1 « or any later version »** (en-têtes des fichiers, `COPYING`). Quelques fichiers sont sous BSD-2 (fichier `BSD`), et le code `external/` est du domaine public ou sous BSD/ISC (sntrup761, bcrypt_pbkdf, blowfish).
- **Mayer en Apache-2.0** : on peut combiner une application Apache-2.0 avec une bibliothèque LGPL ; la bibliothèque reste LGPL. Obligations :
  - fournir le source de libssh tel qu'il est utilisé, **patches compris** ;
  - indiquer l'usage de libssh et fournir le texte de la licence ;
  - permettre à l'utilisateur de **remplacer libssh par une version modifiée** (§6).
- **Liaison dynamique** (`.dylib`/`.dll`/`.so`) : le §6 est trivialement respecté. Mais le symbole privé `ssh_global_request` ne serait plus exporté, donc il faut un patch d'export.
- **Liaison statique**, la plus simple pour un binaire signé et pour garantir une seule copie d'OpenSSL : le §6 demande de fournir de quoi **re-lier**. Comme Mayer est open source, avec son source et ses scripts de build publics, c'est satisfait en pratique. Pour une distribution binaire seule (ex. Mac App Store), il faudrait en plus fournir les objets, et la signature de code rend le remplacement pénible. **À faire valider par un juriste.**
- **Mayer en GPLv3** : compatible. LGPL-2.1+ est convertible en GPL (§3, et « or later »).
- **OpenSSL 3.x est en Apache-2.0** : la combinaison LGPL-2.1 + Apache-2.0 est généralement admise grâce au « or later » (LGPL-3 est compatible Apache-2.0), et c'est ce que distribuent toutes les distributions Linux. Point à confirmer dans la même revue juridique.

### Build Windows / macOS (non exécuté ici)

- Dépendances : **CMake ≥ 3.14 et OpenSSL ≥ 1.1.1** (3.5 ici). Tout le reste est optionnel et désactivé dans le spike : zlib, GSSAPI, libfido2, cmocka pour les tests.
- La CI amont de libssh 0.12 contient :
  - des jobs **Visual Studio x64 et x86** (OpenSSL via vcpkg) ;
  - des builds croisés **MinGW** 32 et 64 bits, testés sous Wine ;
  - un job **macOS M1** (Homebrew, CMake, OpenSSL) ;
  - des jobs FreeBSD et un fuzzing (`tests/fuzz/`, dont un fuzzer client).
- Windows a besoin de `ws2_32` et `iphlpapi` (déjà dans `build.rs`). Pour la liaison statique sous MSVC, il faut définir `LIBSSH_STATIC`.
- Points à vérifier en CI Mayer : build statique MSVC de libssh contre l'OpenSSL de `openssl-src`, `AF_UNIX` sous Windows pour l'agent, signature et notarisation macOS d'un binaire statique.

Ce que le spike **n'a pas** fait sous Windows et macOS : aucun build réel, aucune exécution.

## 5. Ampleur d'un fork russh + ssh-key « tout OpenSSL »

Mesure faite sur les sources publiées : `russh-0.65.4` (`spikes/russh-spike/.src`), `ssh-key-0.7.0-rc.12` et `ssh-cipher-0.3.0` (registre cargo). L'historique russh est dans `third_party/russh-hist`. Les décomptes portent sur le code hors modules `#[cfg(test)]`.

### Ce qu'il faudrait remplacer

| Zone | Fichiers (lignes hors tests) | Primitive actuelle | Remplacement OpenSSL 3.5 | Abstraction existante ? |
|---|---|---|---|---|
| russh `cipher/` | `mod.rs` 417, `block.rs` 296, `cbc.rs` 82, `gcm.rs` 190, `chacha20poly1305.rs` 143 | aws-lc-rs/ring (AEAD), RustCrypto `aes`, `ctr`, `cbc`, `des` | `EVP_aes_*_ctr/cbc/gcm`, `EVP_des_ede3_cbc`. `chacha20-poly1305@openssh.com` **reconstruit** : `EVP_chacha20` (IV = compteur 64 bits ‖ seq. 64 bits, comme libssh) + `EVP_MAC POLY1305` + comparaison `CRYPTO_memcmp` | **Oui** : traits internes `Cipher`, `OpeningKey`, `SealingKey` (`pub(crate)`) |
| russh `mac/` | `mod.rs` 122, `crypto.rs` 59, `crypto_etm.rs` 49 | `hmac` + `sha1`/`sha2` | `EVP_MAC HMAC` | **Oui** : `MacAlgorithm`, `Mac` (`pub(crate)`) |
| russh `kex/` | `mod.rs` 506 (hash d'échange), `curve25519.rs` 187, `ecdh_nistp.rs` 209, `dh/` 673, `hybrid_mlkem.rs` 248 | `curve25519-dalek`, `p256`/`p384`/`p521`, `num-bigint`/`crypto-bigint`, `ml-kem`, `sha2` | `EVP_PKEY_X25519`/`EC` + `derive`, `DH`/`BN` (groupes 14/16/18, GEX), **ML-KEM-768 natif** (`EVP_PKEY_encapsulate`), `EVP_Digest` | **Oui** : `KexType`, `KexAlgorithmImplementor` (`pub(crate)`) |
| russh `keys/` | `format/pkcs8.rs` 274, `pkcs5.rs` 46, `known_hosts.rs` 175 (HMAC-SHA1 des noms hachés), `key.rs` 150, `mod.rs` 278, `agent/` environ 1 000 | `pkcs8`, `pbkdf2`, `scrypt`, `aes`, `hmac`, `sha1` | `PKCS5_PBKDF2_HMAC`, `EVP_PBE_scrypt`, `EVP_MAC`. Pour l'agent : seulement des types `ssh-key` | Non |
| russh, divers | `negotiation.rs`, `sshbuffer.rs`, `session.rs`, `server/*`, `helpers.rs`, `lib.rs` | `rand`/`rand_core` (environ 15 sites hors tests, dans kex, cipher, keys, negotiation), `digest`/`subtle` | `RAND_bytes`, `CRYPTO_memcmp` | Non : pas d'abstraction de RNG ni de hachage |
| ssh-key `signature.rs` | 761 lignes, 83 références crypto | `ed25519-dalek`, `p256`/`p384`/`p521`, `rsa`, `dsa`, `signature::{Signer,Verifier}` | `EVP_DigestSign`/`Verify` (Ed25519, ECDSA, RSA PKCS#1 v1.5 SHA-256/512) | Non : **64 `impl From/TryFrom/Signer/Verifier`** lient des types RustCrypto à l'**API publique** de ssh-key |
| ssh-key `private/*`, `public/*` | 1 321 + 635 lignes | idem, plus génération de clés `rand_core` | `EVP_PKEY` raw/EC/RSA | Non |
| ssh-key, divers | `fingerprint.rs` 237, `kdf.rs` 198 (**bcrypt-pbkdf**), `algorithm.rs` 575 (hachages), `certificate/builder.rs` 357, `sshsig.rs` 475, `ppk.rs` 558 (supprimable) | `sha2`, `bcrypt-pbkdf`, `hmac`, `argon2` | SHA-2 : OK. **bcrypt_pbkdf : pas d'équivalent OpenSSL** (Blowfish seulement dans le provider `legacy`) | Non |
| ssh-cipher (utilisé par ssh-key pour les clés chiffrées) | 1 394 lignes, entièrement crypto | `aes`, `aes-gcm`, `chacha20`, `poly1305`, `des` | EVP | Non |
| sntrup761x25519 | absent de russh | — | **Aucun** dans OpenSSL : il faudrait du code interne, ce qui contredit l'exigence | — |

En chiffres :

- **russh** : environ 30 fichiers et environ 3 900 lignes hors tests touchent de la crypto (environ 290 références à des crates crypto).
  - Le cœur à réécrire représente environ 3 300 lignes : `cipher` + `mac` + `kex` + `keys/format` + `known_hosts`.
  - On estime à **1 500–2 500 lignes** le volume réellement réécrit.
- **ssh-key + ssh-cipher** : environ 5 100 lignes concernées, dont **2 000–3 000 réécrites**.
  - L'API publique de ssh-key change (suppression des conversions vers et depuis les types RustCrypto, et des impls `signature::*`) : le fork de ssh-key **n'est plus compatible** avec l'écosystème qui l'utilise (russh lui-même, `russh::keys`, etc.).
- Pour prouver « zéro RustCrypto », il faut aussi **retirer** les dépendances de `Cargo.toml`. Restent probablement `ssh-encoding` (Mpint via `crypto-bigint`, sans opération crypto) et des traits (`digest`, `rand_core`) que l'on peut garder en façade.

### Ce que coûterait le fork dans la durée (crates.io, 2025-12-04 → 2026-12-04)

- russh a publié **33 versions en 12 mois**, dont **10 mineures cassantes** (0.56 → 0.65) et une bêta.
- Volume de changement dans les zones crypto entre 0.56.0 et 0.65.4 :

  | Zone | Lignes +/- en 12 mois |
  |---|---|
  | `keys/` | 2 098 |
  | `cipher/` | 456 |
  | `kex/` | 347 |
  | `mac/` | 104 |
  | **Total `src/`** | **13 315** |

- Les dépendances crypto ont toutes changé de version majeure sur la période : `rand` 0.8 → 0.10, `digest` 0.10 → 0.11, `ed25519-dalek` 2 → 3, `curve25519-dalek` 4 → 5, `p256` 0.13 → 0.14. Il y a aussi eu `libcrux-ml-kem` → `ml-kem` et `ssh-key` 0.6 → 0.7.0-rc.
- `ssh-key` est en **pré-version depuis 18 mois** : 14 rc, et rc.13 est sortie **aujourd'hui**. `ssh-encoding` 0.4 et `ssh-cipher` 0.4 sont en rc depuis cette semaine.

Estimation (jugement d'ingénieur, pas une mesure) :

- **développement initial : 8 à 14 semaines-personne** pour un développeur Rust à l'aise en crypto, vecteurs de test et interopérabilité OpenSSH compris ;
- **maintenance : 4 à 8 semaines-personne par an** pour suivre russh et ssh-key, plus la responsabilité des subtilités crypto du code de liaison (temps constant, gestion des tags, effacement mémoire).
- Faire accepter ce travail en amont est **incertain** : russh accepte des features de backend, mais ssh-key appartient à l'organisation RustCrypto, dont c'est la raison d'être.

## 6. Recommandation

**Retenir la voie (B), libssh 0.12 sur OpenSSL 3.5 LTS, dans un processus moteur sans clé**, pour les raisons suivantes.

1. **L'exigence crypto est tenue presque gratuitement.** Le spike le prouve avec `nm` : chacha20-poly1305, Ed25519, X25519, ML-KEM, AES, HMAC et RNG passent par OpenSSL. Les deux exceptions sont identifiées, bornées et contrôlables :
   - sntrup761 : à retirer de la liste KEX, ou à accepter comme exception documentée ;
   - bcrypt_pbkdf : inerte dans un moteur sans clé.

   La voie (C) demande au contraire de réécrire environ 4 000 à 5 500 lignes dans deux crates en pré-1.0 qui bougent vite. Elle ne résout pas sntrup non plus.
2. **La signature déléguée est prouvée de bout en bout** avec un coffre dans un processus séparé, sur un protocole standard (agent SSH). En prime, `publickey-hostbound` permet au coffre de vérifier **à quel hôte** il signe.
3. **libssh est maintenu, multiplateforme et testé en CI** sous Windows (MSVC, MinGW) et macOS. Il couvre 8 des 11 points sans patch.

Ce que cela coûte, à budgéter :

- **Une file de 3 patches à maintenir**, à proposer en amont :
  - certificats d'hôte côté client : 23 lignes, prouvé ;
  - export du keepalive client : quelques lignes ;
  - `hostkeys-00@openssh.com` : environ 200–350 lignes, non écrit.
- Code Rust applicatif à écrire : vérification des certificats d'hôte, `@cert-authority`, `@revoked` et noms hachés ; boucle de keepalive ; décision « pair mort ».
- **Risque mémoire du C** : historique de CVE non négligeable (section 4). On l'atténue ainsi :
  - le moteur n'a **aucune** clé et tourne dans un bac à sable ;
  - la surface est réduite à la compilation : `WITH_SERVER=OFF`, `WITH_GSSAPI=OFF`, `WITH_ZLIB=OFF`, `WITH_PCAP=OFF`, **`WITH_EXEC=OFF`** (pas de ProxyCommand exécuté par libssh ; c'est ce qui a produit plusieurs CVE) ;
  - pas de lecture de `~/.ssh/config` ;
  - suivi de la branche 0.12.x (au minimum 0.12.2 ; 3 à 4 releases de sécurité par an en 2025–2026).
- **Conformité LGPL** à organiser : publier le source de libssh patché, plus de quoi re-lier si la liaison est statique.

Ce qui reste incertain :

- les builds Windows et macOS réels de libssh statique contre `openssl-src`, non faits ici ;
- l'IPC agent sous Windows (`AF_UNIX` ou relais) ;
- un vrai token FIDO2 (même limite que pour russh) ;
- l'intégration asynchrone (thread par session ou `ssh_event`) et ses performances (débit SFTP et tunnels, non mesurés) ;
- la revue juridique LGPL et Apache-2.0 ;
- la taille réelle du patch `hostkeys-00` et l'accueil des patches en amont ;
- la vérification de la signature GPG de l'archive libssh, impossible ici.

## 7. Fichiers créés

Tout se trouve dans `spikes/libssh-spike/`, sauf la dernière entrée.

- `RAPPORT.md` : ce document.
- `Cargo.toml` : crate autonome avec son propre `[workspace]`, deux binaires `libssh-spike` et `vault`.
- `.cargo/config.toml` : `OPENSSL_DIR`, `OPENSSL_STATIC` et `LIBSSH_PREFIX` pointant sur `build/prefix`.
- `build.rs` : liaison statique libssh + libcrypto, compilation du garde-fou ABI.
- `src/ffi.rs` : couche `-sys` écrite à la main (42 fonctions).
- `src/ffi_check.c` : `_Static_assert` sur les constantes recopiées.
- `src/ssh.rs` : enveloppe sûre `Session`, `Key`, `Channel` ; sonde, auth par coffre, keepalive.
- `src/vault.rs` : coffre de test (protocole agent, politique de signature, Ed25519, sk virtuels, OpenSSL).
- `src/bin/vault.rs` : binaire du coffre (`serve`, `sk-pubkeys`).
- `src/hostcert.rs` : vérification des certificats d'hôte et de `@cert-authority` (Rust + OpenSSL).
- `src/lib.rs`, `src/main.rs` : `libssh-spike` affiche les versions et le backend.
- `tests/m1.rs` : 13 tests (p01 à p11, le point 9 en trois parties).
- `patches/0001-experimental-client-host-certificates.patch` : patch expérimental du point 6.
- `scripts/fetch-deps.sh`, `build-deps.sh`, `build-hostcert-variant.sh`, `p01-crypto-audit.sh`, `gen-fixtures.sh`, `sshd-up.sh`, `sshd-down.sh`, `run-all.sh`.
- `evidence/` : sorties de la dernière exécution (build, audit `nm`, imports OpenSSL, tests, variante patchée, journaux sshd).
- Non versionnés (ignorés par git) : `fixtures/` (clés de test), `third_party/` (sources OpenSSL, libssh, libssh patché, historique russh), `build/` (préfixes d'installation).
- `/.gitignore` (racine) : ajout de `spikes/libssh-spike/fixtures/`, `third_party/` et `build/`.
