# Spike M1-ter : le client OpenSSH comme moteur SSH encadré

Question : Mayer peut-il utiliser le **client** OpenSSH (`ssh`, compilé par nous contre OpenSSL 3.5 LTS) comme moteur SSH, piloté et **encadré** ? Le principe posé par l'utilisateur : le terminal est une vue sur un terminal distant ; le processus `ssh` local ne doit **rien** pouvoir exécuter ni ouvrir localement en dehors de la connexion voulue.

Réponse courte : **oui sur Linux, prouvé, à quatre conditions** :

- deux petits patches OpenSSH (crypto vers OpenSSL, transport hérité) ;
- un bac à sable obligatoire autour de ssh ;
- pas de ControlMaster ;
- ProxyJump chaîné par Mayer.

Windows reste la grande inconnue (section 5).

## 0. Ce qui a servi

| Élément | Version | Provenance et vérification |
|---|---|---|
| OpenSSH portable | **10.6p2** (tag `V_10_6_P2`, 2026-11-05, dernière version stable) | Les sites openbsd.org (archive + `.asc`) sont **bloqués** par le pare-feu. On a pris le **tag git signé** sur GitHub et vérifié une chaîne complète (`scripts/fetch-deps.sh`, `evidence/fetch-deps.txt`) : `InRelease` Ubuntu (clé d'archive déjà de confiance) → `Sources.xz` → `openssh_10.2p1-2ubuntu3.debian.tar.xz` (SHA-256) → `debian/upstream/signing-key.asc` = clé PGP de release de Damien Miller `7168B983…60BA` → signature PGP de `.git_allowed_signers` (**Good signature**) → signature SSH du tag (**Good "git" signature for djm@mindrot.org with ECDSA-SK key SHA256:JDubEp…**). |
| OpenSSL | **3.5.10** LTS (2026-12-01) | Archive de release GitHub, **SHA-256 vérifiée**. **Signature PGP non vérifiée** : le `.asc` est signé par la clé `C46ED3F2…1CB2`, que je n'ai trouvée par aucun canal autorisé. La clé OpenSSL présente chez Ubuntu (`BA5473A2…81EF`) a expiré le 2026-04-08. |
| Serveur | OpenSSH **10.2p1** (Alpine 3.23) | Image et configurations sshd du spike russh, **copiées** dans `docker/` avec une seule ligne ajoutée (`Subsystem sftp internal-sftp`). Image `openssh-spike-sshd:openssh10`, ports 240xx. |
| Coffre | `src/vault.rs` | Repris du spike libssh, avec trois ajouts : politique `DenyAll`, extension `session-bind@openssh.com`, politique « hôte attendu ». Un thread par connexion. |
| Serveur malveillant | `src/bin/evil-server.rs` | russh 0.65.4, **test uniquement**. |
| Machine | Linux 7.0 aarch64, Landlock **ABI 8**, bubblewrap 0.11.1, Rust 1.100.1 | Pour régénérer `configure` depuis le tag, `autoconf` et `automake` ont été installés par apt (paquets système). |

Build (`scripts/build-deps.sh`) :

- OpenSSL `no-shared no-module no-legacy no-engine no-dso`.
- OpenSSH `--disable-pkcs11 --without-zlib --without-libedit --without-pam --without-selinux --without-kerberos5 --without-ldns --without-audit --sysconfdir=/nonexistent/mayer-etc`, cible `ssh` seule.
- Binaire : 9,2 Mo (5,9 Mo après strip). `ldd` ne montre que la libc. Une seule libcrypto, liée statiquement (une seule définition de `OPENSSL_init_crypto`).
- Deux variantes : `build/openssh-vanilla/ssh` (tel que publié) et `build/openssh/ssh` (avec les patches 0001 et 0002).

**Rejouer** : `scripts/run-all.sh` enchaîne vérification des sources, build, audit `nm`, fixtures, sshd, puis **28 tests** : 11 pour la partie 1, 13 pour la partie 2, 4 pour la partie 3. Les journaux sshd sont copiés dans `evidence/` et les conteneurs arrêtés à la fin. Dernière exécution : **28/28 OK** (`evidence/tests-*.txt`).

## 1. Tableau des 11 points : OpenSSH, libssh, russh

Légende : **OK** = tel quel ; **OK+conf** = par configuration ; **OK+code** = avec du code applicatif ; **patch** = il faut modifier la bibliothèque ; **BLOQUANT**.

| # | Point | **Client OpenSSH 10.6p2** (ce spike) | libssh 0.12.2 | russh 0.65.4 |
|---|---|---|---|---|
| 1 | Toute la crypto via OpenSSL 3.5 | **patch** (0001, environ 200 lignes, prouvé). Sans patch, X25519, ML-KEM-768, Poly1305 et l'aléa sont **internes**. Après patch, restent internes, et exclus ou inertes : sntrup761, ML-DSA-44, UMAC, bcrypt_pbkdf/Blowfish | OK (exceptions : sntrup761, bcrypt_pbkdf) | BLOQUANT |
| 2 | Auth Ed25519 via le coffre | **OK** (`IdentityAgent`) | OK | OK |
| 3 | Sonde PK_OK sans brûler la clé | **OK+code**, le coffre en `DenyAll` sert de sonde. 4 PK_OK avec `MaxAuthTries 3`, 0 échec compté, puis la clé s'authentifie | OK (API explicite) | OK (astuce `NeverSign`) |
| 4 | sk-ed25519 / sk-ecdsa par le coffre | **OK** (`ED25519-SK`, `ECDSA-SK` ; flags=0 refusé par sshd) | OK | OK |
| 5 | Certificats utilisateur par l'agent | **OK** (expiré, mauvais principal et AC inconnue refusés) | OK | OK |
| 6 | Certificats d'hôte + `@cert-authority` | **OK** natif | patch | OK+code |
| 7 | UpdateHostKeys / hostkeys-00 | **OK+conf** natif (`UpdateHostKeys yes`, écrit dans le known_hosts de Mayer) | patch (200–350 lignes) | OK |
| 8 | mlkem768x25519 / sntrup761 | **OK** / **OK mais interne** : exclu par défaut, exception possible | OK / OK (interne) | OK / non supporté |
| 9 | Keepalive, pair mort | **OK+conf** : pair mort détecté en 2,3 s | OK+code | OK |
| 10 | Refus SHA-1 et RSA < 3072 | **OK+conf** (`RequiredRSASize 3072`, listes d'algorithmes) | OK+conf | OK+code |
| 11 | Signature déléguée, moteur sans clé | **OK**, et le bac à sable **empêche** ssh de lire une clé privée | OK | OK (non testé hors processus) |

## 2. Partie 1, point par point (preuves)

### 1. Crypto : audit `nm` et patch 0001

L'audit `scripts/p01-crypto-audit.sh` (sortie dans `evidence/p01-crypto-audit.txt`) compare les deux variantes.

| Primitive | OpenSSH 10.6p2 publié | Avec le patch 0001 |
|---|---|---|
| Ed25519 | OpenSSL (`ed25519-openssl.c` amont) | idem |
| ChaCha20 (chacha20-poly1305) | OpenSSL (`EVP_chacha20`) | idem |
| **Poly1305** | **interne** (`poly1305.c`) | OpenSSL (`EVP_MAC "POLY1305"`) |
| **X25519**, utilisé par curve25519 **et** par les hybrides mlkem768x25519 et sntrup761x25519 | **interne** (`smult_curve25519_ref.c`) | OpenSSL (`EVP_PKEY_X25519`) |
| **ML-KEM-768** | **interne** (libcrux) | OpenSSL 3.5 (`EVP_PKEY_encapsulate` / `decapsulate`) |
| **Aléa** (clés éphémères du KEX, graines ML-KEM, bourrage) | **`arc4random` de la glibc** (`U arc4random_buf@GLIBC_2.36`), pas OpenSSL | `RAND_bytes` |
| AES-CTR/GCM, HMAC-SHA2, SHA-2, ECDH/ECDSA NIST, RSA, DH | OpenSSL | idem |
| sntrup761 | interne | interne : **exclu** de `KexAlgorithms` (OpenSSL n'a pas cet algorithme) |
| ML-DSA-44 (`ssh-mldsa44-ed25519`, nouveau dans 10.x) | interne (libcrux) | interne : **exclu** de `HostKeyAlgorithms`. OpenSSL 3.5 a ML-DSA, donc on pourrait le patcher plus tard |
| UMAC (`umac-*`) | interne (AES via OpenSSL) | **exclu** de `MACs` |
| bcrypt_pbkdf + Blowfish | interne | inerte : ne sert qu'aux fichiers de clé chiffrés, or `IdentityFile none` et le bac à sable interdit de lire les clés (p11) |

À propos du patch (`patches/0001-mayer-openssl-crypto.patch`, 285 lignes de diff) :

- Il ajoute un fichier, `mayer-openssl-crypto.c`, et pose 4 gardes `#ifndef MAYER_OPENSSL_CRYPTO`. Il s'appuie sur les interfaces existantes (`crypto_api.h`, `poly1305.h`, `arc4random`), selon le **même modèle** que `ed25519-openssl.c` qu'OpenSSH fournit déjà.
- Résultat de l'audit après patch : 0 symbole `libcrux_ml_kem*`, plus de code X25519 de référence, et 27 nouvelles références `EVP_*` ou `RAND_bytes`.
- **Preuve d'interopérabilité** (`p01`) : contre sshd 10.2, les trois combinaisons suivantes passent. Toute erreur dans X25519, ML-KEM ou Poly1305 casserait l'échange de clés ou le premier paquet.
  - `mlkem768x25519-sha256` + `chacha20-poly1305@openssh.com`
  - `curve25519-sha256` + `aes256-gcm`
  - `ecdh-sha2-nistp256` + `aes128-ctr`/`hmac-sha2-256-etm`

  ```
  debug1: kex: algorithm: mlkem768x25519-sha256 [preauth]
  debug1: kex: client->server cipher: chacha20-poly1305@openssh.com MAC: <implicit> ...
  Accepted publickey for spike from 172.18.0.1 ... ED25519 SHA256:...
  ```
- Différence avec libssh : libssh appelle **déjà** OpenSSL pour X25519 et ML-KEM. OpenSSH a besoin du patch.

### 2. Ed25519 via le coffre

Le coffre reçoit d'abord `session-bind@openssh.com` (clé d'hôte, identifiant de session), puis la demande de signature `publickey-hostbound`. sshd journalise `Accepted publickey for spike … ED25519`.

### 3. PK_OK sans brûler la clé

Méthode : le coffre en politique `DenyAll` offre 4 identités acceptables (ed25519, sk-ed25519, sk-ecdsa, certificat).

Ce qui se passe pour chaque identité :

1. ssh sonde (`has_signature=0`) ;
2. sshd répond PK_OK ;
3. ssh **demande** la signature au coffre, ce qui prouve que le serveur accepte la clé ;
4. le coffre **refuse** (`agent refused operation`) ;
5. ssh passe à la clé suivante.

Résultats observés :

- **Coffre** : 4 × `SIGN demandé puis REFUSÉ … hostbound=ssh-ed25519-cert-v01@openssh.com SHA256:…`. Le coffre sait donc aussi **quel serveur** accepte la clé.
- **sshd** : pour chaque clé, `Accepted key ED25519 … found at /etc/ssh/authorized_keys/spike:1` suivi de `Postponed publickey for spike`. Il n'y a **aucun** `Accepted publickey for` et **aucun** `Failed publickey`. sshd journalise donc bien une acceptation de clé sans authentification.
- **Clé non consommée** : 4 PK_OK passent alors que `MaxAuthTries 3`, sans déconnexion. La même clé s'authentifie juste après.
- Clé inconnue, pour comparaison : pas de PK_OK, donc pas de demande au coffre, et sshd compte un `Failed publickey`.

Pourquoi c'est la **meilleure méthode** avec ssh :

- OpenSSH n'a pas de mode « sonde seule ».
- L'autre voie consiste à lire `Server accepts key` en `LogLevel DEBUG`, ce qui dépend du texte.
- Le refus côté coffre est un signal **structuré** (protocole agent), lié à l'hôte. Pour une clé sk, le token n'est **jamais** sollicité, puisque le coffre refuse avant de le contacter.

### 4, 5. Clés sk et certificats utilisateur

Les identités viennent de l'agent ; aucune lecture de fichier.

| Identité | Journal sshd |
|---|---|
| sk-ed25519 | `Accepted publickey … ED25519-SK` |
| sk-ecdsa | `Accepted publickey … ECDSA-SK` |
| sk, flags=0 | `rejected: user presence (authenticator touch) requirement not met` |
| certificat valide | `Accepted certificate ID "spike-short-lived"` |
| certificat expiré | `Certificate invalid: expired` |
| mauvais principal | `name is not a listed principal` |
| AC inconnue | `CA … is not listed` |

### 6. Certificats d'hôte

`known_hosts` de Mayer avec `@cert-authority sshd.spike.test <AC>` : `kex: host key algorithm: ssh-ed25519-cert-v01@openssh.com`, connexion OK.

- AC étrangère : `Host key verification failed.`, code 255.
- Piège : le principal est comparé au **`HostKeyAlias`**. Avec un alias Mayer `autre.spike.test`, on obtient `Certificate invalid: name is not a listed principal`. Pour un hôte certifié, l'alias de Mayer doit donc être un principal du certificat.

### 7. UpdateHostKeys

Il faut écrire `UpdateHostKeys yes` explicitement : OpenSSH le désactive dès qu'on change `UserKnownHostsFile`.

- sshd : `notify_hostkeys: sent 2 hostkeys`, puis `server_input_hostkeys_prove: sign ECDSA key`.
- ssh : `Learned new hostkey: ECDSA …` et `Adding new key for sshd.spike.test to …/kh/known_hosts`.
- Le fichier de Mayer gagne la ligne ECDSA. ssh écrit un fichier temporaire puis le renomme : le bac à sable lui ouvre donc **en écriture le seul dossier** du known_hosts. Mayer doit surveiller ce fichier.
- Le test force des algorithmes de clé brute. Le comportement quand l'hôte s'est authentifié par **certificat** n'a pas été vérifié.

### 8. KEX post-quantiques

- Par défaut, la liste de Mayer fait négocier `mlkem768x25519-sha256`, via OpenSSL après patch.
- Serveur sntrup761 seul : `Unable to negotiate … no matching key exchange method found`.
- Si on ajoute sntrup761 explicitement, `kex: algorithm: sntrup761x25519-sha512` passe. C'est une exception à décider, comme pour libssh.
- ssh 10.6 connaît aussi `mlkem768nistp256-sha256` (ML-KEM et ECDH NIST, tout OpenSSL après patch), mais sshd 10.2 ne le propose pas.

### 9. Keepalive

| Cas | Configuration | Résultat |
|---|---|---|
| Keepalive du serveur | `ClientAliveInterval 1`, `CountMax 2` | la session survit à `sleep 4` |
| Keepalive du client | `ServerAliveInterval 1` | sshd reçoit 3 × `keepalive@openssh.com` |
| Pair mort | `docker pause` | `Timeout, server 127.0.0.1 not responding.`, code 255 **en 2,3 s** |

### 10. SHA-1 et RSA court

| Serveur | Résultat |
|---|---|
| `ssh-rsa` seul | `no matching host key type found. Their offer: ssh-rsa` |
| RSA-2048 en `rsa-sha2-512` | `Bad server host key: Invalid key length` (`RequiredRSASize 3072` ; défaut OpenSSH 1024) |
| RSA-3072 | `kex: host key algorithm: rsa-sha2-512`, connexion OK |

Ce qui est exclu :

- `PubkeyAcceptedAlgorithms` et `CASignatureAlgorithms` excluent `ssh-rsa` ;
- `MACs` exclut SHA-1 et UMAC.

### 11. Signature déléguée

Elle est implicite avec l'agent, et confirmée par les tests. Le test `p11` le **prouve par le bac à sable** : on injecte par erreur `IdentityFile <clé privée>`.

- Sans bac à sable, ssh lit la clé et s'authentifie seul (contrôle).
- Avec bac à sable : `Load key "…/user_ed25519": Permission denied`, puis échec. Le moteur ne peut physiquement pas détenir de clé.

## 3. Partie 2 : l'encadrement

### Architecture prouvée

```
 Mayer (processus parent, Rust)
  ├─ génère ssh_config (seule config lue, -F), valide les jetons, vide l'environnement
  ├─ ouvre la connexion TCP lui-même ──fd 3──┐            coffre (autre processus)
  ├─ pty maître ◄──── sortie ────┐           │            ▲ protocole agent
  │    │ filtre-vt → rendu       │           ▼            │ (socket Unix)
  │    └─ clavier ──────────► [ ssh  -F cfg -e none -- mayer ] ─┘
  │                              bac à sable : Landlock + seccomp (+ espace de noms de montage)
  └─ stderr de ssh (tube séparé) : diagnostics
```

- ssh est lancé par `fork` + `execve` directs (`src/session.rs`) : **aucun shell local**.
- L'environnement transmis se limite à `TERM` et, en transport hérité, `MAYER_SSH_TRANSPORT=fd3`.
- La destination est le littéral `mayer`, placé après `--`. Tout le reste est dans le fichier.

### Règle de construction de la config (`src/config.rs`)

Les options de sécurité sont écrites **en tête, hors de tout bloc `Host`**. Pour ssh, la **première** valeur lue l'emporte : rien de ce qui suit ne peut les rouvrir.

- Un `ProxyCommand` écrit en premier neutralise aussi tout `ProxyJump` ultérieur.
- Les valeurs de la cible sont validées par `check_token` : pas d'espace, de `%`, de guillemet, de `-` initial ni de contrôle.
- Les chemins sont entre guillemets, avec `%` doublé. Les chemins macOS contiennent des espaces.
- Mayer peut contrôler la configuration effective avec `ssh -G` (test `e00`).

Exemple de config générée : `evidence/ssh_config.exemple`.

### Tableau de l'encadrement : porte, fermeture, preuve

Les « contrôles » rejouent la même attaque **sans** la fermeture, pour montrer qu'elle aurait réussi.

| Porte | Fermeture | Preuve (test, journal) |
|---|---|---|
| Config étrangère (`~/.ssh/config`, `/etc/ssh/ssh_config`, `Include`, `Match exec`) | `-F` fichier généré. Binaire compilé avec `sysconfdir=/nonexistent/mayer-etc`. Aucun `Include` ni `Match` dans notre config | `e01` : `~/.ssh/config` piégé avec `Match exec touch`. Contrôle (ssh sans `-F`) : exécuté = **true** ; Mayer : **false**, `user spike` |
| Option de sécurité écrasée plus loin dans la config | Options en tête, première valeur gagnante, jetons validés, vérification par `ssh -G` | `e00` : 16 valeurs attendues présentes ; aucune ligne `proxycommand`, `localcommand`, `knownhostscommand`, `*forward`, `sendenv`, `setenv` |
| `ProxyCommand`, `LocalCommand`, `KnownHostsCommand`, `Match exec` (exécution locale) | Config : `ProxyCommand none` (ou `-`), `PermitLocalCommand no`, `KnownHostsCommand none`. **Bac à sable** : seccomp interdit tout nouveau processus, Landlock limite l'exécution au binaire ssh | `e02`, **injection simulée d'un bogue de Mayer** : sans bac à sable, **4/4 exécutés** ; avec, **0/4**. Messages : `fork failed: Operation not permitted`, `KnownHostsCommand-HOSTNAME: fork: Operation not permitted`, `execute_in_shell: fork: Operation not permitted` |
| `SSH_ASKPASS` | `execve` avec environnement explicite (vidé), `BatchMode yes`, `NumberOfPasswordPrompts 0` ; bac à sable | `e03` : environnement pollué + `BatchMode no` + `ask` sans bac à sable : askpass **exécuté**. Avec bac à sable : `ssh_askpass: fork: Operation not permitted`. Mayer : env vidé, `Host key verification failed` sans invite |
| PKCS#11, fournisseur de clés sk, ssh-keysign, hostbased | `--disable-pkcs11` (code **retiré** du binaire). `SecurityKeyProvider internal` sans module intégré : ssh-sk-helper ne servirait qu'à une clé sk **lue dans un fichier**, ce qu'interdisent `IdentityFile none` et l'absence de fork. `EnableSSHKeysign no`, `HostbasedAuthentication no` | `evidence/build-deps.txt` (`PKCS#11 support: disabled by user`) ; `e00` ; `e02` |
| Caractère d'échappement (`~.`, `~C`, `~&`, `~?`, `~R`) | `-e none` + `EscapeChar none` + `EnableEscapeCommandline no` | `e04` : les 15 octets `\r~.\r~C\r~&\r~?\r~R` arrivent **tels quels** au serveur (`od -c`) et la session continue. Contrôle `-e ~` : `~.` coupe ssh (code 255, pas de `FIN-OD`). L'échappement ne concerne que l'entrée clavier : la sortie du serveur ne peut pas le déclencher |
| Redirections `-L`, `-R`, `-D`, Tunnel, StreamLocal | Aucune sur la ligne de commande. `ClearAllForwardings yes`, `Tunnel no`, `PermitRemoteOpen none`, `GatewayPorts no`, `ExitOnForwardFailure yes`. Bac à sable : `bind` TCP refusé (Landlock), `listen` refusé (seccomp) | `e06` : `LocalForward`, `DynamicForward` et `RemoteForward` dans la config sont **annulés** (aucune écoute, pas de `tcpip-forward` côté sshd). Si on injecte `ClearAllForwardings no`, le bac à sable répond `bind [127.0.0.1]:24998: Permission denied` puis `Could not request local forwarding`, code 255 |
| Canaux ouverts par le serveur : `auth-agent@openssh.com`, `x11`, `forwarded-tcpip`, `forwarded-streamlocal`, `session`, `direct-tcpip` | Refus natif du client OpenSSH (`ForwardAgent no`, `ForwardX11 no`, aucune écoute demandée) | `e05`, serveur russh malveillant : **6/6 refusés** (`AdministrativelyProhibited`). ssh avertit `ssh server tried agent forwarding … probably a break-in attempt`, `Server requests forwarding for unknown listen_port 2222`, etc. |
| Envoi d'environnement | `SendEnv -*`, aucun `SetEnv`, environnement vidé | `e05` : le serveur ne reçoit aucun `env-req` (TERM part dans le `pty-req`) |
| Identité de l'hôte | `StrictHostKeyChecking yes`, `UserKnownHostsFile` (Mayer), `GlobalKnownHostsFile none`, `CheckHostIP no`, `VerifyHostKeyDNS no`, `CanonicalizeHostname no`, `HostKeyAlias` = identifiant Mayer | `p06`, `s01`, `s03` |
| Identités | `IdentityAgent` = socket du coffre, `IdentityFile none` (ou `.pub` + `IdentitiesOnly yes`), `AddKeysToAgent no` | `p02`, `p11` |
| ProxyJump | `ProxyJump` interne : il **hérite** bien de `-F` (`exec …/ssh -F …/ssh_config -W '[172.18.0.2]:22' mayer-jump`), mais **par `/bin/sh -c`**, ce qui est contraire au principe. Le bac à sable le bloque. **Mayer chaîne lui-même** : ssh#1 `-W cible:22` (réseau limité au port du rebond) ⇄ socketpair ⇄ ssh#2 en transport hérité (fd 3, patch 0002, **aucun réseau**). Aucun exec | `e07` : interne sans bac à sable, OK ; avec, `fork failed`. Chaîné par Mayer : OK, la cible voit `Accepted publickey for spike from 172.18.0.3` (le rebond) ; une signature du coffre par saut |
| **ControlMaster** (socket de contrôle) | **Refusé** : `ControlMaster no`, `ControlPath none`. Le bac à sable l'empêche par construction (`unix_listener: cannot bind … Permission denied`) | `e08` : un « intrus » du même utilisateur, **sans config, sans agent, sans clé**, ouvre une session (`id -un` → `spike`) et obtient même `-O forward -L` (**écoute créée malgré `ClearAllForwardings yes`**). Le coffre n'a signé qu'une fois. Voir l'évaluation ci-dessous |
| Réseau | **Transport hérité** : Mayer ouvre le TCP et le passe en fd 3 ; seccomp refuse `socket(AF_INET*)`. **Transport direct** : Landlock réseau, `connect` TCP limité au port prévu, `bind` interdit | `e09` (a) : une connexion directe injectée réussit sans bac à sable, échoue avec (`socket: Address family not supported by protocol`). (b) Port 24225 injecté alors que seul 24022 est permis : `connect … port 24225: Permission denied` |
| **Sockets Unix nommées** (autre agent, docker.sock, D-Bus…) | **Trou de Landlock** : l'ABI 8 ne filtre pas `connect()` vers une socket nommée. Fermé par un **espace de noms de montage** (bubblewrap) où seule la socket du coffre est montée | `e09` (c) : `IdentityAgent` injecté vers un agent leurre, **utilisé** sous Landlock (trou démontré). `e10` : sous bwrap, leurre invisible (`Permission denied (publickey)`) ; `ProxyCommand` injecté non exécuté |
| Système de fichiers | Landlock : exécution limitée à ssh et à l'interpréteur ELF ; lecture limitée à `/usr/lib`, quelques fichiers de `/etc` (`ld.so.cache`, `passwd`, `group`, `nsswitch.conf`, `localtime`) et la config ; écriture seulement dans le dossier du known_hosts ; `/dev/null` | `p11` (clé privée illisible), `e06` |
| Processus | seccomp : `clone` sans `CLONE_THREAD` refusé, `clone3` → ENOSYS, **`execve` autorisé seulement avec le pointeur exact du lancement** (adresse connue avant `fork`), `execveat`, `ptrace`, `process_vm_*`, `TIOCSTI`, `mount`, `unshare`, `bpf`, `io_uring`… refusés. `NO_NEW_PRIVS` | `e11` : pendant la session, `Seccomp: 2`, `NoNewPrivs: 1`, `enfants=[]`, `PPid` = Mayer, `exe` = notre ssh |
| Flux VT du serveur | pty → **filtre-vt** (`Politique::standard`) avant tout rendu | `e05` : bloqués ou neutralisés : OSC 52 (presse-papiers), titre imposé, `CSI 21 t`, DECRQSS, ENQ, OSC 8 `file:///etc/passwd` (non transmis), XTVERSION. Rendu : `debut / lientexte-sur / FIN-EVIL` |
| Clavier | Écrit dans le maître du pty, donc dans l'entrée de ssh ; redimensionnement par `TIOCSWINSZ` | `e04` ; `s04` (`30 100` → `43 132` côté serveur) |
| SFTP | Connexion encadrée séparée `ssh -s -- mayer sftp`, stdio = tubes, Mayer parle SFTP v3 lui-même | `e12` : INIT/VERSION 3, `REALPATH` → `/home/spike`, `OPEN`/`WRITE`, fichier présent côté serveur |

### Évaluation de ControlMaster : non acceptable

Le socket de contrôle est une **session authentifiée offerte à tout processus du même utilisateur**.

- Le répertoire 0700 n'y change rien, puisque l'intrus a le même UID.
- Ce qu'il obtient, contrairement au coffre :
  - aucune confirmation ;
  - aucun toucher sk ;
  - aucune liaison à l'hôte ;
  - aucune trace côté coffre.
- Le test montre aussi que les requêtes de redirection par le mux contournent `ClearAllForwardings`.

Le socket du coffre est une porte de la même classe, mais il reste **sous la politique du coffre** : signature liée à l'hôte (`publickey-hostbound`), confirmation possible, journal.

Si l'on voulait malgré tout multiplexer, il faudrait :

- placer le socket dans un espace de noms de montage privé (Linux) ;
- **et** patcher `mux.c` pour vérifier le PID du pair et refuser `MUX_C_OPEN_FWD`.

Win32-OpenSSH ne gère de toute façon pas ControlMaster (non vérifié ici). **Recommandation : un processus ssh par onglet**. Le coût :

- une authentification par onglet (une signature du coffre, un toucher pour une clé sk) ;
- SFTP sur sa propre connexion.

### Bac à sable : précisions et limites

- **Implémentation** : `src/sandbox.rs`, environ 380 lignes, sans dépendance. Les appels système Landlock et seccomp-bpf sont écrits à la main. Tout est **préparé dans le parent** (jeu de règles dans un descripteur, programme BPF) ; l'enfant ne fait que `prctl`, `landlock_restrict_self`, `seccomp`, `close_range` et `execve`, sans allocation après `fork`.
- **« Pas d'execve après le démarrage »** : il est tenu au sens de la configuration et du serveur. Un ssh **compromis en mémoire** pourrait reproduire l'adresse autorisée ; il resterait alors limité par Landlock (exécution : ssh ou l'interpréteur ELF) et par l'absence de fork.
  - Reste `ld.so <ELF lisible>` : Landlock n'ouvre en lecture que `/usr/lib`, mais ce dossier contient quelques exécutables auxiliaires.
  - Pour un « aucun execve » strict : un patch de quelques lignes qui pose le filtre au début de `main()`, ou un ssh statique (musl). Ce n'est pas fait.
- **Variante bubblewrap** (`e10`) : espace de noms de montage minimal, `--unshare-all --share-net`, et `--seccomp` avec notre filtre, sans la règle execve que bwrap ne permet pas de distinguer.
  - Landlock ne peut pas précéder bwrap : un processus restreint par Landlock ne peut plus monter. Pour cumuler les deux, il faudrait un petit lanceur Rust **dans** bwrap.
  - bwrap demande les espaces de noms utilisateur. Sur Ubuntu, ils sont souvent restreints par AppArmor, mais ont fonctionné ici.
- **Résolution DNS** : en transport direct, il faut `socket(AF_NETLINK)` et UDP 53, que Landlock ne filtre pas. Le **transport hérité** est préférable : Mayer résout, se connecte (et gère proxys SOCKS/HTTP et délais), puis ssh n'a **aucun** réseau.
- **Patch 0002** (`patches/0002-mayer-transport-fd.patch`, 36 lignes) : si `MAYER_SSH_TRANSPORT=fd3`, ssh conserve le fd 3 au lieu de le fermer (`closefrom`). Avec `ProxyCommand -`, ce fd 3 sert alors de connexion. C'est l'équivalent de `ProxyUseFdpass`, sans exécuter de commande.
  - Pourquoi un patch : le `ProxyCommand -` natif utilise stdin/stdout, en conflit avec la session interactive.
  - Il conditionne le transport hérité **et** le chaînage des sauts.

## 4. Partie 3 : pilotage et maintenance

### Comment Mayer connaît l'état

Mesures de `s01` à `s04`.

| Signal | Nature | Ce qu'il dit | Fiabilité |
|---|---|---|---|
| Code de sortie | structuré | 255 = erreur de ssh, sinon le statut distant (`exit 7` → 7) | Insuffisant seul : **tous** les échecs valent 255 |
| Coffre : `session-bind@openssh.com` | structuré, sous contrôle de Mayer | Échange de clés terminé, clé d'hôte **vérifiée**, identifiant de session | Bon. Hôte inconnu : le coffre ne voit **rien**. Hôte connu : `session-bind` puis `SIGN` (`s02`) |
| Coffre : `SIGN` (accordé ou refusé) | structuré | Authentification en cours, pour quel hôte (hostbound) | Bon |
| known_hosts temporaire + `accept-new` + `PubkeyAuthentication no` | structuré (fichier) | Premier contact : ssh vérifie la signature d'échange de clés puis écrit la clé, **sans proposer aucune clé** ; Mayer montre l'empreinte (`s03`) | Bon |
| `ssh -G` | texte simple (clé valeur) | Configuration effective avant lancement | Bon |
| stderr de ssh, sur un **tube séparé** du pty | texte | Seule façon de distinguer les causes | Moyen : voir les fragilités |
| `/proc/<pid>` (Linux) | structuré | vivant, enfants, seccomp | Bon (propre à Linux) |

Messages observés en `LogLevel VERBOSE` (`s01`) :

| Situation | Message |
|---|---|
| Succès | `Authenticated to … using "publickey".` |
| Hôte inconnu | `No ED25519 host key is known for …` puis `Host key verification failed.` |
| Clé d'hôte changée | `IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!` |
| Auth refusée | `Permission denied (publickey).` |
| Port fermé | `connect to host … Connection refused` |
| Pas d'algorithme commun | `Unable to negotiate … no matching host key type found` |
| Pair mort | `Timeout, server … not responding.` |

**Ce qui est fragile :**

1. **`LogLevel ERROR` masque des causes** : « pas d'algorithme commun » n'y produit **aucun** message (mesuré). Il faut au moins `INFO`, et `VERBOSE` pour `Authenticated to`.
2. **Le serveur peut écrire sur le stderr de ssh** : les données de canal étendues (« stderr distant ») y arrivent. `e05` le montre avec `Host key verification failed. (FAUX, ecrit par le serveur)`. Il faut donc analyser stderr **jusqu'à `Authenticated to` seulement**, puis s'appuyer sur les signaux du coffre et sur le code de sortie. En mode `-s sftp` (sans pty), le stderr distant s'y mêle en permanence.
3. Le libellé des messages change entre versions, par exemple `Bad server host key: Invalid key length`. OpenSSH n'est pas traduit, ce qui aide. Il faut une **suite de tests de messages** à chaque mise à jour.
4. `UpdateHostKeys` réécrit le known_hosts de Mayer de façon asynchrone : il faut surveiller ce fichier.
5. Une interface vraiment structurée (événements JSON sur un fd dédié) demanderait un troisième patch, estimé à environ 100 lignes. Ce n'est **pas** fait ni recommandé tant que le coffre et les fichiers suffisent.

### Coût de suivi d'OpenSSH

- **Rythme** (dates des tags GitHub) :
  - 2025 : 9.9p2 (fév.), 10.0p1/p2 (avr.), 10.1 (oct.), 10.2 (oct.) ;
  - 2026 : 10.3 (avr.), 10.4 (juil.), 10.5 (août), 10.6p1 (oct.), 10.6p2 (nov.).
  - Il faut donc prévoir **4 à 5 mises à jour par an**.
- **Stabilité des patches** (`git apply --check`) :
  - 0002 s'applique tel quel de 10.3 à 10.6 ;
  - 0001 s'applique sur 10.5 et 10.6 mais **pas sur 10.3**, car l'amont a réorganisé ML-KEM dans `libcrux-mlkem-mldsa.c` en ajoutant ML-DSA.
  - Comptez une rebase légère environ une fois par an, et à chaque release une vérification : audit `nm` + 28 tests, déjà scriptés.
- **Proposer 0001 en amont** : il existe un précédent (`ed25519-openssl.c`), mais OpenBSD privilégie LibreSSL et ses propres implémentations. Résultat incertain.
- **Sécurité** (CVE client citées de mémoire, **non vérifiées** : openssh.com est bloqué) : CVE-2023-51385 (injection via `%h` dans ProxyCommand), CVE-2025-61984 et CVE-2025-61985 (caractères de contrôle ou `\0` vers ProxyCommand), CVE-2025-26465 (`VerifyHostKeyDNS`), CVE-2023-38408 (PKCS#11 de l'agent relayé). Les portes d'entrée de ces CVE, ProxyCommand, DNS, PKCS#11 et agent relayé, sont exactement celles que l'encadrement ferme.
- Historique de sûreté mémoire du code client : nettement meilleur que celui de libssh (26 CVE client depuis 2018 selon le spike libssh). Comparaison qualitative, non chiffrée ici.

### Licence

OpenSSH est sous licence de type **BSD** (`LICENCE` : BSD 2 et 3 clauses, ISC, domaine public), avec libcrux sous **MIT** (Cryspen, si on garde ML-DSA).

- Compatible avec Apache-2.0 comme avec GPLv3.
- Seule obligation : reproduire les notices.
- **Aucune contrainte de type LGPL** (re-liaison, sources) : c'est plus simple que libssh.
- Nos patches peuvent rester sous la licence de Mayer, ou ISC pour faciliter un envoi en amont.

### Windows (non testé)

- **Win32-OpenSSH** (le fork de Microsoft, `PowerShell/openssh-portable`) est la seule base native réaliste.
- À ma connaissance, il est construit avec **LibreSSL** et Visual Studio. Passer à OpenSSL 3.5 statique est un chantier **non évalué**. Il faudrait aussi y porter 0001 et 0002 (transport hérité : `HANDLE`/socket hérité au lieu du fd 3).
- La version du fork suit l'amont avec retard. ControlMaster n'y existe pas (sans conséquence ici). L'agent passe par un tube nommé, et `IdentityAgent` accepte `\\.\pipe\…` ; le coffre devra l'exposer.
- **Pty** : il faut ConPTY (`CreatePseudoConsole`). ConPTY **réinterprète et ré-émet** le flux VT. filtre-vt verrait donc un flux déjà transformé : des séquences peuvent être perdues ou réécrites, et le filtrage reste nécessaire mais n'est plus « au plus près du serveur ». C'est un **risque majeur à vérifier**.
- **Bac à sable** :
  - Job object avec `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1` : aucun processus enfant, l'équivalent de « pas de fork » ;
  - AppContainer (ou LPAC) avec la seule capacité `internetClient`, ou aucune réseau en transport hérité ;
  - jeton restreint ;
  - atténuations `ProcessDynamicCodePolicy` et `ProcessChildProcessPolicy`.
- Alternative Cygwin/MSYS2 de l'OpenSSH amont : déconseillée (dépendance à une DLL POSIX, intégration console).

### macOS (non testé)

- Ne **pas** utiliser `/usr/bin/ssh` : il est lié à LibreSSL et porte des patches Apple (`UseKeychain`…).
- Compiler OpenSSH portable contre l'OpenSSL 3.5 statique (cible connue de la CI amont), l'embarquer comme utilitaire dans le `.app`, signé avec Hardened Runtime et notarisé.
- **Bac à sable** : Seatbelt (`sandbox_init`, profil SBPL ; API dépréciée mais utilisée par Chrome) avec `(deny process-fork)`, `process-exec` limité à ssh, `file-read*` sur liste blanche, `network-outbound` limité à l'hôte et au port, et **`(remote unix-socket (path-literal …))` vers le seul coffre**. Seatbelt filtrerait donc aussi le trou des sockets Unix que Landlock laisse ouvert sous Linux.
- Si Mayer passe par l'App Sandbox : processus enfant avec `com.apple.security.inherit`.

## 5. Ce qui reste ouvert ou incertain

1. **Windows** : Win32-OpenSSH avec OpenSSL 3.5, ConPTY et filtre-vt, Job object et AppContainer. Rien n'a été construit ni testé ; c'est le principal risque du choix OpenSSH.
2. **macOS** : profil Seatbelt, signature et notarisation d'un ssh embarqué. Non testé.
3. **Sockets Unix nommées sous Linux** : Landlock ABI 8 ne les couvre pas. Il faut un espace de noms de montage (bwrap, ou un lanceur avec `unshare(CLONE_NEWUSER|CLONE_NEWNS)`), qui suppose des espaces de noms utilisateur autorisés, ce qui n'est pas toujours le cas (AppArmor sur Ubuntu). Sinon, il faut accepter le trou : un ssh compromis pourrait parler à d'autres sockets de l'utilisateur.
4. **« Aucun execve » strict** : tenu par le pointeur exact plus Landlock plus l'absence de fork, mais pas absolu face à une corruption mémoire. Un patch de quelques lignes ou un ssh statique le rendraient strict.
5. **Signature PGP d'OpenSSL 3.5.10 non vérifiée** (clé de release courante introuvable ici) ; seul le SHA-256 l'est. Côté OpenSSH, la chaîne passe par l'archive Ubuntu plutôt que par l'archive `.asc` d'openbsd.org (bloquée).
6. **Mots de passe et keyboard-interactive** : désactivés dans ce spike (`BatchMode yes`). Pour les accepter, il faudrait que ssh lise l'invite dans le pty (`/dev/tty`), donc que Mayer distingue une invite d'une sortie distante : fragile. C'est à décider (clés seulement, ou invite de ssh rendue telle quelle).
7. UpdateHostKeys pour un hôte authentifié par certificat : non vérifié.
8. Vrai token FIDO2, PIN/UV : même limite que les spikes précédents ; le coffre a un authentificateur virtuel.
9. Coût réel de 0001 en amont, et sa tenue sur les versions à venir (une réorganisation déjà observée en 2026).
10. Les CVE citées en section 4 viennent de ma mémoire et sont à recouper.

## 6. Recommandation franche

**L'encadrement est tenable** : sur Linux il est **prouvé** par des tests adverses, et chaque porte demandée a été fermée puis attaquée. Le client OpenSSH est même un **meilleur moteur que libssh** pour Mayer, à condition d'accepter ce qui suit.

Pourquoi :

- Il couvre **les 11 points**, dont certificats d'hôte, hostkeys-00, keepalive et sntrup **nativement** (ce sont les trois manques de libssh), avec la meilleure interopérabilité possible face aux serveurs OpenSSH.
- Il est sous licence BSD et n'a pas de FFI.
- Le processus séparé est déjà le modèle de sécurité voulu (moteur sans clé).
- Les portes d'OpenSSH (ProxyCommand, LocalCommand, askpass, PKCS#11, ControlMaster, redirections) sont **toutes** fermables. Les plus dangereuses sont fermées **deux fois** : par la config, puis par le bac à sable.

Les conditions, non négociables :

1. **Bac à sable obligatoire**, jamais « en option ». Sans lui, une seule ligne de config fautive rouvre l'exécution locale (contrôles de `e02` : 4/4 exécutés).
2. **Transport hérité** (patch 0002) : Mayer possède toutes les connexions TCP, ssh n'a aucun réseau, et les sauts sont chaînés par Mayer.
3. **Patch crypto 0001** pour l'exigence « tout OpenSSL ». Exclure sntrup761, ML-DSA et UMAC ; sntrup reste une exception possible et documentée.
4. **Pas de ControlMaster** : un processus par onglet, SFTP sur sa propre connexion.
5. **Pilotage par le coffre et par des fichiers**, plus le stderr de ssh lu **seulement jusqu'à l'authentification**, en `LogLevel VERBOSE`.
6. Budget : 4 à 5 montées de version par an, une rebase de patch environ par an, et la suite de 28 tests en CI.

**Le point qui peut faire dire « non » est Windows.** Si un spike Windows (Win32-OpenSSH sur OpenSSL 3.5, ConPTY et filtre-vt, Job object) échoue, il faudrait deux moteurs : OpenSSH sur Linux et macOS, libssh sur Windows, soit le double de maintenance. Dans ce cas, libssh partout redevient le choix raisonnable. **Je recommande ce spike Windows avant de trancher définitivement.**

## 7. Fichiers créés

Tout se trouve dans `spikes/openssh-spike/`, sauf la dernière ligne.

- `RAPPORT.md` : ce document.
- `Cargo.toml` (avec `[workspace]` vide), `Cargo.lock`, `.cargo/config.toml` : `OPENSSL_DIR` pointe sur l'OpenSSL 3.5.10 statique construit.
- `src/lib.rs` : chemins et journaux sshd.
- `src/config.rs` : génération de la config `-F`, validation des jetons, ligne de commande, environnement.
- `src/sandbox.rs` : Landlock (système de fichiers, réseau, portée) et seccomp-bpf écrits à la main ; programme BPF pour `bwrap --seccomp`.
- `src/session.rs` : `fork`/`execve` dans un pty ou sur des tubes, fd 3 hérité, flux de sortie, filtre-vt.
- `src/vault.rs`, `src/bin/vault.rs` : coffre-agent, repris du spike libssh et étendu (`DenyAll`, `session-bind`, hôte attendu, multithread).
- `src/bin/evil-server.rs` : serveur malveillant (russh).
- `src/bin/mayer-ssh.rs` : démonstrateur de l'enveloppe.
- `tests/common/mod.rs`, `tests/p1_points.rs` (11), `tests/p2_encadrement.rs` (13), `tests/p3_pilotage.rs` (4).
- `patches/0001-mayer-openssl-crypto.patch` : X25519, ML-KEM-768, Poly1305 et l'aléa via OpenSSL.
- `patches/0002-mayer-transport-fd.patch` : connexion héritée sur fd 3.
- `docker/` : copie de la configuration sshd du spike russh, avec `Subsystem sftp internal-sftp`.
- `scripts/fetch-deps.sh`, `build-deps.sh`, `p01-crypto-audit.sh`, `gen-fixtures.sh`, `sshd-up.sh`, `sshd-down.sh`, `run-all.sh`.
- `evidence/` : vérification des sources, build, audit `nm` et imports OpenSSL, sorties des 3 suites de tests, config d'exemple, journaux sshd.
- Non versionnés (ignorés) :
  - `fixtures/` : clés de test ;
  - `third_party/` : sources vérifiées et clé de release OpenSSH extraite de l'archive Ubuntu ;
  - `build/` : OpenSSL, ssh vanilla et ssh patché.
- `/.gitignore` (racine) : ajout de `spikes/openssh-spike/fixtures/`, `third_party/` et `build/`.
