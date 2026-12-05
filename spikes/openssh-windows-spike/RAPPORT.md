# Spike M1-quater : le client OpenSSH comme moteur SSH encadré, sous Windows

Question : le modèle prouvé sous Linux (`spikes/openssh-spike/RAPPORT.md`) tient-il sous Windows ? Concrètement : Win32-OpenSSH (le fork Microsoft d'OpenSSH portable) compilé contre OpenSSL 3.5 LTS, avec les patches Mayer, lancé **sans console ni ConPTY**, encadré (Job object, AppContainer), sur un transport hérité, avec un coffre sur tube nommé.

Le rapport Linux disait : « Le point qui peut faire dire "non" est Windows. » Ce spike répond aux questions de ses sections 4 (« Windows (non testé) »), 5 et 6.

Réponse courte : **oui, rien de bloquant n'a été trouvé.** Tous les tests sont verts sur le runner `windows-latest` de GitHub (run [47458724662](https://github.com/aofc/Mayer/actions/runs/47458724662), commit `268e543`) :

- ssh.exe se construit contre OpenSSL 3.5.10 statique, avec 0001 et 0002 et trois petits patches Windows (124 lignes ajoutées) ;
- le flux du serveur arrive **octet pour octet** sans ConPTY, et filtre-vt le voit intact ;
- Job object et politique « pas d'enfant » ferment l'exécution locale (4/4 → 0/4) ;
- l'AppContainer ferme les fichiers de l'utilisateur, l'agent ssh de Windows et le réseau direct ;
- le coffre sur tube nommé identifie et filtre ses appelants.

Ce qui manque est dit plus bas : neuf des onze points n'ont **pas** été rejoués sous Windows, l'audit des symboles crypto n'a rien pu mesurer, et le serveur de test est russh, pas sshd.

Convention de ce rapport : **Prouvé** = assertion d'un test vert du run 47458724662, citée avec le test et la variante (`mayer` = notre build, `vanilla` = release Microsoft) ; **Supposé** = raisonnement, documentation ou mémoire, non testé ici ; **non vérifié** = rien n'a été mesuré.

## 0. Ce qui a servi

| Élément | Version | Provenance et vérification |
|---|---|---|
| Win32-OpenSSH | tag **`v10.4.0.0`**, commit `274893f8d1fe86c4d128b514c3af4bc10cdc0c99` (base OpenSSH **10.4p1**, commit du 2026-10-20) | `git clone --depth 1 --branch v10.4.0.0` de `PowerShell/openssh-portable`. Le script refuse un autre commit (`Win32-OpenSSH v10.4.0.0 : commit 274893f8… (épinglé 274893f8…)`). La signature du commit est vérifiée par l'API GitHub : `signature vérifiée par GitHub = true valid` (job `ssh.exe`, run 47458724662). |
| OpenSSL | **3.5.10** LTS | Archive de release GitHub. SHA-256 comparée à la valeur publiée **et** à la valeur épinglée dans `scripts/build-windows.ps1` (`calculé=publié=épinglé=809c7302…ca03`, run 47410705379, où OpenSSL a été construit ; les runs suivants le prennent du cache). **Signature PGP non vérifiée**, comme sous Linux. |
| Build | MSVC, outillage `v143`, SDK `10.0.26100.0`, Visual Studio `18\Enterprise` (détectés sur le runner) | OpenSSL : `VC-WIN64A no-shared no-module no-legacy no-engine no-dso no-tests no-docs no-asm`, 6,2 min (run 47410705379). ssh.exe : `msbuild /t:core\ssh`, vcpkg désactivé, OpenSSL copié à l'emplacement attendu pour LibreSSL, `OPENSSL_SUPPRESS_DEPRECATED`, sans LTCG ni bibliothèques Spectre, 0,7 min. |
| Référence | release Microsoft **10.4.0.0p1-Preview** (`OpenSSH-Win64.zip`) | Authenticode `Valid CN=Microsoft Corporation`, SHA-256 du zip journalisée. `ssh -V` : `OpenSSH_for_Windows_10.4p1 Win32-OpenSSH-GitHub, LibreSSL 4.3.3`. Sert de **contrôle** (variante `vanilla`). |
| Serveur de test | russh **0.65.4** (backend ring), dans le processus de test (`src/server.rs`) | Pas de sshd sous Windows dans ce spike. Le serveur émet un flux VT connu, journalise `pty-req`, `window-change`, `env-req`, `exec` et tous les octets reçus. Il n'a **pas** de pty : toute différence de flux vient donc du client. |
| Coffre | `src/agent.rs` + `src/win.rs` (`start_vault`) | Agent SSH minimal (Ed25519 via OpenSSL, `session-bind@openssh.com`) servi sur `\\.\pipe\mayer-vault-…`. |
| Filtre | `crates/filtre-vt`, dépendance par chemin, `Politique::standard()` | Code du produit, tel quel. |
| Machine | GitHub `windows-latest`, compte `runneradmin` (SID `…-500`), Rust stable | La matrice exécute les mêmes tests sur les deux variantes. |

Binaire obtenu (job `ssh.exe`, run 47458724662) :

- `ssh -V` : `OpenSSH_for_Windows_10.4p1 Win32-OpenSSH-GitHub, OpenSSL 3.5.10 1 Dec 2026` ;
- 3,9 Mo, SHA-256 `38F1D1B3…3DFA60` ;
- `dumpbin /dependents` : `USERENV`, `CRYPT32`, `WS2_32`, `Secur32`, `KERNEL32`, `USER32`, `ADVAPI32`, `NETAPI32`. **Aucune DLL libcrypto ni LibreSSL** : OpenSSL est lié statiquement.

**Rejouer** : le workflow `.github/workflows/spike-windows.yml` (push sur `spike/windows` ou déclenchement manuel). Il enchaîne trois jobs : OpenSSL (en cache), ssh.exe (patches, build, audit), puis les tests `w1` à `w4` en matrice `mayer`/`vanilla`. Résultat du run 47458724662 : **15/15 tests verts dans chaque variante** (w1 : 2, w2 : 3, w3 : 7, w4 : 3). En `vanilla`, les cas AppContainer se déclarent « non applicable » (le binaire publié ne démarre pas en AppContainer, voir patch 0005) : ils passent sans rien prouver.

`tests/l0_linux_smoke.rs` est un contrôle du **banc** sous Linux (même serveur, même coffre, même config, ssh du spike Linux par tubes). Il ne tourne pas en CI et ne prouve rien sur Windows.

### Historique des runs

Douze runs sur `spike/windows`, dont trois annulés. Le run 47458724662 est le **premier entièrement vert**. Les échecs précédents ont tous été corrigés, et chaque correction a produit un patch ou un réglage :

| Run(s) | Échec | Correction |
|---|---|---|
| 47412382363 … 47417341790 | Job `ssh.exe` en échec (`msbuild ssh : code 1`, puis `Cannot open include file: 'openssl/opensslv.h'`). D'après les messages de commit : cible msbuild, SDK et outillage du runner, chemins OpenSSL, bibliothèques Spectre. Les tests `vanilla` échouent aussi (`w1_interop`), avant que `ProgramData` soit ajouté à l'environnement (ssh s'arrêtait avant toute journalisation) | `build-windows.ps1`, `base_env()` |
| 47413148483 (`vanilla`) | En AppContainer : `Couldn't open /dev/null: Permission denied`, code 1, avant toute connexion | **patch 0005**, partie `misc.c` |
| 47418491436, 47419702455 (`mayer`, premier ssh.exe construit) | Transport hérité en AppContainer (`w3_e05`, `w3_e06`) : `pipe(notify_pipe) failed Permission denied`, puis session coupée | **patch 0005**, partie `fileio.c` (tubes internes sous `\\.\pipe\LOCAL\`) |
| 47418491436, 47419702455, 47421064985, 47421875381 | `w2_taille_et_redimensionnement` : le `window-change` n'arrive pas (en dernier : `immédiat=false, après une frappe=false`) | **patch 0004** : réveil de la boucle, puis plus de `debug()` dans le thread du tube de taille (commit `268e543`) |

## 1. Les 11 points sous Windows

Légende : comme le rapport Linux. **non vérifié** = aucun test Windows ne couvre le point.

| # | Point | Linux (spike OpenSSH 10.6p2) | **Windows (ce spike, Win32-OpenSSH 10.4p1)** |
|---|---|---|---|
| 1 | Toute la crypto via OpenSSL 3.5 | patch 0001, prouvé (audit `nm`) | **Partiel.** Prouvé : 0001 s'applique, binaire lié à OpenSSL 3.5.10, aucune DLL crypto, interopérabilité des trois combinaisons (`w1`). **Non prouvé** : l'absence de code interne (X25519, ML-KEM, Poly1305, aléa), car l'audit des symboles n'a rien mesuré (§ 2.1) |
| 2 | Auth Ed25519 via le coffre | OK | **OK**, prouvé (`w4_auth_par_le_coffre`), y compris en AppContainer |
| 3 | Sonde PK_OK sans brûler la clé | OK+code | non vérifié |
| 4 | sk-ed25519 / sk-ecdsa par le coffre | OK | non vérifié |
| 5 | Certificats utilisateur par l'agent | OK | non vérifié |
| 6 | Certificats d'hôte + `@cert-authority` | OK | non vérifié |
| 7 | UpdateHostKeys / hostkeys-00 | OK+conf | non vérifié (la config du spike écrit `UpdateHostKeys no`) |
| 8 | mlkem768x25519 / sntrup761 | OK / interne | **mlkem768x25519 OK**, prouvé (`w1`). sntrup761 présent dans `ssh -Q kex`, non négocié. `mlkem768nistp256-sha256` **absent** de 10.4 (omis de la config, un nom inconnu serait fatal) |
| 9 | Keepalive, pair mort | OK+conf | non vérifié |
| 10 | Refus SHA-1 et RSA < 3072 | OK+conf | non vérifié (mêmes listes et `RequiredRSASize 3072` dans la config, mais aucun serveur RSA ou SHA-1 testé) |
| 11 | Signature déléguée, moteur sans clé | OK, prouvé par le bac à sable | **OK**, prouvé : signature par le coffre (`w4`) **et** clé privée de l'utilisateur illisible en AppContainer (`w3_e04`) |

**Supposé** pour les points 3 à 7, 9 et 10 : ce sont des comportements du **protocole** et du code commun d'OpenSSH (`sshconnect2.c`, `hostfile.c`, `clientloop.c`), que Win32-OpenSSH reprend de l'amont. Il n'y a pas de raison connue qu'ils diffèrent sous Windows. Mais rien ne l'a mesuré, et la base est 10.4, pas la 10.6 du spike Linux.

## 2. Ce que chaque test prouve

Toutes les citations viennent du run 47458724662, variante `mayer` sauf mention contraire.

### 2.1 `w1_crypto` : le build OpenSSL 3.5

**`w1_version_et_algorithmes`** (vert, deux variantes)

- `mayer` : `ssh -V : OpenSSH_for_Windows_10.4p1 Win32-OpenSSH-GitHub, OpenSSL 3.5.10 1 Dec 2026`.
- `vanilla` : `… LibreSSL 4.3.3`.
- `ssh -Q kex` (identique dans les deux variantes) : `diffie-hellman-group1-sha1 … curve25519-sha256 curve25519-sha256@libssh.org sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com mlkem768x25519-sha256`.

**`w1_interop_kex_chiffrements`** (vert, deux variantes) : `echo interop` exécuté (code 0) sur trois combinaisons, avec la négociation lue en `LogLevel DEBUG`.

| KEX | Chiffrement | Journal ssh |
|---|---|---|
| `mlkem768x25519-sha256` | `chacha20-poly1305@openssh.com` | `kex: algorithm: mlkem768x25519-sha256` |
| `curve25519-sha256` | `aes256-gcm@openssh.com` | `kex: algorithm: curve25519-sha256` |
| `diffie-hellman-group16-sha512` | `aes128-ctr` + `hmac-sha2-256-etm` | `kex: algorithm: diffie-hellman-group16-sha512` |

Le serveur est une **autre implémentation** (russh/ring). Une erreur dans X25519, ML-KEM ou Poly1305 casserait donc l'échange ou le premier paquet.

**Limite de la preuve.** La variante `vanilla` passe les mêmes trois combinaisons. Ce test prouve que notre build **fonctionne**, pas que ses primitives passent par OpenSSL.

**Audit des symboles : inopérant.** Le script lance `dumpbin /symbols` sur `libssh.lib` (job `ssh.exe`, run 47458724662). Il répond `définis=0 importés=0` pour **les 13 motifs**, y compris `EVP_DigestSign` et `EVP_chacha20`, que le code utilise forcément. Le même journal montre `clientloop.obj : MSIL .netmodule or module compiled with /GL found; restarting link with /LTCG`. Malgré `/p:WholeProgramOptimization=false`, des objets sont encore compilés en `/GL`, et `dumpbin` ne voit pas leurs symboles. **Supposé** : 0001 est actif, puisqu'il s'applique sans erreur et que 0003 définit `MAYER_OPENSSL_CRYPTO` dans `config.h.vs`. **Mais ce n'est pas prouvé sous Windows.** Il faut refaire l'audit sur des objets sans `/GL`, ou sur `ssh.exe` avec un PDB.

### 2.2 `w2_flux` : le terminal sans ConPTY

ssh.exe est lancé par `CreateProcessW` avec `DETACHED_PROCESS` : **aucune console**, donc ni conhost ni ConPTY. stdin, stdout et stderr sont des tubes anonymes, et `-tt` force le pty **distant**.

**`w2_flux_vt_octet_pour_octet`** (vert, deux variantes)

- Le serveur envoie 521 octets : OSC 52 en écriture et en lecture, OSC 0/2, DECRQSS, `CSI 21 t`, DSR, DA1/DA2, XTVERSION, ENQ, OSC 8 `file:///C:/Windows/win.ini`, OSC 7, écran alternatif, CSI et OSC en **C1 8 bits**, UTF-8 invalide, LF nu, puis **les 256 valeurs d'octet**.
- Mayer reçoit 536 octets : `flux du serveur (521 octets) trouvé intact à l'offset Some(0)`, `octets avant le flux : ""`. Les 15 octets restants sont exactement le `\r\nFIN-SESSION\r\n` que le serveur envoie ensuite. **Rien n'est ajouté, retiré ni réécrit.**
- Pendant la session : `enfants de ssh pendant la session : []` (aucun conhost).
- filtre-vt produit 14 événements sur ce flux brut, dont `PressePapiersEcriture`, `PressePapiersLecture`, `TitreIgnore` (×2), `Decrqss`, `RapportTitre`, `Xtversion`, `Enq` (×2), `Hyperlien { transmis: false }`, `DossierCourant`, `ControlesRetires { c0: 15, c1: 3 }`. Le rendu ne contient ni `ESC ]52` ni le titre imposé.
- Le serveur reçoit `pty-req term=xterm-256color`.

**`w2_entree_octet_pour_octet`** (vert, deux variantes)

- Envoyé et reçu par le serveur, **identiques** : `ls\r\x03\x1b[A\r~.\r~C\r~&\x00\xff\xc3\xa9\r\n\nfin…` ; code 0.
- Ctrl-C (`\x03`) part comme un octet : sans console, il n'y a pas de `CTRL_C_EVENT`.
- `~.`, `~C` et `~&` ne coupent pas ssh (`EscapeChar none` + `-e none`).
- NUL, `0xFF` et UTF-8 passent.

**`w2_taille_et_redimensionnement`** (vert, deux variantes, résultats **différents**)

| Variante | Taille dans `pty-req` | `window-change` |
|---|---|---|
| `vanilla` | `0x0` | aucun (`window-change reçus : []`) |
| `mayer` (patch 0004) | `100x30` | `132x43 : window-change immédiat=true` ; `80x24 … window-change=true` ; serveur : `[(132, 43), (80, 24)]` |

Le flux de sortie commence toujours par le flux du serveur : le redimensionnement n'injecte rien. Sans console, le ssh publié **ne peut pas** connaître ni changer la taille du terminal. Le patch 0004 est donc **nécessaire**, pas optionnel.

### 2.3 `w3_encadrement` : les portes, attaquées avec et sans fermeture

Les injections simulent un bogue de Mayer : une ligne écrite **avant** les options de sécurité, donc gagnante. Les contrôles se font avec un environnement « favorable à l'attaquant » (`ComSpec` et `PATH` présents).

**`w3_e00_config_effective`** (vert, deux variantes) : `ssh -G -F …` donne les 9 valeurs attendues, dont `identityagent \\.\pipe\mayer-vault-…` et `userknownhostsfile d:\a\…\kh\known_hosts`. Les chemins Windows survivent donc à `argv_split` grâce aux antislashs doublés. Aucune ligne `proxycommand`, `proxyjump`, `knownhostscommand`, `localcommand`, `*forward` ou `setenv`.

**`w3_e01_config_etrangere`** (vert, deux variantes) : `Match exec` est piégé dans `%USERPROFILE%\.ssh\config` **et** dans `%ProgramData%\ssh\ssh_config`.

- Contrôle sans `-F` : `exécuté=true ; ProgramData exécuté=true ; user piege`.
- Mayer avec `-F` : `exécuté=false ; ProgramData exécuté=false ; auth=Some("spike")`.
- Sous Windows, le dossier de configuration global ne peut pas être neutralisé à la compilation comme sous Linux (`sysconfdir`). `-F` suffit, prouvé. Win32-OpenSSH exige quand même la variable `ProgramData` pour démarrer.

**`w3_e02_execution_locale`** (vert ; en `vanilla`, sans la ligne AppContainer)

| Encadrement | ProxyCommand | LocalCommand | KnownHostsCommand | Match exec | Total |
|---|---|---|---|---|---|
| AUCUN (contrôle) | exécuté (`cmd.exe` enfant) | exécuté | exécuté | exécuté | **4/4** |
| Job seul (`ActiveProcessLimit=1`) | `CreateProcessW failed error:1816` | non exécuté | `CreateProcessAsUserW failed error:1816` | `match exec … error` | **0/4** |
| Politique « pas d'enfant » seule | `CreateProcessW failed error:367` | non exécuté | `CreateProcessAsUserW failed error:367` | `match exec … error` | **0/4** |
| Job + politique + AppContainer (`mayer`) | `error:367` | non exécuté | `error:367` | `match exec … error` | **0/4** |

« Exécuté » signifie : marqueur écrit **ou** processus enfant observé. Le job confirme `[job : 1 processus créés au total, 0 actifs]`. Chacune des deux fermetures **suffit seule** ; on recommande de les cumuler. `Match exec` refusé fait échouer ssh (code 255) : l'échec est fermé.

**`w3_e03_agent_systeme`** : le service `ssh-agent` de Windows (`\\.\pipe\openssh-ssh-agent`) tient une clé que le serveur accepte, et `IdentityAgent` est injecté vers lui.

| Encadrement | Agent système utilisé |
|---|---|
| AUCUN | **oui** (`Authenticated to … using "publickey"`) |
| Job + politique | **oui** |
| Job + politique + AppContainer (`mayer`) | **non** (`Permission denied (…publickey…)`, code 255) |

Le Job object ne ferme **pas** cette porte : seul l'AppContainer la ferme. **Non vérifié** : la raison exacte du refus (DACL du tube ou niveau d'intégrité), car ssh ne journalise que l'échec d'authentification.

**`w3_e04_cle_privee_illisible`** : une clé privée de `%USERPROFILE%\.ssh` est injectée en `IdentityFile`.

| Encadrement | Résultat |
|---|---|
| Job + politique | clé **lue**, `Authenticated to …` |
| + AppContainer (`mayer`) | `no such identity: C:/Users/runneradmin/.ssh/id_mayer_test: Permission denied`, échec |

Même conclusion qu'en e03 : le Job ne protège pas les fichiers, l'AppContainer oui.

**`w3_e05_reseau_et_transport_herite`** (`mayer`)

- Transport direct en AppContainer sans capacité : `ssh: connect to host 127.0.0.1 port … : Connection timed out`, aucune session.
- Transport hérité (Mayer ouvre le TCP ; la socket devient le fd 3 de ssh via `POSIX_FD_STATE` de Win32-OpenSSH et `MAYER_SSH_TRANSPORT=fd3`, patch 0002) : `session=true flux intact=true entrée reçue="via-fd3" code=Some(0)`, sous job + politique **et** sous job + politique + AppContainer. Le journal ssh montre `Authenticated to serveur.spike.test ([127.0.0.1]:…)`.
- **Limite** : seule une destination de bouclage (127.0.0.1) a été testée. Or un AppContainer est **toujours** isolé du bouclage, sauf exemption, quelles que soient ses capacités. Le refus d'une connexion vers un hôte **distant** sans `internetClient` n'est **pas** prouvé ici (supposé d'après la documentation de Windows). Comme on recommande le transport hérité, ssh n'a de toute façon pas besoin de réseau.

**`w3_e06_session_encadree_complete`** (`mayer`) : session complète, job + politique + AppContainer + transport hérité + tube de taille.

- `flux reçu=true enfants=[] job=Some((1, 1)) image=Some("D:\\a\\_temp\\ssh-mayer\\ssh.exe")`, code 0.
- Le coffre voit `session-bind@openssh.com`, puis `SIGN accordé`.

### 2.4 `w4_coffre` : le coffre sur tube nommé

Configuration du tube :

- DACL protégée `D:P(A;;GA;;;SY)(A;;GA;;;<utilisateur>)`, plus `(A;;GRGW;;;<SID AppContainer>)` si besoin ;
- étiquette d'intégrité **basse** `S:(ML;;NW;;;LW)`, pour qu'un processus AppContainer puisse écrire ;
- `PIPE_REJECT_REMOTE_CLIENTS`.

L'appelant est identifié par `GetNamedPipeClientProcessId`, l'image du processus et la liste des PID lancés par Mayer.

**`w4_auth_par_le_coffre`**

- `mayer`, sans puis avec AppContainer : `appelant pid=… image=D:\a\_temp\ssh-mayer\ssh.exe -> ACCEPTÉ`, `EXTENSION session-bind@openssh.com : hôte=ssh-ed25519 SHA256:…`, `REQUEST_IDENTITIES -> 1 identité`, `SIGN accordé : user=spike …`, `auth=Some("spike")`.
- `vanilla` : idem sans AppContainer.

**`w4_appelant_refuse`** (deux variantes)

- `ssh-add.exe` de Windows : `REFUSÉ (image différente de …ssh.exe)`.
- Notre propre ssh.exe lancé hors du lanceur : `REFUSÉ (PID non lancé par Mayer)`, `auth=None`.

**`w4_dacl_du_tube`** (`mayer`) : tube **sans** ACE pour l'AppContainer. Le ssh en AppContainer n'y entre pas (`auth=None`), et le coffre ne voit **aucune** connexion. La DACL est donc la première barrière, la vérification de l'appelant la seconde.

Note : le coffre journalise `hostbound=non`. **Supposé** : le serveur russh n'annonce pas `publickey-hostbound@openssh.com`. Avec sshd, la signature liée à l'hôte observée sous Linux est attendue, mais elle n'a pas été vérifiée sous Windows.

## 3. L'encadrement sous Windows

### Architecture prouvée

```
 Mayer (processus parent)
  ├─ génère ssh_config (-F), environnement explicite minimal (SystemRoot, TERM, ProgramData,
  │  + USERPROFILE/LOCALAPPDATA/TEMP/TMP exigés par CreateProcessW en AppContainer)
  ├─ ouvre la connexion TCP ──── socket héritée = fd 3 (POSIX_FD_STATE) ──┐
  ├─ tube stdout ◄── octets bruts ──┐                                     │
  │    filtre-vt → rendu             │                                     ▼
  ├─ tube stdin ── clavier ──► [ ssh.exe -F cfg -e none -tt -- mayer ] ──► coffre
  ├─ tube de taille ── (cols,rows) ──┘   DETACHED_PROCESS (aucune console) │ \\.\pipe\mayer-vault-…
  └─ tube stderr : diagnostics            Job (1 processus) + ChildProcessPolicy   DACL + intégrité basse
                                          + AppContainer sans capacité             + image + PID
```

`CreateProcessW` est appelé directement, sans shell. Les seuls handles hérités sont listés par `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`. Le processus est créé suspendu, placé dans le job, puis repris.

### Tableau : porte, fermeture, preuve

| Porte | Fermeture | Preuve (run 47458724662) |
|---|---|---|
| Config étrangère (`%USERPROFILE%\.ssh\config`, `%ProgramData%\ssh\ssh_config`) | `-F` | `w3_e01` (contrôle 2/2 exécutés, Mayer 0/2) |
| Option de sécurité écrasée | Options en tête, `ssh -G` | `w3_e00` |
| Exécution locale (ProxyCommand, LocalCommand, KnownHostsCommand, Match exec) | Job `ActiveProcessLimit=1` **et** `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` | `w3_e02` : 4/4 → 0/4 pour chaque fermeture |
| Caractère d'échappement | `-e none`, `EscapeChar none` | `w2_entree` (`~.`, `~C`, `~&` transmis, code 0) |
| Agent ssh de Windows | AppContainer (pas le Job) | `w3_e03` |
| Fichiers de l'utilisateur (clé privée) | AppContainer (pas le Job) | `w3_e04` |
| Réseau | Transport hérité + AppContainer sans capacité | `w3_e05` (bouclage seulement) |
| Coffre joint par un autre processus | DACL du tube + image + PID | `w4_appelant_refuse`, `w4_dacl_du_tube` |
| Processus | Aucun enfant ; une seule entrée dans le job ; image = notre ssh | `w2_flux` (`[]`), `w3_e06` (`(1, 1)`) |
| PKCS#11 | `ENABLE_PKCS11` retiré (patch 0003) | ssh `mayer` répond `Unsupported option "pkcs11provider"` à la ligne de config, sans échouer (journaux `w2`, `w3_e05`). Le code n'est pas dans le binaire. |
| Flux VT du serveur | filtre-vt sur les octets bruts | `w2_flux` |

**Non vérifié sous Windows** (portes testées sous Linux seulement) :

- redirections `-L`/`-R`/`-D` et canaux ouverts par le serveur (`e05`/`e06` Linux) ;
- `SendEnv` ;
- `SSH_ASKPASS` ;
- ProxyJump chaîné par Mayer ;
- ControlMaster (supposé absent de Win32-OpenSSH, non vérifié) ;
- SFTP ;
- askpass et invites. **Supposé** : sans console, ssh ne peut pas lire `conin$`, ce qui va dans le sens de `BatchMode yes` (clés seulement).

### Ce qui reste fragile ou non fait dans l'encadrement

- **Tout l'AppContainer est obligatoire**, pas seulement le Job. e03 et e04 montrent que le Job seul laisse lire les clés et joindre l'agent système.
- L'AppContainer a besoin de droits explicites :
  - lecture/exécution sur le dossier de ssh.exe ;
  - écriture sur le dossier du known_hosts. Le spike accorde le dossier de travail **entier** en modification, plus que nécessaire.
  - Le spike passe par `icacls` ; Mayer passerait par `SetNamedSecurityInfoW` (supposé équivalent).
  - Les emplacements lisibles par « ALL APPLICATION PACKAGES » (System32, Program Files…) restent lisibles. Seul `%USERPROFILE%\.ssh` a été testé.
- **Bruit résiduel** : le message `stdfd_devnull: open NUL: Permission denied` / `ssh_session2: stdfd_devnull failed` subsiste en AppContainer (journaux `w3_e05` et `w3_e02` LocalCommand). Il est **non fatal** (code 0), mais 0005 ne couvre pas cet appel. `GetConsoleMode on console input handle failed with 6` apparaît aussi sans console. Mayer doit ignorer ces lignes.
- **Non faits** : jeton restreint, `ProcessDynamicCodePolicy`, LPAC, interdiction des DLL non signées. Le rapport Linux les mentionnait ; ce spike ne les a pas essayés.
- **Supposé, non testé** : un processus du même utilisateur, d'intégrité moyenne, peut sans doute ouvrir le processus ssh en AppContainer (intégrité basse) et y écrire. Le contrôle « image + PID » du coffre ne protège donc pas d'une injection dans ssh.exe. La limite est la même que sous Linux : le même utilisateur est hors du modèle de menace.
- Tous les tests ont tourné sous `runneradmin` (SID `…-500`). Le comportement sous un utilisateur standard n'est **pas vérifié**.

## 4. La question ConPTY

**Le spike tourne sans ConPTY, et c'est la bonne réponse.** Le terminal est **distant** : `-tt` demande le pty au serveur. Localement, ssh n'a besoin que d'un tuyau d'octets. Lancé avec `DETACHED_PROCESS` et des tubes, il n'y a ni console ni ConPTY sur le chemin.

Ce que cela implique pour filtre-vt :

1. **filtre-vt voit le flux du serveur octet pour octet**, prouvé (`w2_flux`, offset 0, 521/521 octets, 256 valeurs d'octet, C1 8 bits, UTF-8 invalide). Le risque majeur du rapport Linux (« ConPTY réinterprète et ré-émet le flux ») **disparaît** : filtre-vt est au plus près du serveur, comme sous Linux, et même un peu plus, puisqu'aucune discipline de ligne locale n'intervient.
2. Mayer reste **seul émulateur** du terminal. Aucune séquence n'est rendue par conhost, et le rendu Windows est entièrement celui de Mayer.
3. Ce que la console apportait doit être fourni autrement :
   - **la taille** : patch 0004 (prouvé nécessaire, § 2.2) ;
   - **Ctrl-C** : un octet `\x03` vers le serveur, ce qui est le comportement voulu (prouvé, `w2_entree`) ;
   - **le mode brut** : ssh ne peut pas le poser (`GetConsoleMode … failed with 6`, non fatal), mais il n'en a pas besoin, car les tubes ne transforment rien.
4. Non vérifié : le comportement **avec** ConPTY n'a pas été mesuré pour comparaison. Le rapport ne peut donc pas dire ce que ConPTY aurait cassé, seulement qu'on n'en a pas besoin.
5. Conséquence de conception : les invites locales de ssh (mot de passe, keyboard-interactive, confirmation d'hôte) sont **impossibles** sans console. C'est cohérent avec « clés seulement, premier contact par known_hosts temporaire » (rapport Linux, partie 3), mais cela ferme la porte au plan « invite de ssh rendue telle quelle » sous Windows. Supposé, non testé.

## 5. Les patches Windows et leur coût

Les patches 0001 (crypto) et 0002 (transport hérité) sont ceux du spike Linux. Ils s'appliquent **tels quels** sur Win32-OpenSSH 10.4 : décalages de lignes seulement (`Hunk #2 succeeded at 671 (offset 17 lines)`, `… at 626 (offset 43 lines)`), après conversion CRLF→LF (job `ssh.exe`, run 47458724662). C'est un nouveau point de mesure : le rapport Linux disait que 0001 ne s'applique pas sur 10.3 mais s'applique sur 10.5 et 10.6.

| Patch | Fichiers | Taille | Rôle | Coût estimé |
|---|---|---|---|---|
| **0003** build OpenSSL 3.5 | `config.h.vs`, `libssh.vcxproj` | +31 / −4 | Retire PKCS#11 et zlib. Retire les accesseurs d'IV propres à LibreSSL. Déclare les capacités d'OpenSSL 3.5 (Ed25519, ChaCha20 natifs ; sans eux, Win32-OpenSSH garde ses versions **internes**). Active 0001/0002. Ajoute `mayer-openssl-crypto.c` au projet. | Faible à chaque version, mais **fragile en silence** : `config.h.vs` est écrit à la main par Microsoft, et un `#define` manquant ne casse pas le build. Il fait seulement retomber sur du code interne. D'où la nécessité d'un audit crypto **qui fonctionne** (§ 2.1). |
| **0004** taille sans console | `win32compat/misc.c`, `signal.c`, `wmain_common.c` | +70 / −1 | Taille initiale par `MAYER_SSH_WINSIZE`. Changements par un tube hérité, lu par un thread qui lève `SIGWINCH`. Réveil de la boucle principale. | **Le plus coûteux.** Il touche la couche de compatibilité POSIX de Microsoft (signaux, E/S par APC). Il a fallu quatre runs rouges pour le mettre au point : un `debug()` dans le thread bloquait ce thread, car stderr est synchrone sous Win32-OpenSSH et la fin d'écriture passe par un APC du thread principal (commit `268e543`). Un changement interne de `win32compat` peut le casser sans erreur de compilation ; seul `w2_taille` le verrait. |
| **0005** AppContainer | `win32compat/fileio.c`, `misc.c` | +23 / −0 | `sanitise_stdfd` n'ouvre plus `NUL` si les trois descripteurs existent. Les tubes internes (`pipe()`) se replient sur `\\.\pipe\LOCAL\` en cas de refus. | Faible et localisé. Sans lui, le ssh publié **ne démarre pas** en AppContainer (`Couldn't open /dev/null: Permission denied`, run 47413148483). |

Total Windows : **124 lignes ajoutées** sur 7 fichiers, en plus de 0001 (+182) et 0002 (+33) partagés avec Linux.

**Proposer en amont** : 0004 et 0005 répondent à des cas d'usage génériques (ssh sans console, ssh en AppContainer), et Microsoft pourrait les accepter. Non tenté. 0003 restera propre à Mayer tant que Win32-OpenSSH vise LibreSSL.

**Rythme de Win32-OpenSSH** (releases GitHub de `PowerShell/Win32-OpenSSH`, lues le 2026-12-05) :

- 9.8.0.0 et 9.8.1.0 (oct. 2024), 9.8.2.0 et 9.8.3.0 (avr. 2025), 10.0.0.0 (oct. 2025), 10.4.0.0 (oct. 2026) ;
- toutes portent le suffixe « Preview » ;
- l'amont est en 10.6p2 (nov. 2026).

Il faut donc s'attendre à **un retard de deux à trois versions sur l'amont**, et à des correctifs de sécurité qui arrivent par cherry-pick (le commit épinglé s'intitule `Cherry-Pick October Patches`). Mayer suivrait ce fork **en plus** de l'amont : deux arbres, cinq patches, dont trois propres à Windows.

## 6. Ce qui reste ouvert

1. **Audit crypto Windows inopérant** (§ 2.1). Tant qu'il n'est pas refait (objets sans `/GL`, ou symboles de `ssh.exe` via PDB), « toute la crypto via OpenSSL » n'est **pas prouvé** sous Windows. C'est le premier point à fermer.
2. **Neuf points sur onze non rejoués** (3 à 7, 9, 10, et la liaison à l'hôte du 2). Il faudrait la suite `p1_points` du spike Linux contre un **vrai sshd** sous Windows (OpenSSH en conteneur Linux sur un runner Windows, ou sshd Win32 local).
3. **Portes non attaquées sous Windows** : redirections, canaux ouverts par le serveur, `SendEnv`, askpass, ProxyJump chaîné, ControlMaster, SFTP.
4. **Réseau** : refus d'une destination non locale en AppContainer non prouvé (seul le bouclage a été testé, et il est isolé de toute façon).
5. **Utilisateur standard** : tous les tests ont tourné sous un compte administrateur de runner.
6. **Atténuations supplémentaires** (jeton restreint, code dynamique, LPAC) non essayées.
7. **Signatures** : OpenSSL vérifié par SHA-256 seulement ; Win32-OpenSSH par la signature de commit vue par GitHub (confiance dans GitHub, pas de clé vérifiée localement) ; signature Authenticode de **notre** ssh.exe non traitée.
8. `no-asm` pour OpenSSL (pas de NASM sur le runner) : pas d'AES-NI. Performance non mesurée, à revoir avant une livraison.
9. Le bruit `stdfd_devnull` en AppContainer : à supprimer (étendre 0005) ou à filtrer.
10. Le comportement de ce spike sur une machine réelle (Windows 10/11 client, antivirus, politique d'entreprise) : non vérifié. Seul le runner GitHub a servi.

## 7. Recommandation franche : A (OpenSSH partout)

**Je recommande A : le client OpenSSH sur les trois systèmes**, avec Win32-OpenSSH sous Windows. B (OpenSSH sur Linux/macOS, libssh sur Windows) n'est justifié par **aucun** résultat de ce spike.

Pourquoi :

- **Le point qui pouvait faire dire « non » est levé.** ConPTY n'est pas nécessaire. Le flux arrive intact (`w2_flux`), et filtre-vt est même mieux placé que redouté.
- **L'encadrement a son équivalent Windows, prouvé par des attaques** :
  - exécution locale 4/4 → 0/4 (`w3_e02`) ;
  - clés de l'utilisateur et agent système hors d'atteinte (`w3_e03`, `w3_e04`) ;
  - ssh sans réseau grâce au transport hérité (`w3_e05`) ;
  - coffre qui reconnaît ses appelants (`w4`).
  - C'est le même modèle que sous Linux : un moteur sans clé, dans un processus que Mayer tient entièrement.
- **B doublerait la maintenance** :
  - deux moteurs, deux modèles de pilotage et deux familles de messages ;
  - les patches libssh des points 6 et 7 (certificats d'hôte, hostkeys-00) en plus ;
  - et la question de l'agent libssh sous Windows (`AF_UNIX` ou relais, rapport libssh), qui n'est pas réglée non plus.
  - Le seul gain de B serait de ne pas suivre Win32-OpenSSH. Ce coût est réel mais mesuré : 124 lignes de patch, un fork mis à jour environ une fois par an.

Les conditions, en plus de celles du rapport Linux :

1. **AppContainer obligatoire** sous Windows, en plus du Job et de la politique « pas d'enfant ». Le Job seul ne protège ni les fichiers ni l'agent système (`w3_e03`, `w3_e04`).
2. **Transport hérité obligatoire** sous Windows : ssh en AppContainer n'a aucune capacité réseau.
3. **Patches 0003 à 0005 maintenus** sur Win32-OpenSSH, avec en CI : `w2_taille` (0004 est fragile), un audit crypto **réparé** et la matrice `vanilla` comme contrôle.
4. **Clés seulement sous Windows** : pas d'invite locale de ssh possible sans console.
5. Avant de graver A dans l'architecture, **fermer les points 1 et 2 de la section 6** : audit crypto qui mesure vraiment, et les onze points contre un vrai sshd sous Windows. Je ne m'attends pas à une surprise sur les points de protocole (code commun avec l'amont), mais c'est une supposition, pas une preuve.

Si l'audit crypto montrait qu'une primitive interne de Win32-OpenSSH ne peut pas être remplacée sans un patch lourd, la question se rouvrirait. Ce serait une exception à documenter, comme sntrup761, plutôt qu'une raison de passer à B.

## 8. Fichiers

Tout se trouve dans `spikes/openssh-windows-spike/`.

- `RAPPORT.md` : ce document.
- `Cargo.toml` (workspace autonome), `Cargo.lock`, `.gitattributes` (patches en octets exacts, `-text`).
- `src/lib.rs` : dossiers de travail, journal de preuves, passage par filtre-vt.
- `src/config.rs` : config `-F` (reprise du spike Linux, chemins Windows, coffre sur tube nommé).
- `src/win.rs` : lancement sans console, Job object, politique « pas d'enfant », AppContainer, transport hérité (`POSIX_FD_STATE`), tube de taille, coffre sur tube nommé (DACL, intégrité basse, identification de l'appelant).
- `src/agent.rs` : protocole agent du coffre (Ed25519 via OpenSSL, `session-bind`).
- `src/server.rs` : serveur de test russh (flux VT connu, journal des requêtes et octets reçus).
- `tests/common/mod.rs`, `tests/w1_crypto.rs` (2), `tests/w2_flux.rs` (3), `tests/w3_encadrement.rs` (7), `tests/w4_coffre.rs` (3) ; `tests/l0_linux_smoke.rs` (contrôle du banc sous Linux, hors CI).
- `patches/0003-mayer-win32-build-openssl35.patch`, `0004-mayer-win32-winsize.patch`, `0005-mayer-win32-appcontainer.patch`.
- `scripts/build-windows.ps1` : OpenSSL vérifié et construit, Win32-OpenSSH épinglé et patché, msbuild, audit `dumpbin`.
- `/.github/workflows/spike-windows.yml` : jobs OpenSSL, ssh.exe, tests en matrice `mayer`/`vanilla` ; actions épinglées par SHA.
- Preuves : dans les artefacts du run (`evidence-ssh`, `evidence-tests-mayer`, `evidence-tests-vanilla`, conservés 30 jours) et dans son journal (`gh run view 47458724662 -R aofc/Mayer --log`). **Elles ne sont pas versionnées** : à copier dans `evidence/` si l'on veut les garder au-delà de la rétention.
