# profils — notes de conception

Modèle des profils de connexion, **indépendant du moteur SSH** (OpenSSH
encadré, libssh ou autre : rien ici n'en dépend) et de toute cryptographie.
La crate ne génère pas de `ssh_config` : c'est le rôle du moteur, qui impose
en plus ses options de sécurité (voir `spikes/openssh-spike/src/config.rs`).

## Modèle

| Élément | Type | Règle |
|---|---|---|
| Nom | `NomProfil` | ASCII `[A-Za-z0-9._-]`, 1 à 64, commence par une lettre ou un chiffre ; unique **sans casse** dans un carnet |
| Hôte | `Hote` | nom DNS RFC 1123 (ASCII, minuscules, dernière étiquette non numérique), IPv4 ou IPv6 (sans crochets ni zone) |
| Port | `Port` | 1 à 65535 (22 par défaut, omis à l'écriture) |
| Utilisateur | `Utilisateur` | ASCII `[A-Za-z0-9._-@]`, 1 à 64, ni `-` ni `@` initial |
| Sauts | `Vec<Saut>` | `Saut::Profil(nom exact)` ou `Saut::Adresse { hote, port, utilisateur }` |
| Identité | `RefIdentite { groupe, entree }` | **référence** vers une entrée d'un (sous-)coffre ; tout ce qui ressemble à un chemin (`/`, `\`, `~`, `.`, `C:`, `://`) est refusé |
| Options | `Options` | liste blanche typée (ci-dessous) |
| Dossier | `CheminDossier` | 0 à 8 niveaux, sans `/` |
| Étiquettes | `Vec<Etiquette>` | 0 à 32, sans doublon |
| Libellé | `Libelle` | Unicode, 1 à 128, sans contrôle ni caractère invisible ou bidirectionnel |

Chaque type ne se construit que validé, y compris à la désérialisation
(`serde(try_from)`). Les contraintes entre champs et entre profils sont tenues
par `Carnet`, qui reste **toujours valide** (chaque mutation est vérifiée sur
une copie) :

- tout `Saut::Profil` désigne un profil présent ;
- **aucune boucle** (détectée pendant le dépliage, avec le chemin) ;
- chaîne **dépliée** (sauts des profils de rebond compris) d'au plus
  `MAX_SAUTS` = 8 étapes ; la pile de récursion est bornée par la même
  valeur, donc une chaîne de 5 000 profils ne fait pas déborder la pile ;
- jamais deux fois la même destination (hôte, port) dans une chaîne, cible
  comprise (comparaison textuelle : deux noms vers la même IP passent) ;
- au plus `MAX_PROFILS` = 10 000 profils.

`Carnet::chaine_effective` rend les étapes dépliées (hôte, port, utilisateur,
identité, profil d'origine) dans l'ordre de connexion : c'est ce que le
moteur chaînera lui-même (le spike a montré qu'on ne laisse pas ssh le faire).

Sémantique choisie : `ProxyJump` d'OpenSSH. Un saut vers un profil emporte
ses propres sauts, son utilisateur, son identité et ses options.

### Options : liste blanche typée

Aucun champ libre « option = valeur ». Exprimable :

- `keepalive` : intervalle 1–3600 s, 1–60 messages sans réponse ;
- `delai_connexion_s` : 1–300 s ;
- `algorithmes` (`kex`, `chiffrements`, `macs`, `cles_hote`,
  `cles_publiques`) : énumérations limitées à l'ensemble du spike OpenSSH
  (crypto entièrement OpenSSL ; ni SHA-1, ni `ssh-rsa`, ni DSA, ni CBC,
  ni UMAC, ni sntrup, ni ML-DSA interne). Une liste **restreint** et ordonne,
  ne peut rien ajouter ; non vide, sans doublon ;
- `redirections` **déclarées** (locale, distante, dynamique), écoute sur
  le **bouclage seulement** (`127.0.0.1` ou `::1`), jamais deux écoutes sur
  le même point ; ni socket Unix, ni SOCKS côté serveur. Déclarer n'active
  pas : le moteur et l'utilisateur décident.

Rien pour l'agent, X11, le multiplexage, les commandes, la vérification
de clé d'hôte, l'environnement : ce sont des réglages imposés par le moteur.

## Format : JSON (serde_json), versionné et strict

```json
{ "format": "mayer-profils", "version": 1, "profils": [ … ] }
```

Pourquoi JSON plutôt que TOML, RON ou YAML :

- **grammaire minimale et sans ambiguïté** : ni dates, ni tableaux de
  tables, ni ancres ou balises (YAML), ni extensions ; pas de commentaires
  qu'une réécriture perdrait silencieusement ;
- **strict par serde** : `deny_unknown_fields` à tous les niveaux (y
  compris les variantes d'énumération), champ en double refusé par les
  structures dérivées, `22.0` ou `-1` refusés pour un entier, aucun
  caractère après le document, profondeur d'imbrication bornée (128) par
  le lecteur ;
- **dépendances** : `serde_json` n'ajoute que `itoa`, `memchr`, `zmij`
  (écriture des flottants, inutilisée ici) et `serde_core`, contre
  `toml_parser`, `toml_writer`, `toml_datetime`, `serde_spanned` et
  `winnow` pour `toml` ;
- les profils sont édités par l'application, pas à la main ; la sortie est
  indentée et omet les valeurs par défaut pour rester lisible.

Lecture en deux temps : un prélude (sans `deny_unknown_fields`) lit
`format` et `version` pour distinguer « pas un carnet Mayer »
(`FormatInconnu`) et « version future » (`VersionNonPriseEnCharge`) d'un
document mal formé ; puis la structure de la version 1, stricte. Taille
maximale 8 Mio. Toute évolution du format incrémente `version` et ajoute
une structure de lecture ; l'écriture se fait toujours dans la dernière.

Les messages d'erreur ne recopient jamais une valeur refusée (seulement le
champ et la règle) ; le message du lecteur JSON peut citer un nom de champ
inconnu.

## Import d'un ssh_config : lecture seule

`import::importer(&str)`, `importer_octets`, `importer_fichier(&Path)` (ouvre
**ce seul fichier** en lecture, 256 Kio au plus). Le parseur reprend
OpenSSH 10.x (`readconf.c`, `strdelim`, `argv_split`) : mot-clé insensible à
la casse, `=` facultatif, mot-clé entre guillemets (`"ProxyCommand" x`),
guillemets et `\` dans les arguments, `#` en début de mot. Plus strict :
toute ligne contenant un caractère de contrôle autre que la tabulation (NUL
compris) est refusée.

Évaluation fidèle : pour chaque alias concret (motif de `Host` sans `*`, `?`
ni `!`), les blocs `Host` correspondants (négation comprise) sont lus dans
l'ordre, **première valeur gagnante**, `ProxyJump` et `ProxyCommand`
partageant la même place ; les directives avant le premier `Host` valent
pour tous. Un hôte de rebond sans alias reçoit lui aussi les blocs qui lui
correspondent (comme ssh), ou le profil est refusé s'il en avait besoin d'un
irreprésentable.

Portes gardées fermées (spike OpenSSH, `RAPPORT.md` § 3) :

| Dans le ssh_config | Traitement |
|---|---|
| `ProxyCommand`, `LocalCommand`, `PermitLocalCommand`, `KnownHostsCommand`, `PKCS11Provider`, `SmartcardDevice`, `SecurityKeyProvider`, `ProxyUseFdpass`, `XAuthLocation` | `ExecutionLocale` ; jamais exécuté ni conservé. Un `ProxyCommand` effectif (autre que `none`) **refuse le profil** (son transport n'est pas reproductible) |
| `Match` (dont `Match exec`) | `MatchNonImporte` (+ `MatchExec`) ; bloc jamais appliqué, ses lignes dangereuses quand même signalées |
| `Include` | `IncludeNonSuivi` ; aucun fichier ouvert |
| `IdentityFile`, `CertificateFile`, `IdentityAgent` | `IdentiteARattacher` ; aucun chemin conservé, le profil n'a pas d'identité |
| `ForwardAgent`, `ForwardX11*`, `ControlMaster/Path/Persist`, `RemoteCommand`, `Tunnel`, `GatewayPorts`, `PermitRemoteOpen`, `SendEnv`, `SetEnv`… | `Dangereux` ; non importé |
| `StrictHostKeyChecking`, `UserKnownHostsFile`, `CanonicalizeHostname`, `UpdateHostKeys`, `BatchMode`, `PasswordAuthentication`… | `ImposeParMayer` ; ignoré |
| valeur neutre (`none`, ou `no` pour un booléen) d'un mot-clé ci-dessus | `ImposeParMayer` (pour une commande, `no` n'est **pas** neutre) |
| autres connus / inconnus | `NonPrisEnCharge` / `Inconnu` |

Refus d'un profil plutôt qu'import approximatif : `HostName`, `Port`, `User`
ou `ProxyJump` invalides (y compris tout jeton `%` autre que `%h` dans
`HostName`), saut vers un alias avec utilisateur ou port surchargé, rebond
qui a lui-même un `ProxyJump`/`ProxyCommand`, boucle, chaîne trop longue,
alias qui n'est pas un nom de profil ou d'hôte valide. Les autres options
invalides (keepalive à 0, délai hors bornes, listes d'algorithmes avec `+`,
`-`, `^` ou sans algorithme autorisé, redirections hors bouclage, sockets
Unix) sont **omises et signalées** ; les algorithmes hors liste blanche sont
retirés (la liste ne fait que se restreindre).

Le rapport (`Constat`) ne contient **aucune valeur** du fichier : numéro de
ligne, nom canonique du mot-clé (ou mot-clé inconnu s'il est ASCII
alphanumérique, 40 caractères au plus), alias s'il est un nom de profil
valide, nature. Les tests le vérifient avec un marqueur dans chaque valeur
hostile.

Bornes contre un fichier construit pour être lent : 256 Kio, 512 alias,
motifs de 256 octets, budget de 50 millions de pas de comparaison de motifs
(au-delà : rien n'est importé, `ConfigurationTropComplexe`). La comparaison
de motifs est gloutonne avec retour au dernier `*` (pas d'explosion
combinatoire).

## Dépendances

| Crate | Version | Rôle | Pourquoi |
|---|---|---|---|
| `serde` (+ `derive`) | `=1.0.229` | (dé)sérialisation dérivée | déjà au Cargo.lock ; `deny_unknown_fields`, `try_from` |
| `serde_json` | `=1.0.154` | format du carnet | voir « Format » |
| `proptest` (dev) | `=1.12.0` | propriétés | même version que filtre-vt et coffre |
| `coffre` (dev, chemin) | — | test croisé | une `RefIdentite` valide est acceptée par `coffre::IdEntree` et `coffre::NomGroupe` ; `profils` n'en dépend pas à l'exécution (pas d'OpenSSL) |

## Tests

- unitaires (50) : validations de chaque type, carnet (boucles, profondeur,
  doublons, références, mutations), format (refus stricts, imbrication de
  100 000 niveaux), lexique, motifs, valeurs, sémantique de l'import ;
- `tests/corpus_hostile.rs` + `tests/corpus/*.conf` (10 fichiers) : chaque
  fichier déclare en tête les profils importés, refusés et le nombre de
  constats dangereux ; le marqueur `PIEGE` ne doit apparaître ni dans le
  carnet ni dans le rapport ; `Include` d'un fichier réel non suivi ;
- `tests/proprietes.rs` (proptest, 512 cas) : import de texte, d'octets et
  de `ssh_config` plausibles sans panique et avec carnet valide relu à
  l'identique ; aller-retour JSON exact et stable de carnets aléatoires ;
  lecteur JSON sans panique sur texte quelconque et sur documents altérés ;
  `Hote` sans panique et stable.

## Limites connues

- Comparaison de destinations textuelle (pas de résolution DNS).
- Le carnet ne modélise pas de dossier vide (les dossiers découlent des
  profils).
- `Saut::Profil` ne peut pas surcharger l'utilisateur ou le port du profil
  désigné ; l'import refuse ce cas au lieu de l'approcher.
- La correspondance des motifs `Host` ignore la casse ; OpenSSH compare le
  nom tel que tapé (en pratique en minuscules). Écart possible pour un alias
  écrit en majuscules dans un motif sensible à la casse.
- Non vérifié contre un vrai `ssh -G` : la sémantique d'évaluation est
  reprise de la lecture de `readconf.c`, pas d'un test croisé avec le
  binaire.
- Compilation vérifiée pour Linux aarch64 (tests), `x86_64-pc-windows-msvc`
  et `aarch64-apple-darwin` (`cargo check` de la bibliothèque seulement).
