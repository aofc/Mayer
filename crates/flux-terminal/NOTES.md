# flux-terminal — notes de conception

Conduit entre un moteur SSH (OpenSSH encadré ou libssh : pas encore choisi)
et l'interface. Aucune dépendance à Tauri, aucun runtime asynchrone.

```text
 Session ──recevoir──▶ fil de pompage ──▶ Filtre ──▶ Coalesceur ──▶ File bornée ──▶ Conduit::recevoir (UI)
    ▲                                                                                        │
    └──── ecrire / redimensionner / fermer ◀───────── Conduit (fil de l'appelant) ◀──────────┘
```

## Interface

| Élément | Rôle |
|---|---|
| `trait Session` | ce qu'un moteur fournit : `ecrire`, `redimensionner`, `fermer`, `recevoir(delai) -> EvenementSession` (`Donnees`, `Fin { code, signal }`, `Erreur`) |
| `bouclage::bouclage()` | session de test (`SessionBouclage`) et son « serveur » pilotable (`ServeurBouclage`), contre-pression comprise |
| `Conduit::demarrer(session, politique, reglages)` | lance le fil de pompage |
| `Conduit::recevoir(delai)` | `MessageInterface` : `Trame { octets, evenements, sequence_coupee }`, `Incident(Erreur)` (non fatal), `Fin(FinSession)` (toujours le dernier) |
| `Conduit::frappe` | octets envoyés tels quels |
| `Conduit::preparer_collage` / `envoyer_collage` | collage protégé, en deux temps (l'UI décide de la confirmation) |
| `Conduit::redimensionner` | dédoublonné, limité en fréquence |
| `Conduit::suspendre_requetes`, `reprendre_affichage`, `definir_politique` | commandes du filtre |
| `Coalesceur`, `LimiteurRedimensionnement` | machines d'état pures (heure fournie), publiques pour les tests |

`Session` prend `&self` et exige `Send + Sync` : `recevoir` est appelée par
le seul fil de pompage, les autres méthodes par n'importe quel fil, en même
temps. Une écriture ne doit jamais attendre un `recevoir` en cours.

## Sync plutôt qu'async

Choix : **synchrone**, un fil de pompage par session, `std::sync`
(`Mutex`, `Condvar`, atomiques) et rien d'autre.

- Les deux moteurs envisagés sont bloquants par nature : OpenSSH encadré =
  un processus `ssh` et ses tubes (lectures bloquantes) ; libssh = API C
  bloquante ou interrogée (`ssh_channel_read_timeout`). Aucun ne s'intègre
  mieux à tokio qu'à un fil.
- Un fil par session ouverte : quelques dizaines au plus pour un client
  desktop ; coût négligeable.
- Tauri a son propre runtime : l'app reste libre de son modèle sans que
  cette crate en impose un (ni version de tokio à aligner, ni features).
- La contre-pression est naturelle : le fil **attend** sur la file pleine,
  donc cesse de lire la session.

## Sortie : garanties

1. **Tout passe par le filtre** : chaque `EvenementSession::Donnees` est
   donné à `filtre_vt::Filtre::traiter` avant tout découpage ; seule la
   sortie du filtre atteint une trame.
2. **Ni perte ni réordonnancement** : la concaténation des trames est
   exactement la sortie du filtre sur le flux entier, quel que soit le
   découpage en paquets (test proptest `aucune_perte_ni_reordonnancement`).
3. **Trames autonomes** : UTF-8 valide, jamais terminées au milieu d'un
   caractère ou d'une séquence (CSI, OSC, DCS, ESC à intermédiaires). Une
   trame ne dépasse `taille_trame` que si elle est faite d'une seule unité
   plus longue (image sixel, caractère de 4 octets avec une trame de 3…).
   Vérifié par un oracle indépendant de notre automate : chaque trame,
   refiltrée seule par un filtre neuf, se reproduit à l'identique
   (`trames_autonomes`).
4. **Coalescence** (`Reglages`) : front montant — si rien n'est parti
   depuis `delai_coalescence` (8 ms), la sortie part tout de suite (écho
   d'une frappe sans latence ajoutée) ; sinon elle attend la fin du délai.
   Une trame part aussi dès `taille_trame` (32 Kio) octets complets, ou dès
   `max_evenements_trame` (256) événements du filtre. Les événements du
   filtre voyagent avec la première trame émise après leur production ;
   leur `position` les situe dans le flux reçu.
5. **Fin** : à la fin de session, tout ce qui reste est livré, puis
   `MessageInterface::Fin`, toujours en dernier.

### Exception assumée : `sequence_coupee`

Une séquence inachevée plus longue que `max_unite_pour(politique)`
(= max(`taille_max_sixel`, `CAPACITE_OSC`) + 1 Kio) est livrée coupée,
marquée `sequence_coupee = true`, plutôt que de faire croître la mémoire.
Avec filtre-vt tel qu'il est, cela n'arrive pas (ses séquences émises sont
bornées par ces valeurs) : c'est un garde-fou. Le seul cas atteignable est
la fin de flux sur une image sixel non terminée par le serveur : la
dernière trame est alors marquée.

## Contre-pression : la politique

**On ne jette jamais rien ; on arrête de lire.** Si l'interface est lente :

1. la file vers l'interface se remplit jusqu'à `capacite_file_messages`
   (16) messages ou `capacite_file_octets` (512 Kio, poids estimé : octets +
   128 par événement) ; un message plus lourd que la capacité n'est admis
   que dans une file vide ;
2. le fil de pompage attend alors dans `File::pousser` et **cesse d'appeler
   `Session::recevoir`** ;
3. le moteur, par contrat, cesse de lire le réseau au-delà de son tampon
   borné : avec SSH, la fenêtre du canal n'est plus rouverte et le serveur
   s'arrête d'envoyer (avec `ssh` encadré : le tube n'est plus lu, `ssh`
   cesse de lire la socket, même effet).

Mémoire maximale par session, côté conduit :
`capacite_file_octets` + un message + une trame en main du fil de pompage
+ reste du coalesceur (< `taille_trame` + la sortie filtrée d'un paquet,
au plus ≈ 3 × le paquet : un octet invalide devient U+FFFD) + une séquence
inachevée (≤ `max_unite`) + le tampon borné du moteur. Le test
`contre_pression_bornee` vérifie qu'un serveur qui veut envoyer 4 Mio à une
interface qui ne lit pas est bloqué après quelques Kio, que la file reste
sous sa borne, que l'entrée (Ctrl-C) et le redimensionnement passent
pendant le blocage, puis que tout arrive dans l'ordre quand l'interface lit.

Pourquoi pas jeter (comme certains terminaux pendant un `cat` géant) : un
terminal qui perd des octets désynchronise l'état VT (couleurs, écran
alternatif, modes) et peut afficher autre chose que ce que le serveur a
envoyé. Le flux binaire massif est déjà traité par le filtre (affichage
suspendu, `Genre::AffichageSuspendu`), sans perte de synchronisation.

## Entrée

- **Frappes** : `Conduit::frappe` envoie les octets tels quels, depuis le
  fil appelant, sans passer par le fil de pompage : une sortie bloquée
  n'empêche jamais Ctrl-C.
- **Collage** : `preparer_collage` applique `filtre_vt::proteger_collage`
  (marqueurs `ESC[200~`/`ESC[201~` retirés jusqu'à point fixe, contrôles
  C0/C1/DEL et bidi retirés, signalements multiligne / `sudo` /
  `curl | sh`) et refuse au-delà de `taille_max_collage` (1 Mio).
  L'interface lit `confirmation_conseillee()` et les signalements, puis
  appelle `envoyer_collage`. Les sauts de ligne deviennent `\r` (comme xterm
  et xterm.js) ; le texte est encadré de `ESC[200~ … ESC[201~` si le serveur
  a activé le mode 2004. Ce mode est suivi dans la **sortie filtrée**
  (`CSI ? … 2004 … h/l`, remis à zéro par RIS) : c'est ce que le terminal
  de l'UI applique, et le filtre l'autorise (`MODES_DEC`).
- **Redimensionnement** : taille 1..=4096 × 1..=4096 (sinon
  `Erreur::TailleInvalide`) ; une taille égale à la dernière envoyée est
  ignorée ; au plus un envoi par `intervalle_redimensionnement` (50 ms) ;
  une rafale est réduite à sa **dernière** taille, envoyée à l'échéance par
  le fil de pompage. Un échec d'envoi direct est rendu à l'appelant ; un
  échec d'envoi différé arrive en `MessageInterface::Incident`.

## Branchement dans l'app Tauri (`app/`)

Par session ouverte :

1. Le moteur SSH (crate à venir) fournit un `Arc<dyn Session>`.
2. `Conduit::demarrer(session, Politique::standard() ou celle du profil,
   Reglages::default())`, rangé dans l'état de l'app (`tauri::State`, table
   `id de session → Conduit`).
3. Un fil (ou `tauri::async_runtime::spawn_blocking`) boucle sur
   `conduit.recevoir(Duration::from_millis(100))` et relaie chaque message
   au webview par un `tauri::ipc::Channel` propre à la session (ordonné,
   plus efficace que les événements globaux). `Trame::texte()` donne une
   `&str` pour `term.write(...)` côté xterm.js ; `evenements` alimente le
   bandeau de sécurité. Ce fil **attend que l'envoi au webview soit
   accepté** avant de lire le message suivant : c'est ce qui propage la
   contre-pression de l'UI jusqu'au serveur. Pour une contre-pression
   réelle depuis xterm.js, le webview acquitte les trames (callback de
   `term.write`) et le fil limite le nombre de trames non acquittées.
4. Commandes Tauri : `terminal_frappe(id, octets)` → `frappe` (le
   `onData` de xterm.js, y compris ses réponses aux requêtes autorisées) ;
   `terminal_collage(id, texte)` → `preparer_collage`, renvoie les
   signalements à l'UI, puis `terminal_collage_confirme` → `envoyer_collage`
   (l'UI désactive le collage natif d'xterm.js pour passer par là) ;
   `terminal_taille(id, colonnes, lignes)` → `redimensionner` (sur
   `onResize`, sans se soucier de la fréquence) ; `fermer`.
5. Mot de passe : `suspendre_requetes(true)` pendant l'insertion,
   `false` après. Flux binaire : bouton « afficher quand même » →
   `reprendre_affichage`.
6. Fermeture de l'onglet : détruire le `Conduit` ferme la session et
   arrête son fil (au plus ~50 ms).

## Dépendances

| Crate | Version | Pourquoi |
|---|---|---|
| `filtre-vt` | workspace | filtre de sortie et collage protégé (exigés) |
| `proptest` (dev) | `=1.12.0` | tests de propriétés ; déjà dans Cargo.lock (filtre-vt, coffre), aucune crate nouvelle |

Pas de `thiserror` (une seule énumération d'erreur, `Display` écrit à la
main), pas de crate de canaux (`std::sync` suffit), pas de tokio.

## Sécurité du code

- `#![forbid(unsafe_code)]`.
- Aucun `unwrap`/`expect` hors tests (lints clippy). Les verrous ignorent
  l'empoisonnement (`PoisonError::into_inner`) : aucune section critique ne
  laisse un état incohérent, et un fil paniqué ne doit pas bloquer l'autre ;
  le fil de pompage clôt toujours la file (garde `Drop`), si bien que
  l'interface n'attend jamais un message qui ne viendra pas.
- Aucun secret ne transite ici (les octets du terminal peuvent contenir un
  mot de passe tapé : ils ne sont ni journalisés ni conservés au-delà des
  tampons bornés ; `Debug` du conduit n'affiche que les réglages et la
  longueur de la file). Les tampons ne sont pas effacés à la libération :
  à reconsidérer si l'on décide de traiter la saisie comme un secret.

## Non fait / non vérifié

- Aucun moteur réel : seul le bouclage implémente `Session`.
- Compilé (`cargo check`) pour `x86_64-pc-windows-msvc` et
  `aarch64-apple-darwin`, testé seulement sous Linux aarch64.
- Les tests de bout en bout s'appuient sur des délais réels (attentes ≤ 5 s,
  pauses de 100–300 ms) ; ils sont robustes mais pas déterministes au sens
  strict. Les propriétés de découpage, elles, sont testées sur des machines
  d'état pures avec une heure simulée.
