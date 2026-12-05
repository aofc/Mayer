# app — application desktop Mayer (Tauri 2), notes

Squelette : une fenêtre, un terminal xterm.js, une session de
**démonstration** locale (écho des frappes ; aucun serveur, aucun shell,
aucune commande exécutée). Le moteur SSH n'est pas encore choisi.

## Structure

```
app/
├── ui/                         frontend statique, sans étape de construction
│   ├── index.html              page unique (aucun script ni style en ligne)
│   ├── style.css
│   ├── nonce-styles.js         nonce de style pour les <style> créés par xterm.js
│   ├── main.js                 terminal, IPC
│   └── vendor/                 xterm.js et @tauri-apps/api vendorés, licences,
│       └── EMPREINTES.md       versions, intégrité npm et SHA-256
└── src-tauri/                  crate `mayer-app` (binaire `mayer`)
    ├── build.rs                tauri-build + ACL de l'application (3 commandes)
    ├── tauri.conf.json         CSP, withGlobalTauri, capabilities, icônes
    ├── capabilities/principale.json
    ├── icons/                  icône provisoire (PNG + ICO générés)
    └── src/
        ├── lib.rs              `lancer()` : constructeur Tauri, fenêtre unique
        ├── main.rs
        ├── session.rs          trait `Session` provisoire + `Demonstration`
        ├── pont.rs             session → filtre-vt → messages pour le WebView
        ├── commandes.rs        commandes IPC : ouvrir_session, ecrire, redimensionner
        ├── fenetre.rs          garde de navigation
        └── tests.rs
```

Flux : xterm.js `onData` → `ecrire` → `Session::ecrire` ; la sortie de la
session (`Session::recevoir`, un `Reception` bloquant) est lue par un fil
dédié qui la passe à `filtre_vt::Filtre::traiter` (politique standard), puis
pousse dans un `tauri::ipc::Channel` des `MessageTerminal` : `octets`
(texte filtré, écrit dans xterm.js), `evenement` (bandeau sous le terminal,
en `textContent`), `fin`.

### Interface `Session` (provisoire)

Trois méthodes : `ecrire(&[u8])`, `redimensionner(Taille)`, `recevoir()`
(prend le flux, une seule fois). Elle vit dans `app/` et sera remplacée par
celle de la crate `flux-terminal` : il suffira d'adapter `session.rs` et
l'ouverture dans `commandes::ouvrir_session`. Le pont vers filtre-vt ne
dépend que de `Reception` (un flux d'octets bruts).

## Sécurité du WebView

- **Une seule fenêtre**, créée dans `setup` (pas dans la configuration) pour
  lui attacher une garde : `on_navigation` n'accepte que l'origine des
  ressources embarquées (`tauri://localhost`, `http://tauri.localhost` sous
  Windows ; testé), `on_new_window` refuse toute nouvelle fenêtre.
- **CSP** (identique en dev et en production) :
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';
  font-src 'self'; connect-src ipc: http://ipc.localhost; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'; object-src 'none';
  worker-src 'none'`. Ni `unsafe-inline`, ni `unsafe-eval`, ni hôte distant.
  `ipc:` / `http://ipc.localhost` est le protocole IPC de Tauri, intercepté
  par le WebView (pas le réseau). Un test vérifie, sur le contexte
  réellement compilé, que chaque source est dans cette liste.
- **Styles dynamiques de xterm.js** : xterm.js crée des `<style>` (barre de
  défilement, dimensions, thème). Sans `unsafe-inline`, ils doivent porter
  un nonce. Tauri pose un jeton sur chaque `<style>` de `index.html` et le
  remplace à chaque chargement par un nonce aléatoire ajouté à `style-src`
  (`tauri::manager::set_csp`). `nonce-styles.js` lit ce nonce sur le
  `<style id="porteur-nonce">` vide et le recopie sur chaque `<style>` créé
  par `document.createElement`. Le nonce n'ouvre que les styles (aucun
  nonce de script).
  **Limite** : le rendu DOM de xterm.js pose les couleurs 24 bits par
  `setAttribute("style", …)`, que la CSP bloque (attribut en ligne). Le rendu
  **WebGL** (addon chargé par défaut) n'en a pas besoin ; si WebGL manque ou
  si le contexte est perdu, le bandeau le signale et les couleurs 24 bits ne
  s'affichent plus (le texte, lui, s'affiche).
- **`withGlobalTauri: false`** : pas de `window.__TAURI__`. La page importe
  `invoke` et `Channel` du module vendoré `@tauri-apps/api/core.js`, qui
  s'appuie sur l'objet interne `__TAURI_INTERNALS__` que Tauri injecte
  toujours.
- **Capabilities minimales** : `build.rs` déclare les trois commandes de
  l'application (`AppManifest::commands`), ce qui active l'ACL de l'app :
  une commande n'est appelable que si une capability l'autorise.
  `capabilities/principale.json` (fenêtre `principale`, local seulement)
  n'accorde que `allow-ouvrir-session`, `allow-ecrire`,
  `allow-redimensionner`. Aucune permission `core:*`, aucun plugin (ni shell,
  ni fs, ni http, ni opener : aucun n'est même une dépendance). La lecture
  des canaux (`plugin:__TAURI_CHANNEL__|fetch`) est exemptée d'ACL par Tauri.
- **Fonctionnalités de la crate `tauri`** : `default-features = false` ;
  seulement `wry`, `compression`, `common-controls-v6` (Windows), `x11`
  (Linux). Pas de `dynamic-acl` (l'ACL est figée à la compilation), pas de
  `devtools` en production, pas de `protocol-asset` (`assetProtocol` désactivé).
- **`freezePrototype: true`** (gèle `Object.prototype` contre la pollution de
  prototype).
- **Entrées validées côté Rust** : taille 1 à 2000 cellules, écriture
  ≤ 64 Kio par appel, erreurs explicites (`ErreurSession`), aucun `unwrap`
  hors tests, `unsafe_code = "forbid"`.
- Les messages du filtre sont affichés en texte brut ; aucune donnée du
  serveur ne passe par `innerHTML`.

## Dépendances (versions exactes)

| Crate | Version | Pourquoi |
|---|---|---|
| `tauri` | =2.13.0 | cadre de l'application (fenêtre, WebView, IPC) |
| `tauri-build` | =2.8.0 (build) | contexte compilé, ACL, ressources Windows |
| `serde` | =1.0.229 | `Serialize` des messages du canal (déjà tiré par tauri) |
| `filtre-vt` | chemin | filtrage du flux avant rendu |

Fichiers JavaScript vendorés : voir `ui/vendor/EMPREINTES.md`
(xterm 6.0.0, addon-fit 0.11.0, addon-webgl 0.19.0, @tauri-apps/api 2.13.0).
Aucune crypto ici.

## Lancer

Pas d'étape de construction du frontend (`frontendDist = ../ui`, pas de
`devUrl`) : Node n'est pas nécessaire.

Sur un Mac (Xcode Command Line Tools et Rust installés) :

```sh
cargo run -p mayer-app                      # depuis la racine du dépôt
# ou, avec la CLI Tauri :
cargo install tauri-cli --version "^2" --locked
cd app/src-tauri && cargo tauri dev
```

Sous Linux, il faut d'abord
`libwebkit2gtk-4.1-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev librsvg2-dev`
(et `libgtk-3-dev`). Sous Windows, WebView2 (présent sur Windows 10/11
récents) ; la construction compile une ressource Windows (icône) avec `rc.exe`
(MSVC) ou `llvm-rc`.

## Vérifié / non vérifié

- **Vérifié (Linux aarch64, bac à sable)** : `cargo build -p mayer-app`,
  clippy `-D warnings`, `cargo fmt --check`, 9 tests : écho de la
  démonstration, bornes (taille, longueur, session fermée, réception unique),
  passage par filtre-vt (OSC 2, OSC 52 et XTVERSION retirés, événements
  remontés, SGR conservé), arrêt du relais, format JSON des messages, garde de
  navigation, contexte Tauri compilé (CSP, withGlobalTauri, fenêtres,
  freezePrototype, assetProtocol, jeton de nonce sur le porteur).
- **Non vérifié** : l'application n'a **jamais été lancée à l'écran** (pas
  d'affichage dans le bac à sable). Donc non vérifiés en vrai : le rendu de
  xterm.js, le nonce de style dans WKWebView/WebKitGTK/WebView2, le rendu
  WebGL, l'ordre des frappes, le redimensionnement, l'absence d'erreurs CSP
  dans la console. À faire au premier lancement sur Mac : ouvrir l'inspecteur
  (build de debug) et vérifier qu'aucune violation CSP n'est signalée.
- **macOS** : `cargo check --target aarch64-apple-darwin` impossible ici
  (`objc2-exception-helper` compile du C avec des options Apple).
- **Windows** : `cargo check --target x86_64-pc-windows-msvc` échoue ici dans
  `tauri-build`, qui doit compiler la ressource Windows (icône) et ne trouve
  ni `rc.exe` ni `llvm-rc` ; le code Rust de l'app n'a donc pas été vérifié
  pour Windows.
- **CI** : ajouter l'app au workspace fait construire Tauri par
  `cargo test --workspace` ; les exécuteurs Linux devront installer les
  paquets WebKitGTK ci-dessus.

## Ce qui reste

- Remplacer la session de démonstration par l'interface de `flux-terminal`
  et le moteur SSH.
- Collage protégé (`filtre_vt::proteger_collage`) et confirmation avant
  envoi ; suspension des requêtes pendant la saisie d'un mot de passe.
- Réponses aux requêtes autorisées par filtre-vt : xterm.js répond lui-même
  (DA, DSR…) via `onData` ; vérifier que seules les requêtes transmises par
  le filtre lui parviennent (c'est le cas par construction) et décider si
  l'application doit répondre à sa place.
- Bandeau d'alerte digne de ce nom (agrégation, détails, hyperliens OSC 8 :
  URL réelle, avertissement de lien trompeur).
- Icônes définitives, `.icns`, empaquetage (`bundle.active`), signature et
  notarisation macOS, mises à jour.
- Envisager le motif d'isolation de Tauri (`pattern: isolation`) quand
  d'autres commandes, plus sensibles, seront exposées.
- Plusieurs sessions / onglets (aujourd'hui : une session, remplacée au
  rechargement de la page).
