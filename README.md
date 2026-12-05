# Mayer

**Mayer, le meilleur client SSH du monde.**

*Coded with Claude.*

Client SSH à code ouvert, desktop d'abord (macOS, puis Windows et Linux), où aucune clé ne fuit et où l'on ne se fait jamais enfermer dehors.

## État

Développement précoce (jalon M1 : levée des risques). Rien n'est encore utilisable.

| Dossier | Contenu |
|---|---|
| `app/` | Application desktop Tauri 2 (squelette : xterm.js, session de démonstration, WebView verrouillé ; voir `NOTES.md`) |
| `crates/filtre-vt` | Filtre en liste blanche du flux terminal reçu du serveur, avant tout rendu |
| `crates/flux-terminal` | Conduit moteur SSH ↔ interface : filtrage, trames, contre-pression, entrée protégée |
| `crates/coffre` | Coffre chiffré des secrets (OpenSSL 3.5 LTS), verrous multiples, rotation |
| `crates/shamir` | Partage de secret de Shamir sur GF(2^8), pour la récupération du coffre |
| `crates/plateforme` | Services de l'OS : mémoire protégée, IPC, identité de l'appelant, isolation (Linux) |
| `crates/profils` | Profils de connexion et import en lecture seule d'un `ssh_config` |
| `crates/hotes-connus` | `known_hosts` d'OpenSSH : lecture, écriture atomique, décision de confiance |
| `spikes/russh-spike` | Spike M1 : ce que russh supporte réellement (voir `RAPPORT.md`) |
| `spikes/libssh-spike` | Spike M1 : libssh 0.12 sur OpenSSL 3.5 (voir `RAPPORT.md`) |
| `spikes/openssh-spike` | Spike M1 : le client OpenSSH comme moteur encadré (voir `RAPPORT.md`) |

## Construire

```sh
cargo test                                  # crates du workspace
cd spikes/russh-spike && scripts/run-all.sh # spike russh, nécessite Docker
```

## Auteur et droit d'auteur

© 2026 aofc. Conçu et programmé par aofc avec Claude. L'auteur et titulaire du droit d'auteur est aofc.

Chaque commit porte la mention `Coded-with: Claude`, ajoutée par le hook `.githooks/commit-msg` (activer avec `git config core.hooksPath .githooks`).

Aucune licence n'est encore accordée : tant qu'elle n'est pas choisie, tous les droits sont réservés.
