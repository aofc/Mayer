# plateforme — notes

## Windows (lot plateforme-windows)

Fichiers : `src/natif/memoire_windows.rs`, `ipc_windows.rs`,
`appelant_windows.rs`, `securite_windows.rs` (outils communs : SID d'un
jeton, propriétaire d'un objet, chaînes UTF-16). Câblage `cfg(windows)` dans
`src/natif/mod.rs`.

**Rien de ce code n'a été exécuté** : écrit et vérifié sous Linux par
`cargo check` / `cargo clippy -D warnings` pour `x86_64-pc-windows-msvc`. Les
tests (`#[cfg(test)]` de ces fichiers) tourneront en CI Windows.

### Dépendance

- `windows-sys = "=0.61.2"` : liaisons officielles Microsoft, déclarations
  seules (aucun code exécuté à l'import), déjà présente au verrou. Modules :
  - `Win32_Foundation` : HANDLE, codes d'erreur, LocalFree ;
  - `Win32_Security`, `Win32_Security_Authorization` : jeton (TokenUser),
    EqualSid, SDDL ↔ descripteur, GetSecurityInfo ;
  - `Win32_Storage_FileSystem` : CreateFileW, drapeaux de tube et SQOS ;
  - `Win32_System_Pipes`, `Win32_System_IO` : tube nommé (ConnectNamedPipe
    exige le type OVERLAPPED de `IO`, passé nul) ;
  - `Win32_System_Threading` : OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW ;
  - `Win32_System_Memory`, `Win32_System_SystemInformation` : VirtualLock,
    taille de page ;
  - `Win32_System_Diagnostics_Debug`, `Win32_System_ErrorReporting` :
    SetErrorMode, WerAddExcludedApplication.

### ProtectionMemoire

- `verrouiller` : VirtualLock (limité par l'ensemble de travail minimal ; non
  agrandi automatiquement).
- `interdire_vidages` rapporte chaque mesure séparément (`false` = échec,
  `Err` seulement si aucune ne passe) :
  - `vidage_noyau_desactive` ← `SetErrorMode(| SEM_NOGPFAULTERRORBOX)`, relu
    par GetErrorMode (documenté : WER n'est pas invoqué au plantage) ;
  - `exclusion_rapport_erreurs` ← `WerAddExcludedApplication(exe, FALSE)`.
    **Persistant** (HKCU, survit au processus et à la désinstallation) ;
    choisi parce que c'est l'API documentée demandée. À revoir si l'on préfère
    le faire à l'installation.
  - `non_tracable` : toujours `false` (un processus du même utilisateur peut
    ouvrir le nôtre et le vider ; relève de l'isolation).
- Non vérifié : effet réel sur les vidages locaux configurés par un
  administrateur (`LocalDumps`) ou un débogueur JIT (AeDebug).

### TransportIpc

- Nom `\\.\pipe\mayer-<SID utilisateur>-<point>`.
- SDDL `O:<SID>D:P(A;;GA;;;<SID>)` : propriétaire et seule ACE = l'utilisateur
  courant (ni SYSTEM ni Administrateurs), DACL protégée.
- `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE` à la première
  instance ; une instance d'attente existe en permanence tant que l'écouteur
  vit (la suivante est créée avant de rendre la connexion acceptée ; en cas
  d'échec, l'écouteur passe hors service plutôt que de recréer le nom sans
  garantie).
- Client : `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (pas
  d'emprunt d'identité par le serveur), puis refus si le propriétaire du tube
  n'est pas l'utilisateur courant (squat du nom par un autre compte).
- E/S synchrones : `accepter` bloque ; lecture et écriture simultanées sur une
  même connexion sont sérialisées par le système.
- Non testable sans réseau Windows : le rejet effectif des clients distants.

### IdentificationAppelant

- PID du pair : GetNamedPipeInfo indique l'extrémité tenue, puis
  GetNamedPipeClientProcessId (serveur) ou GetNamedPipeServerProcessId
  (client).
- OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) → image
  (QueryFullProcessImageNameW) et jeton (TokenUser) comparé au nôtre.
- Échec fermé : processus inaccessible, jeton illisible (p. ex. pair élevé vu
  d'un processus non élevé) ou autre compte → `AppelantNonIdentifiable`.
- `uid`/`gid` : `None` ; `signature` : `NonVerifiee` (Authenticode relève de
  `SignatureLocale`, non implémentée).
- Limite : course sur la réutilisation du PID entre la lecture du PID et
  OpenProcess (comme SO_PEERCRED sans pidfd).
