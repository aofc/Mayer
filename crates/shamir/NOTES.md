# shamir — notes de conception

Comble l'écart 6 de `crates/coffre/NOTES.md` (« Shamir non implémenté ») :
partage de secret de Shamir, seuil k parmi n, 2 ≤ k ≤ n ≤ 255. La crate n'est
**pas encore branchée** dans `coffre` (voir « Brancher dans coffre » plus bas).

## Construction

- Corps : GF(2^8) = GF(2)[X] / (X^8 + X^4 + X^3 + X + 1), celui d'AES (0x11B).
- Chaque octet du secret est le terme constant d'un polynôme de degré k − 1
  dont les k − 1 autres coefficients sont tirés uniformément (zéro compris :
  c'est la condition du secret parfait). La part d'index x (1..=n) porte p(x)
  pour chaque octet. L'index 0 n'est jamais une part : ce serait le secret.
- Reconstruction : interpolation de Lagrange en 0 à partir des k **premières**
  parts fournies. Si l'on en fournit davantage, chaque part surnuméraire doit
  tomber sur le même polynôme, sinon `PartsIncoherentes` (voir plus bas).

## Temps constant

- `gf256::mul` : huit tours fixes, décisions par masques (`(b & 1).wrapping_neg()`),
  **aucune table** log/exp (dont les accès indexés par un secret fuiraient par
  le cache) et aucun branchement sur les opérandes.
- `gf256::inv` : `a^254` par une chaîne fixe de 11 multiplications. Elle ne
  sert qu'aux coefficients de Lagrange, qui ne dépendent que des index
  (publics) ; elle est malgré tout en temps constant.
- La vérification des parts surnuméraires accumule les différences sans
  sortie anticipée ; seul le verdict final (cohérent ou non) est observable.
- **Non vérifié** : Rust ne garantit pas le temps constant et le code machine
  produit (x86_64, aarch64) n'a pas été inspecté. Un compilateur pourrait en
  principe réintroduire un branchement. À contrôler avant une version livrée
  (inspection de l'assembleur ou outil de type dudect).
- Hors du secret : la longueur du secret, le seuil, les index et le nombre de
  parts fournies sont publics et peuvent influer sur le temps.

## Aléa et effacement

- Coefficients : OpenSSL `RAND_priv_bytes` (aléa des secrets), en un seul
  tirage dans un `Zeroizing<Vec<u8>>`.
- Identifiant du partage (public) : `RAND_bytes`, 16 octets.
- Secret reconstruit, coefficients, polynôme de travail, données des parts et
  parts sérialisées : `Zeroizing`. Le `Debug` d'une `Part` montre identifiant,
  seuil, index et longueur, jamais les données (testé).
- Comme dans `coffre` : pas de tas verrouillé (`mlock`) ici ; cela relève de
  `plateforme`. Une copie du secret d'entrée reste à la charge de l'appelant.

## Format d'une part (v1)

```text
magique     8   "MAYERSHM"
version     u16 = 1            (gros-boutiste)
id_partage  16                 identifiant public commun aux n parts
seuil       u8  2..=255
index       u8  1..=255        (0 refusé)
longueur    u16 1..=1024       (TAILLE_MAX_SECRET, aligné sur coffre)
données     longueur octets
```

Lecture stricte : signature, version, seuil < 2 refusé, index 0 refusé,
longueur hors bornes refusée, troncature refusée, aucun octet superflu.
À la reconstruction : parts de partages différents (`PartagesMelanges`),
seuils ou longueurs incohérents, index en double, parts insuffisantes,
tous refusés. Le nombre total n n'est pas inscrit dans une part (inutile à la
reconstruction ; il ne fuit donc pas). Le test `non_regression_format_v1` fige
les octets.

## Ce que Shamir ne garantit PAS

1. **Aucune intégrité, aucune authenticité.** Le format n'est ni signé ni
   MACé. Une part falsifiée ou corrompue se lit sans erreur et, avec
   exactement k parts, **donne un faux secret sans aucune erreur** (testé :
   `part_fausse_non_detectee_au_seuil_detectee_en_surnombre`). Un adversaire
   qui modifie une part peut même décaler le secret reconstruit d'une valeur
   de son choix (la reconstruction est linéaire) s'il sait quelles autres
   parts seront utilisées, sans connaître le secret.
2. La vérification des parts surnuméraires ne détecte qu'une incohérence ;
   elle ne dit pas quelle part est fausse et ne résiste pas à un adversaire
   qui contrôle assez de parts pour forger un polynôme cohérent.
3. L'identifiant de partage empêche de **mélanger par erreur** deux partages ;
   ce n'est pas une protection contre un adversaire, qui peut le recopier.
4. Pas de confidentialité de la longueur : chaque part révèle la longueur du
   secret.
5. Pas de partage vérifiable (Feldman/Pedersen), pas de renouvellement
   proactif des parts, pas de révocation : une part perdue reste valable tant
   que le secret n'a pas été changé (nouveau partage, nouvel identifiant).
6. La confidentialité tient tant que moins de k parts sont compromises ;
   k − 1 parts ne révèlent rien (secret parfait, testé), mais k parts
   révèlent tout.

## Comment coffre s'en protège (proposition)

Le secret reconstruit ne doit jamais être cru sur parole : il sert de
**facteur** de la KEK. Un faux secret donne une fausse KEK, donc le
désenveloppement AES-256-GCM-SIV de la DEK échoue (`OuvertureRefusee`) avec
une probabilité écrasante (étiquette de 128 bits). L'intégrité vient de l'AEAD du coffre,
pas de Shamir. Il ne faut donc **jamais** utiliser le secret reconstruit
ailleurs (par exemple l'afficher, le réenrôler ou le repartager) avant que
l'ouverture du coffre ait réussi.

## Brancher dans coffre (non fait dans ce lot)

1. Dépendance : `shamir = { path = "../shamir" }` dans `crates/coffre/Cargo.toml`
   (ou, mieux, dans la couche qui implémente les `SourceVerrou`, pour garder
   `coffre` sans dépendance à `shamir`).
2. Une `SourceShamir` implémente `SourceVerrou` pour **un** verrou du coffre :
   - `Phase::Creation` : tire un secret S de 32 octets (`RAND_priv_bytes`),
     `shamir::partager(&S, k, n)`, remet les parts sérialisées
     (`Part::vers_octets`) aux gardiens ou appareils, et rend S comme
     matériau.
   - `Phase::Ouverture` : collecte au moins k parts, les lit
     (`Part::depuis_octets`), `shamir::reconstruire(&parts)` et rend
     `MateriauVerrou::new(secret)` (le type `Zeroizing<Vec<u8>>` est déjà
     celui attendu). Si plus de k parts sont disponibles, toutes les fournir :
     une part corrompue est alors signalée avant même la dérivation.
3. Lier le partage au verrou : utiliser l'`IdPartage` (16 octets) comme
   `IdVerrou` du verrou, pour que la source refuse d'emblée des parts d'un
   autre partage et que l'en-tête du coffre (lié à la KEK) fixe le partage.
4. Comptage des compromissions : aujourd'hui `coffre` voit une part Shamir
   comme **un** verrou (`PartShamirAppareil`, `PartShamirGardeSeparee`).
   Avec un seuil k parmi n, la question de savoir combien de compromissions
   indépendantes représente le verrou reconstruit (1, ou k gardiens
   distincts) est une décision de politique à prendre dans `coffre` ; ce lot
   ne la tranche pas.

## Dépendances

| Crate | Version | Rôle |
|---|---|---|
| `openssl` (feature `vendored`) | `=0.10.82` | `RAND_priv_bytes`, `RAND_bytes` ; même crate et même build qu'en `coffre`, donc aucune bibliothèque crypto en plus dans le binaire |
| `openssl-src` | `=300.5.5` | Épinglage sur OpenSSL 3.5.5 LTS, comme `coffre` (le test `version_openssl_lts` le vérifie) |
| `zeroize` | `=1.9.2` | `Zeroizing` sur secrets, coefficients et parts |
| `proptest` (dev) | `=1.12.0` | Tests de propriétés, déjà utilisé par `coffre` et `filtre-vt` |

Aucune autre crate cryptographique, même en test : l'implémentation de
référence du test croisé est écrite dans `src/tests.rs` (tables log/exp de
générateur 0x03, évaluation par puissances, interpolation par divisions ;
volontairement différente du code testé). Seul ajout au `Cargo.lock` : le
paquet `shamir` lui-même.

## Tests

- Vecteurs calculés à la main à partir de FIPS-197 §4.2 (produits dans
  GF(2^8), inverse de 0x53), partages k = 2 et k = 3 à coefficients imposés,
  octets figés du format v1.
- Exhaustifs : inverse de chaque élément ; multiplication identique à la
  référence sur les 65 536 couples ; pour k = 2, chaque part est uniforme quel
  que soit le secret ; tous les sous-ensembles de parts pour n ≤ 6.
- proptest : toute combinaison de k parts dans un ordre quelconque
  reconstruit (aussi après sérialisation), k − 1 parts sont refusées ;
  k − 1 parts sont compatibles avec **n'importe quel** secret candidat (une
  k-ième part forgée par la référence le reconstruit) ; parts et
  reconstruction identiques à la référence ; lecture sans panique et
  canonique.
- Bornes : 255 parmi 255, secret de 1024 octets ; refus de tous les
  paramètres et formats invalides.
- Non vérifié : compilation macOS et Windows (OpenSSL vendu compile du C,
  `cargo check` croisé impossible dans le bac à sable, comme pour `coffre`) ;
  temps constant au niveau machine (voir plus haut).
