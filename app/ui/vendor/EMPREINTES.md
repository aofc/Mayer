# Fichiers tiers vendorés

Copiés tels quels (aucune modification) depuis les paquets npm officiels,
téléchargés depuis `registry.npmjs.org`. L'intégrité de chaque archive a été
vérifiée contre le champ `dist.integrity` (SHA-512) publié par le registre,
puis les fichiers ci-dessous ont été extraits. Aucun CDN, aucun chargement
distant : la page ne charge que ces fichiers.

| Paquet | Version | Licence | Intégrité de l'archive (npm) |
|---|---|---|---|
| `@xterm/xterm` | 6.0.0 | MIT (`xterm/LICENSE`) | `sha512-TQwDdQGtwwDt+2cgKDLn0IRaSxYu1tSUjgKarSDkUM0ZNiSRXFpjxEsvc/Zgc5kq5omJ+V0a8/kIM2WD3sMOYg==` |
| `@xterm/addon-fit` | 0.11.0 | MIT (`xterm-addon-fit/LICENSE`) | `sha512-jYcgT6xtVYhnhgxh3QgYDnnNMYTcf8ElbxxFzX0IZo+vabQqSPAjC3c1wJrKB5E19VwQei89QCiZZP86DCPF7g==` |
| `@xterm/addon-webgl` | 0.19.0 | MIT (`xterm-addon-webgl/LICENSE`) | `sha512-b3fMOsyLVuCeNJWxolACEUED0vm7qC0cy4wRvf3oURSzDTYVQiGPhTnhWZwIHdvC48Y+oLhvYXnY4XDXPoJo6A==` |
| `@tauri-apps/api` | 2.13.0 (même version que la crate `tauri`) | Apache-2.0 ou MIT (`tauri-api/LICENSE-*`) ; `tslib` : 0BSD, licence en tête du fichier | `sha512-O0uLpOZcFxbHMtkSv8sE6WNTuoUu4pOHtKQn0R6GPAFNJaOgaFa+LrR3emw1jRWA9ebVC8PZUS3Q2p881yFNrA==` |

Fichiers retenus : les modules ES (`lib/*.mjs`) et `css/xterm.css` ; de
`@tauri-apps/api`, seulement `core.js` (invoke, Channel) et son unique import
`external/tslib/tslib.es6.js`. Les cartes de sources (`.map`) ne sont pas
copiées.

## SHA-256 des fichiers

Vérifier avec `cd app/ui/vendor && sha256sum -c` en collant le bloc :

```
b336ec65a086c056d4804b3d4c2347da5663d3f23c3f25be866467bd8857ad59  xterm/xterm.mjs
854a7c0fb70e8b1a083c16797ab827299fb18744f5ad34f227b48337e33293c6  xterm/xterm.css
b569f629d00f2626a8100df2a1798210535621e42164dfd426a6fe5aac7b0ccd  xterm/LICENSE
2d87e1bddc73be9111de8beee5370c3bb7aac9c94e18e6f245f02ca741ef1769  xterm-addon-fit/addon-fit.mjs
e256f01188af527e4d06d21d06fbf785ae9c50d4b328bf03cbe0ba7f0aa4228f  xterm-addon-fit/LICENSE
5ac2cbbb8a861ba99176eda0ee91f10c08de32d091e3488edf699ad111131ebb  xterm-addon-webgl/addon-webgl.mjs
21b975c39532001d431dc3b2c29fbff691d83f370833a66b54698bda290fde0e  xterm-addon-webgl/LICENSE
956eba26ffeb23576f29f70813c272c2915722b3b19bf00f86718c335b313da0  tauri-api/core.js
88571c39817ebe327cfb45cf2d5ff9e68c544523d526f09ac2cc99acfc8fcf1b  tauri-api/external/tslib/tslib.es6.js
0d542e0c8804e39aa7f37eb00da5a762149dc682d7829451287e11b938e94594  tauri-api/LICENSE-APACHE-2.0
9dd42ea92cff2ede5cd477cbfcce051b2d0115c0ac7f368ee88cb545055dff1d  tauri-api/LICENSE-MIT
```

## Mettre à jour

1. `curl -O https://registry.npmjs.org/<paquet>/-/<nom>-<version>.tgz`
2. comparer `sha512-$(openssl dgst -sha512 -binary <archive> | base64 -w0)`
   au `dist.integrity` de `https://registry.npmjs.org/<paquet>/<version>` ;
3. extraire dans un dossier vide, copier les mêmes fichiers, mettre à jour
   ce tableau et les SHA-256 ;
4. `@tauri-apps/api` doit suivre la version de la crate `tauri` (Cargo.toml) ;
5. revérifier que les nouveaux fichiers n'utilisent ni `eval`, ni
   `new Function`, ni chargement réseau (`fetch`, `Worker`, `WebSocket`).
