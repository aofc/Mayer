// Terminal de la fenêtre principale.
//
// Les octets affichés viennent exclusivement du canal ouvert par la
// commande `ouvrir_session`, après passage par filtre-vt côté Rust. La page
// n'a accès à rien d'autre : pas d'API Tauri globale, pas de plugin, pas de
// réseau (voir la CSP dans tauri.conf.json).

import { nonceDisponible } from './nonce-styles.js';
import { Channel, invoke } from './vendor/tauri-api/core.js';
import { Terminal } from './vendor/xterm/xterm.mjs';
import { FitAddon } from './vendor/xterm-addon-fit/addon-fit.mjs';
import { WebglAddon } from './vendor/xterm-addon-webgl/addon-webgl.mjs';

const MESSAGES_BANDEAU_MAX = 20;
const bandeau = document.getElementById('bandeau');

// Texte brut seulement : jamais d'innerHTML avec des données du serveur.
function signaler(texte, alerte = false) {
  const ligne = document.createElement('div');
  ligne.textContent = texte;
  if (alerte) ligne.className = 'alerte';
  bandeau.append(ligne);
  while (bandeau.childElementCount > MESSAGES_BANDEAU_MAX) {
    bandeau.firstElementChild.remove();
  }
  bandeau.scrollTop = bandeau.scrollHeight;
}

if (!nonceDisponible) {
  signaler('Nonce de style absent : l\'affichage du terminal peut être dégradé.', true);
}

const terminal = new Terminal({
  cursorBlink: true,
  fontFamily: 'ui-monospace, Menlo, "DejaVu Sans Mono", Consolas, monospace',
  fontSize: 14,
  // Les liens et la réponse aux requêtes sont l'affaire de filtre-vt et de
  // l'application, pas de la page.
  allowProposedApi: false,
  theme: { background: '#1c1f24', foreground: '#e0e0e0' },
});
const ajustement = new FitAddon();
terminal.loadAddon(ajustement);
terminal.open(document.getElementById('terminal'));

try {
  const webgl = new WebglAddon();
  webgl.onContextLoss(() => {
    webgl.dispose();
    signaler('Contexte WebGL perdu : rendu DOM (couleurs 24 bits non affichées).', true);
  });
  terminal.loadAddon(webgl);
} catch (e) {
  signaler(`WebGL indisponible (${e}) : rendu DOM (couleurs 24 bits non affichées).`, true);
}
ajustement.fit();

// Les appels IPC sont sérialisés : les frappes arrivent dans l'ordre.
let file = Promise.resolve();
function appeler(commande, args) {
  file = file
    .then(() => invoke(commande, args))
    .catch((e) => signaler(`${commande} : ${e}`, true));
  return file;
}

const sortie = new Channel((message) => {
  switch (message.type) {
    case 'octets':
      terminal.write(message.texte);
      break;
    case 'evenement':
      signaler(`filtre-vt : ${message.description}`, message.alerte);
      break;
    case 'fin':
      signaler('Session terminée.');
      break;
  }
});

appeler('ouvrir_session', { sortie, colonnes: terminal.cols, lignes: terminal.rows });
terminal.onData((donnees) => appeler('ecrire', { donnees }));
terminal.onResize(({ cols, rows }) =>
  appeler('redimensionner', { colonnes: cols, lignes: rows }),
);
window.addEventListener('resize', () => ajustement.fit());
terminal.focus();
