// Permet à xterm.js de créer ses éléments <style> sous une CSP sans
// 'unsafe-inline'.
//
// xterm.js injecte des feuilles de style dynamiques (barre de défilement,
// dimensions, thème). La CSP n'autorise que les styles du dossier de
// l'application et ceux qui portent le nonce que Tauri tire au hasard à
// chaque chargement de la page. On lit ce nonce sur le <style> vide
// #porteur-nonce et on le pose sur chaque <style> créé ensuite par la page.
//
// Limite : les attributs style="…" posés par setAttribute (utilisés par le
// rendu DOM de xterm.js pour les couleurs 24 bits) restent bloqués ; le
// rendu WebGL, utilisé par défaut, n'en a pas besoin. Voir NOTES.md.

const porteur = document.getElementById('porteur-nonce');
const nonce = porteur ? porteur.nonce : '';

export const nonceDisponible = Boolean(nonce);

if (nonceDisponible) {
  const creerOriginal = document.createElement.bind(document);
  document.createElement = function (nom, options) {
    const element = creerOriginal(nom, options);
    if (String(nom).toLowerCase() === 'style') {
      element.nonce = nonce;
    }
    return element;
  };
}
