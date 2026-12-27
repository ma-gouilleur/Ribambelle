// Choix de l'analyste (options d'une tâche, choix d'export), gardés dans l'onglet par dossier et par place : une page qui se relit
// n'en change aucun, la quitter non plus, et recharger le navigateur remet les valeurs par défaut
//. Gardés ici et non avec les filtres d'une page : la barre d'une ligne dépliée
// revient après ses propres données, et une case peut être absente de la page un moment.
const kept = new Map();

// Objet des choix de cette place, à lire et à changer directement ; initial : valeurs par défaut.
export function remembered(caseId, place, initial) {
  const key = JSON.stringify([caseId, place]);
  if (!kept.has(key)) kept.set(key, structuredClone(initial));
  return kept.get(key);
}
