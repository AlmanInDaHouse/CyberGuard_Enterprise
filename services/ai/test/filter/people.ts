/**
 * People and companies of nobody (SPEC-038, aifilter_ac_005): common first names crossed with common
 * surnames, and companies invented for the test.
 */
const words = (text: string): string[] => text.split(/\s+/).filter(Boolean);

export const FIRST_NAMES = words(`
  Antonio Carmen Manuel Isabel Francisco Dolores Javier Cristina Alejandro Lucia Fernando Beatriz Rafael
  Silvia Alberto Patricia Enrique Rocio Joaquin Natalia Guillermo Veronica Ignacio Yolanda Gonzalo Alicia
  Roberto Susana Eduardo Angela James Jennifer Michael Elizabeth William Barbara Richard Margaret Christopher
  Jessica Matthew Stephanie Andrew Rebecca Kenneth Deborah Timothy Samantha Mohamed Fatima Giovanni Francesca
  Klaus Ingrid Dmitri Natasha Pierre Camille Joao Beatrice Ahmed Yasmin Wojciech`);

export const SURNAMES = words(`
  Garcia Rodriguez Gonzalez Fernandez Lopez Martinez Sanchez Perez Gomez Jimenez Hernandez Moreno Alvarez
  Romero Gutierrez Navarro Torres Dominguez Vazquez Ramirez Serrano Molina Blanco Suarez Ortega Delgado
  Castillo Iglesias Cortes Guerrero Smith Johnson Williams Brown Jones Miller Davis Wilson Anderson Taylor
  Thompson Robinson Walker Mitchell Phillips Campbell Parker Edwards Stewart Morris Bennett Hughes Schneider
  Hoffmann Ferreira Oliveira Rossi Esposito Dubois Lefebvre Kowalski Ivanov Nguyen`);

/** The names one by one. */
export const COMMON_NAMES = [...new Set([...FIRST_NAMES, ...SURNAMES])];

/** 315 people: each of the 63 first names with five of the 63 surnames, each surname with five of them. */
export const PEOPLE: [string, string][] = FIRST_NAMES.flatMap((first, i) =>
  [0, 11, 23, 37, 51].map((step): [string, string] => [
    first,
    SURNAMES[(i + step) % SURNAMES.length] as string,
  ]),
);

/** Of one word, of two and of three; none is a company's that the author knows of. */
export const COMPANIES = [
  "Qorvandia",
  "Zentrumak",
  "Brivaltia",
  "Oxelmar",
  "Talvenor",
  "Hesprodel",
  "Kuvantia",
  "Mirgolen",
  "Fendralux",
  "Norquilia",
  "Ustravel",
  "Pelagrix",
  "Dovrentis",
  "Yalmenor",
  "Crelvonia",
  "Astubalar",
  "Bodegas Triquelar",
  "Clinica Vostremar",
  "Talleres Quimbrana",
  "Asesoria Peldonar",
  "Transportes Uvrelia",
  "Grupo Zarquimar Norte",
  "Farmacia Olvendral",
  "Inmobiliaria Trescuva",
];
