/**
 * lib/route.js — THE ACTION-CLICK ROUTER (pure; the T8 matrix pins it).
 *
 * The toolbar click's destination, decided by the MODE and the pairing
 * state:
 *  - paste (the DEFAULT — no mode stored reads paste): the paired key
 *    goes to the scan window (the paste flow), the unpaired to pairing.
 *  - full: the vault surface (popup.html) regardless of the pairing —
 *    its own setup gate walks the first run (the remote, the keys).
 *
 * The fill target (?tab=) travels as the query — the destination pages
 * capture it (the popup's openWindow already does; the full mode's
 * direct open passes it from bg).
 */
export function routePage(mode, paired) {
  if (mode === "full") return "popup.html";
  return paired ? "scan.html" : "pair.html";
}
