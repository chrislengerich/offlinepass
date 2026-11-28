/**
 * lib/route.js — THE ACTION-CLICK ROUTER (pure; the T8 matrix pins it).
 *
 * The toolbar click's destination, decided by the MODE and the pairing
 * state:
 *  - full: the vault surface (popup.html) regardless of the pairing —
 *    its own setup gate walks the first run (the remote, the keys).
 *  - paste + paired: the scan window (the paste flow).
 *  - paste + UNPAIRED: the POPUP — the mode picker is the first surface
 *    (the measured UX: the first-run click landed on pairing before the
 *    user ever saw the mode choice; the popup carries the mode bar AND
 *    the pair button, and the pairing preserves the ?tab= target).
 *
 * The fill target (?tab=) travels as the query — the destination pages
 * capture it (the popup's openWindow already does; the full mode's
 * direct open passes it from bg).
 */
export function routePage(mode, paired) {
  if (mode === "full") return "popup.html";
  return paired ? "scan.html" : "popup.html";
}
