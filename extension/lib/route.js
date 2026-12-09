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

// -- THE SURFACE'S TRACKING (the single-instance, permission-free) ----------
//
// THE MEASURED BUG: the old single-instance scan matched the open
// surface by tab.url — but the manifest carries NO tabs permission, so
// windows.getAll({populate:true}) returns Tab objects whose url is
// UNDEFINED for every tab except the one activeTab-granted tab of this
// very click. The scan never matched; every toolbar click RECREATED
// the window. The fix tracks the created window's id in
// chrome.storage.session (it survives the MV3 worker's cold-starts and
// dies with the browser — the same lifetime as the window ids; no new
// permissions). The toolbar click = "open or focus THE surface"; the
// in-page popup.html navigations focus only their own page kind.

/** The focus with the RESTORE: the plain {focused:true} does not
 *  un-minimize a window — the state must go normal first. Returns
 *  "focused" | "missing" (the stale id — the window was closed). */
export async function focusSurface(win, windowId) {
  let w = null;
  try { w = await win.get(windowId); } catch (e) { return "missing"; }
  if (!w) return "missing";
  const patch = { focused: true };
  if (w.state === "minimized") patch.state = "normal";
  await win.update(windowId, patch);
  return "focused";
}

export const SURFACE_KEY = "surface";

/** The open-or-focus for the in-page navigations (the scan window's
 *  menu link, the onboarding's return): the tracked surface focuses
 *  ONLY when it is the same page kind (the scan window linking to the
 *  popup must NOT focus itself); a stale id clears; otherwise the
 *  caller's create runs and its window is tracked. `page` = the page
 *  file this navigation targets; null = any surface (the toolbar's
 *  rule). */
export async function focusOrOpenSurface(chromeLike, page, create) {
  const { [SURFACE_KEY]: surface } = await chromeLike.storage.session.get(SURFACE_KEY);
  if (surface && surface.id != null) {
    if ((page == null || surface.page === page) &&
        await focusSurface(chromeLike.windows, surface.id) === "focused") {
      return "focused";
    }
    await chromeLike.storage.session.remove(SURFACE_KEY);
  }
  const created = await create();
  if (created && created.id != null) {
    await chromeLike.storage.session.set({ [SURFACE_KEY]: { id: created.id, page } });
  }
  return "created";
}
