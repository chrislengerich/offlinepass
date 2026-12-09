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
// permissions) — now the LEDGER (the list: every surface window rides
// it, the windows.onRemoved event prunes the closed ones the moment
// they close). The toolbar click = "open or focus THE surface"; the
// in-page popup.html navigations focus only their own page kind.

export const SURFACE_KEY = "surfaces";

// THE LEDGER (the list shape — the single-slot design's holes: the
// popup's openWindow created scan windows UNTRACKED while the slot
// pointed at the now-closed popup, so every toolbar click after a
// "Scan a paste" recreated the window; the closed surfaces' ids were
// pruned only lazily, on a click's probe; and each new create
// overwrote the last surface's record). EVERY extension surface
// window rides the list, dead ids prune as discovered (the click's
// walk AND the windows.onRemoved event — the list self-heals the
// moment any surface closes, no lazy probing between).

async function readSurfaces(chromeLike) {
  const { [SURFACE_KEY]: surfaces } = await chromeLike.storage.session.get(SURFACE_KEY);
  return Array.isArray(surfaces) ? surfaces : [];
}

async function writeSurfaces(chromeLike, surfaces) {
  if (surfaces.length) {
    await chromeLike.storage.session.set({ [SURFACE_KEY]: surfaces });
  } else {
    await chromeLike.storage.session.remove(SURFACE_KEY);
  }
}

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

/** THE CLICK'S WALK: the first ALIVE tracked window focuses (any page
 *  kind — the toolbar's rule: "surface the open one"); the dead ids
 *  prune as the walk finds them. Returns "focused" | "none". */
export async function focusTrackedSurface(chromeLike) {
  const surfaces = await readSurfaces(chromeLike);
  const alive = [];
  let result = "none";
  for (const s of surfaces) {
    if (s.id == null) continue;
    if (result === "none" &&
        await focusSurface(chromeLike.windows, s.id) === "focused") {
      result = "focused";
      alive.push(s);
    } else if (result === "focused") {
      alive.push(s); // the already-focused: the rest stay recorded
    } else {
      /* the dead id: dropped (the prune) */
    }
  }
  await writeSurfaces(chromeLike, alive);
  return result;
}

/** THE RECORD: a created surface window joins the ledger (the bg's
 *  create, the popup's openWindow, the onboard's spawns — every
 *  windows.create of an EXT page). */
export async function trackSurface(chromeLike, created, page) {
  if (!created || created.id == null) return;
  const surfaces = await readSurfaces(chromeLike);
  surfaces.push({ id: created.id, page: page ?? null });
  await writeSurfaces(chromeLike, surfaces);
}

/** THE SELF-HEAL: a closed window leaves the ledger (the
 *  windows.onRemoved's handler — the event wakes the worker). Returns
 *  whether the closed window WAS a tracked surface — the caller's
 *  release decision (the card dies with the surface's page). */
export async function pruneSurface(chromeLike, windowId) {
  const surfaces = await readSurfaces(chromeLike);
  const next = surfaces.filter((s) => s.id !== windowId);
  if (next.length !== surfaces.length) {
    await writeSurfaces(chromeLike, next);
    return true;
  }
  return false;
}

/** The open-or-focus for the in-page navigations (the scan window's
 *  menu link, the onboarding's return): the tracked surface focuses
 *  ONLY when it is the same page kind (the scan window linking to the
 *  popup must NOT focus itself); otherwise the caller's create runs —
 *  and the dead ids prune BEFORE the append (the ledger never keeps a
 *  corpse next to the fresh record). `page` = the page file this
 *  navigation targets; null = any surface (the toolbar's rule). */
export async function focusOrOpenSurface(chromeLike, page, create) {
  const surfaces = await readSurfaces(chromeLike);
  for (const s of surfaces) {
    if (s.id == null) continue;
    if ((page == null || s.page === page) &&
        await focusSurface(chromeLike.windows, s.id) === "focused") {
      return "focused";
    }
  }
  // THE NOT-FOCUSED PATH: probe the ledger, keep the alive, drop the
  // dead, append the create's window.
  const kept = [];
  for (const s of surfaces) {
    if (s.id == null) continue;
    try { await chromeLike.windows.get(s.id); kept.push(s); }
    catch (e) { /* the dead: dropped */ }
  }
  const created = await create();
  kept.push({ id: created?.id, page: page ?? null });
  await writeSurfaces(chromeLike, kept);
  return "created";
}
