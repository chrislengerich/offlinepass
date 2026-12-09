/**
 * THE VAULT LOGIC (the pure, the node-testable): the envelope's shape,
 * the item upsert/tombstone/rev — the JS twin of the Android's
 * VaultMerge rules (the uuid-keyed, the newer-modifyTime-wins).
 *
 * The envelope's shape = the Proton Pass JSON export envelope extended
 * with the sync bookkeeping: {rev, deviceId, deletedItemUuids,
 * vaults: {local: {items: [ProtonItem...]}}}.
 */

export function parseEnvelope(text) {
  const env = JSON.parse(text);
  if (!env.vaults?.local) throw new Error("no vaults.local in the envelope");
  return env;
}

export function serialize(env) { return JSON.stringify(env); }

export function items(env) {
  return env.vaults.local.items || [];
}

export function listSummary(env) {
  return items(env)
    .filter((it) => !(env.deletedItemUuids || []).includes(it.data.metadata.itemUuid))
    .map((it) => ({
      uuid: it.data.metadata.itemUuid,
      name: it.data.metadata.name,
      username: it.data.content.itemUsername,
      modifyTime: it.data.content.modifyTime ?? 0,
    }))
    .sort((a, b) => (b.modifyTime - a.modifyTime) || a.name.localeCompare(b.name));
}

export function findItem(env, uuid) {
  return items(env).find((it) => it.data.metadata.itemUuid === uuid) || null;
}

/** The upsert: the uuid-keyed, the modifyTime = NOW (the edit wins —
 *  the same stamp rule the Android's save applies). The rev bumps. */
export function upsertItem(env, item) {
  const uuid = item.data.metadata.itemUuid ||
    ("ext-" + crypto.randomUUID());
  item.data.metadata.itemUuid = uuid;
  item.data.content.modifyTime = Math.floor(Date.now() / 1000);
  if (!item.itemId) item.itemId = uuid;
  if (!item.shareId) item.shareId = "local";
  if (item.state === undefined) item.state = 1;
  const list = items(env);
  const idx = list.findIndex((it) => it.data.metadata.itemUuid === uuid);
  if (idx >= 0) list[idx] = item; else list.push(item);
  env.vaults.local.items = list;
  env.rev = (env.rev || 0) + 1;
  // The resurrection: the tombstone cleared (the entry re-added).
  env.deletedItemUuids = (env.deletedItemUuids || []).filter((u) => u !== uuid);
  return env;
}

/** The tombstone: the entry marked deleted; the list pruned; the rev
 *  bumps. The delete survives the merges (the same rule). */
export function tombstone(env, uuid) {
  env.deletedItemUuids = [...(env.deletedItemUuids || []), uuid];
  env.vaults.local.items = items(env)
    .filter((it) => it.data.metadata.itemUuid !== uuid);
  env.rev = (env.rev || 0) + 1;
  return env;
}

/** THE SITE+IDENTITY UPSERT MATCH (the Android upsertMatch rule's port,
 *  extracted from the popup so the tests pin it): the SITE = the url-
 *  host overlap (the dot-boundary rule — the LpMatch's hostOf rides in
 *  as the argument: the pure module can't hold the browser global), the
 *  IDENTITY = the username-first trimmed equality (the email when the
 *  username is blank). The password NEVER gates the match — a changed
 *  password on the same login = the update, not a duplicate. No
 *  identity = no target (a blank form can't collide). */
export function findUpsertTarget(env, newItem, hostOf) {
  const hosts = (newItem.data.content.urls || [])
    .map((u) => hostOf(u)).filter(Boolean);
  const identity = (newItem.data.content.itemUsername ||
    newItem.data.content.itemEmail || "").trim();
  if (!identity) return null;
  return items(env).find((ex) => {
    if ((env.deletedItemUuids || []).includes(ex.data?.metadata?.itemUuid)) return false;
    const exHosts = (ex.data?.content?.urls || [])
      .map((u) => hostOf(u)).filter(Boolean);
    const siteMatch = hosts.some((h) =>
      exHosts.some((eh) => eh && (eh === h || eh.endsWith("." + h) || h.endsWith("." + eh))));
    if (!siteMatch) return false;
    const exIdentity = (ex.data?.content?.itemUsername ||
      ex.data?.content?.itemEmail || "").trim();
    return exIdentity === identity;
  }) || null;
}

/** THE SL LINK MARKER (the Android's ONE predicate, ported —
 *  VaultSession.isSimpleLoginUrl): the URL's PARSED host (www-stripped)
 *  == app.simplelogin.io — the exact host, not a substring (the
 *  substring matched more and hid the honest no). The schemeless urls
 *  decline the same way the Android's java.net.URI declines them (the
 *  host parses null → false). */
export function isSimpleLoginUrl(url) {
  try {
    return new URL(String(url || "").trim()).hostname
      .replace(/^www\./, "") === "app.simplelogin.io";
  } catch (e) { return false; }
}

/** THE SL LINK ITEM over the manifest's metas (the extension's shape —
 *  the Android's simpleLoginItem runs the same predicate over the
 *  items): the linked state's carrier. */
export function findSimpleLoginEntry(manifest) {
  return (manifest || []).find((m) =>
    (m.urls || []).some((u) => isSimpleLoginUrl(u))) || null;
}

/** THE SL LINK ITEM over the RAW ENV (the write-side lookup): the
 *  freshly decrypted envelope is the AUTHORITATIVE source for the
 *  relink's uuid reuse — the session's cached manifest may be null
 *  (the Setup opens before the sheet's touch) or stale, and a wrong
 *  uuid here mints a DUPLICATE SL item whose old key the alias chain
 *  might pick up. The TOMBSTONED item does NOT report — the deletion
 *  intent stands (the Android's parity: a tombstoned item is gone from
 *  the items list, so a relink mints a FRESH uuid; upsertItem's
 *  tombstone-clear would undo the user's delete). */
export function findSimpleLoginRawItem(env) {
  const deleted = new Set((env?.deletedItemUuids) || []);
  return ((env?.vaults?.local?.items) || [])
    .find((it) => !deleted.has(it.data?.metadata?.itemUuid) &&
      (it.data?.content?.urls || []).some((u) => isSimpleLoginUrl(u))) || null;
}

/** THE DETAIL SAVE'S FIELD MAP (extracted from the popup): the edits
 *  land on the RAW item — the name falls back to the item's OWN (a
 *  blanked field is not a rename), the urls/totpUri arrive already
 *  shaped (the caller's split/trim), the modifyTime stamps NOW (the
 *  LWW — the same rule upsertItem applies; a direct mutation needs the
 *  manual stamp). [now] = the test seam. */
export function applyEdits(target, edits, now = Math.floor(Date.now() / 1000)) {
  if (edits.name !== undefined) {
    target.data.metadata.name = edits.name || target.data.metadata.name;
  }
  if (edits.username !== undefined) target.data.content.itemUsername = edits.username;
  if (edits.email !== undefined) target.data.content.itemEmail = edits.email;
  if (edits.urls !== undefined) target.data.content.urls = edits.urls;
  if (edits.password !== undefined) target.data.content.password = edits.password;
  if (edits.note !== undefined) target.data.metadata.note = edits.note;
  if (edits.totpUri !== undefined) target.data.content.totpUri = edits.totpUri;
  target.data.content.modifyTime = now;
  return target;
}

/** THE ADD-ENTRY'S BUILDER (the Android's AddEntryScreen shape): the
 *  name = the URL's host (the caller's hostOf decision), the uuid
 *  stays blank — upsertItem assigns it. The passkeys/extraFields/
 *  platformSpecific ride the Proton shape the app page's save uses. */
export function newLoginItem({ name = "", username = "", email = "",
  password = "", urls = [], note = "", totpUri = "" } = {}) {
  return {
    itemId: "", shareId: "local", state: 1,
    data: { type: "login",
      metadata: { name, itemUuid: "", note },
      content: {
        itemUsername: username, itemEmail: email, password,
        urls, totpUri, passkeys: [], modifyTime: 0,
      },
      extraFields: [], platformSpecific: {},
    },
  };
}

/** The union-merge — the exact port of the Android's VaultMerge
 *  unionMerge: the item-uuid union in envelope order (the older's
 *  copies first, then the newer's), the ITEM-LEVEL modifyTime deciding
 *  same-uuid conflicts with the newer-envelope copy winning ties, the
 *  tombstones' union, the removed-device-ids' union, the paired-device
 *  records merged by keyId with the newer envelope's copy winning,
 *  unknown envelope fields passed through older-then-newer, and the
 *  final displayName sort. [mine]/[theirs] = the OBJECTS (the callers
 *  pass parsed envelopes); the result = the OBJECT (the parse/serialize
 *  stays the caller's). */
export function unionMerge(mine, theirs) {
  const newerIs = (theirs.rev || 0) > (mine.rev || 0) ? theirs : mine;
  const olderIs = newerIs === theirs ? mine : theirs;
  const rev = Math.max(mine.rev || 0, theirs.rev || 0) + 1;

  const itemsOf = (env) => env?.vaults?.local?.items || [];
  const uuidOf = (it) => it.data?.metadata?.itemUuid;
  const mtimeOf = (it) => it.data?.content?.modifyTime ?? it.data?.modifyTime ?? 0;

  const byUuid = new Map();
  const addAll = (env, isNewer) => {
    for (const it of itemsOf(env)) {
      const uuid = uuidOf(it);
      if (!uuid) continue;
      const existing = byUuid.get(uuid);
      if (!existing) { byUuid.set(uuid, it); continue; }
      const a = mtimeOf(existing), b = mtimeOf(it);
      if (b > a || (b === a && isNewer)) byUuid.set(uuid, it);
    }
  };
  addAll(olderIs, false);
  addAll(newerIs, true);

  const deleted = new Set([
    ...(newerIs.deletedItemUuids || []), ...(olderIs.deletedItemUuids || [])]);
  const removedDevices = new Set([
    ...(newerIs.removedDeviceIds || []), ...(olderIs.removedDeviceIds || [])]);

  const devices = new Map();
  for (const env of [olderIs, newerIs]) {
    for (const d of env.devices || []) {
      const key = d.keyId ?? d.id;
      if (key != null) devices.set(key, d);
    }
  }
  const mergedDevices = [...devices.values()]
    .filter((d) => !removedDevices.has(d.keyId ?? d.id));

  const items = [...byUuid.values()]
    .filter((it) => !deleted.has(uuidOf(it)));
  const nameOf = (it) => (it.data?.metadata?.name || "").toLowerCase();
  items.sort((a, b) => nameOf(a).localeCompare(nameOf(b)));

  const KNOWN = new Set(["rev", "deviceId", "deletedItemUuids",
    "removedDeviceIds", "devices", "vaults"]);
  const out = {};
  for (const k of Object.keys({ ...olderIs, ...newerIs })) {
    if (!KNOWN.has(k)) {
      out[k] = newerIs[k] !== undefined ? newerIs[k] : olderIs[k];
    }
  }
  out.rev = rev;
  out.deviceId = newerIs.deviceId || olderIs.deviceId;
  out.deletedItemUuids = [...deleted];
  if (newerIs.removedDeviceIds || olderIs.removedDeviceIds) {
    out.removedDeviceIds = [...removedDevices];
  }
  if (newerIs.devices || olderIs.devices) {
    out.devices = mergedDevices;
  }
  out.vaults = { local: { items } };
  return out;
}

