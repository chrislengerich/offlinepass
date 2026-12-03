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

