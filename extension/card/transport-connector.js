/**
 * card/transport-connector.js - THE SMART CARD CONNECTOR TRANSPORT (the
 * ChromeOS route): rides the Google-maintained Smart Card Connector app
 * (the PC/SC provider on ChromeOS) through Google's OFFICIAL client
 * library (the vendored ES module).
 *
 * THE RESPONSES = THE SENT-BACK MESSAGES (the Google's docs - the model
 * the callback-based client got wrong): the Connector answers each
 * request with a SEPARATE response message delivered to our
 * extension's onMessageExternal listener, matched by the request_id.
 * The PONG = the same shape (no request_id - the single in-flight ping).
 *
 * Exposes the SAME { xfrBlock(apdu) } interface the WebUSB Ccid
 * transport exposes - the OpenPGP APDU layer sits on either unchanged.
 */
// THE LAZY LIB IMPORT: the closure-based client lib executes
// browser-only top-level code (the self/navigator probes) - the static
// import breaks the node-harness tests touching the card chain. Loaded
// on the first use instead.
let GoogleSmartCard = null;
async function lib() {
  if (!GoogleSmartCard) {
    const mod = await import("../lib/google-smart-card-client-library.js");
    // The namespace's access: the module's export AND the IIFE's global
    // (the export's binding can evaluate before the IIFE's set lands).
    GoogleSmartCard = mod.GoogleSmartCard || globalThis.GoogleSmartCard || null;
    if (!GoogleSmartCard) {
      throw new Error("the client library loaded but GoogleSmartCard is " +
        "not set — the lib's globals: goog=" + !!globalThis.goog +
        " GSC=" + !!globalThis.GoogleSmartCard);
    }
  }
  return GoogleSmartCard;
}

export const CONNECTOR_APP_ID = "khpfeaanjngmcnplbdlpegiifgpfgdco";

// THE READER-PICK HOOK (the pinPromptHook pattern): the UI surfaces set
// it. It receives the DEC-capable candidates [{reader, serial}] when
// the bus carries more than one and returns the chosen {reader, serial}
// or null (declined). The onboard's hook = the touch-pick (the OTP
// capture) with the serial buttons; the popup's = the serial buttons.
let readerPickHook = null;
export function setReaderPickHook(fn) { readerPickHook = fn; }
function getReaderPickHook() { return readerPickHook; }

/** THE LIFECYCLE TOGGLE: the extension enables the Connector when the
 *  card ops are needed and disables it after - a disabled extension's
 *  interfaces are released, so the OS's pcscd (the Linux container's
 *  gpg) reclaims the CCID interface between uses. Requires the
 *  "management" permission. */
export async function connectorEnabled() {
  if (typeof chrome === "undefined" || !chrome.management) return false;
  try {
    const info = await chrome.management.get(CONNECTOR_APP_ID);
    return !!info.enabled;
  } catch (e) { return false; } // not installed = not enabled
}

export async function setConnectorEnabled(enabled) {
  if (typeof chrome === "undefined" || !chrome.management) return false;
  try {
    await chrome.management.setEnabled(CONNECTOR_APP_ID, enabled);
    return true;
  } catch (e) { return false; }
}
const CLIENT_TITLE = "offlinepass";

const SCARD_SHARE_SHARED = 2;
const SCARD_PROTOCOL_T0 = 1;
const SCARD_PROTOCOL_T1 = 2;
const SCARD_PROTOCOL_ANY = SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1;
const SCARD_PCI_T0 = [0x00, 0x01, 0x00];
const SCARD_PCI_T1 = [0x00, 0x02, 0x00];
const SCARD_LEAVE_CARD = 0;

function pcscError(rv) {
  const names = {
    0x80100001: "SCARD_E_CANCELLED", 0x80100002: "SCARD_E_NO_ACCESS",
    0x80100005: "SCARD_E_NO_SMARTCARD", 0x80100006: "SCARD_E_NO_READERS",
    0x80100007: "SCARD_E_COMM_LOST", 0x8010000b: "SCARD_W_UNRESPONSIVE_CARD",
    0x80100011: "SCARD_E_READER_UNAVAILABLE", 0x80100016: "SCARD_E_SHARING_VIOLATION",
    0x8010001d: "SCARD_E_NO_SERVICE", 0x8010001e: "SCARD_E_SERVICE_STOPPED",
  };
  return names[rv] || ("0x" + (rv >>> 0).toString(16));
}

function parseReaders(raw) {
  if (typeof raw === "string") return raw.split("\0").filter((r) => r.length > 0);
  if (Array.isArray(raw) && raw.every((x) => typeof x === "string")) return raw;
  if (Array.isArray(raw)) {
    return String.fromCharCode(...raw).split("\0").filter((r) => r.length > 0);
  }
  return [];
}

/** THE PONG's LISTENER: the Connector answers the ping with the pong =
 *  the sent-back message (no request_id - the single in-flight ping). */
let pendingPong = null;
// THE GUARD: the node-harness imports this module without chrome - the
// listener registers only where the messaging API exists.
if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessageExternal) {
chrome.runtime.onMessageExternal.addListener((msg, sender) => {
  if (sender.id !== CONNECTOR_APP_ID) return;
  if (msg && msg.type === "pong") {
    const resolve = pendingPong;
    pendingPong = null;
    if (resolve) resolve(msg.data || {});
  }
});
}

/** The client library's result contract (the unminified api.js source):
 *  every SCard* call resolves to a ResultOrErrorCode instance - rv at
 *  [0], the function's own result values as the rest - with
 *  isSuccessful(), getErrorCode(), and a get(onSucceeded) whose rest
 *  item count is baked into each result class (EstablishContext 1,
 *  ListReaders 1, Connect 2, Transmit 2, Disconnect/ReleaseContext 0).
 *  NOT an array - the destructuring use crashed with "(intermediate
 *  value) is not iterable" (the measured), and passing the count as
 *  get's first arg crashed with "b.apply is not a function" (the
 *  get signature is (onSucceeded, onFailed, context), no count). */
function unwrap(result, name) {
  if (!result.isSuccessful()) {
    throw new Error(name + " failed: " + pcscError(result.getErrorCode()));
  }
  const items = [];
  result.get((...args) => items.push(...args));
  return items;
}

export class ConnectorTransport {
  constructor(api, cardHandle, protocol, contextHandle, sendPciT0, sendPciT1, context, serial) {
    this.api = api;
    this.cardHandle = cardHandle;
    this.protocol = protocol;
    this.contextHandle = contextHandle;
    this.sendPciT0 = sendPciT0;
    this.sendPciT1 = sendPciT1;
    this.context = context;
    this.serial = serial || null; // the walk's fingerprint (the 4F DO)
  }

  /** The card-layer interface: the APDU in, the response bytes out (the
   *  trailing SW included - the OpenPgpCard's send() parses the SW
   *  itself, the same contract the WebUSB Ccid's xfrBlock keeps). The
   *  sendPci = the API's SCARD_IO_REQUEST objects (the raw arrays the
   *  server can't deserialize), the APDU = an exact ArrayBuffer, the
   *  response = the rest pair (recvPci, responseData) with the data as
   *  an ArrayBuffer - re-wrapped as Uint8Array for the card layer. */
  async xfrBlock(apdu) {
    // The PCI objects = the API CLASS's constants (the global path
    // GoogleSmartCard.PcscLiteClient.API.SCARD_PCI_* - the instance
    // lookup api.SCARD_PCI_* resolves to undefined, the measured "Value
    // is not a dictionary" server error) - passed in at construction.
    const sendPci = this.protocol === SCARD_PROTOCOL_T1
      ? this.sendPciT1 : this.sendPciT0;
    const dataToSend = new Uint8Array(apdu).slice().buffer;
    const result = await this.api.SCardTransmit(
      this.cardHandle, sendPci, dataToSend);
    const [, responseData] = unwrap(result, "SCardTransmit");
    return new Uint8Array(responseData);
  }

  async disconnect() {
    try {
      await this.api.SCardDisconnect(this.cardHandle, SCARD_LEAVE_CARD);
      await this.api.SCardReleaseContext(this.contextHandle);
    } catch (e) { /* the cleanup is best-effort */ }
    // THE CONTEXT'S DISPOSE: the messaging port (and the library's log
    // channel riding it) closes with it — no posts to a dead port after
    // the Connector's release (the measured error family: "Failed to
    // post message: Attempting to use a disconnected port object").
    try {
      if (this.context && typeof this.context.dispose === "function") {
        this.context.dispose();
      }
    } catch (e) { /* the cleanup is best-effort */ }
  }
}

/** The availability probe: the ping's round-trip - the delivery
 *  failure vs the timeout vs the pong, the kinds named. */
export async function connectorAvailable() {
  try {
    const outcome = await Promise.race([
      new Promise((resolve) => {
        pendingPong = resolve;
        chrome.runtime.sendMessage(CONNECTOR_APP_ID, { type: "ping", data: {} }).then(
          () => { /* the pong arrives via the listener */ },
          (e) => {
            const resolve = pendingPong;
            pendingPong = null;
            if (resolve) resolve({ kind: "delivery-error", message: String(e && e.message || e) });
          },
        );
      }),
      new Promise((resolve) => {
        setTimeout(() => {
          const resolve = pendingPong;
          pendingPong = null;
          if (resolve) resolve({ kind: "timeout" });
        }, 3000);
      }),
    ]);
    if (outcome.kind === "delivery-error") {
      if (typeof log === "function") log("the Connector probe: the delivery failed - " + outcome.message);
      return false;
    }
    if (outcome.kind === "timeout") {
      if (typeof log === "function") log("the Connector probe: the timeout - the service isn't answering");
      return false;
    }
    return true;
  } catch (e) {
    return false;
  }
}

/** The open: the Connector's client context -> the PC/SC sequence: the
 *  establish-context -> the readers -> the card handle. Throws the
 *  NAMED errors when the Connector's absent or no reader holds a card. */
export async function open(log = () => {}) {
  log("connecting to the Smart Card Connector app...");
  // THE LAZY LOAD: the open path was reading the module variable directly
  // without ever invoking lib() - the loader never ran and the variable
  // stayed null (the measured "Cannot read properties of null (reading
  // 'PcscLiteClient')"). Await the loader first; it applies the module
  // export and the globalThis fallback with the named diagnostic.
  const GSC = await lib();
  log("the client library loaded via " +
    (GSC === globalThis.GoogleSmartCard ? "globalThis" : "the module export"));
  const context = new GSC.PcscLiteClient.Context(
    CLIENT_TITLE, CONNECTOR_APP_ID);
  const api = await new Promise((resolve, reject) => {
    context.addOnInitializedCallback((api) => resolve(api));
    context.addOnDisposeCallback(() =>
      reject(new Error("the Connector connection was disposed - the app " +
        "is missing, stopped, or declined our permission")));
    context.initialize();
  }).catch((e) => {
    // THE INIT'S FAIL = THE ORPHANED PORT: dispose the context so the
    // library's log channel doesn't post to a dead port forever.
    try { context.dispose(); } catch (e2) { /* the cleanup */ }
    throw e;
  });
  log("the Connector connected - establishing the PC/SC context...");
  const contextHandle = unwrap(
    await api.SCardEstablishContext(0), "SCardEstablishContext")[0];
  log("listing the readers...");
  const readersRaw = unwrap(
    await api.SCardListReaders(contextHandle, null), "SCardListReaders")[0];
  const readers = parseReaders(readersRaw);
  if (!readers.length) throw new Error("no readers configured in the Connector");
  log("the readers: " + readers.join(", "));
  // The PCI constants = the API CLASS's exports (the instance lookup is
  // undefined - the constructor-level properties, not the prototype's).
  const API_CLASS = GSC.PcscLiteClient.API;
  if (!API_CLASS || !API_CLASS.SCARD_PCI_T0 || !API_CLASS.SCARD_PCI_T1) {
    throw new Error("the client library's SCARD_PCI constants are missing - " +
      "the export path GoogleSmartCard.PcscLiteClient.API is incomplete");
  }

  // THE READER WALK: the bus may carry several keys and the CCID
  // exposes multiple reader entries — only one reader is BOTH the
  // OpenPGP applet AND the DEC key set. Per reader: the SELECT, then
  // the serial from the 4F DO (the single-byte tag, P1=00 P2=4F — the
  // measured working form), then the 7F49 DEC-pubkey read (the ladder:
  // the short Le, the bare, the extended Le, the Lc+Le — the YubiKey
  // answers the mis-sized forms with 6B00/6700). The serials land in
  // the log — the user matches them against the intended key.
  const SELECT_AID = new Uint8Array([
    0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x00]);
  const READ_AID = new Uint8Array([0x00, 0xCA, 0x00, 0x4F, 0x00]);
  const tlvStrip = (resp, tagHi, tagLo) => {
    if (tagHi && resp[0] === tagHi && resp[1] === tagLo) {
      return resp.slice(4, 4 + ((resp[2] << 8) | resp[3]));
    }
    if (!tagHi && resp[0] === tagLo) return resp.slice(2, 2 + resp[1]);
    return resp;
  };
  const attempts = [];
  const candidates = []; // {reader, serial, cardHandle, activeProtocol}
  for (const reader of readers) {
    let cardHandle, activeProtocol;
    try {
      [cardHandle, activeProtocol] = unwrap(
        await api.SCardConnect(
          contextHandle, reader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_ANY),
        "SCardConnect(" + reader + ")");
    } catch (e) {
      attempts.push(reader + ": " + e.message);
      continue;
    }
    try {
      const sendPci = activeProtocol === SCARD_PROTOCOL_T1
        ? API_CLASS.SCARD_PCI_T1 : API_CLASS.SCARD_PCI_T0;
      // The transmit with the 61xx chunk-loop: the long DOs (the
      // composite 6E = 315B) arrive 256 bytes at a time with the
      // remaining-count SW - the GET RESPONSE reassembly (the measured
      // 613b tail).
      const xmit = async (apdu) => {
        let resp = new Uint8Array((unwrap(
          await api.SCardTransmit(cardHandle, sendPci, apdu.slice().buffer),
          "the probe transmit"))[1]);
        const swOf = (r) => r.length >= 2
          ? (r[r.length - 2] << 8) | r[r.length - 1] : 0;
        const out = Array.from(resp.slice(0, resp.length - 2));
        let sw = swOf(resp);
        let guard = 0;
        while ((sw >> 8) === 0x61 && guard++ < 16) {
          resp = new Uint8Array((unwrap(
            await api.SCardTransmit(cardHandle, sendPci,
              new Uint8Array([0x00, 0xC0, 0x00, 0x00, sw & 0xFF]).slice().buffer),
            "the probe GET RESPONSE"))[1]);
          out.push(...resp.slice(0, resp.length - 2));
          sw = swOf(resp);
        }
        return { data: new Uint8Array(out), sw };
      };
      const sel = await xmit(SELECT_AID);
      if (sel.sw !== 0x9000 && (sel.sw >> 8) !== 0x61) {
        attempts.push(reader + ": the OpenPGP SELECT returned 0x" +
          sel.sw.toString(16).padStart(4, "0"));
        continue;
      }
      // The serial from the 4F DO — the working read (the measured).
      let serial = "(the read failed)";
      try {
        const aid = await xmit(READ_AID);
        const aidValue = tlvStrip(
          aid.data.slice(0, aid.data.length - 2), 0x00, 0x4F);
        serial = Array.from(aidValue.slice(10, 14))
          .map((b) => b.toString(16).padStart(2, "0")).join("");
      } catch (e) { /* the serial stays named-failed */ }
      // THE DEC PRESENCE VIA THE COMPOSITE 6E: this firmware refuses
      // the individual DO reads (the C0/C5/7F49 = 6B00 across every
      // encoding — the measured) while the composite serves them all
      // (the 61xx-chunked). The header = the LONG-form length (6E 82
      // 01 37 — the measured), the walk then finds the 73's children.
      let decOk = false;
      let decNote = "";
      try {
        const comp = await xmit(new Uint8Array([0x00, 0xCA, 0x00, 0x6E, 0x00]));
        const data = comp.data; // the SW already stripped by xmit
        if (data[0] !== 0x6E) throw new Error(
          "the composite's header unshaped: " + data[0]?.toString(16));
        let len = data[1], hlen = 2;
        if (len & 0x80) {
          const n = len & 0x7f; len = 0;
          for (let i = 0; i < n; i++) len = (len << 8) | data[2 + i];
          hlen = 2 + n;
        }
        const body = data.slice(hlen, hlen + len);
        // The TLV walk → the 73 (the discretionary) → the C5 inside.
        let c5 = null;
        const walk = (src) => {
          let p = 0;
          while (p + 2 <= src.length) {
            let tag = src[p++];
            if ((tag & 0x1f) === 0x1f) tag = (tag << 8) | src[p++];
            let l = src[p++];
            if (l & 0x80) {
              const n = l & 0x7f; l = 0;
              for (let i = 0; i < n; i++) l = (l << 8) | src[p++];
            }
            const val = src.slice(p, p + l); p += l;
            if (tag === 0x73) walk(val);
            else if (tag === 0xc5) c5 = val;
          }
        };
        walk(body);
        if (c5 && !c5.slice(20, 40).every((b) => b === 0)) decOk = true;
        else decNote = " (the composite's C5 " + (c5
          ? "shows no DEC fingerprint — the first bytes: " +
            Array.from(c5.slice(0, 8)).map((b) => b.toString(16).padStart(2, "0")).join(" ")
          : "absent from the composite") + ")";
      } catch (e) {
        decNote = " (the composite 6E read failed: " + (e.message || e) + ")";
      }
      if (decOk) {
        log("the OpenPGP applet + the DEC key on: " + reader +
          " (the serial " + serial + ", the protocol " +
          (activeProtocol === SCARD_PROTOCOL_T1 ? "T=1" : "T=0") + ")");
        candidates.push({ reader, serial, cardHandle, activeProtocol });
        continue; // the handle stays open — the pick decides below
      }
      attempts.push(reader + ": the applet present (the serial " + serial +
        ") but the DEC fingerprint absent via the composite" + decNote);
    } catch (e) {
      attempts.push(reader + ": " + e.message);
    }
    try {
      await api.SCardDisconnect(cardHandle, SCARD_LEAVE_CARD);
    } catch (e) { /* the probe handle's cleanup is best-effort */ }
  }
  if (!candidates.length) {
    throw new Error(
      "no reader carries the OpenPGP applet with the DEC key — " +
      attempts.join("; "));
  }
  // THE PICK: one candidate = silent; several = the user's call (the
  // touch-pick in the onboard, the serial buttons in the popup).
  let pick = candidates[0];
  if (candidates.length > 1) {
    const hook = getReaderPickHook();
    log("the DEC-capable keys: " +
      candidates.map((c) => c.reader + " (the serial " + c.serial + ")").join(", "));
    const chosen = hook
      ? await hook(candidates.map(({ reader, serial }) => ({ reader, serial })))
      : null;
    const matched = chosen && candidates.find((c) =>
      c.serial === chosen.serial || c.reader === chosen.reader);
    if (!matched) {
      for (const c of candidates) {
        try { await api.SCardDisconnect(c.cardHandle, SCARD_LEAVE_CARD); }
        catch (e) { /* the cleanup */ }
      }
      throw new Error("the key pick was declined or unmatched — " +
        "the candidates: " +
        candidates.map((c) => c.reader + " (the serial " + c.serial + ")").join(", "));
    }
    pick = matched;
    log("the picked key: " + pick.reader + " (the serial " + pick.serial + ")");
  }
  for (const c of candidates) {
    if (c === pick) continue;
    try { await api.SCardDisconnect(c.cardHandle, SCARD_LEAVE_CARD); }
    catch (e) { /* the cleanup */ }
  }
  return new ConnectorTransport(
    api, pick.cardHandle, pick.activeProtocol, contextHandle,
    API_CLASS.SCARD_PCI_T0, API_CLASS.SCARD_PCI_T1, context, pick.serial);
}
