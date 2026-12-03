/**
 * card/transport-connector.js - THE SMART CARD CONNECTOR TRANSPORT (the
 * ChromeOS route): rides the Google-maintained Smart Card Connector app
 * (the PC/SC provider on ChromeOS) through Google's OFFICIAL client
 * library (the vendored ES module - the maintained protocol
 * implementation, replacing the hand-rolled wire client).
 *
 * The client API (docs/connector-app-api.md + the example app):
 *   new GoogleSmartCard.PcscLiteClient.Context(CLIENT_TITLE, SERVER_APP_ID)
 *   -> initialize() -> the onInitialized callback delivers the API object
 *   whose methods are the Promise-based PC/SC-Lite calls, each resolving
 *   to [return value, ...out-args].
 *
 * Exposes the SAME { xfrBlock(apdu) } interface the WebUSB Ccid
 * transport exposes - the OpenPGP APDU layer sits on either unchanged.
 *
 * THE UX: the Connector shows its own permission dialog on the first
 * contact from an unknown extension (once, remembered - the documented
 * behavior).
 */
// THE LAZY LIB IMPORT: the closure-based client lib executes
// browser-only top-level code (the self/navigator probes) - the static
// import would break every node-harness test touching the card chain.
// Loaded on the first use instead.
let GoogleSmartCard = null;
async function lib() {
  if (!GoogleSmartCard) {
    GoogleSmartCard = (await import("../lib/google-smart-card-client-library.js"))
      .GoogleSmartCard;
  }
  return GoogleSmartCard;
}

export const CONNECTOR_APP_ID = "khpfeaanjngmcnplbdlpegiifgpfgdco";

/** THE LIFECYCLE TOGGLE: the extension enables the Connector when the
 *  card ops are needed and disables it after - a disabled extension's
 *  interfaces are released, so the OS's pcscd (the Linux container's
 *  gpg) reclaims the CCID interface between uses. Requires the
 *  "management" permission. */
export async function connectorEnabled() {
  try {
    const info = await chrome.management.get(CONNECTOR_APP_ID);
    return !!info.enabled;
  } catch (e) { return false; } // not installed = not enabled
}

export async function setConnectorEnabled(enabled) {
  try {
    await chrome.management.setEnabled(CONNECTOR_APP_ID, enabled);
    return true;
  } catch (e) {
    // The not-installed Connector = the toggle no-op (the transport's
    // error carries the honest "not installed" message anyway).
    return false;
  }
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
  const names = { 0x80100001: "SCARD_E_CANCELLED", 0x80100002: "SCARD_E_NO_ACCESS",
    0x80100003: "SCARD_E_COMM_DATA_LOST", 0x80100005: "SCARD_E_NO_SMARTCARD",
    0x80100006: "SCARD_E_NO_READERS", 0x80100007: "SCARD_E_COMM_LOST",
    0x8010000a: "SCARD_W_UNSUPPORTED_CARD", 0x8010000b: "SCARD_W_UNRESPONSIVE_CARD",
    0x80100011: "SCARD_E_READER_UNAVAILABLE", 0x80100016: "SCARD_E_SHARING_VIOLATION",
    0x8010001d: "SCARD_E_NO_SERVICE", 0x8010001e: "SCARD_E_SERVICE_STOPPED" };
  return names[rv] || ("0x" + (rv >>> 0).toString(16));
}

function parseReaders(raw) {
  if (typeof raw === "string") {
    return raw.split("\0").filter((r) => r.length > 0);
  }
  if (Array.isArray(raw) && raw.every((x) => typeof x === "string")) {
    return raw;
  }
  if (Array.isArray(raw)) {
    return String.fromCharCode(...raw).split("\0").filter((r) => r.length > 0);
  }
  return [];
}

export class ConnectorTransport {
  constructor(api, cardHandle, protocol) {
    this.api = api;
    this.cardHandle = cardHandle;
    this.protocol = protocol;
  }

  /** The card-layer interface: the APDU in, the response bytes out (the
   *  trailing SW included - the OpenPgpCard's send() parses the SW
   *  itself, the same contract the WebUSB Ccid's xfrBlock keeps). */
  async xfrBlock(apdu) {
    const recvBufferMax = 65536;
    const sendPci = this.protocol === SCARD_PROTOCOL_T1 ? SCARD_PCI_T1 : SCARD_PCI_T0;
    const [rv, recvBuffer] = await this.api.SCardTransmit(
      this.cardHandle, sendPci, Array.from(apdu), recvBufferMax);
    if (rv !== 0) throw new Error("SCardTransmit failed: " + pcscError(rv));
    return recvBuffer;
  }

  async disconnect() {
    try {
      await this.api.SCardDisconnect(this.cardHandle, SCARD_LEAVE_CARD);
      await this.api.SCardReleaseContext(this.contextHandle);
    } catch (e) { /* the cleanup is best-effort */ }
  }
}

/** The availability probe: the Connector's presence (the Context's
 *  initialization against a short timeout - no PC/SC state touched on
 *  the failure path). */
export async function connectorAvailable() {
  try {
    const outcome = await Promise.race([
      // The messaging-level probe: the delivery failure (the receiving
      // end missing) vs the timeout = the different causes, named.
      chrome.runtime.sendMessage(CONNECTOR_APP_ID, { type: "ping", data: {} })
        .then(
          (r) => ({ kind: "response", r }),
          (e) => ({ kind: "delivery-error", message: String(e?.message || e) })),
      new Promise((res) => setTimeout(
        () => res({ kind: "timeout" }), 3000)),
    ]);
    if (outcome.kind === "response") {
      return !!(outcome.r && outcome.r.type === "pong");
    }
    log?.("the Connector probe: " + outcome.kind +
      (outcome.message ? " — " + outcome.message : ""));
    return false;
  } catch (e) { return false; }
}

/** The open: the Connector's client context -> the PC/SC sequence: the
 *  establish-context -> the readers -> the card handle. Throws the NAMED
 *  errors when the Connector's absent or no reader holds a card. */
export async function open(log = () => {}) {
  log("connecting to the Smart Card Connector app...");
  const api = await new Promise((resolve, reject) => {
    const context = new GoogleSmartCard.PcscLiteClient.Context(
      CLIENT_TITLE, CONNECTOR_APP_ID);
    context.addOnInitializedCallback((api) => resolve(api));
    context.addOnDisposeCallback(() =>
      reject(new Error("the Connector connection was disposed - the app " +
        "is missing, stopped, or declined our permission")));
    context.initialize();
  });
  log("the Connector connected - establishing the PC/SC context...");
  const [ctxRv, contextHandle] = await api.SCardEstablishContext(0);
  if (ctxRv !== 0) throw new Error("SCardEstablishContext failed: " + pcscError(ctxRv));
  log("listing the readers...");
  const [listRv, readersRaw] = await api.SCardListReaders(contextHandle, null);
  if (listRv !== 0) throw new Error("no readers: " + pcscError(listRv));
  const readers = parseReaders(readersRaw);
  if (!readers.length) throw new Error("no readers configured in the Connector");
  log("the readers: " + readers.join(", "));
  const reader = readers[0];
  const [connRv, cardHandle, activeProtocol] = await api.SCardConnect(
    contextHandle, reader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_ANY);
  if (connRv !== 0) throw new Error("SCardConnect(" + reader + ") failed: " + pcscError(connRv));
  log("connected: " + reader + " (the protocol " +
    (activeProtocol === SCARD_PROTOCOL_T1 ? "T=1" : "T=0") + ")");
  return new ConnectorTransport(api, cardHandle, activeProtocol);
}
