/**
 * card/transport-connector.js — THE SMART CARD CONNECTOR TRANSPORT (the
 * ChromeOS route): talks to the Google-maintained Smart Card Connector
 * app (the PC/SC provider on ChromeOS) over the cross-extension
 * messaging, and exposes the SAME { xfrBlock(apdu) } interface the
 * WebUSB Ccid transport exposes — the OpenPGP APDU layer sits on
 * either, unchanged.
 *
 * THE WIRE (the Google's connector-app-api.md): the requests =
 * {type: "pcsc_lite_function_call::request", data: {request_id, payload:
 * {function_name, arguments}}}, the responses = the
 * pcsc_lite_function_call::response with the request_id + the payload
 * (the [return value, ...the out-args]) or the error string. The binary
 * data = the plain arrays of integers.
 *
 * THE PC/SC SEQUENCE the open() performs: the establish-context → the
 * list-readers (the first reader) → the connect (the shared, the
 * T0|T1) → the card's transmit = SCardTransmit. The card state = held
 * until disconnect(). The Connector shows ITS OWN permission dialog on
 * the first contact from an unknown extension (once, remembered).
 */
export const CONNECTOR_APP_ID = "khpfeaanjngmcnplbdlpegiifgpfgdco";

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

export class ConnectorTransport {
  constructor(contextHandle = 0, cardHandle = 0, protocol = SCARD_PROTOCOL_ANY) {
    this.contextHandle = contextHandle;
    this.cardHandle = cardHandle;
    this.protocol = protocol;
    this.nextRequestId = 1;
  }

  /** The card-layer interface: the APDU in, the response bytes out (the
   *  trailing SW included — the OpenPgpCard's send() parses the SW
   *  itself, the same contract the WebUSB Ccid's xfrBlock keeps). */
  async xfrBlock(apdu) {
    const recvBufferMax = 65536;
    const sendPci = this.protocol === SCARD_PROTOCOL_T1 ? SCARD_PCI_T1 : SCARD_PCI_T0;
    const [rv, recvBuffer] = await this.call("SCardTransmit",
      [this.cardHandle, sendPci, Array.from(apdu), recvBufferMax]);
    if (rv !== 0) throw new Error("SCardTransmit failed: " + pcscError(rv));
    return recvBuffer;
  }

  /** The PC/SC call over the messaging: the request → the matched
   *  response (the request_id). The payload = the [rv, ...outArgs]. */
  async call(functionName, args) {
    const requestId = this.nextRequestId++;
    const message = {
      type: "pcsc_lite_function_call::request",
      data: {
        request_id: requestId,
        payload: { function_name: functionName, arguments: args },
      },
    };
    const response = await chrome.runtime.sendMessage(CONNECTOR_APP_ID, message);
    if (!response || response.type !== "pcsc_lite_function_call::response")
      throw new Error("the Connector's malformed response: " + JSON.stringify(response));
    if (response.data.request_id !== requestId)
      throw new Error("the Connector's response id mismatch");
    if ("error" in response.data)
      throw new Error("the Connector's error: " + response.data.error);
    return response.data.payload;
  }

  async disconnect() {
    try {
      await this.call("SCardDisconnect", [this.cardHandle, SCARD_LEAVE_CARD]);
      await this.call("SCardReleaseContext", [this.contextHandle]);
    } catch (e) { /* the cleanup is best-effort */ }
  }
}

/** The availability probe: is the Connector app installed and alive?
 *  (the ping round-trip — no PC/SC state touched). */
export async function connectorAvailable() {
  try {
    const pong = await Promise.race([
      chrome.runtime.sendMessage(CONNECTOR_APP_ID, { type: "ping", data: {} }),
      new Promise((res) => setTimeout(() => res(null), 1500)),
    ]);
    return !!(pong && pong.type === "pong");
  } catch (e) { return false; }
}

/** The open: the context → the reader → the card handle. Throws the
 *  NAMED errors when the Connector's absent or no reader holds a card. */
export async function open(log = () => {}) {
  if (!(await connectorAvailable()))
    throw new Error("the Smart Card Connector app is not installed (or not " +
      "responding) — install it from the Chrome Web Store for the ChromeOS " +
      "smartcard access");
  const transport = new ConnectorTransport();
  const [ctxRv, contextHandle] = await transport.call("SCardEstablishContext", [0]);
  if (ctxRv !== 0) throw new Error("SCardEstablishContext failed: " + pcscError(ctxRv));
  transport.contextHandle = contextHandle;
  const [listRv, readersBlob] = await transport.call("SCardListReaders", [contextHandle, null]);
  if (listRv !== 0) throw new Error("no readers: " + pcscError(listRv));
  // The readers blob = the multi-sz (the null-separated, the null-terminated).
  const readers = String.fromCharCode(...readersBlob)
    .split("\0").filter((r) => r.length > 0);
  if (!readers.length) throw new Error("no readers configured in the Connector");
  log(`the readers: ${readers.join(", ")}`);
  const reader = readers[0];
  const [connRv, cardHandle, activeProtocol] = await transport.call("SCardConnect",
    [contextHandle, reader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_ANY]);
  if (connRv !== 0) throw new Error(`SCardConnect(${reader}) failed: ` + pcscError(connRv));
  transport.cardHandle = cardHandle;
  transport.protocol = activeProtocol;
  log(`connected: ${reader} (the protocol ${activeProtocol === SCARD_PROTOCOL_T1 ? "T=1" : "T=0"})`);
  return transport;
}
