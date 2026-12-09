/**
 * card/transport.js — THE TRANSPORT SELECTION: the card talks to the
 * security key over one of two transports, tried in order:
 *
 *   1. THE WEBUSB CCID (the granted device first, then the chooser) —
 *      the desktop Chrome's route.
 *   2. THE SMART CARD CONNECTOR (the ChromeOS route) — the OS's
 *      smartcard stack holds the CCID interface on ChromeOS and hides
 *      the claimed devices from WebUSB; the Google-maintained Connector
 *      app owns the interface and exposes the PC/SC to the extensions.
 *
 * Both transports expose { xfrBlock(apdu) } — the OpenPgpCard's APDU
 * layer sits on either unchanged. The errors name the routes honestly
 * (the measured no-compatible-devices wall on ChromeOS).
 */
import { Ccid } from "./ccid.js";
import { connectorAvailable, open as openConnector,
  CONNECTOR_APP_ID } from "./transport-connector.js";

/** The lazy toggle: the helpers = the transport-connector's exports
 *  (the node-harness's chain imports this module - the static
 *  setConnectorEnabled import = the fine now that the helper exists,
 *  but the lazy keeps the import surface minimal). */
async function setConnectorEnabled(enabled) {
  const { setConnectorEnabled: fn } = await import("./transport-connector.js");
  return fn(enabled);
}

export async function openTransport(log = () => {}) {
  // THE LIFECYCLE TOGGLE FIRST: the Connector enabled before the
  // selection's attempts — the ping and the open test a RUNNING app,
  // not a disabled one (the measured silent-availability failure).
  const toggled = await setConnectorEnabled(true);
  log("the Connector toggle: " + (toggled ? "enabled" : "the toggle FAILED " +
    "(is the Connector installed? the id: " + CONNECTOR_APP_ID.slice(0, 8) + "…)"));
  // 1. THE GRANTED WEBUSB (no chooser — the desktop's re-use).
  try {
    const granted = (await navigator.usb.getDevices())
      .filter((d) => d.vendorId === Ccid.YUBICO_VID);
    if (granted.length > 0) {
      log("the card: the granted WebUSB device");
      return await Ccid.open(async () => granted[0]);
    }
  } catch (e) {
    log(`the WebUSB route: ${e.message}`);
  }
  // 2. THE CONNECTOR PROBE BEFORE THE CHOOSER: on ChromeOS the chooser
  //    can never list the key (the Connector holds the CCID interface —
  //    the measured 2nd-picker confusion), so an alive ping skips it
  //    entirely. The desktop without the Connector pays one cheap ping.
  let available = false;
  try {
    available = await connectorAvailable();
    log("the Connector ping: " + (available ? "alive" : "NO RESPONSE — the app's " +
      "service isn't running, or the installed app's id differs from " +
      CONNECTOR_APP_ID.slice(0, 8) + "…"));
  } catch (e) { /* the probe's failure = not available */ }
  if (available) {
    try {
      log("the card: the Smart Card Connector transport");
      return await openConnector(log);
    } catch (e) {
      log(`the Connector route: ${e.message}`);
    }
  }
  // 3. THE CHOOSER (the desktop route — the Connector's dead there).
  try {
    return await Ccid.open();
  } catch (e) {
    log(`the WebUSB route: ${e.message}`);
  }
  throw new Error(
    "no card transport available — either grant the USB device (the " +
    "desktop Chrome) or install the Smart Card Connector app and plug " +
    "the key (ChromeOS)");
}

/** THE CONNECTOR SESSION'S ENVELOPE (the user's design: the Connector
 *  app DISABLED BY DEFAULT — even with the popup open — enabled ONLY
 *  around the actual card requests, disabled immediately after; the
 *  container's pcscd interleaves between ANY two requests). The
 *  openTransport's own enable rides inside (the idempotent); the
 *  finally's disable is UNCONDITIONAL — even when the callback throws
 *  (the release's consistency was the measured gap). The CARD's state
 *  (the PW1's verify) lives on the card hardware and survives the
 *  app's restarts — the PIN asks once per card-power-session, never
 *  per envelope (the lazy verify in decrypt.js). THE OPENER'S SEAM:
 *  the third parameter injects the transport opener — the tests drive
 *  the lifecycle without the real routes (the SEAM IS THE POINT). */
export async function withConnector(fn, log = () => {}, opener = openTransport) {
  const { setConnectorEnabled, connectorEnabled } =
    await import("./transport-connector.js");
  let transport = null;
  try {
    if (!(await connectorEnabled())) {
      await setConnectorEnabled(true);
      // THE READINESS GUARD: the Connector's listener startup races the
      // first APDU (the measured "Receiving end does not exist" at
      // open) — the existing probe, retried short.
      for (let i = 0; i < 3 && !(await connectorAvailable()); i++) {
        log("the Connector's listener not answering yet — waiting…");
        await new Promise((r) => setTimeout(r, 400));
      }
    }
    transport = await opener(log);
    return await fn(transport);
  } finally {
    // THE CLEAN CLOSE BEFORE THE DISABLE: the transport's disconnect
    // (the SCard handles + the lib's Context dispose — the port's
    // INTENTIONAL close, the pinger's timers cleared with it) runs
    // BEFORE the Connector app's disable — the disable then kills an
    // already-closed port. Without it, the app's death disconnected a
    // LIVE port and the lib's keep-alive pinger posted to the corpse
    // (the measured uncaught "Attempting to use a disconnected port
    // object").
    if (transport && typeof transport.disconnect === "function") {
      try { await transport.disconnect(); }
      catch (e) { log("the transport's close stumbled: " + (e.message || e)); }
    }
    await setConnectorEnabled(false);
  }
}
