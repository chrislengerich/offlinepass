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
  setConnectorEnabled } from "./transport-connector.js";

export async function openTransport(log = () => {}) {
  // THE LIFECYCLE TOGGLE FIRST: the Connector enabled before the
  // selection's attempts — the ping and the open test a RUNNING app,
  // not a disabled one (the measured silent-availability failure).
  await setConnectorEnabled(true);
  // THE WEBUSB FIRST: the granted device (no chooser), then the
  // chooser (the desktop route — and the ChromeOS's type:popup windows
  // can fail to display it, hence the Connector fallback).
  try {
    const granted = (await navigator.usb.getDevices())
      .filter((d) => d.vendorId === Ccid.YUBICO_VID);
    if (granted.length > 0) {
      log("the card: the granted WebUSB device");
      return await Ccid.open(async () => granted[0]);
    }
    return await Ccid.open();
  } catch (e) {
    log(`the WebUSB route: ${e.message}`);
  }
  // THE CONNECTOR (the ChromeOS route): the ping probe + the PC/SC open.
  try {
    if (await connectorAvailable()) {
      log("the card: the Smart Card Connector transport");
      return await openConnector(log);
    }
  } catch (e) {
    log(`the Connector route: ${e.message}`);
  }
  throw new Error(
    "no card transport available — either grant the USB device (the " +
    "desktop Chrome) or install the Smart Card Connector app and plug " +
    "the key (ChromeOS)");
}
