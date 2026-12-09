/**
 * chromestub.mjs — THE FAKE CHROME (the card-envelope tests' shared
 * stub): the management records its calls and holds the app's state;
 * the runtime echoes the ping's pong AFTER the seeded delivery
 * failures (the Connector's listener-startup race, modeled).
 *
 * IMPORT FIRST: the ESM's ordered evaluation — the transport-
 * connector's onMessageExternal guard reads globalThis.chrome at ITS
 * evaluation, so this module must precede any import that pulls the
 * card chain (the static-import chains can't defer).
 */
export const managementCalls = [];
export let connectorState = false;   // the Connector app's enabled state
export let pongFailures = 0;         // the seeded delivery errors

export function seedPongFailures(n) { pongFailures = n; }
export function setConnectorState(v) { connectorState = v; }
export async function connectorEnabledProbe() { return connectorState; }
export function resetManagementCalls() { managementCalls.length = 0; }

let pongDispatch = null;

globalThis.chrome = {
  management: {
    async get(appId) {
      managementCalls.push(["get", appId]);
      return { enabled: connectorState };
    },
    async setEnabled(appId, enabled) {
      managementCalls.push(["setEnabled", appId, enabled]);
      connectorState = enabled;
    },
  },
  runtime: {
    async sendMessage(appId, msg) {
      managementCalls.push(["sendMessage", appId, msg?.type]);
      if (pongFailures > 0) { pongFailures--; throw new Error("no receiver"); }
      if (msg?.type === "ping") {
        pongDispatch({ type: "pong", data: {} }, { id: appId });
      }
      return {};
    },
    onMessageExternal: {
      addListener(fn) { pongDispatch = fn; },
    },
  },
};
