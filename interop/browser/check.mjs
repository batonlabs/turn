// Checks batonlabs/turn against Chrome's WebRTC stack: two peer
// connections in one headless Chromium page, both limited to relay
// candidates (iceTransportPolicy "relay"), open a data channel and
// exchange messages. Passes only if the selected candidate pair is
// relay on both ends, so every message went through the server.
//
//   TURN_SECRET=change-me node check.mjs [turn:127.0.0.1:3478?transport=udp]
import { createHmac } from "node:crypto";
import { chromium } from "playwright";

const url = process.argv[2] ?? "turn:127.0.0.1:3478?transport=udp";
const secret = process.env.TURN_SECRET;
if (!secret) {
  console.error("TURN_SECRET is required");
  process.exit(2);
}
const username = `${Math.floor(Date.now() / 1000) + 3600}:chrome-interop`;
const credential = createHmac("sha1", secret).update(username).digest("base64");
const messages = 50;

const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  const result = await page.evaluate(
    async ({ iceServers, messages }) => {
      const config = { iceServers, iceTransportPolicy: "relay" };
      const a = new RTCPeerConnection(config);
      const b = new RTCPeerConnection(config);
      a.onicecandidate = (e) => e.candidate && b.addIceCandidate(e.candidate);
      b.onicecandidate = (e) => e.candidate && a.addIceCandidate(e.candidate);

      const timeout = (ms, what) =>
        new Promise((_, reject) => setTimeout(() => reject(new Error(`timed out: ${what}`)), ms));

      const sent = a.createDataChannel("interop");
      const received = new Promise((resolve) => {
        b.ondatachannel = ({ channel }) => {
          const got = [];
          channel.onmessage = (e) => {
            got.push(e.data);
            if (got.length === messages) resolve(got);
          };
        };
      });
      const open = new Promise((resolve) => (sent.onopen = resolve));

      await a.setLocalDescription();
      await b.setRemoteDescription(a.localDescription);
      await b.setLocalDescription();
      await a.setRemoteDescription(b.localDescription);

      await Promise.race([open, timeout(15000, "data channel open")]);
      for (let i = 0; i < messages; i++) sent.send(`chrome interop ${i}`);
      const got = await Promise.race([received, timeout(10000, "messages")]);

      // The candidate types of the pair each side selected.
      const selected = async (pc) => {
        const stats = await pc.getStats();
        for (const s of stats.values()) {
          if (s.type === "transport" && s.selectedCandidatePairId) {
            const pair = stats.get(s.selectedCandidatePairId);
            return [stats.get(pair.localCandidateId), stats.get(pair.remoteCandidateId)].map(
              (c) => `${c.candidateType} ${c.address}:${c.port} via ${c.relayProtocol ?? "-"}`,
            );
          }
        }
        return [];
      };
      return { got, a: await selected(a), b: await selected(b) };
    },
    { iceServers: [{ urls: url, username, credential }], messages },
  );

  const inOrder = result.got.every((m, i) => m === `chrome interop ${i}`);
  const relayed = [...result.a, ...result.b].every((c) => c.startsWith("relay "));
  console.log(`selected pair, a: ${result.a.join(" <-> ")}`);
  console.log(`selected pair, b: ${result.b.join(" <-> ")}`);
  if (!inOrder || !relayed || result.a.length !== 2) {
    console.error(`FAIL: ${url}: messages in order: ${inOrder}, relay on both ends: ${relayed}`);
    process.exit(1);
  }
  console.log(`PASS: ${messages} data channel messages through ${url}, relay candidates on both ends`);
} finally {
  await browser.close();
}
