// Watches the machine from outside, over QEMU's control socket: presses the key the medium asks for
// before it starts, keeps a picture of the screen every minute, and ends when the machine turns off.
//   node watch.mjs <socket> <folder of the pictures> <minutes it may take>
// Exit 0 when the machine turned itself off, 1 when the time ran out.
import { existsSync } from "node:fs";
import { connect } from "node:net";
import { join } from "node:path";
import { setTimeout as wait } from "node:timers/promises";

const [socketPath, pictures, minutes] = process.argv.slice(2);
const began = Date.now();
const passed = () => Math.round((Date.now() - began) / 1000);
const say = (text) => console.log(`${String(passed()).padStart(5)} s  ${text}`);

for (let i = 0; !existsSync(socketPath) && i < 60; i++) await wait(500);
const socket = connect(socketPath);
let open = true;
let turnedOff = false;
let buffer = "";
socket.on("error", (e) => say(`control socket: ${e.code}`));
socket.on("close", () => {
  open = false;
});
socket.on("data", (chunk) => {
  buffer += chunk;
  const lines = buffer.split("\n");
  buffer = lines.pop() ?? "";
  for (const line of lines.filter((l) => l.trim())) {
    const said = JSON.parse(line);
    if (said.error) say(`refused: ${said.error.desc}`);
    if (["RESET", "SHUTDOWN", "GUEST_PANICKED", "STOP"].includes(said.event))
      say(`${said.event} ${JSON.stringify(said.data ?? {})}`);
    if (said.event === "SHUTDOWN" && said.data?.reason === "guest-shutdown") turnedOff = true;
  }
});
const ask = (execute, args) => {
  if (open) socket.write(`${JSON.stringify({ execute, ...(args ? { arguments: args } : {}) })}\n`);
};
const picture = (name) =>
  ask("screendump", { filename: join(pictures, `${name}.png`), format: "png" });

ask("qmp_capabilities");
// "Press any key to boot from CD or DVD": Enter, once a second, and no longer than that question
// can take to come. The disk goes first in the order, so no later start asks it again.
for (let i = 0; i < 25 && open; i++) {
  ask("send-key", { keys: [{ type: "qcode", data: "ret" }] });
  if (i % 8 === 7) picture(`start-${String(i + 1).padStart(2, "0")}`);
  await wait(1000);
}
for (let minute = 1; open && passed() < Number(minutes) * 60; minute++) {
  picture(`minute-${String(minute).padStart(3, "0")}`);
  for (let i = 0; i < 60 && open; i++) await wait(1000);
}
if (open) {
  say(`the machine did not turn itself off in ${minutes} minutes`);
  picture("last");
  await wait(3000);
  ask("quit");
  await wait(3000);
}
say(turnedOff ? "the machine turned itself off" : "the machine ended without turning itself off");
socket.destroy();
process.exit(turnedOff ? 0 : 1);
