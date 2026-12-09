// #61's process generator (docs/product/sizing-note.md, *The load*): short-lived processes,
// cmd.exe /d /c exit 0, started detached so that no console host joins them, two events each.
// Arguments: <processes a second> <milliseconds>. Prints its pid, then one JSON line when every
// process it started has exited or failed to start.
const { spawn } = require("node:child_process");
const rate = Number(process.argv[2]);
const ms = Number(process.argv[3]);
const end = Date.now() + ms;
let started = 0;
let failed = 0;
let exited = 0;
console.log(JSON.stringify({ pid: process.pid }));
const tick = 50;
let due = 0;
const timer = setInterval(() => {
  if (Date.now() >= end) {
    clearInterval(timer);
    const wait = setInterval(() => {
      if (exited + failed >= started) {
        clearInterval(wait);
        console.log(JSON.stringify({ done: true, started, failed, exited }));
      }
    }, 100);
    return;
  }
  due += (rate * tick) / 1000;
  while (due >= 1) {
    due -= 1;
    try {
      const c = spawn("C:/Windows/System32/cmd.exe", ["/d", "/c", "exit 0"], {
        detached: true,
        stdio: "ignore",
        windowsHide: true,
      });
      started++;
      c.on("exit", () => exited++);
      c.on("error", () => failed++);
    } catch {
      failed++;
    }
  }
}, tick);
