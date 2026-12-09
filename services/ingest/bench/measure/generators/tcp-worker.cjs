// #61's connection generator (docs/product/sizing-note.md, *The load*): loopback TCP connections
// to tcp-server.cjs, reset by the client once connected, two events each (a connect and an
// accept). Arguments: <port> <connections a second> <milliseconds>. Prints its pid, then one JSON
// line 2 s after its time ends.
const net = require("node:net");
const port = Number(process.argv[2]);
const rate = Number(process.argv[3]);
const ms = Number(process.argv[4]);
const end = Date.now() + ms;
let attempted = 0;
let connected = 0;
let failed = 0;
console.log(JSON.stringify({ pid: process.pid }));
const tick = 20;
let due = 0;
const timer = setInterval(() => {
  if (Date.now() >= end) {
    clearInterval(timer);
    setTimeout(
      () => console.log(JSON.stringify({ done: true, attempted, connected, failed })),
      2000,
    );
    return;
  }
  due += (rate * tick) / 1000;
  while (due >= 1) {
    due -= 1;
    attempted++;
    const s = net.connect({ host: "127.0.0.1", port });
    s.on("connect", () => {
      connected++;
      s.resetAndDestroy();
    });
    s.on("error", () => {
      failed++;
    });
  }
}, tick);
