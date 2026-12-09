// #61's loopback server (docs/product/sizing-note.md, *The load*): accepts each connection and
// resets it. Prints its pid and port; prints the count it accepted each time its stdin receives
// data.
const net = require("node:net");
let accepted = 0;
const server = net.createServer((s) => {
  accepted++;
  s.on("error", () => {});
  s.resetAndDestroy();
});
server.listen(0, "127.0.0.1", () => {
  console.log(JSON.stringify({ pid: process.pid, port: server.address().port }));
});
process.stdin.on("data", () => {
  console.log(JSON.stringify({ accepted }));
});
