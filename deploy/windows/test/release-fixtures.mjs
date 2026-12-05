// SPEC-024 Amendment 2026-12-05 (third), *Tests*: files made for the release check's tests and its
// matrix (release-windows.test.mjs, release-check-matrix.mjs), each one a case a check must refuse
// or a reader must read: a version resource rewritten with a second string table, a zip archive, a
// PE32+ image with a section table, and an MSI changed through msi.dll. Nothing here installs
// anything.
import { spawnSync } from "node:child_process";
import { crc32, deflateRawSync } from "node:zlib";

const pad4 = (b) => Buffer.concat([b, Buffer.alloc((4 - (b.length % 4)) % 4)]);

/**
 * One block of a version resource, laid out as Windows writes it: wLength, wValueLength, wType, its
 * key in UTF-16 with its NUL, padding to 32 bits, its value, then each child on a 32-bit boundary.
 * A block starts at a 32-bit boundary of the resource, so the padding is the block's own.
 */
export function versionBlock({ key, type, value = Buffer.alloc(0), valueLength, children = [] }) {
  let out = pad4(Buffer.concat([Buffer.alloc(6), Buffer.from(`${key}\0`, "utf16le")]));
  out = Buffer.concat([out, value]);
  for (const child of children) out = Buffer.concat([pad4(out), versionBlock(child)]);
  out.writeUInt16LE(out.length, 0);
  out.writeUInt16LE(valueLength ?? value.length, 2);
  out.writeUInt16LE(type, 4);
  return out;
}

/** A String block: a text value, counted in characters with its NUL. */
export const versionString = (key, value) => ({ key, type: 1, value: Buffer.from(`${value}\0`, "utf16le"), valueLength: value.length + 1 });

/** The strings the release's checks read from a version resource's first table (point 2), which the rewrite keeps. */
const READ_STRINGS = Object.freeze(["FileVersion", "ProductVersion", "LegalCopyright"]);

/**
 * A copy of a PE image whose version resource is written anew in its place: its VS_FIXEDFILEINFO,
 * its first string table, then a second string table, `second`, holding one string, and its
 * VarFileInfo, whose language WiX's ICE60 reads when an MSI is built around the copy. The resource
 * keeps its size, so the strings point 2 does not read are left out of the first table, one at a
 * time from the last, until the rewrite fits. `readResources` and `readVersionInfo` are the release
 * script's readers.
 */
export function withSecondStringTable(buf, { readResources, readVersionInfo }, second = "040904E4") {
  const copy = Buffer.from(buf);
  const found = readResources(copy).filter((r) => r.type === 16);
  if (found.length !== 1) throw new Error(`the image holds ${found.length} version resources, not one`);
  const [resource] = found;
  const info = readVersionInfo(copy);
  const [first] = Object.keys(info.stringTables);
  if (first === undefined) throw new Error("the version resource holds no string table");
  const table = (key, strings) => ({ key, type: 1, children: strings.map(([k, v]) => versionString(k, v)) });
  const translation = Buffer.alloc(4);
  translation.writeUInt16LE(Number.parseInt(first.slice(0, 4), 16), 0);
  translation.writeUInt16LE(Number.parseInt(first.slice(4), 16), 2);
  const block = (strings) =>
    versionBlock({
      key: "VS_VERSION_INFO",
      type: 0,
      value: Buffer.from(copy.subarray(info.fixedOffset, info.fixedOffset + 52)),
      children: [
        { key: "StringFileInfo", type: 1, children: [table(first, strings), table(second, [["Comments", "x"]])] },
        { key: "VarFileInfo", type: 1, children: [{ key: "Translation", type: 0, value: translation }] },
      ],
    });
  const strings = Object.entries(info.stringTables[first]);
  let written = block(strings);
  for (let i = strings.length - 1; written.length > resource.size && i >= 0; i -= 1) {
    if (READ_STRINGS.includes(strings[i][0])) continue;
    strings.splice(i, 1);
    written = block(strings);
  }
  if (written.length > resource.size) throw new Error(`a version resource with a second string table takes ${written.length} bytes, past its ${resource.size}`);
  copy.fill(0, resource.offset, resource.offset + resource.size);
  written.copy(copy, resource.offset);
  return copy;
}

/**
 * A zip archive of `entries` ({ name, bytes, method: 0 stored | 8 deflated, flags }), one disk, no
 * ZIP64, with an optional `comment` after its end record and `crcOf` to write another CRC-32.
 */
export function zip(entries, { comment = Buffer.alloc(0), crcOf = (e) => crc32(e.bytes) } = {}) {
  const locals = [];
  const central = [];
  let offset = 0;
  for (const e of entries) {
    const method = e.method ?? 8;
    const data = method === 8 ? deflateRawSync(e.bytes) : e.bytes;
    const name = Buffer.from(e.name, "utf8");
    const flags = (e.flags ?? 0) | 0x800;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crcOf(e), 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(e.bytes.length, 22);
    local.writeUInt16LE(name.length, 26);
    const header = Buffer.alloc(46);
    header.writeUInt32LE(0x02014b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(20, 6);
    header.writeUInt16LE(flags, 8);
    header.writeUInt16LE(method, 10);
    header.writeUInt32LE(crcOf(e), 16);
    header.writeUInt32LE(data.length, 20);
    header.writeUInt32LE(e.bytes.length, 24);
    header.writeUInt16LE(name.length, 28);
    header.writeUInt32LE(offset, 42);
    locals.push(local, name, data);
    central.push(header, name);
    offset += local.length + name.length + data.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(comment.length, 20);
  return Buffer.concat([...locals, directory, end, comment]);
}

/**
 * A PE32+ image made for a test: a DOS header, "PE\0\0", a COFF header for `machine`, a 240-byte
 * optional header with `entryPoint` and 16 data directories (`directories`, index to [rva, size]),
 * the section table, then each section's bytes at a 0x200-aligned file offset. Each section is
 * { name, va, virtualSize, bytes, characteristics }; its raw size is its bytes' length rounded up to
 * 0x200. `resources`, when given, are .NET manifest resources: a CLI header and the resources it
 * points at are written at the start of the first section, and directory 14 points at them.
 */
export function peImage({ machine = 0x8664, entryPoint = 0x1000, directories = {}, sections, resources }) {
  const headers = 0x400;
  const pe = 0x40;
  const optional = pe + 24;
  const table = optional + 240;
  if (table + sections.length * 40 > headers) throw new Error("too many sections for the test's headers");
  const raws = [];
  let raw = headers;
  const laid = sections.map((s, i) => {
    let bytes = s.bytes;
    if (i === 0 && resources) {
      // The CLI header at the section's start, then the resources, each one length-prefixed and
      // aligned on 8 bytes.
      const cli = Buffer.alloc(72);
      cli.writeUInt32LE(72, 0);
      const blobs = [];
      let length = 0;
      for (const r of resources) {
        const prefixed = Buffer.concat([Buffer.alloc(4), r]);
        prefixed.writeUInt32LE(r.length, 0);
        const padded = Buffer.concat([prefixed, Buffer.alloc((8 - (prefixed.length % 8)) % 8)]);
        blobs.push(padded);
        length += padded.length;
      }
      cli.writeUInt32LE(s.va + 72, 24);
      cli.writeUInt32LE(length, 28);
      bytes = Buffer.concat([cli, ...blobs, bytes]);
      directories = { ...directories, 14: [s.va, 72] };
    }
    const rawSize = Math.ceil(bytes.length / 0x200) * 0x200;
    const at = raw;
    raws.push([at, bytes]);
    raw += rawSize;
    return { ...s, raw: at, rawSize, virtualSize: s.virtualSize ?? bytes.length };
  });
  const buf = Buffer.alloc(raw);
  buf.write("MZ", 0, "latin1");
  buf.writeUInt32LE(pe, 0x3c);
  buf.write("PE\0\0", pe, "latin1");
  buf.writeUInt16LE(machine, pe + 4);
  buf.writeUInt16LE(sections.length, pe + 6);
  buf.writeUInt16LE(240, pe + 20);
  buf.writeUInt16LE(0x20b, optional);
  buf.writeUInt32LE(entryPoint, optional + 16);
  buf.writeBigUInt64LE(0x140000000n, optional + 24);
  buf.writeUInt32LE(16, optional + 108);
  for (const [index, [rva, size]] of Object.entries(directories)) {
    buf.writeUInt32LE(rva, optional + 112 + Number(index) * 8);
    buf.writeUInt32LE(size, optional + 112 + Number(index) * 8 + 4);
  }
  laid.forEach((s, i) => {
    const at = table + i * 40;
    buf.write(s.name, at, 8, "latin1");
    buf.writeUInt32LE(s.virtualSize, at + 8);
    buf.writeUInt32LE(s.va, at + 12);
    buf.writeUInt32LE(s.rawSize, at + 16);
    buf.writeUInt32LE(s.raw, at + 20);
    buf.writeUInt32LE(s.characteristics ?? 0x40000040, at + 36);
  });
  for (const [at, bytes] of raws) bytes.copy(buf, at);
  return buf;
}

/** A PE image's section by its name, read from the section table on its own: its file offset and raw size. */
export function section(buf, name) {
  const pe = buf.readUInt32LE(0x3c);
  const count = buf.readUInt16LE(pe + 6);
  const table = pe + 24 + buf.readUInt16LE(pe + 20);
  for (let i = 0; i < count; i += 1) {
    const at = table + i * 40;
    if (buf.toString("latin1", at, at + 8).replace(/\0+$/, "") === name) return { raw: buf.readUInt32LE(at + 20), rawSize: buf.readUInt32LE(at + 16) };
  }
  throw new Error(`the image has no ${name} section`);
}

/** Runs SQL statements on an MSI through msi.dll, the database opened in transaction mode and committed. */
export function changeMsi(path, statements) {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$i = New-Object -ComObject WindowsInstaller.Installer",
    "$db = $i.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $i, @($env:CG_MSI, 1))",
    "foreach ($sql in ($env:CG_SQL -split \"`n\")) {",
    "  $v = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @($sql))",
    "  [void]$v.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $v, $null)",
    "  [void]$v.GetType().InvokeMember('Close', 'InvokeMethod', $null, $v, $null)",
    "}",
    "[void]$db.GetType().InvokeMember('Commit', 'InvokeMethod', $null, $db, $null)",
  ].join(String.fromCharCode(10));
  const shell = spawnSync("pwsh", ["-NoProfile", "-Command", "exit 0"]).status === 0 ? "pwsh" : "powershell";
  const r = spawnSync(shell, ["-NoProfile", "-NonInteractive", "-Command", script], {
    encoding: "utf8",
    env: { ...process.env, CG_MSI: path, CG_SQL: statements.join(String.fromCharCode(10)) },
  });
  if (r.status !== 0) throw new Error(`msi.dll did not change ${path}: ${r.stdout}${r.stderr}`);
}

/** An MsiEmbeddedUI table with one row, its Data column left nullable so that SQL alone writes it. */
export const EMBEDDED_UI = Object.freeze([
  "CREATE TABLE `MsiEmbeddedUI` (`MsiEmbeddedUI` CHAR(72) NOT NULL, `FileName` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `MessageFilter` LONG, `Data` OBJECT PRIMARY KEY `MsiEmbeddedUI`)",
  "INSERT INTO `MsiEmbeddedUI` (`MsiEmbeddedUI`, `FileName`, `Attributes`) VALUES ('InjectedUI', 'ui.dll', 1)",
]);

/** An MsiEmbeddedChainer table with one row. */
export const EMBEDDED_CHAINER = Object.freeze([
  "CREATE TABLE `MsiEmbeddedChainer` (`MsiEmbeddedChainer` CHAR(72) NOT NULL, `Condition` CHAR(255), `CommandLine` CHAR(255), `Source` CHAR(72) NOT NULL, `Type` SHORT PRIMARY KEY `MsiEmbeddedChainer`)",
  "INSERT INTO `MsiEmbeddedChainer` (`MsiEmbeddedChainer`, `Source`, `Type`) VALUES ('InjectedChainer', 'AgentFolder', 2)",
]);
