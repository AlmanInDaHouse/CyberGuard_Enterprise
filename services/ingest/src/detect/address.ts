import { SocketAddress, isIP } from "node:net";

// SPEC-030 §Data contracts §4 — addresses and cidr prefixes for the rule fields of
// type address (SourceIp, DestinationIp, IpAddress). An address is parsed with Node's
// own `net` module: `isIP` decides whether the text is an IPv4 or an IPv6 address and
// `SocketAddress` writes it in its canonical form, whose groups are then read into
// bytes. No regular expression runs over a field's value, and no dependency is added.
// Matching compares bytes of one family: an IPv4 address never lies in an IPv6 prefix,
// nor the reverse, and an IPv4-mapped IPv6 address is an IPv6 address (`net.BlockList`
// is not used: it matches across the two families).

/** An IPv4 (4 bytes) or IPv6 (16 bytes) address. */
export interface IpAddress {
  family: 4 | 6;
  bytes: Uint8Array;
}

/** An address and a prefix length: the addresses whose first `length` bits are the address's. */
export interface IpPrefix extends IpAddress {
  length: number;
}

/**
 * Parse `text` as an IPv4 or an IPv6 address; null when it is neither. A zone
 * (`fe80::1%eth0`) is not an address here: the agent writes addresses without one
 * (SPEC-020 §Operational §4), and `SocketAddress` would drop it in silence.
 */
export function parseAddress(text: string | null): IpAddress | null {
  if (text === null || text.includes("%")) return null;
  const family = isIP(text);
  if (family !== 4 && family !== 6) return null;
  let canonical: string;
  try {
    canonical = new SocketAddress({ address: text, family: family === 4 ? "ipv4" : "ipv6" })
      .address;
  } catch {
    return null;
  }
  return family === 4
    ? { family, bytes: Uint8Array.from(ipv4Octets(canonical)) }
    : { family, bytes: ipv6Bytes(canonical) };
}

/** The four octets of a dotted IPv4 address `isIP` accepted. */
function ipv4Octets(text: string): number[] {
  return text.split(".").map((octet) => Number(octet));
}

/**
 * The sixteen bytes of an IPv6 address in `SocketAddress`'s canonical form: groups of
 * lowercase hexadecimal, at most one `::`, and possibly a dotted IPv4 tail.
 */
function ipv6Bytes(text: string): Uint8Array {
  const words = (part: string): number[] =>
    part === ""
      ? []
      : part.split(":").flatMap((group) => {
          if (!group.includes(".")) return [Number.parseInt(group, 16)];
          const [a = 0, b = 0, c = 0, d = 0] = ipv4Octets(group);
          return [a * 256 + b, c * 256 + d];
        });
  const gap = text.indexOf("::");
  const head = words(gap === -1 ? text : text.slice(0, gap));
  const tail = gap === -1 ? [] : words(text.slice(gap + 2));
  const all = [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail];
  const bytes = new Uint8Array(16);
  for (const [i, word] of all.entries()) {
    bytes[2 * i] = word >> 8;
    bytes[2 * i + 1] = word & 0xff;
  }
  return bytes;
}

/** Whether `address` is an IPv4-mapped IPv6 address, `::ffff:0:0/96`. */
export function isIpv4Mapped(address: IpAddress): boolean {
  if (address.family !== 6) return false;
  for (let i = 0; i < 10; i += 1) {
    if (address.bytes[i] !== 0) return false;
  }
  return address.bytes[10] === 0xff && address.bytes[11] === 0xff;
}

/** The address as a prefix of its full length: an exact match. */
export function hostPrefix(address: IpAddress): IpPrefix {
  return { ...address, length: address.bytes.length * 8 };
}

/** Whether `address`'s bit at `index` (0 the highest) is set. */
function bit(address: IpAddress, index: number): boolean {
  const byte = address.bytes[index >> 3] ?? 0;
  return ((byte >> (7 - (index & 7))) & 1) === 1;
}

/** Whether `prefix`'s address has a bit set past its length (`10.0.0.1/8`). */
export function hasHostBits(prefix: IpPrefix): boolean {
  for (let i = prefix.length; i < prefix.bytes.length * 8; i += 1) {
    if (bit(prefix, i)) return true;
  }
  return false;
}

/** Whether `address` lies in `prefix`: the same family, and the same first `length` bits. */
export function inPrefix(address: IpAddress, prefix: IpPrefix): boolean {
  if (address.family !== prefix.family) return false;
  for (let i = 0; i < prefix.length; i += 1) {
    if (bit(address, i) !== bit(prefix, i)) return false;
  }
  return true;
}
