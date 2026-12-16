import { StyleSheet, Text, View } from "@react-pdf/renderer";
import { type ReactElement, createElement as h } from "react";

// SPEC-013's PDF builder, shared by the forensic report (`forensic/report.ts`) and the period
// report (`overview/report.ts`, SPEC-033 §Data contracts §7): `@react-pdf/renderer`, React
// elements created without JSX, the built-in Helvetica and Courier faces, A4, no HTML and no
// browser engine. React is confined to the reports' modules and consumed only through
// `renderToBuffer`.

export const styles = StyleSheet.create({
  page: {
    paddingVertical: 28,
    paddingHorizontal: 32,
    fontFamily: "Helvetica",
    fontSize: 9,
    color: "#111111",
  },
  h1: { fontSize: 16, marginBottom: 10 },
  h2: { fontSize: 12, marginTop: 10, marginBottom: 4 },
  section: { marginBottom: 8 },
  mono: { fontFamily: "Courier", fontSize: 8 },
  note: { fontSize: 8, marginTop: 6, color: "#444444" },
});

/** One line of text. */
export function line(key: string, text: string): ReactElement {
  return h(Text, { key }, text);
}

/** One line of machine data, in Courier. */
export function monoLine(key: string, text: string): ReactElement {
  return h(Text, { key, style: styles.mono }, text);
}

/** A titled section of lines. */
export function section(title: string, children: ReactElement[]): ReactElement {
  return h(View, { style: styles.section }, h(Text, { style: styles.h2 }, title), ...children);
}
