import type { Config } from "tailwindcss";

/** A token of app/globals.css, which holds each colour as an RGB triplet for both themes. */
const token = (name: string) => `rgb(var(--${name}) / <alpha-value>)`;

export default {
  content: ["./app/**/*.{ts,tsx}", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: token("canvas"),
        surface: token("surface"),
        raised: token("raised"),
        sunken: token("sunken"),
        ink: {
          DEFAULT: token("ink"),
          muted: token("ink-muted"),
          faint: token("ink-faint"),
        },
        line: {
          DEFAULT: token("line"),
          strong: token("line-strong"),
        },
        accent: {
          DEFAULT: token("accent"),
          hover: token("accent-hover"),
          ink: token("accent-ink"),
          soft: token("accent-soft"),
        },
        danger: { DEFAULT: token("danger"), soft: token("danger-soft") },
        notice: { DEFAULT: token("notice"), soft: token("notice-soft") },
        sev: {
          0: token("sev-0"),
          1: token("sev-1"),
          2: token("sev-2"),
          3: token("sev-3"),
          4: token("sev-4"),
          5: token("sev-5"),
          6: token("sev-6"),
        },
      },
      // The faces the dashboard hosts (@fontsource-variable, imported by app/layout.tsx), then
      // the system's, so that a page renders before they load.
      fontFamily: {
        sans: ['"Archivo Variable"', "ui-sans-serif", "system-ui", "sans-serif"],
        mono: [
          '"Martian Mono Variable"',
          "ui-monospace",
          '"Cascadia Mono"',
          "Consolas",
          "monospace",
        ],
      },
    },
  },
  plugins: [],
} satisfies Config;
