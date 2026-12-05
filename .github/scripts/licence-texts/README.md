# Standard licence texts

The standard text of a licence, `<SPDX identifier>.txt`, given in a notices file to a package or
file that holds no licence file of its own: by `third-party-notices.mjs` in each image's
`THIRD-PARTY-NOTICES` (SPEC-023 Amendment 2026-10-26, item 2; SPEC-029 §Data contracts §3) and by
`windows-notices.mjs` to a crate (SPEC-029 §Data contracts §1).

| File | Source |
|---|---|
| `MIT.txt`, `ISC.txt` | Added with the images' notices (`6fb5568`), wrapped at 78 columns, without the template's copyright line. |
| `Apache-2.0.txt`, `CC0-1.0.txt`, `OFL-1.1.txt` | SPDX's `license-list-data` v3.29.0 (commit `31ba1a50e5397e00a304dbadc76531740e89ee48`), `text/<identifier>.txt`, as published. |
| `BSD-3-Clause.txt` | The same release's `text/BSD-3-Clause.txt` without its first two lines, the template's copyright line and the blank line after it: a package given this text is named with the copyright its `package.json` states, or as having stated none (SPEC-029 §3). |

The SHA-256 of the files as SPDX publishes them: `Apache-2.0.txt`
`074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff`, `BSD-3-Clause.txt`
`5a93d5831e1297ab10fe643e1a631e83be392896da14ee2951285a79012df69d`, `CC0-1.0.txt`
`a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499`, `OFL-1.1.txt`
`8eea8287e5876b539670cadb82e99f9a7afddec6f6730811be1daf25d2e9bcfd`.
