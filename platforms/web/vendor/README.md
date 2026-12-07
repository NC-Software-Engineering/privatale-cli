# Third-party files for the browser

These are published third-party files, not project AGPL source. They are kept
byte for byte as published; nothing here is patched.

## SQLite for WebAssembly

`sqlite-wasm/` holds three files from the npm package
`@sqlite.org/sqlite-wasm` 3.54.1-build1, which packages SQLite 3.54.1:

| File | Purpose |
| --- | --- |
| `index.mjs` | The SQLite JavaScript API and the Emscripten loader |
| `sqlite3.wasm` | SQLite compiled to WebAssembly |
| `sqlite3-opfs-async-proxy.js` | Worker of the `opfs` VFS. The `opfs-sahpool` VFS does not load it; it is kept so that `index.mjs` has no missing file |

The package declares the Apache-2.0 license; the text is in
[LICENSES/Apache-2.0.txt](../../../LICENSES/Apache-2.0.txt). The header kept in
`index.mjs` names the terms of its two parts: the SQLite code is in the public
domain under the SQLite blessing, and the Emscripten loader is under the MIT
license and the University of Illinois/NCSA license. The published package
does not include the text of those two licenses.

`provenance.json` records the package name and version, the registry archive
with its npm integrity value and SHA-256, the size and SHA-256 of each kept
file, and the files of the archive that are not kept (the TypeScript
declarations, the Node.js build, the worker wrapper, `README.md` and
`package.json`).

## Checks

`python3 scripts/vendor_integrity.py` checks every byte of this directory
against `provenance.json` and refuses any file that is not listed. The public
source check runs it first and only then accepts these files without the
project license header. The secret, forbidden path and private reference
checks still apply, with one exception: `index.mjs` names the home directory
of the Emscripten virtual file system (user `web_user`), which is not a path on
a workstation, so the check skips exactly that text.

To compare with the published archive, download it from the address in
`provenance.json` and run:

```sh
python3 scripts/vendor_integrity.py --npm-archive sqlite-wasm-3.54.1-build1.tgz
```

## Updating

The repository owner approves each new version. Take the files from the
registry archive, not from a build tool's output, record the new hashes, and
rerun the browser check (`node scripts/check-browser.mjs`). The build needs no
network and no npm.
