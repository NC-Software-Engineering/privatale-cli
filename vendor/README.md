# Narrow dependency backports

These are published third-party crate sources, not project AGPL source. Their
original notices and licenses are retained. `provenance.json` records crates.io
archive SHA-256, original VCS commits, every retained upstream/final file hash,
and explicit omissions of package locks, Cargo cache markers, Git ignore files
and upstream agent instructions. Root LICENSE files missing from the published
archives are retained from the exact recorded upstream commits.

## Approved changes

- `loro-internal 1.17.1`: alias `im` to exact `imbl 7.0.2` with serde;
  adapt `ImVersionVector` to `GenericHashMap` retaining FxBuildHasher and the
  iterator's explicit DefaultSharedPtr parameter. This removes the old im,
  sized-chunks and bitmaps dependencies. It is inspired by
  [upstream PR 1122](https://github.com/loro-dev/loro/pull/1122), not a claim
  that this PR has been merged or that the upstream project supports our patch.
- `serde_columnar 0.3.14`: disable postcard default features, preserving alloc.
  This removes the unused heapless 0.7 / atomic-polyfill dependency chain.

There are exactly three changed upstream files. Upstream serialization code,
public APIs and algorithms are otherwise unchanged. Root Cargo.lock fixes all
transitive versions; path patches do not fetch a moving Git branch. Neither
backport is published as a crate.

## Verification and maintenance

The repository owner maintains these patches. For every update, inspect the
upstream release/PR, archive checksums, licenses and advisory graph; reproduce
all regression and byte-compatibility tests before changing provenance. Remove
a backport once a reviewed upstream version supplies the fix. No automatic
regeneration of hashes or expected test data is provided.

`python3 scripts/vendor_integrity.py` checks the complete local inventory.
The public-source checker runs it before allowing original third-party headers
and upstream-relative documentation links. All secret, forbidden-path and
private-reference checks still apply. This is not a secret-scanner exclusion.
For independent comparison with the downloaded published archives, run:

```sh
python3 scripts/vendor_integrity.py --archives "$HOME/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f"
```

If absent, download the exact name/version `.crate` archives from crates.io
into a separate cache and supply that directory; their SHA-256 must match the
recorded hashes. No tar extraction or network access occurs in the checker.
Local inventory hashes prevent unnoticed drift, not malicious changes to both
source and the manifest: source/provenance changes still require review.

Current tests are dependency probes, not a persistent journal, browser CRDT
runtime, complete upstream regression run or security certification. See the
root README for current verification commands and limitations.
