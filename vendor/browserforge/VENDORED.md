# browserforge (vendored)

The fingerprint generator of [browserforge](https://github.com/daijro/browserforge) by daijro,
Apache-2.0 (see `LICENSE`), taken from commit `a38c328` (version 1.2.4):

- `bayesian_network.py`
- `fingerprints/__init__.py`, `fingerprints/generator.py`
- `headers/__init__.py`, `headers/generator.py`, `headers/utils.py`

The files are unchanged. The builder copies them into the wheel as `stealthwright._browserforge`
and rewrites the `browserforge.` imports to that name. The injectors (scripts that rewrite
`navigator`, `screen`, WebGL... in the page), the download command and the CLI are left out:
`stealthwright.fingerprint` applies a fingerprint only through Chrome's own switches and CDP.

The Bayesian networks come from the `apify_fingerprint_datapoints` package, installed with the
`fingerprint` extra: `pip install stealthwright[fingerprint]`.
