# mubeng (vendored)

[mubeng](https://github.com/mubeng/mubeng), Apache-2.0, Copyright (c) 2021 Dwi Siswanto (see `LICENSE`
and `NOTICE`). These are the Go files, `go.mod` and `go.sum` of commit `963b14d`, the head of `master`
(two commits after the `v0.23.0` tag, with the same files). The documentation, Dockerfile, Makefile and
CI are left out.

The Go files are unchanged. `go.mod` and `go.sum` are changed, for the 11 known vulnerabilities that
`govulncheck` found in the code mubeng calls with the original versions and Go 1.27.4:

| | upstream | here |
|---|---|---|
| Go | 1.23.0 or later | toolchain 1.27.5 |
| golang.org/x/net | 0.42.0 | 0.64.0 |
| github.com/andybalholm/brotli | 1.1.1 | 1.2.7 |
| github.com/klauspost/compress | 1.17.11 | 1.20.2 |
| github.com/ulikunitz/xz | 0.5.12 | 0.5.15 |
| github.com/nwaples/rardecode/v2 (not called) | 2.0.0-beta.4 | 2.2.0 |

golang.org/x/sys, x/term and x/text follow x/net. On 2026-12-14 `govulncheck ./...` finds none, for
Windows and for Linux. To look again, from this directory:

    go run golang.org/x/vuln/cmd/govulncheck@latest ./...

It is a program, not a library: the builder compiles it for the platform of the wheel (`add_mubeng` in
`builder/__main__.py`, without cgo) into `stealthwright/_mubeng/mubeng[.exe]`, and puts the licences of
Go and of the modules linked into it in the wheel. An older Go (1.21 or later) downloads the toolchain
that `go.mod` asks for. `--no-mubeng` builds the wheel without it.

`stealthwright.proxies` runs its checker only (`--check`), one process by proxy, never its proxy server.
