# mubeng (vendored)

[mubeng](https://github.com/mubeng/mubeng), Apache-2.0, Copyright (c) 2021 Dwi Siswanto (see `LICENSE`
and `NOTICE`). These are the Go files, `go.mod` and `go.sum` of commit `963b14d`, the head of `master`
(two commits after the `v0.23.0` tag, with the same files). The documentation, Dockerfile, Makefile and
CI are left out. The files are unchanged.

It is a program, not a library: the builder does not compile it. It puts in the wheel, as
`stealthwright/_mubeng/mubeng[.exe]`, the executable it finds at `.cache/mubeng-<platform tag>[.exe]`,
with the licences of the Go modules linked into it. Without that file, the wheel has no mubeng and
`stealthwright.proxies` looks for one elsewhere. From this directory, for Windows x64:

    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/mubeng/mubeng/common.Version=v0.23.0-2-g963b14d" -o ../../.cache/mubeng-win_amd64.exe .

For another system, set `GOOS` and `GOARCH`, and name the file after the tag of the wheel
(`mubeng-manylinux1_x86_64`).

`stealthwright.proxies` runs its checker only (`--check`), one process by proxy, never its proxy server.

On 2026-12-14, `govulncheck` (Go 1.27.4) reports 11 known vulnerabilities in the code this program
calls: in Go's standard library (fixed in 1.27.5), golang.org/x/net (0.64.0), brotli (1.2.7),
klauspost/compress (1.20.2) and ulikunitz/xz (0.5.15). Most of them are denials of service. Fixing
them takes a newer Go and other versions in `go.mod`.
