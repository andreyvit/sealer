# <picture><source media="(prefers-color-scheme: dark)" srcset="_docs/mark-dark.svg"><source media="(prefers-color-scheme: light)" srcset="_docs/mark-light.svg"><img alt="" src="_docs/mark-light.svg" height="26"></picture> sealer

[![Go Reference](https://pkg.go.dev/badge/github.com/andreyvit/sealer.svg)](https://pkg.go.dev/github.com/andreyvit/sealer) [![CI](https://github.com/andreyvit/sealer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/andreyvit/sealer/actions/workflows/ci.yml)

Streaming Go `io.Writer` and `io.Reader` combining [zstd](https://pkg.go.dev/github.com/klauspost/compress/zstd) compression and [ChaCha20-Poly1305](https://pkg.go.dev/golang.org/x/crypto/chacha20poly1305) AEAD with per-file ephemeral keys for custom encrypted file formats. Compared to [filippo.io/age](https://pkg.go.dev/filippo.io/age), sealer uses a simpler single-key model with a public 32-byte key ID and an optional unencrypted header authenticated in chunk 0. Use `age` instead if you need public-key encryption, multiple recipients, or a standard CLI tool.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="_docs/diagram-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="_docs/diagram-light.svg">
  <img alt="Plaintext is zstd-compressed and encrypted into indexed ChaCha20-Poly1305 chunks. The optional public prefix stays unencrypted and is authenticated with the 112-byte header in chunk 0." src="_docs/diagram-light.svg">
</picture>

> [!CAUTION]
> Never log `*sealer.Key` or `sealer.Keys`, and never put secrets in `flag` defaults. `Key.String()` and `Keys.String()` print the raw secret key bytes, which Go's `flag` package reads to display defaults in `--help`. Separately, `flag` echoes the raw rejected command-line argument on parse errors, even when the default slice is empty.

## Install

Requires Go 1.22 or later.

```sh
go get github.com/andreyvit/sealer@latest
```

Jump to: [Quick start](#quick-start) · [Keys](#key-ids-and-key-strings) · [Streaming](#streaming) · [Options](#sealoptions) · [Wire format](#wire-format-v0) · [Design choices](#design-choices) · [API reference](https://pkg.go.dev/github.com/andreyvit/sealer)

## Quick start

```go
package main

import (
	"bytes"
	cryptoRand "crypto/rand"
	"fmt"
	"io"

	"github.com/andreyvit/sealer"
)

func main() {
	key := &sealer.Key{ID: sealer.PrintableID("example-key")}
	if _, err := io.ReadFull(cryptoRand.Reader, key.Key[:]); err != nil {
		panic(err)
	}

	var encrypted bytes.Buffer
	prefix := []byte("MYFILE1")
	w, err := sealer.Seal(&encrypted, key, prefix, sealer.SealOptions{})
	if err != nil {
		panic(err)
	}
	if _, err := w.Write([]byte("hello")); err != nil {
		panic(err)
	}
	// Close writes the authenticated final chunk.
	if err := w.Close(); err != nil {
		panic(err)
	}

	input := bytes.NewReader(encrypted.Bytes())
	header := make([]byte, len(prefix))
	if _, err := io.ReadFull(input, header); err != nil {
		panic(err)
	}
	// input is now positioned immediately after the prefix.
	o, err := sealer.Prepare(input, header)
	if err != nil {
		panic(err)
	}
	r, err := o.Open(key)
	if err != nil {
		panic(err)
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plain)) // hello
}
```

Keep the secret key separate from the file. Save it securely if you want to reopen the file later. More runnable examples (`PrintableID`, `ParseKey`, `ParseKeys`, `KeysVar`) live in [example_test.go](example_test.go) and on [pkg.go.dev](https://pkg.go.dev/github.com/andreyvit/sealer#pkg-examples).

## Key IDs and key strings

Use any raw `[32]byte` as the key ID. For short ASCII names, use `sealer.PrintableID("example-key")`, which truncates to 31 bytes and pads with spaces. If you used zero padding before, keep those exact bytes for lookups.

* `sealer.ParseKey` accepts `name:hexkey` or `hexid:hexkey`. Each hex field is 64 digits. Use a hex ID for names containing spaces, commas, or colons.
* `sealer.ParseKeys` accepts a list separated by commas or whitespace.
* `*sealer.Keys` implements `flag.Getter`. `Set` replaces the whole list, and only if every key parses.

Prefer loading keys from an environment variable or a key file. If command-line input is acceptable, start with an empty slice (`var keys []*sealer.Key`) and bind it with `sealer.KeysVar(&keys)` so no secret sits in flag defaults (note that a malformed `-keys` argument is still echoed on parse error).

## Streaming

Write to a temporary file or buffer. Publish it only after all writes and `w.Close()` succeed. Repeated calls to `w.Close()` are idempotent and return the first result.

**If the source fails, discard the temporary output and do not reuse the destination writer.** Calling `w.Close()` would mark partial data as complete, so skip it. The zstd encoder may still write to the destination in the background.

Read your prefix first and pass those exact bytes to `Prepare`. The sealed data must run to `io.EOF`. If the file sits inside a larger stream, wrap it in `io.LimitReader` with the sealed length. Use `o.KeyID` to look up the key before calling `o.Open(key)`.

Read to `io.EOF` before trusting that the data is complete. A successful `io.ReadAll` or `io.Copy` does this for you.

`Writer` and `Reader` are single-goroutine streams and are not safe for concurrent calls. An initialized `*sealer.Key` is read-only and safe to share across goroutines.

## SealOptions

* `ChunkSize` sets the number of compressed bytes per chunk. Zero selects `DefaultChunkSize` (32 KiB). The maximum is `MaxChunkSize` (1 MiB); larger values return `ErrChunkSizeTooLarge`, and negative values panic.
* `ZstdLevel` is reserved and currently ignored.
* `RandomReader` is for tests only. Leave it nil to use `crypto/rand.Reader`. Repeating its output reuses keys and nonces.

## Wire format v0

All integers are little-endian. After the optional prefix comes a 112-byte header with the version and chunk size (4 bytes each), key ID (32 bytes), random nonce (24 bytes), and per-file ephemeral key wrapped with XChaCha20-Poly1305 (32 bytes plus a 16-byte tag).

Each chunk holds a 4-byte index, encrypted zstd data, and a 16-byte ChaCha20-Poly1305 tag. Chunk 0 authenticates the prefix and header as additional data. Indices start at zero. The final chunk uses the marker `0xffffffff` and may be short or full. Its nonce includes the actual index and a final flag. A stream can contain up to 2³² - 1 non-final chunks plus one final chunk.

## Design choices

Sealer has two direct dependencies:

* `golang.org/x/crypto/chacha20poly1305` implements [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439). I chose ChaCha20-Poly1305 over NaCl's XSalsa20-Poly1305 for interoperability with a standard. It also avoids [AES-GCM timing concerns on systems without hardware AES support](https://pkg.go.dev/crypto/aes#pkg-overview).
* `github.com/klauspost/compress/zstd` has no external dependencies, and zstd balances speed and compression ratio. I plan to switch to the standard library's `compress/zstd` once [Go issue #62513](https://go.dev/issue/62513) lands.

## License

Copyright 2025, Andrey Tarantsov. Distributed under the [2-clause BSD license](LICENSE).
