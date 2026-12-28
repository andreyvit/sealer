# sealer

[![Go reference](https://pkg.go.dev/badge/github.com/andreyvit/sealer.svg)](https://pkg.go.dev/github.com/andreyvit/sealer) [![Go Report Card](https://goreportcard.com/badge/github.com/andreyvit/sealer)](https://goreportcard.com/report/github.com/andreyvit/sealer)

Sealer compresses a stream with [zstd](https://pkg.go.dev/github.com/klauspost/compress/zstd) and encrypts it with [ChaCha20-Poly1305](https://pkg.go.dev/golang.org/x/crypto/chacha20poly1305). Use it to build your own encrypted file format.

Sealer has a simpler key model than [filippo.io/age](https://pkg.go.dev/filippo.io/age). You supply one secret key and a public 32-byte key ID. You can also prepend an unencrypted header of your own. Sealer authenticates both the ID and your header with the first chunk.

## Usage

Install:

```sh
go get github.com/andreyvit/sealer@latest
```

### Complete round trip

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
	if err := w.Close(); err != nil {
		panic(err)
	} // writes the final chunk
	input := bytes.NewReader(encrypted.Bytes())
	header := make([]byte, len(prefix))
	if _, err := io.ReadFull(input, header); err != nil {
		panic(err)
	}
	o, err := sealer.Prepare(input, header) // input is positioned after the prefix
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

Keep the secret key separate from the file. Save it securely if you want to reopen the file later.

### Key IDs and key strings

Use any raw `[32]byte` as the ID. For short names, use `sealer.PrintableID("example-key")`. It truncates to 31 bytes and pads with spaces. If you used zero padding before, keep those exact bytes for lookups.

* `sealer.ParseKey` accepts `name:hexkey` or `hexid:hexkey`. Each hex field is 64 digits. Use a hex ID for names containing spaces, commas or colons.
* `sealer.ParseKeys` accepts a list separated by commas or whitespace.
* `*sealer.Keys` implements `flag.Getter`. Each successful `Set` replaces the list.

**Never use secrets as flag defaults.** Go's `flag` package calls `String()` to capture defaults for `--help` and echoes invalid arguments in parse errors. Prefer loading keys from an environment variable or a key file. If command-line input is acceptable, start with an empty slice (`var keys []*sealer.Key`) and bind it with `sealer.KeysVar(&keys)`.

**Never log keys.** `Key.String()` and `Keys.String()` include the raw secrets. Formatting a key pointer or a key list can expose them.

### Streaming

Write to a temporary file or buffer. Publish it only after all writes and `w.Close()` succeed. Repeated calls to `w.Close()` return the first result.

**If the source fails, discard the temporary output and do not reuse the destination writer.** Calling `w.Close()` would mark partial data as complete, so skip it. zstd may still write to the destination in the background.

Read your prefix first and pass those exact bytes to `Prepare`. The sealed data must run to EOF. If the file sits inside a larger stream, use `io.LimitReader` with the sealed length. Use `o.KeyID` to look up the key before calling `o.Open(key)`.

Read to `io.EOF` before trusting that the data is complete. A successful `io.ReadAll` or `io.Copy` does this for you.

### SealOptions

* `ChunkSize` sets the number of compressed bytes per chunk. Zero selects 32 KiB. The maximum is 1 MiB.
* `ZstdLevel` is reserved and currently ignored.
* `RandomReader` is for tests only. Leave it nil to use `crypto/rand.Reader`. Repeating its output reuses keys and nonces.

### Wire format v0

All integers are little-endian. After the optional prefix comes a 112-byte header with the version and chunk size (4 bytes each), key ID (32 bytes), random nonce (24 bytes) and per-file key wrapped with XChaCha20-Poly1305 (32 bytes plus a 16-byte tag).

Each chunk holds a 4-byte index, encrypted zstd data and a 16-byte ChaCha20-Poly1305 tag. The first chunk authenticates the prefix and header. Indices start at zero. The final chunk uses the marker `0xffffffff` and may be short or full. Its nonce includes the actual index and a final flag. A stream can contain up to 2³² − 1 non-final chunks.

## Design choices

Sealer has two direct dependencies:

* `golang.org/x/crypto/chacha20poly1305` implements [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439). We chose ChaCha20-Poly1305 over NaCl's XSalsa20-Poly1305 for interoperability with a standard. It also avoids [AES-GCM timing concerns on systems without hardware AES support](https://pkg.go.dev/crypto/aes#pkg-overview).
* `github.com/klauspost/compress/zstd` has no external dependencies. zstd balances speed and compression ratio. We plan to switch to the standard library's `compress/zstd` once [Go issue #62513](https://go.dev/issue/62513) lands.

## License

Copyright 2025, Andrey Tarantsov. Distributed under the 2-clause BSD license.
