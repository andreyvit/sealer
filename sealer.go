package sealer

import (
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// KeySize is the length of a ChaCha20-Poly1305 key in bytes (32).
	KeySize = chacha20poly1305.KeySize

	// IDSize is the length of a user-defined key ID in bytes (32).
	IDSize = 32

	nonceSizeS = chacha20poly1305.NonceSize
	nonceSizeX = chacha20poly1305.NonceSizeX
	overhead   = chacha20poly1305.Overhead
)

// SealOptions configures [Seal]. The zero value is valid and selects
// [DefaultChunkSize] and [crypto/rand.Reader].
type SealOptions struct {
	// ChunkSize sets the number of compressed bytes per chunk. Zero selects
	// [DefaultChunkSize]. Values above [MaxChunkSize] cause [Seal] to return
	// [ErrChunkSizeTooLarge], and negative values panic.
	ChunkSize int
	// ZstdLevel is reserved for future compression level control and is
	// currently ignored.
	ZstdLevel int
	// RandomReader supplies entropy for ephemeral keys and nonces. Leave it nil
	// to use [crypto/rand.Reader]. For tests only: repeating its output reuses
	// keys and nonces.
	RandomReader io.Reader
}

// DefaultChunkSize is the default [SealOptions.ChunkSize] (32 KiB) used when
// ChunkSize is zero.
const DefaultChunkSize int = 32 * 1024

// MaxChunkSize is the maximum [SealOptions.ChunkSize] (1 MiB) accepted by
// [Seal] and [Prepare]. Limiting chunk size bounds memory allocation when
// reading untrusted streams.
const MaxChunkSize int = 1024 * 1024

var (
	// ErrChunkSizeTooLarge is returned by [Seal] when [SealOptions.ChunkSize]
	// exceeds [MaxChunkSize], and by [Prepare] when a stream header specifies a
	// chunk size of zero or greater than [MaxChunkSize].
	ErrChunkSizeTooLarge = errors.New("chunk size too large")
	// ErrUnsupportedVersion is returned by [Prepare] when a stream header has a
	// nonzero version number (only version 0 is supported).
	ErrUnsupportedVersion = errors.New("unsupported or corrupted sealed file")
)

// Envelope header format:
//  - version         uint32 (zero so far, for version and/or multiple keys)
//  - chunkSize       uint32
//  - accessKeyID     [IDSize]byte
//  - encapsulatedKey [nonceSizeX + KeySize + overhead]byte

const (
	headerSize   = 8 + IDSize + nonceSizeX + KeySize + overhead
	offVersion   = 0
	offChunkSize = offVersion + 4
	offKeyID     = offChunkSize + 4
	offEncKey    = offKeyID + IDSize
)

const chunkHeaderSize = 4

const finalChunkIndex uint32 = 0xffff_ffff

func fillNonce(nonce *[nonceSizeS]byte, i uint32, isFinal bool) {
	binary.LittleEndian.PutUint32(nonce[:4], i)
	if isFinal {
		nonce[nonceSizeS-1] = 1
	}
}
