package sealer

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/chacha20poly1305"
)

// Seal returns a [Writer] that compresses plaintext with zstd and writes a
// sealed stream to out using key.
//
// outerPrefix is an optional unencrypted header written before the 112-byte
// sealer header and authenticated as additional data on chunk 0. Callers must
// pass the exact same bytes to [Prepare] when opening the stream.
//
// Seal returns [ErrChunkSizeTooLarge] if opt.ChunkSize exceeds [MaxChunkSize],
// or an error if reading random bytes from opt.RandomReader fails. It panics
// if opt.ChunkSize is negative.
func Seal(out io.Writer, key *Key, outerPrefix []byte, opt SealOptions) (*Writer, error) {
	if opt.ChunkSize == 0 {
		opt.ChunkSize = DefaultChunkSize
	}
	if opt.ChunkSize < 0 {
		panic("chunk size cannot be negative")
	}
	if opt.ChunkSize > MaxChunkSize {
		return nil, ErrChunkSizeTooLarge
	}
	if opt.RandomReader == nil {
		opt.RandomReader = rand.Reader
	}

	var encapsulated [nonceSizeX + KeySize + overhead]byte

	_, err := io.ReadFull(opt.RandomReader, encapsulated[:nonceSizeX+KeySize])
	if err != nil {
		return nil, fmt.Errorf("generating ephemeral key: %w", err)
	}

	aead, err := chacha20poly1305.New(encapsulated[nonceSizeX : nonceSizeX+KeySize])
	if err != nil {
		panic(err)
	}

	// after this call, plaintext key is no longer on the stack (just in case)
	encapsulate(key.Key[:], encapsulated[:])

	prefix := make([]byte, 0, len(outerPrefix)+headerSize)
	prefix = append(prefix, outerPrefix...)
	prefix = binary.LittleEndian.AppendUint32(prefix, 0)
	prefix = binary.LittleEndian.AppendUint32(prefix, uint32(opt.ChunkSize))
	prefix = append(prefix, key.ID[:]...)
	prefix = append(prefix, encapsulated[:]...)

	w := &Writer{
		enc: encryptor{
			out:       out,
			chunkSize: int(opt.ChunkSize),
			buf:       make([]byte, 0, 2*opt.ChunkSize),
			outputBuf: make([]byte, chunkHeaderSize+opt.ChunkSize+overhead),
			prefix:    prefix,
			aead:      aead,
		},
	}

	w.compr, err = zstd.NewWriter(&w.enc)
	if err != nil {
		panic(err)
	}

	return w, nil
}

// Writer compresses and encrypts plaintext into a sealed stream. Create one
// with [Seal] and call [Writer.Close] after writing all plaintext. Writer is
// not safe for concurrent use.
type Writer struct {
	enc      encryptor
	compr    *zstd.Encoder
	closed   bool
	closeErr error
}

// Write compresses and buffers data, encrypting and writing full chunks to the
// underlying writer as compressed output accumulates.
func (w *Writer) Write(data []byte) (int, error) {
	return w.compr.Write(data)
}

// Close flushes the zstd encoder and writes the authenticated final chunk,
// marking the stream complete. Repeated calls return the first result.
//
// Write to a temporary file or buffer and publish it only after all writes and
// Close succeed. If the source fails, discard the temporary output without
// calling Close (which would mark partial data as complete) and do not reuse
// out, because zstd may still write to it in the background.
func (w *Writer) Close() error {
	if w.closed {
		return w.closeErr
	}
	w.closed = true
	w.closeErr = w.compr.Close()
	if w.closeErr == nil {
		w.closeErr = w.enc.Close()
	}
	return w.closeErr
}

type encryptor struct {
	out        io.Writer
	chunkSize  int
	prefix     []byte
	buf        []byte
	outputBuf  []byte
	chunkIndex uint32
	aead       cipher.AEAD
	closed     bool
}

func (w *encryptor) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}

	buf := append(w.buf, data...)
	n := len(buf)
	cs := w.chunkSize
	if n > cs {
		start := 0
		for start+cs < n {
			err := w.flush(buf[start:start+cs], false)
			if err != nil {
				return 0, err
			}
			start += cs
		}
		rem := n - start
		if start > 0 {
			copy(buf, buf[start:])
		}
		buf = buf[:rem]
	}
	w.buf = buf

	return len(data), nil
}

func (w *encryptor) Close() error {
	err := w.flush(w.buf, true)
	if err != nil {
		return err
	}
	return nil
}

func (e *encryptor) flush(buf []byte, isFinal bool) error {
	if e.closed {
		return io.ErrClosedPipe
	}
	if !isFinal && e.chunkIndex == finalChunkIndex {
		return errors.New("sealed stream exceeds maximum chunk count")
	}
	if e.prefix != nil {
		_, err := e.out.Write(e.prefix)
		if err != nil {
			return err
		}
	}

	headerIndex := e.chunkIndex
	if isFinal {
		headerIndex = finalChunkIndex
	}

	var nonce [nonceSizeS]byte
	fillNonce(&nonce, e.chunkIndex, isFinal)
	if isFinal {
		e.closed = true
	} else {
		e.chunkIndex++
	}

	sealed := e.aead.Seal(e.outputBuf[chunkHeaderSize:chunkHeaderSize], nonce[:], buf, e.prefix)
	output := e.outputBuf[:chunkHeaderSize+len(sealed)]
	e.prefix = nil

	binary.LittleEndian.PutUint32(output[:chunkHeaderSize], headerIndex)

	_, err := e.out.Write(output)
	return err
}

func encapsulate(key []byte, encapsulated []byte) {
	ea, err := chacha20poly1305.NewX(key)
	if err != nil {
		panic(err)
	}

	ea.Seal(encapsulated[nonceSizeX:nonceSizeX], encapsulated[:nonceSizeX], encapsulated[nonceSizeX:nonceSizeX+KeySize], nil)
}
