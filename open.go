package sealer

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/chacha20poly1305"
)

// Prepare reads the header after outerPrefix. The sealed stream must extend
// to EOF. Use the returned KeyID to select a key for Open.
func Prepare(in io.Reader, outerPrefix []byte) (*Openable, error) {
	oplen := len(outerPrefix)
	prefix := make([]byte, oplen+headerSize)
	copy(prefix, outerPrefix)
	header := prefix[oplen:]

	if _, err := io.ReadFull(in, header); err != nil {
		return nil, err
	}

	version := binary.LittleEndian.Uint32(header[offVersion : offVersion+4])
	chunkSize := binary.LittleEndian.Uint32(header[offChunkSize : offChunkSize+4])

	if version != 0 {
		return nil, ErrUnsupportedVersion
	}
	if chunkSize == 0 || chunkSize > uint32(MaxChunkSize) {
		return nil, ErrChunkSizeTooLarge
	}

	opn := &Openable{
		in:        in,
		prefix:    prefix,
		chunkSize: int(chunkSize),
	}
	copy(opn.KeyID[:], header[offKeyID:offKeyID+IDSize])
	copy(opn.encapsulated[:], header[offEncKey:headerSize])

	return opn, nil
}

type Openable struct {
	KeyID        [IDSize]byte
	in           io.Reader
	prefix       []byte
	chunkSize    int
	encapsulated [nonceSizeX + KeySize + overhead]byte
}

func (opn *Openable) Open(key *Key) (*Reader, error) {
	var ephemeralKey [KeySize]byte
	err := decapsulate(ephemeralKey[:], key.Key[:], opn.encapsulated[:])
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.New(ephemeralKey[:])
	if err != nil {
		panic(err)
	}

	r := &Reader{
		dec: decryptor{
			in:        opn.in,
			chunkSize: opn.chunkSize,
			readBuf:   make([]byte, chunkHeaderSize+opn.chunkSize+overhead),
			decBuf:    make([]byte, opn.chunkSize),
			aead:      aead,
		},
	}

	err = r.dec.read(opn.prefix)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt the first chunk: %w", err)
	}

	r.decompr, err = zstd.NewReader(&r.dec, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}

	return r, nil
}

// Reader returns plaintext. Read to io.EOF before trusting that the stream is complete.
type Reader struct {
	decompr *zstd.Decoder
	dec     decryptor
}

func (r *Reader) Read(p []byte) (n int, err error) {
	return r.decompr.Read(p)
}

type decryptor struct {
	in         io.Reader
	chunkSize  int
	readBuf    []byte
	decBuf     []byte
	buf        []byte
	chunkIndex uint32
	aead       cipher.AEAD
	eof        bool
}

func (dec *decryptor) Read(p []byte) (n int, err error) {
	if len(dec.buf) == 0 {
		err = dec.read(nil)
		if err != nil {
			return 0, err
		}
	}
	n = min(len(p), len(dec.buf))
	copy(p, dec.buf[:n])
	dec.buf = dec.buf[n:]
	err = nil
	return
}

func (dec *decryptor) read(prefix []byte) error {
	if dec.eof {
		return io.EOF
	}
	n, err := io.ReadFull(dec.in, dec.readBuf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		err = nil
	}
	if err != nil {
		return err
	}
	if n < chunkHeaderSize+overhead {
		return io.ErrUnexpectedEOF
	}

	headerIndex := binary.LittleEndian.Uint32(dec.readBuf[:chunkHeaderSize])
	isFinal := (headerIndex == finalChunkIndex)
	if !isFinal && headerIndex != dec.chunkIndex {
		return fmt.Errorf("data corruption: wanted chunk %d, got %d", dec.chunkIndex, headerIndex)
	}

	var nonce [nonceSizeS]byte
	fillNonce(&nonce, dec.chunkIndex, isFinal)
	dec.chunkIndex++

	sealed := dec.readBuf[chunkHeaderSize:n]

	buf, err := dec.aead.Open(dec.decBuf[:0], nonce[:], sealed, prefix)
	if err != nil {
		return err
	}
	dec.buf = buf
	dec.eof = isFinal
	return nil
}

func decapsulate(output []byte, key []byte, encapsulated []byte) error {
	ea, err := chacha20poly1305.NewX(key)
	if err != nil {
		panic(err)
	}

	_, err = ea.Open(output[:0], encapsulated[:nonceSizeX], encapsulated[nonceSizeX:nonceSizeX+KeySize+overhead], nil)

	return err
}
