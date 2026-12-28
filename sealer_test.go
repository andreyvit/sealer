package sealer_test

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/andreyvit/sealer"
)

func TestSealer_simple(t *testing.T) {
	run(t, 8, 3, 1, 7)
}

func TestSealer_large(t *testing.T) {
	chunkSizes := []int{1, 2, 3, 8, 32, 1000, 16 * 1024}
	multiples := []int{0, 1, 10, 128}
	remainders := []int{-2, -1, 0, 1, 2}
	writeSizes := []int{0, 1, 2, 8, 1024}

	for _, chunkSize := range chunkSizes {
		for _, multiple := range multiples {
			for _, remainder := range remainders {
				dataSize := multiple*int(chunkSize) + remainder
				if dataSize < 0 {
					continue
				}

				var plusMinusRemainder string
				if remainder > 0 {
					plusMinusRemainder = fmt.Sprintf("_plus_%d", remainder)
				} else if remainder < 0 {
					plusMinusRemainder = fmt.Sprintf("_minus_%d", -remainder)
				}

				for _, writeSize := range writeSizes {
					if writeSize == 0 {
						writeSize = int(chunkSize)
						if slices.Contains(writeSizes, writeSize) {
							continue
						}
					}

					name := fmt.Sprintf("%dx%d%s_in_%d", multiple, chunkSize, plusMinusRemainder, writeSize)
					t.Run(name, func(t *testing.T) {
						if dataSize >= 1024*1024 && testing.Short() {
							t.Skip("skipped - too big")
							return
						}
						run(t, chunkSize, multiple, remainder, writeSize)
					})
				}
			}
		}
	}
}

func run(t *testing.T, chunkSize, multiple, remainder, writeSize int) {
	key := generateKey()

	var originalPrefix [32]byte
	copy(originalPrefix[:], "12345678901234567890123456789012")

	dataSize := multiple*int(chunkSize) + remainder
	original := make([]byte, dataSize)
	if _, err := io.ReadFull(rand.Reader, original); err != nil {
		t.Fatal(err)
	}

	input := slices.Clone(original)
	var sealedBuf bytes.Buffer
	w, err := sealer.Seal(&sealedBuf, key, originalPrefix[:], sealer.SealOptions{ChunkSize: chunkSize})
	if err != nil {
		t.Fatal(err)
	}
	for len(input) > 0 {
		ws := min(len(input), writeSize)
		_, err := w.Write(input[:ws])
		if err != nil {
			t.Fatal(err)
		}
		input = input[ws:]
	}
	err = w.Close()
	if err != nil {
		t.Fatal(err)
	}

	in := bytes.NewReader(sealedBuf.Bytes())

	var actualPrefix [32]byte
	_, err = io.ReadFull(in, actualPrefix[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actualPrefix[:], originalPrefix[:]) {
		t.Fatalf("got prefix %x, expected %x", actualPrefix[:], originalPrefix[:])
	}

	opn, err := sealer.Prepare(in, originalPrefix[:])
	if err != nil {
		t.Fatal(err)
	}

	if opn.KeyID != key.ID {
		t.Fatalf("expected key ID %x, got %x", key.ID, opn.KeyID)
	}
	r, err := opn.Open(key)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(original, actual) {
		t.Fatalf("got:\n%x\n\nwanted:\n%x", actual, original)
	}
}

func generateKey() *sealer.Key {
	key := &sealer.Key{}
	copy(key.ID[:], "EXAMPLE")
	if _, err := io.ReadFull(rand.Reader, key.Key[:]); err != nil {
		panic(err)
	}
	return key
}

type failingOutput struct {
	bytes.Buffer
	calls int
}

func (w *failingOutput) Write(p []byte) (int, error) {
	w.calls++
	if w.calls > 1 {
		return 0, io.ErrShortWrite
	}
	return w.Buffer.Write(p)
}

func TestCloseTwice(t *testing.T) {
	key := new(sealer.Key)
	for _, size := range []int{1, 0} {
		var out failingOutput
		w, err := sealer.Seal(&out, key, nil, sealer.SealOptions{ChunkSize: size})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		first := w.Close()
		n, calls := out.Len(), out.calls
		if second := w.Close(); first != io.ErrShortWrite || second != first || out.Len() != n || out.calls != calls {
			t.Fatalf("size %d: Close returned %v then %v, calls %d then %d", size, first, second, calls, out.calls)
		}
	}
	var out bytes.Buffer
	w, err := sealer.Seal(&out, key, nil, sealer.SealOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	n := out.Len()
	if err = w.Close(); err != nil || out.Len() != n {
		t.Fatal("second Close changed stream or failed")
	}
	plain, err := openBytes(out.Bytes(), nil, key)
	if err != nil || string(plain) != "hello" {
		t.Fatalf("got %q, %v", plain, err)
	}
}

func openBytes(stream, prefix []byte, key *sealer.Key) ([]byte, error) {
	o, err := sealer.Prepare(bytes.NewReader(stream), prefix)
	if err != nil {
		return nil, err
	}
	r, err := o.Open(key)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestInvalidStreams(t *testing.T) {
	key := &sealer.Key{Key: [32]byte{1}}
	prefix := []byte("prefix")
	var out bytes.Buffer
	w, err := sealer.Seal(&out, key, prefix, sealer.SealOptions{ChunkSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	stream := out.Bytes()[len(prefix):]
	if plain, err := openBytes(stream, prefix, key); err != nil || string(plain) != "hello" {
		t.Fatalf("bad control: %q %v", plain, err)
	}
	if _, err := openBytes(stream, prefix, new(sealer.Key)); err == nil {
		t.Error("accepted wrong key")
	}
	if _, err := openBytes(stream, []byte("Prefix"), key); err == nil {
		t.Error("accepted altered prefix")
	}
	for i := range stream {
		if _, err := openBytes(stream[:i], prefix, key); err == nil {
			t.Errorf("accepted truncation at %d", i)
		}
		stream[i] ^= 1
		if _, err := openBytes(stream, prefix, key); err == nil {
			t.Errorf("accepted corruption at %d", i)
		}
		stream[i] ^= 1
	}
	if _, err := openBytes(append(stream, 0), prefix, key); err == nil {
		t.Error("accepted garbage after short final chunk")
	}
}

func TestInvalidHeader(t *testing.T) {
	header := make([]byte, 112)
	for _, size := range []uint32{0, uint32(sealer.MaxChunkSize) + 1, 0x80000000, 0xffffffff} {
		binary.LittleEndian.PutUint32(header[4:], size)
		if _, err := sealer.Prepare(bytes.NewReader(header), nil); err != sealer.ErrChunkSizeTooLarge {
			t.Errorf("size %d: %v", size, err)
		}
	}
	binary.LittleEndian.PutUint32(header[4:], 1)
	binary.LittleEndian.PutUint32(header, 1)
	if _, err := sealer.Prepare(bytes.NewReader(header), nil); err != sealer.ErrUnsupportedVersion {
		t.Errorf("version 1: %v", err)
	}
}
