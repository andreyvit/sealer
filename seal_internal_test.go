package sealer

import (
	"bytes"
	"io"
	"testing"
)

func TestLastChunkIndex(t *testing.T) {
	var out bytes.Buffer
	key := new(Key)
	w, err := Seal(&out, key, nil, SealOptions{ChunkSize: 16})
	if err != nil {
		t.Fatal(err)
	}
	w.enc.chunkIndex = finalChunkIndex
	if err := w.enc.flush(make([]byte, 16), false); err == nil || w.enc.chunkIndex != finalChunkIndex || out.Len() != 0 {
		t.Fatal("non-final chunk consumed the last index")
	}

	// Write the first chunk normally, then skip to the last possible index
	// on both sides instead of processing billions of intermediate chunks.
	w.enc.chunkIndex = 0
	if _, err := w.Write([]byte("full chunk")); err != nil {
		t.Fatal(err)
	}
	if err := w.compr.Close(); err != nil {
		t.Fatal(err)
	}
	if w.enc.chunkIndex != 1 {
		t.Fatalf("expected one non-final chunk, got %d", w.enc.chunkIndex)
	}
	w.enc.chunkIndex = finalChunkIndex
	if err := w.enc.Close(); err != nil {
		t.Fatal(err)
	}
	n := out.Len()
	if err := w.enc.flush(nil, true); err == nil || w.enc.chunkIndex != finalChunkIndex || out.Len() != n {
		t.Fatal("final index reused or wrapped")
	}
	o, err := Prepare(&out, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := o.Open(key)
	if err != nil {
		t.Fatal(err)
	}
	r.dec.chunkIndex = finalChunkIndex
	plain, err := io.ReadAll(r)
	if err != nil || string(plain) != "full chunk" {
		t.Fatalf("got %q, %v", plain, err)
	}
}
