package sealer_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/andreyvit/sealer"
)

// Sealed once with v0.2.0 and klauspost/compress v1.17.11. Each
// RandomReader supplied 56 consecutive bytes starting at 0, 56, 112 or 224.
const (
	emptyStream    = "AAAAAACAAABnb2xkZW4gICAgICAgICAgICAgICAgICAgICAgICAgIAABAgMEBQYHCAkKCwwNDg8QERITFBUWF9BMYQoWM7V/G5UMdMZDc5fXxKtwBoe3ZXxMfbn//6xypxt/0qJkURPECza412KLCv////8mUs9b3k18m2pt/proS6Gp"
	prefixedStream = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYAAAAAAIAAAGdvbGRlbiAgICAgICAgICAgICAgICAgICAgICAgICAgODk6Ozw9Pj9AQUJDREVGR0hJSktMTU5PPYU5fyzeudGdXfiZzr5H8MPh2CkKXgAkI6wYsAqCtLX6u6SYpcy8RQVu5ZYh5Jvv/////y04yrsKmhaVZ/cVgNZJRBE/eALMp9/XjK8L9OA2raWl8zxOWiIfzhOqFEs="
	multiStream    = "AAAAAIAAAABnb2xkZW4gICAgICAgICAgICAgICAgICAgICAgICAgIHBxcnN0dXZ3eHl6e3x9fn+AgYKDhIWGh3zNjoxeV2PaNdEeHovKtUDKeRvlvXtfQMmWKjuQ7GKNIJSuJgMA9vPNws5r/3UEjQAAAACoBTUqdLrZsqgp7fb5RLxF41XZd18fuvQARappYpaM3IZvLCe69ARR/C6hbDU8xjbxguT8wz9Zj1mCao0pmxPDI4z8CXShrmI9eziIBmXp4sqwYRn74Dv7NamaaX9qW1ZReUl2biLM/SbsJQla2CeZFc/tmPRnJ4rEhWsQV9TGTGt7/Lyia49ix4/74GSX11ABAAAAhyvXnJLJIfEqqOn1JDvxkfGKxQa0DoycFUNFNynXpvHaIj54HnSbo8DrWDPv6BVf09AKNSBEzfHbBnKGrQcgEzziixuDEwslAOpa2oR6jQ1Ii33t6sOu/TB2Iu2NbKmwpfBU72m+ng0LFvTQu9BZCK30ZDQGNUa5EkEyK/+ywjFzeAvbe3m3GeqSQWEsjQY0AgAAAIVbkTLwVqrqSYO/uhtm7LATnzjAoThbNVhLp/6SzrmWkfKatG0gsFHMJ6h9EOUuOovGVodEgA3Wppz1/JSdb8sNZ5WVKMn5/0luCEmdPhwx3j0IxELzrk76UDDXLn3zGLhOh+KQncUABcpqVdyhedxB1iYs1SyOmtgUr6FHVe6Erwqa8k1SSXwvR2/bCqcHQv/////ukrmaDtgyMxqpgWSNKsdAfx91x+eVhcjw9vfhbHBh6knZ3Rb/LSHON120UK0YDw=="
	fullStream     = "AAAAABcAAABnb2xkZW4gICAgICAgICAgICAgICAgICAgICAgICAgIODh4uPk5ebn6Onq6+zt7u/w8fLz9PX29yiH6wT56BTga2rMVS3XfxY+sGN7buLY2RcPFoUY/LAw/0tc9A82z8NX3+o3vzXCB/////+doy0xtLttnli5ypK7BODB2zaqVoYRDFYip8y1+el5wt2lim1cnNs="
)

func TestOpenV020(t *testing.T) {
	key := &sealer.Key{ID: sealer.PrintableID("golden"), Key: [32]byte{1, 2, 3}}
	var lines strings.Builder
	for i := range 160 {
		fmt.Fprintf(&lines, "record %03d: value %05d\n", i, i*i)
	}
	for _, tc := range []struct {
		name, encoded, prefix, plain string
		chunkSize                    int
	}{
		{"empty", emptyStream, "", "", 32768},
		{"small_with_prefix", prefixedStream, "0123456789abcdef0123456789abcdef", strings.Repeat("hello ", 20), 32768},
		{"multichunk_compressible", multiStream, "", lines.String(), 128},
		{"exact_full_final_chunk", fullStream, "", "full chunk", 23},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := base64.StdEncoding.DecodeString(tc.encoded)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(sealed, []byte(tc.prefix)) {
				t.Fatal("wrong prefix")
			}
			stream := sealed[len(tc.prefix):]
			if len(stream) <= 112 || binary.LittleEndian.Uint32(stream[4:]) != uint32(tc.chunkSize) {
				t.Fatal("invalid header or missing chunks")
			}
			body, frame := len(stream)-112, 4+tc.chunkSize+16
			if tc.encoded == multiStream && body <= 2*frame {
				t.Fatal("expected more than two chunks")
			}
			if tc.encoded == fullStream && body%frame != 0 {
				t.Fatal("expected a full final chunk")
			}
			o, err := sealer.Prepare(bytes.NewReader(stream), []byte(tc.prefix))
			if err != nil {
				t.Fatal(err)
			}
			if o.KeyID != key.ID {
				t.Fatal("wrong key ID")
			}
			r, err := o.Open(key)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.plain {
				t.Fatal("plaintext mismatch")
			}
		})
	}
}
