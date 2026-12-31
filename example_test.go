package sealer_test

import (
	"bytes"
	cryptoRand "crypto/rand"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/andreyvit/sealer"
)

func Example() {
	const prefixLen = 32

	prefix := make([]byte, prefixLen)
	copy(prefix, "MY_DATA_FORMAT_HEADER_GOES_HERE!")

	key := &sealer.Key{ID: sealer.PrintableID("example-key")}
	_, err := io.ReadFull(cryptoRand.Reader, key.Key[:])
	if err != nil {
		panic(err)
	}

	// generate non-random compressible data to demonstrate compression
	data := make([]byte, 200)
	for i := range data {
		data[i] = byte(i)
	}

	var sealed bytes.Buffer
	var expectedData bytes.Buffer
	{ // Sealing
		w, err := sealer.Seal(&sealed, key, prefix, sealer.SealOptions{})
		if err != nil {
			panic(err)
		}

		var totalUncompressedSize int
		for range 100 {
			_, err := w.Write(data)
			if err != nil {
				panic(err)
			}

			totalUncompressedSize += len(data)
			expectedData.Write(data)
		}

		// Very important to close the writer to write the final chunk.
		err = w.Close()
		if err != nil {
			panic(err)
		}

		fmt.Printf("compressed: %t\n", sealed.Len() < totalUncompressedSize)
	}

	{ // Opening
		fmt.Printf("Preparing to open:\n")
		actualPrefix := make([]byte, prefixLen)
		_, err := io.ReadFull(&sealed, actualPrefix)
		if err != nil {
			panic(err)
		}
		fmt.Printf("prefix = %s\n", actualPrefix)

		o, err := sealer.Prepare(&sealed, actualPrefix)
		if err != nil {
			panic(err)
		}
		fmt.Printf("key ID = %s\n", strings.TrimRight(string(o.KeyID[:]), " "))

		r, err := o.Open(key)
		if err != nil {
			panic(err)
		}

		var opened bytes.Buffer
		_, err = io.Copy(&opened, r)
		if err != nil {
			panic(err)
		}

		if !bytes.Equal(opened.Bytes(), expectedData.Bytes()) {
			fmt.Println("data mismatch!")
		}
	}

	// Output: compressed: true
	// Preparing to open:
	// prefix = MY_DATA_FORMAT_HEADER_GOES_HERE!
	// key ID = example-key
}

func ExamplePrintableID() {
	id := sealer.PrintableID("backup-2025")
	fmt.Printf("len=%d name=%q\n", len(id), strings.TrimRight(string(id[:]), " "))

	// Output:
	// len=32 name="backup-2025"
}

func ExampleParseKey() {
	// Synthetic key for demonstration only; generate real keys from crypto/rand.
	const raw = "backup-2025:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

	k, err := sealer.ParseKey(raw)
	if err != nil {
		panic(err)
	}
	// Print only the public key ID; never log k or k.String().
	fmt.Println(strings.TrimRight(string(k.ID[:]), " "))

	// Output:
	// backup-2025
}

func ExampleParseKeys() {
	// Synthetic keys separated by commas or whitespace.
	const raw = "primary:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f, " +
		"previous:1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"

	keys, err := sealer.ParseKeys(raw)
	if err != nil {
		panic(err)
	}
	fmt.Printf("loaded %d keys:\n", len(keys))
	for _, k := range keys {
		fmt.Println(strings.TrimRight(string(k.ID[:]), " "))
	}

	// Output:
	// loaded 2 keys:
	// primary
	// previous
}

func ExampleKeysVar() {
	// Start with an empty slice so no secret ever sits in flag defaults.
	var keys []*sealer.Key
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.Var(sealer.KeysVar(&keys), "keys", "comma- or whitespace-separated sealing keys")

	// Synthetic keys for demonstration only.
	const raw = "k1:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f " +
		"k2:1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
	if err := fs.Parse([]string{"-keys", raw}); err != nil {
		panic(err)
	}
	for _, k := range keys {
		fmt.Println(strings.TrimRight(string(k.ID[:]), " "))
	}

	// Output:
	// k1
	// k2
}
