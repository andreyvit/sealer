package sealer

import (
	"strings"
	"testing"
)

func TestPrintableID(t *testing.T) {
	id := PrintableID("test")
	if a, e := string(id[:]), "test"+strings.Repeat(" ", 28); a != e {
		t.Errorf("PrintableID = %q, wanted %q", a, e)
	}
}

func TestKeyStringAndParse(t *testing.T) {
	key := &Key{
		ID:  [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 33},
		Key: [32]byte{64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95},
	}
	const str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f21:404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
	if a := key.String(); a != str {
		t.Errorf("Key.String() = %q, wanted %q", a, str)
	}

	parsed, err := ParseKey(str)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ID != key.ID {
		t.Errorf("Parsed ID = %x, wanted %x", parsed.ID, key.ID)
	}
	if parsed.Key != key.Key {
		t.Errorf("Parsed Key = %x, wanted %x", parsed.Key, key.Key)
	}

	key.ID = PrintableID("FOOBAR")
	const str2 = "FOOBAR:404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
	if a := key.String(); a != str2 {
		t.Errorf("Key.String() = %q, wanted %q", a, str2)
	}

	parsed, err = ParseKey(str2)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ID != key.ID {
		t.Errorf("Parsed ID = %x, wanted %x", parsed.ID, key.ID)
	}
	if parsed.Key != key.Key {
		t.Errorf("Parsed Key = %x, wanted %x", parsed.Key, key.Key)
	}
}

func TestParseKeysAndString(t *testing.T) {
	key1 := &Key{
		ID:  [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 33},
		Key: [32]byte{64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95},
	}
	key2 := &Key{
		ID:  PrintableID("FOOBAR"),
		Key: [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32},
	}

	keys := Keys{key1, key2}
	const expectedStr = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f21:404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f FOOBAR:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	if a := keys.String(); a != expectedStr {
		t.Errorf("Keys.String() = %q, wanted %q", a, expectedStr)
	}

	parsed, err := ParseKeys(expectedStr)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 2 {
		t.Fatalf("ParseKeys returned %d keys, wanted 2", len(parsed))
	}
	if parsed[0].ID != key1.ID {
		t.Errorf("First parsed ID = %x, wanted %x", parsed[0].ID, key1.ID)
	}
	if parsed[0].Key != key1.Key {
		t.Errorf("First parsed Key = %x, wanted %x", parsed[0].Key, key1.Key)
	}
	if parsed[1].ID != key2.ID {
		t.Errorf("Second parsed ID = %x, wanted %x", parsed[1].ID, key2.ID)
	}
	if parsed[1].Key != key2.Key {
		t.Errorf("Second parsed Key = %x, wanted %x", parsed[1].Key, key2.Key)
	}

	// Test comma separation
	const commaStr = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f21:404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f,FOOBAR:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	parsed, err = ParseKeys(commaStr)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 2 {
		t.Fatalf("ParseKeys with commas returned %d keys, wanted 2", len(parsed))
	}
}
