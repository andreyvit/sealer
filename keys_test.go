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

func TestKeySeparators(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	for _, name := range []string{":", "a b", " a", "a,b", ""} {
		k := &Key{ID: PrintableID(name), Key: [32]byte{1}}
		if name == "" && k.String() != ":01"+strings.Repeat("00", 31) {
			t.Error("empty name changed")
		}
		parsed, err := ParseKey(k.String())
		if err != nil || *parsed != *k {
			t.Errorf("single key failed for %q", name)
		}
		keys, err := ParseKeys(Keys{k}.String())
		if err != nil || len(keys) != 1 || *keys[0] != *k {
			t.Errorf("key list failed for %q", name)
		}
	}
	k, err := ParseKey("my key:" + secret)
	if err != nil || k.ID != PrintableID("my key") {
		t.Fatal("legacy name rejected")
	}
	keys := Keys{k}
	if err := keys.Set("ok:" + secret + ",bad"); err == nil || len(keys) != 1 || keys[0] != k {
		t.Fatal("failed Set changed keys")
	}
	if err := keys.Set("a:" + secret + "\nb:" + secret + "\tc:" + secret + "\u2003d:" + secret); err != nil || len(keys) != 4 || keys[0].ID != PrintableID("a") {
		t.Fatal("failed to replace keys")
	}
}

func TestParseKeyErrors(t *testing.T) {
	for input, want := range map[string]error{
		"missing":                         ErrInvalidKeyString,
		"short:00":                        ErrInvalidKeyString,
		"key:" + strings.Repeat("zz", 32): ErrInvalidKeyString,
		strings.Repeat("zz", 32) + ":":    ErrInvalidKeyString,
		strings.Repeat("a", 32) + ":":     ErrKeyNameTooLong,
		"bad\tname:":                      ErrInvalidKeyName,
	} {
		if _, err := ParseKey(input); err != want {
			t.Errorf("ParseKey(%q): got %v, want %v", input, err, want)
		}
	}
}

func FuzzParseKey(f *testing.F) {
	for _, name := range []string{"", "a,b", "my key", strings.Repeat("ab", 32)} {
		f.Add(name + ":" + strings.Repeat("01", 32))
	}
	f.Add("invalid")
	f.Fuzz(func(t *testing.T, s string) {
		k, err := ParseKey(s)
		if err != nil {
			return
		}
		keys, err := ParseKeys(k.String())
		if err != nil || len(keys) != 1 || *keys[0] != *k {
			t.Fatal("key did not round-trip")
		}
	})
}
