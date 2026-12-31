package sealer

import (
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
)

var (
	// ErrInvalidKeyString is returned by [ParseKey] when the input is missing
	// the ":" separator, has an invalid 64-digit hex ID, or does not have a
	// valid 64-digit hex secret key.
	ErrInvalidKeyString = errors.New("invalid key string")
	// ErrKeyNameTooLong is returned by [ParseKey] when a non-hex key name is
	// 32 bytes or longer (at most 31 bytes fit in a [PrintableID]).
	ErrKeyNameTooLong = errors.New("key name too long")
	// ErrInvalidKeyName is returned by [ParseKey] when a non-hex key name
	// contains bytes outside printable ASCII.
	ErrInvalidKeyName = errors.New("invalid key name")
)

// Key is a user-provided encryption key pairing a public 32-byte ID with a
// 32-byte secret key. When sealing, XChaCha20-Poly1305 wraps each file's
// ephemeral key with a random 192-bit nonce. Each stream supports up to
// 2^32 - 1 non-final chunks and one final chunk.
//
// A zero Key is not valid secret material; populate Key.Key with random bytes
// from [crypto/rand.Reader]. Once initialized, a Key is read-only and safe to
// share across goroutines.
type Key struct {
	// ID is the public 32-byte key identifier stored in the stream header.
	// Use any 32-byte value or [PrintableID] for short ASCII names.
	ID [IDSize]byte
	// Key is the 32-byte secret key used to wrap and unwrap per-file ephemeral keys.
	Key [KeySize]byte
}

func isPrintableID(id [IDSize]byte) bool {
	// Convention for printable IDs is: all printable ASCII characters,
	// ends with a space.
	if id[IDSize-1] != ' ' {
		return false
	}
	for _, b := range id {
		if b < ' ' || b > '~' {
			return false
		}
	}
	return true
}

// PrintableID converts a short ASCII name into an [IDSize]-byte key ID by
// truncating s to 31 bytes and padding the remaining bytes with ASCII spaces.
// A printable ID is recognized by convention when every byte is printable ASCII
// and the last byte is a space.
func PrintableID(s string) [IDSize]byte {
	if len(s) >= IDSize {
		s = s[:IDSize-1]
	}
	var id [IDSize]byte
	copy(id[:], s)
	for i := len(s); i < IDSize; i++ {
		id[i] = ' '
	}
	return id
}

// String serializes k as "name:hexkey" (when k.ID is a printable ID whose
// trimmed name contains no spaces, commas, or colons) or "hexid:hexkey".
//
// String includes the raw secret key. Never log the result or expose it in
// flag defaults.
func (k *Key) String() string {
	if isPrintableID(k.ID) {
		name := strings.TrimRight(string(k.ID[:]), " ")
		if !strings.ContainsAny(name, ":, ") {
			return name + ":" + hex.EncodeToString(k.Key[:])
		}
	}
	return hex.EncodeToString(k.ID[:]) + ":" + hex.EncodeToString(k.Key[:])
}

// ParseKey parses a single key encoded as "name:hexkey" or "hexid:hexkey",
// where hexkey (and an optional hexid) is 64 hex characters. Non-hex names may
// be up to 31 printable ASCII bytes and are converted with [PrintableID].
//
// ParseKey returns [ErrInvalidKeyString], [ErrKeyNameTooLong], or
// [ErrInvalidKeyName] on malformed input.
func ParseKey(s string) (*Key, error) {
	idStr, keyStr, ok := strings.Cut(s, ":")
	if !ok {
		return nil, ErrInvalidKeyString
	}

	var id [IDSize]byte
	if len(idStr) == IDSize*2 {
		n, err := hex.Decode(id[:], []byte(idStr))
		if err != nil || n != IDSize {
			return nil, ErrInvalidKeyString
		}
	} else {
		if len(idStr) >= IDSize {
			return nil, ErrKeyNameTooLong
		}
		id = PrintableID(idStr)
		if !isPrintableID(id) {
			return nil, ErrInvalidKeyName
		}
	}

	var key [KeySize]byte
	if len(keyStr) != KeySize*2 {
		return nil, ErrInvalidKeyString
	}
	n, err := hex.Decode(key[:], []byte(keyStr))
	if err != nil || n != KeySize {
		return nil, ErrInvalidKeyString
	}

	return &Key{ID: id, Key: key}, nil
}

// ParseKeys parses zero or more keys separated by commas or Unicode
// whitespace, decoding each entry with [ParseKey].
func ParseKeys(s string) ([]*Key, error) {
	var keys []*Key
	for _, ks := range strings.FieldsFunc(s, isWhitespaceOrComma) {
		if ks == "" {
			continue
		}
		key, err := ParseKey(ks)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func isWhitespaceOrComma(r rune) bool {
	return unicode.IsSpace(r) || r == ','
}

// Keys is a slice of [Key] pointers. Its pointer type (*Keys) implements
// [flag.Getter] for parsing comma- or whitespace-separated key lists.
//
// Never populate secrets in a default Keys value passed to flag, because the
// flag package calls [Keys.String] to display defaults in help text.
// Separately, flag echoes the raw rejected argument on parse errors, even when
// the default slice is empty. Start with an empty slice and bind it with
// [KeysVar], or load keys from an environment variable or file using
// [ParseKeys].
type Keys []*Key

// KeysVar wraps a pointer to a slice of [*Key] as a [*Keys] value suitable for
// [flag.Var].
func KeysVar(v *[]*Key) *Keys {
	return (*Keys)(v)
}

// String serializes all keys separated by spaces using [Key.String].
//
// String includes all raw secret keys. Never log the result or expose it in
// flag defaults.
func (v Keys) String() string {
	var buf strings.Builder
	for i, k := range v {
		if i > 0 {
			buf.WriteByte(' ')
		}
		buf.WriteString(k.String())
	}
	return buf.String()
}

// Get implements [flag.Getter] and returns the underlying slice of [*Key].
func (v Keys) Get() any {
	return []*Key(v)
}

// Set parses raw with [ParseKeys] and replaces *v only if the entire list
// parses without error, satisfying [flag.Value].
func (v *Keys) Set(raw string) error {
	keys, err := ParseKeys(raw)
	if err == nil {
		*v = keys
	}
	return err
}
