package sealer

import (
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
)

var (
	ErrInvalidKeyString = errors.New("invalid key string")
	ErrKeyNameTooLong   = errors.New("key name too long")
	ErrInvalidKeyName   = errors.New("invalid key name")
)

// Key is a user-provided encryption key. XChaCha20-Poly1305 wraps each
// file's ephemeral key with a random 192-bit nonce. Each stream supports
// up to 2^32 - 1 non-final chunks and one final chunk.
type Key struct {
	ID  [IDSize]byte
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

// PrintableID truncates s to 31 bytes and pads the ID with spaces.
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

// String serializes the raw secret key. Never log the result.
func (k *Key) String() string {
	if isPrintableID(k.ID) {
		name := strings.TrimRight(string(k.ID[:]), " ")
		if !strings.ContainsAny(name, ":, ") {
			return name + ":" + hex.EncodeToString(k.Key[:])
		}
	}
	return hex.EncodeToString(k.ID[:]) + ":" + hex.EncodeToString(k.Key[:])
}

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

type Keys []*Key

func KeysVar(v *[]*Key) *Keys {
	return (*Keys)(v)
}

// String serializes all raw secret keys. Never log the result.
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

func (v Keys) Get() any {
	return []*Key(v)
}

// Set replaces the prior keys only if the entire list parses.
func (v *Keys) Set(raw string) error {
	keys, err := ParseKeys(raw)
	if err == nil {
		*v = keys
	}
	return err
}
