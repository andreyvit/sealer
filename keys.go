package sealer

import (
	"encoding/hex"
	"errors"
	"strings"
)

var (
	ErrInvalidKeyString = errors.New("invalid key string")
	ErrKeyNameTooLong   = errors.New("key name too long")
	ErrInvalidKeyName   = errors.New("invalid key name")
)

// Key is a user-provided encrypted key. It is used once per sealing operation,
// to encapsulate (i.e. encrypt) an ephemeral file key. You can generate the key
// bytes by reading from crypto/rand.Reader. NIST recommends that you limit
// using a single key to no more than 2^32 Seal operations.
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

func (k *Key) String() string {
	if isPrintableID(k.ID) {
		return strings.TrimRight(string(k.ID[:]), " ") + ":" + hex.EncodeToString(k.Key[:])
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
	return r == ' ' || r == ','
}

type Keys []*Key

func KeysVar(v *[]*Key) *Keys {
	return (*Keys)(v)
}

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

func (v *Keys) Set(raw string) (err error) {
	*v, err = ParseKeys(raw)
	return
}
