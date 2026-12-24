package keys

// Keys that a program has as well, with a password of its own. Such a key is in the TPM once, and kept twice: here with the
// password only root can make, and at the program with the one from its PIN.

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// The TPM counts wrong passwords for these: a PIN is short, and whoever has the program's copy could try them all.
var sharedTemplate = func() tpm2.TPMTPublic {
	t := template
	t.ObjectAttributes.NoDA = false
	return t
}()

// Adopt makes the copy that is kept here of a key that password opens.
func (t *TPM) Adopt(k Key, password []byte) (Key, error) {
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](k.Public)
	if err != nil {
		return Key{}, ErrKind
	}
	about, err := pub.Contents()
	if err != nil {
		return Key{}, ErrKind
	}
	// Any other kind could be copied out of the TPM, was made elsewhere, or does something else than sign.
	like := *about
	like.Unique = sharedTemplate.Unique
	if string(tpm2.Marshal(like)) != string(tpm2.Marshal(sharedTemplate)) {
		return Key{}, ErrKind
	}
	return t.again(k, password, t.password)
}

// MakeShared makes a key, and a copy of it that password opens.
func (t *TPM) MakeShared(password []byte) (ours, theirs Key, err error) {
	ours, _, err = t.make(sharedTemplate)
	if err != nil {
		return ours, theirs, err
	}
	theirs, err = t.again(ours, t.password, password)
	return ours, theirs, err
}

// again is the same key with another password. The one it was made from goes on working.
func (t *TPM) again(k Key, password, next []byte) (Key, error) {
	if len(password) == 0 || len(password) > 32 || len(next) == 0 || len(next) > 32 {
		return Key{}, errors.New("a password is 1 to 32 bytes")
	}
	out := Key{Public: k.Public}
	err := t.loaded(k, func(c transport.TPM, p *parent, l loadedKey) error {
		auth, more := p.using(password, both)
		changed, err := tpm2.ObjectChangeAuth{
			ObjectHandle: tpm2.AuthHandle{Handle: l.handle, Name: l.name, Auth: auth},
			ParentHandle: tpm2.NamedHandle{Handle: p.handle, Name: p.name},
			NewAuth:      tpm2.TPM2BAuth{Buffer: next},
		}.Execute(c, more...)
		if err != nil {
			return fmt.Errorf("another password for a key: %w", known(err))
		}
		out.Private = tpm2.Marshal(changed.OutPrivate)
		return nil
	})
	return out, err
}

// Opens has the TPM say whether password is k's: ErrPassword if it isn't, which it counts.
func (t *TPM) Opens(k Key, password []byte) error {
	sum := sha256.Sum256([]byte("fingerkey: does this password open it?"))
	_, _, err := t.sign(k, password, sum[:])
	return err
}

// Point is the key's public half: 4, then x and y.
func (k Key) Point() ([]byte, error) {
	pub, err := k.public()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 65)
	out[0] = 4
	pub.X.FillBytes(out[1:33])
	pub.Y.FillBytes(out[33:])
	return out, nil
}

// SignBytes is Sign, with r and s as 32 bytes each.
func (t *TPM) SignBytes(k Key, digest []byte) ([]byte, error) {
	r, s, err := t.Sign(k, digest)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}
