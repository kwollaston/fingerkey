// Package keys keeps the private keys of passkeys in this computer's TPM. A key signs only inside the TPM, and only for whoever
// has its password. That is made from a secret in a file only root can read, so a program running as the person can't use a key,
// even though it may talk to the TPM and may have seen what the key is kept as.
package keys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Key is a key as kept: useless without this TPM and its password.
type Key struct {
	Public  []byte `json:"public"`
	Private []byte `json:"private"`
}

var (
	// ErrGone is for a key this TPM can't open: it was cleared, or the key is another computer's.
	ErrGone = errors.New("this computer's TPM no longer has this key")
	// ErrPassword is for a key's wrong password, which the TPM counts. ErrLocked is for when it had too many: then it refuses the
	// right one too, for a while.
	ErrPassword = errors.New("that isn't the key's password")
	ErrLocked   = errors.New("the TPM had too many wrong passwords, and takes none for now")
	ErrKind     = errors.New("that isn't a signing key made in this TPM")
)

type TPM struct {
	Open func() (transport.TPMCloser, error)

	password []byte
	mu       sync.Mutex
}

// New uses the TPM that open opens, with a key password made from secret.
func New(open func() (transport.TPMCloser, error), secret []byte) *TPM {
	return withPassword(open, secret, "fingerkey: the password of a key, 1")
}

// NewForPrograms is New for the keys of programs (shared.go), which have another password than passkeys.
func NewForPrograms(open func() (transport.TPMCloser, error), secret []byte) *TPM {
	return withPassword(open, secret, "fingerkey: the password of a program's key, 1")
}

func withPassword(open func() (transport.TPMCloser, error), secret []byte, what string) *TPM {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(what))
	// In letters, as it may not have a zero in it: go-tpm 0.9.8 leaves out what comes after one (hmacKeyFromAuthValue), and the
	// TPM then refuses it. That would go wrong on one computer in eight.
	return &TPM{Open: open, password: []byte(base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:24]))}
}

type parent struct {
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
	pub    tpm2.TPMTPublic
}

// session shows the TPM that the password is known without sending it: on some computers the way there can be listened to.
func (p *parent) session(password []byte, way tpm2.AuthOption) tpm2.Session {
	return tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Auth(password), tpm2.Salted(p.handle, p.pub), way)
}

// using is session for a password that this package didn't make. One with a zero in it goes as it is, as go-tpm would leave out what
// comes after it. Then more is a second session, which keeps the rest hidden.
func (p *parent) using(password []byte, way tpm2.AuthOption) (auth tpm2.Session, more []tpm2.Session) {
	if bytes.IndexByte(password, 0) >= 0 {
		return tpm2.PasswordAuth(password), []tpm2.Session{tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Salted(p.handle, p.pub), way)}
	}
	return p.session(password, way), nil
}

func known(err error) error {
	switch {
	case errors.Is(err, tpm2.TPMRCAuthFail), errors.Is(err, tpm2.TPMRCBadAuth):
		return ErrPassword
	case errors.Is(err, tpm2.TPMRCLockout):
		return ErrLocked
	}
	return err
}

var (
	// TPM2_Sign's answer can't be encrypted, only what goes in.
	inOnly = tpm2.AESEncryption(128, tpm2.EncryptIn)
	both   = tpm2.AESEncryption(128, tpm2.EncryptInOut)
)

func (t *TPM) with(f func(c transport.TPM, p *parent) error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, err := t.Open()
	if err != nil {
		return fmt.Errorf("the TPM: %w", err)
	}
	defer c.Close()
	// The standard storage key. It's the same each time, from what is in the TPM.
	made, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(c)
	if err != nil {
		return fmt.Errorf("the TPM's storage key: %w", err)
	}
	defer tpm2.FlushContext{FlushHandle: made.ObjectHandle}.Execute(c)
	pub, err := made.OutPublic.Contents()
	if err != nil {
		return err
	}
	return f(c, &parent{made.ObjectHandle, made.Name, *pub})
}

var template = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, SignEncrypt: true,
		// The password can't be guessed, and wrong ones shouldn't lock the TPM for other programs.
		NoDA: true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		},
		CurveID: tpm2.TPMECCNistP256,
	}),
}

// Make makes a key.
func (t *TPM) Make() (Key, *ecdsa.PublicKey, error) { return t.make(template) }

func (t *TPM) make(template tpm2.TPMTPublic) (Key, *ecdsa.PublicKey, error) {
	var k Key
	err := t.with(func(c transport.TPM, p *parent) error {
		made, err := tpm2.Create{
			ParentHandle: tpm2.AuthHandle{Handle: p.handle, Name: p.name, Auth: p.session(nil, both)},
			InSensitive:  tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{UserAuth: tpm2.TPM2BAuth{Buffer: t.password}}},
			InPublic:     tpm2.New2B(template),
		}.Execute(c)
		if err != nil {
			return fmt.Errorf("making a key: %w", err)
		}
		k = Key{Public: tpm2.Marshal(made.OutPublic), Private: tpm2.Marshal(made.OutPrivate)}
		return nil
	})
	if err != nil {
		return k, nil, err
	}
	pub, err := k.public()
	return k, pub, err
}

func (k Key) public() (*ecdsa.PublicKey, error) {
	wrapped, err := tpm2.Unmarshal[tpm2.TPM2BPublic](k.Public)
	if err != nil {
		return nil, err
	}
	pub, err := wrapped.Contents()
	if err != nil {
		return nil, err
	}
	at, err := pub.Unique.ECC()
	if err != nil {
		return nil, err
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(at.X.Buffer), Y: new(big.Int).SetBytes(at.Y.Buffer)}, nil
}

// Sign signs a SHA-256 sum: r and s.
func (t *TPM) Sign(k Key, digest []byte) (r, s *big.Int, err error) {
	return t.sign(k, t.password, digest)
}

type loadedKey struct {
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
}

func (t *TPM) loaded(k Key, f func(c transport.TPM, p *parent, l loadedKey) error) error {
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](k.Public)
	if err != nil {
		return err
	}
	private, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](k.Private)
	if err != nil {
		return err
	}
	return t.with(func(c transport.TPM, p *parent) error {
		loaded, err := tpm2.Load{
			ParentHandle: tpm2.AuthHandle{Handle: p.handle, Name: p.name, Auth: p.session(nil, both)},
			InPublic:     *pub, InPrivate: *private,
		}.Execute(c)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrGone, err)
		}
		defer tpm2.FlushContext{FlushHandle: loaded.ObjectHandle}.Execute(c)
		return f(c, p, loadedKey{loaded.ObjectHandle, loaded.Name})
	})
}

func (t *TPM) sign(k Key, password, digest []byte) (r, s *big.Int, err error) {
	err = t.loaded(k, func(c transport.TPM, p *parent, l loadedKey) error {
		auth, more := p.using(password, inOnly)
		signed, err := tpm2.Sign{
			KeyHandle: tpm2.AuthHandle{Handle: l.handle, Name: l.name, Auth: auth},
			Digest:    tpm2.TPM2BDigest{Buffer: digest},
			InScheme: tpm2.TPMTSigScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256}),
			},
			Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
		}.Execute(c, more...)
		if err != nil {
			return fmt.Errorf("signing: %w", known(err))
		}
		sig, err := signed.Signature.Signature.ECDSA()
		if err != nil {
			return err
		}
		r, s = new(big.Int).SetBytes(sig.SignatureR.Buffer), new(big.Int).SetBytes(sig.SignatureS.Buffer)
		return nil
	})
	return r, s, err
}
