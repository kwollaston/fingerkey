//go:build linux

package keys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// right says whether sig is by the key with this point.
func right(t *testing.T, k Key, digest, sig []byte) bool {
	t.Helper()
	pub, err := k.public()
	if err != nil {
		t.Fatal(err)
	}
	return len(sig) == 64 && ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// failures is how many wrong passwords the TPM counts now.
func failures(t *testing.T, tpm *TPM) (n uint32) {
	t.Helper()
	if err := tpm.with(func(c transport.TPM, _ *parent) error {
		got, err := tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTLockoutCounter), PropertyCount: 1}.Execute(c)
		if err != nil {
			return err
		}
		all, err := got.CapabilityData.Data.TPMProperties()
		if err != nil {
			return err
		}
		n = all.TPMProperty[0].Value
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// made is a key as a program makes one for itself, with the TPM and nothing of this package.
func made(t *testing.T, tpm *TPM, password []byte, change func(*tpm2.TPMTPublic)) Key {
	t.Helper()
	about := tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, SignEncrypt: true},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme:  tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA, Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
			CurveID: tpm2.TPMECCNistP256,
		}),
	}
	if change != nil {
		change(&about)
	}
	var k Key
	if err := tpm.with(func(c transport.TPM, p *parent) error {
		out, err := tpm2.Create{
			ParentHandle: tpm2.AuthHandle{Handle: p.handle, Name: p.name, Auth: tpm2.PasswordAuth(nil)},
			InSensitive:  tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{UserAuth: tpm2.TPM2BAuth{Buffer: password}}},
			InPublic:     tpm2.New2B(about),
		}.Execute(c)
		if err != nil {
			return err
		}
		k = Key{tpm2.Marshal(out.OutPublic), tpm2.Marshal(out.OutPrivate)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAdopt(t *testing.T) {
	if bytes.Equal(NewForPrograms(nil, []byte("the secret only root can read")).password, New(nil, []byte("the secret only root can read")).password) {
		t.Error("passkeys have the same password")
	}
	digest := sha256.Sum256([]byte("a challenge"))
	for name, at := range map[string]int{"no zero": -1, "a zero first": 0, "a zero in it": 9, "a zero last": 31} {
		t.Run(name, func(t *testing.T) {
			ours := NewForPrograms(pretend(t), []byte("the secret only root can read")) // its own, as this one locks after three
			password := bytes.Repeat([]byte{7}, 32)
			if at >= 0 {
				password[at] = 0
			}
			theirs := made(t, ours, password, nil)
			before := failures(t, ours)
			k, err := ours.Adopt(theirs, password)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(k.Public, theirs.Public) {
				t.Error("it's another key now")
			}
			if sig, err := ours.SignBytes(k, digest[:]); err != nil || !right(t, theirs, digest[:], sig) {
				t.Error("the copy here doesn't sign:", err)
			}
			if err := ours.Opens(theirs, password); err != nil {
				t.Error("their own copy no longer opens:", err)
			}
			if now := failures(t, ours); now != before {
				t.Errorf("right passwords were counted as wrong: %d", now-before)
			}
			// Neither opens with the other's, and the TPM counts that.
			if err := ours.Opens(k, password); !errors.Is(err, ErrPassword) {
				t.Error(err)
			}
			if err := ours.Opens(theirs, ours.password); !errors.Is(err, ErrPassword) {
				t.Error(err)
			}
			if now := failures(t, ours); now != before+2 {
				t.Errorf("counted %d", now-before)
			}
		})
	}
}

func TestAdoptOnlySuchKeys(t *testing.T) {
	ours := NewForPrograms(pretend(t), []byte("secret"))
	password := []byte("theirs")
	for name, change := range map[string]func(*tpm2.TPMTPublic){
		"can be copied out":  func(p *tpm2.TPMTPublic) { p.ObjectAttributes.FixedTPM, p.ObjectAttributes.FixedParent = false, false },
		"doesn't count":      func(p *tpm2.TPMTPublic) { p.ObjectAttributes.NoDA = true },
		"signs only the TPM": func(p *tpm2.TPMTPublic) { p.ObjectAttributes.Restricted = true },
	} {
		if _, err := ours.Adopt(made(t, ours, password, change), password); !errors.Is(err, ErrKind) {
			t.Errorf("%s: %v", name, err)
		}
	}
	k := made(t, ours, password, nil)
	if _, err := ours.Adopt(k, []byte("a guess")); !errors.Is(err, ErrPassword) {
		t.Error(err)
	}
	if _, err := ours.Adopt(Key{[]byte{1, 2}, []byte{3}}, password); !errors.Is(err, ErrKind) {
		t.Error(err)
	}
	if _, err := NewForPrograms(pretend(t), []byte("secret")).Adopt(k, password); !errors.Is(err, ErrGone) {
		t.Error("another computer's:", err)
	}
	if _, err := ours.Adopt(k, bytes.Repeat([]byte{1}, 33)); err == nil {
		t.Error("too long a password")
	}
}

func TestMakeShared(t *testing.T) {
	tpm := NewForPrograms(pretend(t), []byte("secret"))
	password := []byte{1, 2, 0, 3}
	ours, theirs, err := tpm.MakeShared(password)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("a challenge"))
	if sig, err := tpm.SignBytes(ours, digest[:]); err != nil || !right(t, theirs, digest[:], sig) {
		t.Error(err)
	}
	if err := tpm.Opens(theirs, password); err != nil {
		t.Error(err)
	}
	if point, err := ours.Point(); err != nil || len(point) != 65 || point[0] != 4 {
		t.Error(point, err)
	}
	// Their copy can't be tried without end: the TPM refuses the right one too, after enough wrong ones.
	for range 50 {
		if err = tpm.Opens(theirs, []byte("a guess")); !errors.Is(err, ErrPassword) {
			break
		}
	}
	if !errors.Is(err, ErrLocked) || !errors.Is(tpm.Opens(theirs, password), ErrLocked) {
		t.Error("guessing never ends:", err)
	}
}

// tap is a TPM whose wires someone listens to.
type tap struct {
	transport.TPMCloser
	heard *[]byte
}

func (t tap) Send(in []byte) ([]byte, error) {
	out, err := t.TPMCloser.Send(in)
	*t.heard = append(append(*t.heard, in...), out...)
	return out, err
}

func TestListeningIn(t *testing.T) {
	open := pretend(t)
	var heard []byte
	tpm := NewForPrograms(func() (transport.TPMCloser, error) {
		c, err := open()
		return tap{c, &heard}, err
	}, []byte("the secret only root can read"))
	for _, password := range []string{"no zero in it", "a\x00zero in it"} {
		k := made(t, tpm, []byte(password), nil)
		heard = nil
		ours, err := tpm.Adopt(k, []byte(password))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := tpm.MakeShared([]byte(password)); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte("a challenge"))
		if _, err := tpm.SignBytes(ours, digest[:]); err != nil {
			t.Fatal(err)
		}
		if err := tpm.Opens(k, []byte(password)); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(heard, tpm.password) {
			t.Errorf("%q: the service's own password was sent as it is", password)
		}
		// go-tpm can't do without for one with a zero in it.
		if got, want := bytes.Contains(heard, []byte(password)), strings.Contains(password, "\x00"); got != want {
			t.Errorf("%q: heard it: %v", password, got)
		}
	}
}
