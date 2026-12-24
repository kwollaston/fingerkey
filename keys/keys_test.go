//go:build linux

package keys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/tcp"
)

// pretend starts swtpm, a TPM in software.
func pretend(t *testing.T) func() (transport.TPMCloser, error) {
	t.Helper()
	if _, err := exec.LookPath("swtpm"); err != nil {
		t.Skip("needs swtpm")
	}
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	}
	a, b := free(), free()
	cmd := exec.Command("swtpm", "socket", "--tpm2", "--tpmstate", "dir="+t.TempDir(), "--server", "type=tcp,bindaddr=127.0.0.1,port="+a, "--ctrl", "type=tcp,bindaddr=127.0.0.1,port="+b, "--flags", "not-need-init,startup-clear")
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	open := func() (transport.TPMCloser, error) {
		return tcp.Open(tcp.Config{CommandAddress: "127.0.0.1:" + a, PlatformAddress: "127.0.0.1:" + b})
	}
	for range 50 {
		if c, err := net.Dial("tcp", "127.0.0.1:"+a); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return open
}

func TestOnlyWithTheSecret(t *testing.T) {
	open := pretend(t)
	ours := New(open, []byte("the secret only root can read"))
	k, pub, err := ours.Make()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("sign in"))
	for range 5 {
		r, s, err := ours.Sign(k, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.Verify(pub, digest[:], r, s) {
			t.Fatal("the signature isn't right")
		}
	}

	// Another program has the TPM and the key's file, but not the secret.
	thief := New(open, []byte("a guess"))
	if _, _, err := thief.Sign(k, digest[:]); err == nil {
		t.Fatal("it signs for anyone")
	}
	thief.password = nil
	if _, _, err := thief.Sign(k, digest[:]); err == nil {
		t.Fatal("it signs without a password")
	}
	if _, _, err := ours.Sign(k, digest[:]); err != nil {
		t.Fatal("wrong guesses locked it:", err)
	}
	attributes, err := tpm2.Unmarshal[tpm2.TPM2BPublic](k.Public)
	if err != nil {
		t.Fatal(err)
	}
	about, err := attributes.Contents()
	if err != nil {
		t.Fatal(err)
	}
	if a := about.ObjectAttributes; !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin {
		t.Error("it can leave the TPM")
	}

	// In another computer it's nothing.
	if _, _, err := New(pretend(t), []byte("the secret only root can read")).Sign(k, digest[:]); err == nil {
		t.Fatal("it works in another TPM")
	}
}

// The right password must always do, whatever the secret, and also right after a wrong one.
func TestTheRightOneAlwaysDoes(t *testing.T) {
	open := pretend(t)
	digest := sha256.Sum256([]byte("sign in"))
	for i := range 40 {
		ours, thief := New(open, []byte{byte(i)}), New(open, []byte("a guess"))
		if len(ours.password) != 32 || bytes.IndexByte(ours.password, 0) >= 0 {
			t.Fatalf("%q", ours.password)
		}
		k, pub, err := ours.Make()
		if err != nil {
			t.Fatal(err)
		}
		for n := range 4 {
			if n%3 == 0 {
				if _, _, err := thief.Sign(k, digest[:]); err == nil {
					t.Fatal("it signs for anyone")
				}
			}
			if r, s, err := ours.Sign(k, digest[:]); err != nil || !ecdsa.Verify(pub, digest[:], r, s) {
				t.Fatalf("key %d, time %d: %v", i, n, err)
			}
		}
	}
}

func TestStore(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "passkeys")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range []Passkey{{Site: "a", UserID: []byte{1}, Listed: true}, {Site: "a", UserID: []byte{2}, Listed: true}, {Site: "a", UserID: []byte{1}, Listed: true}, {Site: "a", UserID: []byte{1}}} {
		k.ID = []byte{byte(i)}
		if err := s.Add(k); err != nil {
			t.Fatal(err)
		}
	}
	other, err := OpenStore(path)
	if err != nil || len(other.All) != 3 || other.All[0].ID[0] != 1 {
		t.Fatal(other.All, err)
	}
	if err := other.Remove([]byte{2}); err != nil {
		t.Fatal(err)
	}
	if err := s.Read(); err != nil || len(s.All) != 2 {
		t.Fatal(s.All, err)
	}
	if about, _ := os.Stat(path); about.Mode().Perm() != 0o600 {
		t.Error("others can read it:", about.Mode())
	}
	if left, _ := filepath.Glob(filepath.Join(folder, ".new-*")); len(left) != 0 {
		t.Error(left)
	}
	_ = os.WriteFile(path, []byte("{"), 0o600)
	if s.Read() == nil {
		t.Error("a broken file isn't an empty one")
	}
	one, err := Secret(filepath.Join(folder, "secret"))
	two, err2 := Secret(filepath.Join(folder, "secret"))
	if err != nil || err2 != nil || len(one) != 32 || !bytes.Equal(one, two) {
		t.Error(one, two, err, err2)
	}
}

// The service has read the file, and waits for a finger. Meanwhile one is taken away.
func TestOneTakenAwayStaysAway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passkeys-1")
	service, _ := OpenStore(path)
	if err := service.Add(Passkey{ID: []byte("old"), Site: "a.example"}); err != nil {
		t.Fatal(err)
	}
	byHand, _ := OpenStore(path)
	if err := byHand.Remove([]byte("old")); err != nil {
		t.Fatal(err)
	}
	if err := service.Add(Passkey{ID: []byte("new"), Site: "b.example"}); err != nil {
		t.Fatal(err)
	}
	if again, err := OpenStore(path); err != nil || len(again.All) != 1 || string(again.All[0].ID) != "new" {
		t.Fatal(again.All, err)
	}
}
