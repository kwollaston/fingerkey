package ctap2

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	mathrand "math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/kwollaston/fingerkey/keys"
)

// Keys that aren't in a TPM.
type soft map[string]*ecdsa.PrivateKey

func (s soft) Make() (keys.Key, *ecdsa.PublicKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return keys.Key{}, nil, err
	}
	name := make([]byte, 8)
	_, _ = rand.Read(name)
	s[string(name)] = k
	return keys.Key{Private: name}, &k.PublicKey, nil
}
func (s soft) Sign(k keys.Key, digest []byte) (r, v *big.Int, err error) {
	return ecdsa.Sign(rand.Reader, s[string(k.Private)], digest)
}

type env struct {
	t     *testing.T
	a     *Authenticator
	soft  soft
	asked []string
	reply error
}

func open(t *testing.T) *env {
	e := &env{t: t, soft: soft{}}
	store, err := keys.OpenStore(filepath.Join(t.TempDir(), "passkeys"))
	if err != nil {
		t.Fatal(err)
	}
	e.a, err = New(e.soft, store, func(_ context.Context, what string) error { e.asked = append(e.asked, what); return e.reply })
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) do(cmd byte, with map[int]any) (Status, params) {
	e.t.Helper()
	req := []byte{cmd}
	if with != nil {
		b, err := encoding.Marshal(with)
		if err != nil {
			e.t.Fatal(err)
		}
		req = append(req, b...)
	}
	got := e.a.CBOR(context.Background(), req, func(byte) {})
	p := params{}
	if len(got) > 1 {
		if err := cbor.Unmarshal(got[1:], (*map[int]cbor.RawMessage)(&p)); err != nil {
			e.t.Fatal(err)
		}
	}
	return Status(got[0]), p
}

func (e *env) want(status Status, cmd byte, with map[int]any) params {
	e.t.Helper()
	got, p := e.do(cmd, with)
	if got != status {
		e.t.Fatalf("command 0x%02x: %v, not %v", cmd, got, status)
	}
	return p
}

func (e *env) fingers(n int) {
	e.t.Helper()
	if len(e.asked) != n {
		e.t.Fatalf("asked for %d fingers, not %d: %q", len(e.asked), n, e.asked)
	}
	e.asked = nil
}

func must[T any](t *testing.T, p params, number int) T {
	t.Helper()
	v, err := read[T](p, number, true)
	if err != nil {
		t.Fatalf("%d: %v", number, err)
	}
	return v
}

// token gets one, as a browser does.
func (e *env) token(protocol, may int, site string) (Status, []byte) {
	e.t.Helper()
	k := must[coseKey](e.t, e.want(0, cmdClientPIN, map[int]any{1: protocol, 2: 2}), 1)
	mine, _ := ecdh.P256().GenerateKey(rand.Reader)
	theirs, err := ecdh.P256().NewPublicKey(slices.Concat([]byte{4}, k.X, k.Y))
	if err != nil {
		e.t.Fatal(err)
	}
	z, _ := mine.ECDH(theirs)
	how := pinProtocols[protocol]
	shared := how.kdf(z)
	b := mine.PublicKey().Bytes()
	status, p := e.do(cmdClientPIN, map[int]any{1: protocol, 2: 6, 3: map[int]any{1: 2, 3: -25, -1: 1, -2: b[1:33], -3: b[33:]}, 9: may, 10: site})
	if status != 0 {
		return status, nil
	}
	secret, err := how.decrypt(shared, must[[]byte](e.t, p, 2))
	if err != nil {
		e.t.Fatal(err)
	}
	return 0, secret
}

var hash = bytes.Repeat([]byte{7}, 32)

func making(site, user string) map[int]any {
	return map[int]any{1: hash, 2: map[string]any{"id": site, "name": "A site"}, 3: map[string]any{"id": []byte(user), "name": user, "displayName": "The " + user},
		4: []any{map[string]any{"alg": -257, "type": "public-key"}, map[string]any{"alg": -7, "type": "public-key"}}, 7: map[string]bool{"rk": true}}
}

func with(m map[int]any, more map[int]any) map[int]any {
	all := map[int]any{}
	for k, v := range m {
		all[k] = v
	}
	for k, v := range more {
		all[k] = v
	}
	return all
}

// made makes one with a finger, and gives its ID.
func (e *env) made(site, user string) []byte {
	e.t.Helper()
	data := must[[]byte](e.t, e.want(0, cmdMake, making(site, user)), 2)
	e.fingers(1)
	return data[55:87]
}

// signed checks an answer to signing in, and gives its flags and whose it is.
func (e *env) signed(p params, site string) (flags byte, id []byte, user map[string]any) {
	e.t.Helper()
	data := must[[]byte](e.t, p, 2)
	d := must[descriptor](e.t, p, 1)
	sum := sha256.Sum256([]byte(site))
	if !bytes.Equal(data[:32], sum[:]) || len(data) != 37 || binary.BigEndian.Uint32(data[33:]) != 0 {
		e.t.Fatalf("%x", data)
	}
	i := slices.IndexFunc(e.a.store.All, func(k keys.Passkey) bool { return bytes.Equal(k.ID, d.ID) })
	digest := sha256.Sum256(append(data, hash...))
	if !ecdsa.VerifyASN1(&e.soft[string(e.a.store.All[i].Key.Private)].PublicKey, digest[:], must[[]byte](e.t, p, 3)) {
		e.t.Fatal("the signature isn't right")
	}
	if p[4] != nil {
		user = must[map[string]any](e.t, p, 4)
	}
	return data[32], d.ID, user
}

func ids(all ...[]byte) []any {
	list := []any{}
	for _, id := range all {
		list = append(list, map[string]any{"id": id, "type": "public-key"})
	}
	return list
}

func TestAsBrowsersDo(t *testing.T) {
	for protocol, how := range pinProtocols {
		e := open(t)
		info := must[map[string]bool](t, e.want(0, cmdInfo, nil), 4)
		if !info["uv"] || !info["rk"] || !info["pinUvAuthToken"] {
			t.Fatal(info)
		}
		if _, has := info["clientPin"]; has {
			t.Fatal("it has no PIN")
		}
		_, secret := e.token(protocol, mayMake, "a.example")
		req := with(making("a.example", "kim"), map[int]any{8: how.authenticate(secret, hash), 9: protocol, 6: map[string]any{"credProtect": 2}})
		p := e.want(0, cmdMake, req)
		if e.asked[0] != "Make a passkey for a.example?" {
			t.Error(e.asked)
		}
		e.fingers(1)
		data := must[[]byte](t, p, 2)
		if data[32] != flagHere|flagFinger|flagKey|flagMore {
			t.Fatalf("flags %x", data[32])
		}
		var point map[int]any
		rest, err := cbor.UnmarshalFirst(data[87:], &point)
		if err != nil {
			t.Fatal(err)
		}
		var more map[string]int
		if cbor.Unmarshal(rest, &more) != nil || more["credProtect"] != 2 {
			t.Fatal(more)
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(point[-2].([]byte)), Y: new(big.Int).SetBytes(point[-3].([]byte))}
		digest := sha256.Sum256(append(bytes.Clone(data), hash...))
		if sig := must[map[string]any](t, p, 3)["sig"].([]byte); !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Fatal("the signature isn't right")
		}
		e.want(errAuthInvalid, cmdMake, req) // one finger, one passkey
		e.fingers(0)

		_, secret = e.token(protocol, mayGet, "a.example")
		ask := map[int]any{1: "a.example", 2: hash, 6: how.authenticate(secret, hash), 7: protocol}
		flags, id, user := e.signed(e.want(0, cmdGet, ask), "a.example")
		if flags != flagHere|flagFinger || !bytes.Equal(id, data[55:87]) || string(user["id"].([]byte)) != "kim" || user["name"] != "kim" {
			t.Fatal(flags, id, user)
		}
		e.fingers(1)
		e.want(errAuthInvalid, cmdGet, ask)
		e.fingers(0)
	}
}

func TestATokenIsForOneThing(t *testing.T) {
	e := open(t)
	id := e.made("a.example", "kim")
	e.made("b.example", "kim")
	_, secret := e.token(2, mayGet, "a.example")
	proof := pinProtocols[2].authenticate(secret, hash)
	e.want(errAuthInvalid, cmdGet, map[int]any{1: "b.example", 2: hash, 6: proof, 7: 2})
	e.want(errAuthInvalid, cmdMake, with(making("a.example", "x"), map[int]any{8: proof, 9: 2}))
	e.want(errAuthInvalid, cmdGet, map[int]any{1: "a.example", 2: bytes.Repeat([]byte{8}, 32), 6: proof, 7: 2})
	e.want(errAuthInvalid, cmdGet, map[int]any{1: "a.example", 2: hash, 6: []byte{}, 7: 2})
	e.a.token.until = time.Now().Add(-time.Second)
	e.want(errAuthInvalid, cmdGet, map[int]any{1: "a.example", 2: hash, 3: ids(id), 6: proof, 7: 2})
	e.fingers(1)
	for may, want := range map[int]Status{0: errInvalidParameter, 4: errPermission, 0x20: errPermission} {
		if got, _ := e.token(2, may, "a.example"); got != want {
			t.Error(may, got)
		}
	}
	e.fingers(0)
}

// Browsers ask for both when they make a passkey, to look which are there already. The message says only that one is made.
func TestATokenToMakeDoesNotSignIn(t *testing.T) {
	e := open(t)
	id := e.made("a.example", "kim")
	_, secret := e.token(2, mayMake|mayGet, "a.example")
	if e.asked[0] != "Make a passkey for a.example?" {
		t.Error(e.asked)
	}
	proof := pinProtocols[2].authenticate(secret, hash)
	ask := map[int]any{1: "a.example", 2: hash, 3: ids(id), 6: proof, 7: 2}
	e.want(errAuthInvalid, cmdGet, ask)
	e.want(0, cmdGet, with(ask, map[int]any{5: map[string]bool{"up": false}}))
	e.want(0, cmdMake, with(making("a.example", "sam"), map[int]any{8: proof, 9: 2}))
	e.fingers(1)
}

// Any program of theirs sees what is shown, before there was a finger.
func TestTheMessageDoesNotTellWhoTheyAre(t *testing.T) {
	e := open(t)
	e.made("a.example", "kim")
	e.reply = ErrNoAnswer
	for _, site := range []string{"a.example", "b.example"} {
		e.want(errTimeout, cmdGet, map[int]any{1: site, 2: hash})
		if e.asked[0] != "Sign in to "+site+"?" {
			t.Error(e.asked)
		}
		e.fingers(1)
	}
}

func TestTakenAwayWhileItWaits(t *testing.T) {
	e := open(t)
	id := e.made("a.example", "kim")
	e.a.ask = func(context.Context, string) error { return e.a.store.Remove(id) }
	e.want(errNoCredentials, cmdGet, map[int]any{1: "a.example", 2: hash, 3: ids(id)})
}

func TestNothingWithoutAFinger(t *testing.T) {
	e := open(t)
	id := e.made("a.example", "kim")
	for reply, want := range map[error]Status{ErrWrongFinger: errUVInvalid, ErrNoAnswer: errTimeout, context.Canceled: errDenied} {
		e.reply = reply
		e.want(want, cmdGet, map[int]any{1: "a.example", 2: hash})
		e.want(want, cmdGet, map[int]any{1: "a.example", 2: hash, 3: ids(id)})
		e.a.misses = 0
		e.want(want, cmdMake, making("c.example", "kim"))
		e.want(want, cmdSelection, nil)
		if got, secret := e.token(2, mayGet, "a.example"); (got != want && got != errUVBlocked) || secret != nil {
			t.Error(got)
		}
		e.a.misses, e.a.blocked = 0, time.Time{}
	}
	if len(e.a.store.All) != 1 {
		t.Error("one was made")
	}
}

func TestTooManyWrongFingers(t *testing.T) {
	e := open(t)
	e.reply = ErrWrongFinger
	for i := 0; i < triesInARow-1; i++ {
		e.want(errUVInvalid, cmdSelection, nil)
	}
	e.want(errUVBlocked, cmdSelection, nil)
	e.fingers(triesInARow)
	e.reply = nil
	e.want(errUVBlocked, cmdSelection, nil)
	if left := must[int](t, e.want(0, cmdClientPIN, map[int]any{2: 7}), 5); left != 0 {
		t.Error(left)
	}
	e.fingers(0)
	e.a.blocked = time.Now()
	e.want(0, cmdSelection, nil)
	e.fingers(1)

	// Calling it off after a wrong finger doesn't give another try for free.
	e.reply = ErrWrongFinger
	off, stop := context.WithCancel(context.Background())
	stop()
	for range triesInARow {
		if got := e.a.CBOR(off, []byte{cmdSelection}, func(byte) {}); Status(got[0]) != errCanceled {
			t.Fatal(got)
		}
	}
	e.want(errUVBlocked, cmdSelection, nil)
}

func TestLookingIsNotSigningIn(t *testing.T) {
	e := open(t)
	id := e.made("a.example", "kim")
	quiet := map[string]bool{"up": false}
	flags, _, user := e.signed(e.want(0, cmdGet, map[int]any{1: "a.example", 2: hash, 3: ids([]byte("other"), id), 5: quiet}), "a.example")
	if flags != 0 || user != nil {
		t.Errorf("flags %x, %v: a site could take that for someone", flags, user)
	}
	e.want(errNoCredentials, cmdGet, map[int]any{1: "a.example", 2: hash, 5: quiet})
	e.want(errNoCredentials, cmdGet, map[int]any{1: "b.example", 2: hash, 3: ids(id), 5: quiet})
	e.fingers(0)
	// Also not whether they have an account somewhere.
	e.want(errNoCredentials, cmdGet, map[int]any{1: "b.example", 2: hash})
	e.fingers(1)
	e.want(errCredentialExcluded, cmdMake, with(making("a.example", "kim"), map[int]any{5: ids(id)}))
	if !strings.Contains(e.asked[0], "already has") {
		t.Error(e.asked)
	}
	e.fingers(1)
}

func TestMoreAccounts(t *testing.T) {
	e := open(t)
	e.made("a.example", "kim")
	e.made("a.example", "sam")
	e.made("a.example", "sam") // in place of the one before
	p := e.want(0, cmdGet, map[int]any{1: "a.example", 2: hash})
	if n := must[int](t, p, 5); n != 2 {
		t.Fatal(n)
	}
	_, _, one := e.signed(p, "a.example")
	flags, _, two := e.signed(e.want(0, cmdNext, nil), "a.example")
	if one["name"] == two["name"] || flags != flagHere|flagFinger {
		t.Fatal(one, two)
	}
	e.want(errNotAllowed, cmdNext, nil)
	e.fingers(1)
	e.want(0, cmdGet, map[int]any{1: "a.example", 2: hash})
	e.want(0, cmdInfo, nil)
	e.want(errNotAllowed, cmdNext, nil)
}

func TestWhatItDoesNotDo(t *testing.T) {
	e := open(t)
	id := e.made("a.example", "kim")
	e.want(errNotAllowed, cmdReset, nil)
	e.want(errInvalidCommand, 0x0a, nil)
	e.want(errInvalidCommand, 0x41, nil)
	e.want(errInvalidSubcommand, cmdClientPIN, map[int]any{1: 2, 2: 3})
	e.want(errInvalidOption, cmdMake, with(making("a.example", "x"), map[int]any{7: map[string]bool{"up": false}}))
	e.want(errUnsupportedAlg, cmdMake, with(making("a.example", "x"), map[int]any{4: []any{map[string]any{"alg": -257, "type": "public-key"}}}))
	e.want(errUnsupportedOption, cmdGet, map[int]any{1: "a.example", 2: hash, 3: ids(id), 5: map[string]bool{"rk": true}})
	e.fingers(0)
}

func TestWhatIsShown(t *testing.T) {
	for said, want := range map[string]string{"a.example": "a.example", "a\nb\u202ec\u061c\u00ad": "abc", strings.Repeat("é", 100): strings.Repeat("é", 79) + "…"} {
		if got := Shown(said); got != want {
			t.Errorf("%q", got)
		}
	}
}

func TestWhichSiteIsShown(t *testing.T) {
	for said, want := range map[string]string{"a.example": "a.example", "ssh:": "ssh:", "<b>a</b>": "?b?a?/b?", "\u0430.example": "?.example", "a\u202eb\n": "a?b?",
		"accounts.google.com." + strings.Repeat("a", 60) + ".evil.example": "…" + strings.Repeat("a", 46) + ".evil.example"} {
		if got := ShownSite(said); got != want {
			t.Errorf("%q", got)
		}
	}
}

// Whatever it's sent, it must go on, and not sign anyone in when no finger was there.
func TestRubbish(t *testing.T) {
	e := open(t)
	id := e.made("a.example", "kim")
	e.reply = ErrNoAnswer
	random := mathrand.New(mathrand.NewPCG(1, 2))
	good := [][]byte{}
	for cmd, m := range map[byte]map[int]any{cmdMake: with(making("a.example", "x"), map[int]any{8: hash, 9: 2}), cmdGet: {1: "a.example", 2: hash, 3: ids(id), 5: map[string]bool{"up": true}}, cmdClientPIN: {1: 2, 2: 6, 9: 2, 10: "a.example"}} {
		b, _ := encoding.Marshal(m)
		good = append(good, append([]byte{cmd}, b...))
	}
	for range 60_000 {
		req := bytes.Clone(good[random.IntN(len(good))])
		for range 1 + random.IntN(4) {
			req[random.IntN(len(req))] = byte(random.Uint32())
		}
		req = req[:1+random.IntN(len(req))]
		got := e.a.CBOR(context.Background(), req, func(byte) {})
		p := params{}
		if got[0] == 0 && len(got) > 1 && (req[0] == cmdGet || req[0] == cmdMake) && cbor.Unmarshal(got[1:], (*map[int]cbor.RawMessage)(&p)) == nil {
			if data, err := read[[]byte](p, 2, true); err != nil || data[32]&(flagHere|flagFinger) != 0 {
				t.Fatalf("%x", req)
			}
		}
	}
	if len(e.a.store.All) != 1 {
		t.Error("one was made")
	}
}
