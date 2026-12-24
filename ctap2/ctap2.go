// Package ctap2 is a security key as browsers talk to it (CTAP 2.1), for passkeys only, with a finger for every signature that
// signs someone in. It started from github.com/monperrus/tpm-fido2 (MIT, see LICENSE-tpm-fido2).
//
// What it leaves out, it leaves out to have less that can go wrong: PINs, U2F, hmac-secret, managing passkeys and a reset.
package ctap2

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/fxamacker/cbor/v2"

	"github.com/kwollaston/fingerkey/ctaphid"
	"github.com/kwollaston/fingerkey/keys"
)

// Status is what a command answers with when it doesn't work.
type Status byte

const (
	errInvalidCommand     Status = 0x01
	errInvalidParameter   Status = 0x02
	errInvalidLength      Status = 0x03
	errUnexpectedType     Status = 0x11
	errInvalidCBOR        Status = 0x12
	errMissingParameter   Status = 0x14
	errCredentialExcluded Status = 0x19
	errUnsupportedAlg     Status = 0x26
	errDenied             Status = 0x27
	errStoreFull          Status = 0x28
	errUnsupportedOption  Status = 0x2b
	errInvalidOption      Status = 0x2c
	errCanceled           Status = 0x2d
	errNoCredentials      Status = 0x2e
	errTimeout            Status = 0x2f
	errNotAllowed         Status = 0x30
	errAuthInvalid        Status = 0x33
	errUVBlocked          Status = 0x3c
	errInvalidSubcommand  Status = 0x3e
	errUVInvalid          Status = 0x3f
	errPermission         Status = 0x40
	errOther              Status = 0x7f
)

func (s Status) Error() string { return fmt.Sprintf("status 0x%02x", byte(s)) }

// What Ask can answer, besides nil for the right finger.
var (
	ErrWrongFinger = errors.New("not their finger")
	ErrNoAnswer    = errors.New("no finger")
)

// Keys makes keys and signs with them.
type Keys interface {
	Make() (keys.Key, *ecdsa.PublicKey, error)
	Sign(k keys.Key, digest []byte) (r, s *big.Int, err error)
}

// Ask asks for a finger, saying what it's for. It returns only when there's an answer, or when ctx ends.
type Ask func(ctx context.Context, what string) error

const (
	model       = "\x9e\x41\x0c\x5b\x37\xd2\x4f\x18\xa6\x03\x6b\xf5\x82\x1e\xc9\x74" // this kind of key, for whoever asks
	mostKeys    = 500
	triesInARow = 3 // times three fingers
	blockedFor  = 2 * time.Minute
	tokenFor    = time.Minute
	nextWithin  = 30 * time.Second
)

// Authenticator is the key. Only one command runs at a time.
type Authenticator struct {
	mu    sync.Mutex
	keys  Keys
	store *keys.Store
	ask   Ask

	agree *ecdh.PrivateKey
	token token
	next  *answers
	seat  context.Context // whose command was the last

	misses  int
	blocked time.Time
}

// token stands for a finger that was just there. It's good for one signature, at one site.
type token struct {
	secret []byte
	may    int
	site   string
	until  time.Time
}

func New(k Keys, store *keys.Store, ask Ask) (*Authenticator, error) {
	agree, err := ecdh.P256().GenerateKey(rand.Reader)
	return &Authenticator{keys: k, store: store, ask: ask, agree: agree}, err
}

const (
	cmdMake      = 0x01
	cmdGet       = 0x02
	cmdInfo      = 0x04
	cmdClientPIN = 0x06
	cmdReset     = 0x07
	cmdNext      = 0x08
	cmdSelection = 0x0b

	mayMake = 0x01
	mayGet  = 0x02
)

var encoding, _ = cbor.CTAP2EncOptions().EncMode()

// CBOR runs a command.
func (a *Authenticator) CBOR(ctx context.Context, req []byte, status func(byte)) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	// What one program was doing isn't for the next one.
	if seat := ctaphid.Session(ctx); seat != a.seat || seat != nil && seat.Err() != nil {
		a.next, a.token, a.seat = nil, token{}, seat
	}
	answer, err := a.run(ctx, req, status)
	if err != nil {
		var s Status
		if !errors.As(err, &s) {
			log.Printf("command 0x%02x: %v", req[0], err)
			s = errOther
		}
		return []byte{byte(s)}
	}
	if answer == nil {
		return []byte{0}
	}
	b, err := encoding.Marshal(answer)
	if err != nil {
		log.Printf("command 0x%02x: %v", req[0], err)
		return []byte{byte(errOther)}
	}
	return append([]byte{0}, b...)
}

func (a *Authenticator) run(ctx context.Context, req []byte, status func(byte)) (any, error) {
	if len(req) == 0 {
		return nil, errInvalidLength
	}
	p := params{}
	if len(req) > 1 {
		if err := cbor.Unmarshal(req[1:], (*map[int]cbor.RawMessage)(&p)); err != nil {
			return nil, errInvalidCBOR
		}
	}
	if req[0] != cmdNext {
		a.next = nil
	}
	if err := a.store.Read(); err != nil {
		return nil, err
	}
	switch req[0] {
	case cmdInfo:
		return a.info(), nil
	case cmdMake:
		return a.make(ctx, p, status)
	case cmdGet:
		return a.get(ctx, p, status)
	case cmdNext:
		return a.another()
	case cmdClientPIN:
		return a.clientPIN(ctx, p, status)
	case cmdSelection:
		return nil, a.finger(ctx, status, "Use this computer’s fingerprint reader?")
	case cmdReset: // any program could ask
		return nil, errNotAllowed
	}
	return nil, errInvalidCommand
}

func (a *Authenticator) info() any {
	return map[int]any{
		1:  []string{"FIDO_2_0", "FIDO_2_1"},
		2:  []string{"credProtect"},
		3:  []byte(model),
		4:  map[string]bool{"rk": true, "up": true, "uv": true, "plat": false, "pinUvAuthToken": true, "alwaysUv": true, "makeCredUvNotRqd": false},
		5:  1200,
		6:  []int{2, 1},
		7:  8,
		8:  256,
		9:  []string{"usb"},
		10: []map[string]any{{"alg": -7, "type": "public-key"}},
		18: 2, // uvModality: a fingerprint
	}
}

// ---- What was asked ----

// params are what a command came with, by number.
type params map[int]cbor.RawMessage

func read[T any](p params, number int, needed bool) (v T, err error) {
	raw, ok := p[number]
	if !ok {
		if needed {
			err = errMissingParameter
		}
		return v, err
	}
	if cbor.Unmarshal(raw, &v) != nil {
		err = errUnexpectedType
	}
	return v, err
}

type descriptor struct {
	ID   []byte `cbor:"id"`
	Type string `cbor:"type"`
}

// ShownSite is the name of a site, fit to show. A browser only sends letters, digits, dots and dashes. Of a long one the end counts:
// a.example.long.evil.example is evil.example's.
func ShownSite(s string) string {
	s = strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' || strings.ContainsRune("<>&", r) {
			return '?'
		}
		return r
	}, s)
	if len(s) > 60 {
		s = "…" + s[len(s)-59:]
	}
	return s
}

// Shown is something a program said, fit to show.
func Shown(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 80 {
		s = string(r[:79]) + "…"
	}
	return s
}

// ---- The finger ----

func (a *Authenticator) isBlocked() bool { return time.Now().Before(a.blocked) }

// finger waits for theirs.
func (a *Authenticator) finger(ctx context.Context, status func(byte), what string) error {
	if a.isBlocked() {
		return errUVBlocked
	}
	status(ctaphid.StatusUPNeeded)
	defer status(ctaphid.StatusProcessing)
	err := a.ask(ctx, what)
	wrong := errors.Is(err, ErrWrongFinger)
	if wrong { // also when it was called off after that, or there'd be no end to the tries
		if a.misses++; a.misses >= triesInARow {
			a.misses, a.blocked = 0, time.Now().Add(blockedFor)
		}
	}
	switch {
	case ctx.Err() != nil:
		return errCanceled
	case err == nil:
		a.misses = 0
		return nil
	case errors.Is(err, ErrNoAnswer):
		return errTimeout
	case wrong && a.isBlocked():
		return errUVBlocked
	case wrong:
		return errUVInvalid
	}
	log.Printf("asking for a finger: %v", err)
	return errDenied
}

// here makes sure they are: by the token of a finger from just now, which is then used up, or by asking for one.
func (a *Authenticator) here(ctx context.Context, status func(byte), what string, byToken bool) error {
	if byToken {
		a.token = token{}
		return nil
	}
	return a.finger(ctx, status, what)
}

// tokenIn checks the token that came with a command, if one did.
func (a *Authenticator) tokenIn(p params, proof, protocol int, hash []byte, may int, site string) (bool, error) {
	if _, ok := p[proof]; !ok {
		return false, nil
	}
	sent, err := read[[]byte](p, proof, true)
	if err != nil {
		return false, err
	}
	number, err := read[int](p, protocol, true)
	if err != nil {
		return false, err
	}
	how, ok := pinProtocols[number]
	if !ok {
		return false, errInvalidParameter
	}
	t := a.token
	if t.secret == nil || time.Now().After(t.until) || t.may&may == 0 || t.site != site || !how.verify(t.secret, hash, sent) {
		return false, errAuthInvalid
	}
	return true, nil
}

func (a *Authenticator) clientPIN(ctx context.Context, p params, status func(byte)) (any, error) {
	sub, err := read[int](p, 2, true)
	if err != nil {
		return nil, err
	}
	switch sub {
	case 2: // a key to agree on a secret with
		b := a.agree.PublicKey().Bytes()
		return map[int]any{1: map[int]any{1: 2, 3: -25, -1: 1, -2: b[1:33], -3: b[33:65]}}, nil
	case 6: // a token, for a finger
		return a.newToken(ctx, p, status)
	case 7: // how many more tries
		left := triesInARow - a.misses
		if a.isBlocked() {
			left = 0
		}
		return map[int]any{5: left}, nil
	}
	return nil, errInvalidSubcommand // the rest is about PINs
}

func (a *Authenticator) newToken(ctx context.Context, p params, status func(byte)) (any, error) {
	number, err := read[int](p, 1, true)
	if err != nil {
		return nil, err
	}
	how, ok := pinProtocols[number]
	if !ok {
		return nil, errInvalidParameter
	}
	theirs, err := read[coseKey](p, 3, true)
	if err != nil {
		return nil, err
	}
	may, err := read[int](p, 9, true)
	if err != nil {
		return nil, err
	}
	if may == 0 {
		return nil, errInvalidParameter
	}
	if may&^(mayMake|mayGet) != 0 {
		return nil, errPermission
	}
	site, err := read[string](p, 10, true)
	if err != nil {
		return nil, err
	}
	shared, err := a.shared(how, theirs)
	if err != nil {
		return nil, err
	}
	what := "Sign in to " + ShownSite(site) + "?"
	if may&mayMake != 0 {
		what = "Make a passkey for " + ShownSite(site) + "?"
	}
	a.token = token{}
	if err := a.finger(ctx, status, what); err != nil {
		return nil, err
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	sealed, err := how.encrypt(shared, secret)
	if err != nil {
		return nil, err
	}
	a.token = token{secret, may, site, time.Now().Add(tokenFor)}
	return map[int]any{2: sealed}, nil
}

func (a *Authenticator) shared(how pinProtocol, k coseKey) ([]byte, error) {
	if k.Kty != 2 || k.Crv != 1 || len(k.X) != 32 || len(k.Y) != 32 {
		return nil, errInvalidParameter
	}
	pub, err := ecdh.P256().NewPublicKey(slices.Concat([]byte{4}, k.X, k.Y))
	if err != nil {
		return nil, errInvalidParameter
	}
	z, err := a.agree.ECDH(pub)
	if err != nil {
		return nil, errInvalidParameter
	}
	return how.kdf(z), nil
}

// ---- Making a passkey ----

func (a *Authenticator) make(ctx context.Context, p params, status func(byte)) (any, error) {
	hash, err := read[[]byte](p, 1, true)
	if err != nil {
		return nil, err
	}
	if len(hash) != 32 {
		return nil, errInvalidLength
	}
	site, err := read[struct {
		ID string `cbor:"id"`
	}](p, 2, true)
	if err != nil {
		return nil, err
	}
	user, err := read[struct {
		ID          []byte `cbor:"id"`
		Name        string `cbor:"name"`
		DisplayName string `cbor:"displayName"`
	}](p, 3, true)
	if err != nil {
		return nil, err
	}
	if site.ID == "" || len(site.ID) > 255 || len(user.ID) > 64 {
		return nil, errInvalidParameter
	}
	kinds, err := read[[]struct {
		Alg  int    `cbor:"alg"`
		Type string `cbor:"type"`
	}](p, 4, true)
	if err != nil {
		return nil, err
	}
	exclude, err := read[[]descriptor](p, 5, false)
	if err != nil {
		return nil, err
	}
	more, err := read[map[string]cbor.RawMessage](p, 6, false)
	if err != nil {
		return nil, err
	}
	options, err := read[map[string]bool](p, 7, false)
	if err != nil {
		return nil, err
	}
	if p[10] != nil {
		return nil, errInvalidParameter // enterprise attestation
	}
	if up, ok := options["up"]; ok && !up {
		return nil, errInvalidOption
	}
	byToken, err := a.tokenIn(p, 8, 9, hash, mayMake, site.ID)
	if err != nil {
		return nil, err
	}
	known := false
	for _, k := range kinds {
		known = known || k.Type == "public-key" && k.Alg == -7
	}
	if !known {
		return nil, errUnsupportedAlg
	}
	protect := 0
	if raw, ok := more["credProtect"]; ok {
		if cbor.Unmarshal(raw, &protect) != nil || protect < 1 || protect > 3 {
			return nil, errInvalidParameter
		}
	}

	// Said only once they're here: it tells whether they have one.
	has := slices.ContainsFunc(exclude, func(d descriptor) bool {
		return slices.ContainsFunc(a.store.All, func(k keys.Passkey) bool { return k.Site == site.ID && bytes.Equal(k.ID, d.ID) })
	})
	what := "Make a passkey for " + ShownSite(site.ID) + "?"
	if has {
		what = "This computer already has a passkey for " + ShownSite(site.ID) + "."
	}
	if err := a.here(ctx, status, what, byToken); err != nil {
		return nil, err
	}
	if has {
		return nil, errCredentialExcluded
	}
	if len(a.store.All) >= mostKeys {
		return nil, errStoreFull
	}

	key, pub, err := a.keys.Make()
	if err != nil {
		return nil, err
	}
	made := keys.Passkey{
		ID: make([]byte, 32), Site: site.ID, UserID: user.ID, UserName: user.Name, DisplayName: user.DisplayName,
		Listed: options["rk"], Protect: max(protect, 1), Made: time.Now().UTC().Truncate(time.Second), Key: key,
	}
	_, _ = rand.Read(made.ID)
	var extensions map[string]any
	if protect != 0 {
		extensions = map[string]any{"credProtect": protect}
	}
	point, err := encoding.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub.X.FillBytes(make([]byte, 32)), -3: pub.Y.FillBytes(make([]byte, 32))})
	if err != nil {
		return nil, err
	}
	about := slices.Concat([]byte(model), binary.BigEndian.AppendUint16(nil, uint16(len(made.ID))), made.ID, point)
	data, err := said(site.ID, flagHere|flagFinger|flagKey, about, extensions)
	if err != nil {
		return nil, err
	}
	signature, err := a.sign(key, data, hash)
	if err != nil {
		return nil, err
	}
	if err := a.store.Add(made); err != nil {
		return nil, err
	}
	log.Print("made a passkey") // not where: they may be able to read the log, and so may any program of theirs
	return map[int]any{1: "packed", 2: data, 3: map[string]any{"alg": -7, "sig": signature}}, nil
}

const (
	flagHere   = 0x01
	flagFinger = 0x04
	flagKey    = 0x40
	flagMore   = 0x80
)

// said is what the key says, which its signature is about.
func said(site string, flags byte, about []byte, extensions map[string]any) ([]byte, error) {
	sum := sha256.Sum256([]byte(site))
	var more []byte
	if len(extensions) > 0 {
		flags |= flagMore
		var err error
		if more, err = encoding.Marshal(extensions); err != nil {
			return nil, err
		}
	}
	// No counter: it says how often someone signs in elsewhere, and a key that can't be copied has no use for it.
	return slices.Concat(sum[:], []byte{flags, 0, 0, 0, 0}, about, more), nil
}

func (a *Authenticator) sign(k keys.Key, data, hash []byte) ([]byte, error) {
	digest := sha256.Sum256(slices.Concat(data, hash))
	r, s, err := a.keys.Sign(k, digest[:])
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{r, s})
}

// ---- Using one ----

// answers are the passkeys they can sign in with, after one finger.
type answers struct {
	left  []keys.Passkey
	hash  []byte
	flags byte
	until time.Time
}

func (a *Authenticator) get(ctx context.Context, p params, status func(byte)) (any, error) {
	site, err := read[string](p, 1, true)
	if err != nil {
		return nil, err
	}
	hash, err := read[[]byte](p, 2, true)
	if err != nil {
		return nil, err
	}
	if len(hash) != 32 {
		return nil, errInvalidLength
	}
	allow, err := read[[]descriptor](p, 3, false)
	if err != nil {
		return nil, err
	}
	options, err := read[map[string]bool](p, 5, false)
	if err != nil {
		return nil, err
	}
	if _, ok := options["rk"]; ok {
		return nil, errUnsupportedOption
	}
	byToken, err := a.tokenIn(p, 6, 7, hash, mayGet, site)
	if err != nil {
		return nil, err
	}
	up, ok := options["up"]
	up = up || !ok

	var found []keys.Passkey
	for _, k := range a.store.All {
		asked := slices.ContainsFunc(allow, func(d descriptor) bool { return bytes.Equal(d.ID, k.ID) })
		if k.Site == site && (asked || len(allow) == 0 && k.Listed) {
			found = append(found, k)
		}
	}
	slices.SortStableFunc(found, func(x, y keys.Passkey) int { return y.Made.Compare(x.Made) })
	if len(allow) > 0 && len(found) > 1 {
		found = found[:1]
	}

	if !up {
		// A browser asks this way which of the IDs it knows are here, without anyone at the computer. The answer says so too, and
		// no site takes it for signing in. Someone who doesn't know the ID gets nothing.
		if len(allow) == 0 || len(found) == 0 || found[0].Protect == 3 {
			return nil, errNoCredentials
		}
		return a.answer(&answers{left: found, hash: hash}, false)
	}
	if len(found) == 0 && len(allow) > 0 {
		return nil, errNoCredentials
	}
	// Browsers get one token for making a passkey and for looking which are here already. They were only told about the first.
	if byToken && a.token.may&mayMake != 0 {
		return nil, errAuthInvalid
	}
	// Not as whom: any program of theirs can read the message, and could find out where they have an account.
	if err := a.here(ctx, status, "Sign in to "+ShownSite(site)+"?", byToken); err != nil {
		return nil, err
	}
	if err := a.store.Read(); err != nil {
		return nil, err
	}
	found = slices.DeleteFunc(found, func(f keys.Passkey) bool { // one may have been taken away while this waited
		return !slices.ContainsFunc(a.store.All, func(k keys.Passkey) bool { return bytes.Equal(k.ID, f.ID) })
	})
	if len(found) == 0 {
		return nil, errNoCredentials // after the finger, or any program could find out where they have an account
	}
	all := &answers{left: found, hash: hash, flags: flagHere | flagFinger, until: time.Now().Add(nextWithin)}
	count := len(found)
	answer, err := a.answer(all, len(allow) == 0)
	if err != nil {
		return nil, err
	}
	if count > 1 {
		answer[5] = count
		a.next = all
	}
	return answer, nil
}

func (a *Authenticator) another() (any, error) {
	if a.next == nil || len(a.next.left) == 0 || time.Now().After(a.next.until) {
		a.next = nil
		return nil, errNotAllowed
	}
	return a.answer(a.next, true)
}

// answer signs with the first that's left. `named` tells the browser whose it is, so that they can choose.
func (a *Authenticator) answer(all *answers, named bool) (map[int]any, error) {
	k := all.left[0]
	all.left = all.left[1:]
	data, err := said(k.Site, all.flags, nil, nil)
	if err != nil {
		return nil, err
	}
	signature, err := a.sign(k.Key, data, all.hash)
	if err != nil {
		return nil, err
	}
	answer := map[int]any{1: map[string]any{"id": k.ID, "type": "public-key"}, 2: data, 3: signature}
	if all.flags != 0 && k.Listed {
		user := map[string]any{"id": k.UserID}
		if named {
			if k.UserName != "" {
				user["name"] = k.UserName
			}
			if k.DisplayName != "" {
				user["displayName"] = k.DisplayName
			}
		}
		answer[4] = user
	}
	return answer, nil
}
