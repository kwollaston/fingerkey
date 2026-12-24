//go:build linux

package door

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/kwollaston/fingerkey/keys"
)

// pretendKeys is a TPM that isn't there. A key's Private is its password.
type pretendKeys struct{ opened atomic.Int64 }

var point = func() []byte { // the public half of some key, as the TPM writes one down
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return tpm2.Marshal(tpm2.New2B(tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{CurveID: tpm2.TPMECCNistP256}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: k.X.FillBytes(make([]byte, 32))}, Y: tpm2.TPM2BECCParameter{Buffer: k.Y.FillBytes(make([]byte, 32))},
		}),
	}))
}()

func (p *pretendKeys) Adopt(k keys.Key, password []byte) (keys.Key, error) {
	if !bytes.Equal(k.Private, password) {
		return k, keys.ErrPassword
	}
	return keys.Key{Public: k.Public, Private: []byte("ours")}, nil
}
func (p *pretendKeys) MakeShared(password []byte) (keys.Key, keys.Key, error) {
	return keys.Key{Public: point, Private: []byte("ours")}, keys.Key{Public: point, Private: password}, nil
}
func (p *pretendKeys) Opens(k keys.Key, password []byte) error {
	p.opened.Add(1)
	if !bytes.Equal(k.Private, password) {
		return keys.ErrPassword
	}
	return nil
}
func (p *pretendKeys) SignBytes(k keys.Key, digest []byte) ([]byte, error) {
	if string(k.Private) != "ours" {
		return nil, keys.ErrPassword
	}
	return append(slices.Clone(digest), digest...), nil
}

type pretendHost struct {
	mu      sync.Mutex
	disk    error
	fingers []string
	asked   []string
	// answer is what the person does: nil is a right finger.
	answer func(ctx context.Context) error
}

func (h *pretendHost) Disk() error { h.mu.Lock(); defer h.mu.Unlock(); return h.disk }
func (h *pretendHost) Fingers(context.Context) ([]string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.fingers), nil
}
func (h *pretendHost) Ask(ctx context.Context, program string) error {
	h.mu.Lock()
	h.asked = append(h.asked, program)
	f := h.answer
	h.mu.Unlock()
	if f == nil {
		return nil
	}
	return f(ctx)
}
func (h *pretendHost) set(f func()) { h.mu.Lock(); defer h.mu.Unlock(); f() }
func (h *pretendHost) count() int   { h.mu.Lock(); defer h.mu.Unlock(); return len(h.asked) }

type world struct {
	*testing.T
	d     *Door
	host  *pretendHost
	keys  *pretendKeys
	clock atomic.Int64
}

func start(t *testing.T) *world {
	log.SetOutput(io.Discard)
	w := &world{T: t, host: &pretendHost{fingers: []string{"right-index-finger"}}, keys: &pretendKeys{}}
	w.clock.Store(int64(time.Hour))
	w.d = &Door{Keys: w.keys, Host: w.host, Store: &Store{Path: filepath.Join(t.TempDir(), "programs-1")}, Version: "test",
		Now: func() time.Duration { return time.Duration(w.clock.Load()) }}
	return w
}

func (w *world) later(d time.Duration) { w.clock.Add(int64(d)) }

type program struct {
	*world
	c  net.Conn
	in *bufio.Reader
}

func (w *world) program(name string) *program {
	w.Helper()
	here, there := net.Pipe()
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { w.d.Serve(ctx, there); close(ended) }()
	w.Cleanup(func() {
		stop()
		here.Close()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			w.Error("it goes on after the program is gone")
		}
	})
	_ = here.SetDeadline(time.Now().Add(20 * time.Second))
	p := &program{w, here, bufio.NewReader(here)}
	if name != "" {
		if a := p.say(request{Do: "hello", Program: name}); !a.OK {
			w.Fatal("hello:", a.Error)
		}
	}
	return p
}

func (p *program) send(r request) {
	p.Helper()
	b, _ := json.Marshal(r)
	if _, err := p.c.Write(append(b, '\n')); err != nil {
		p.Fatal(err)
	}
}

func (p *program) hear() (a answer) {
	p.Helper()
	line, err := p.in.ReadBytes('\n')
	if err != nil {
		p.Fatal(err)
	}
	if err := json.Unmarshal(line, &a); err != nil {
		p.Fatal(err)
	}
	return a
}

func (p *program) say(r request) answer { p.Helper(); p.send(r); return p.hear() }

// want says something, and fails unless the answer is this error: "" for none.
func (p *program) want(e Err, r request) answer {
	p.Helper()
	a := p.say(r)
	if a.Error != e || a.OK != (e == "") {
		p.Fatalf("%s: %q, not %q", r.Do, a.Error, e)
	}
	return a
}

var (
	digest = bytes.Repeat([]byte{5}, 32)
	pin    = []byte("from the PIN")
	open   = request{Do: "open"}
)

func sign(key string) request { return request{Do: "sign", Key: key, Digest: digest} }
func add(key string) request {
	return request{Do: "add", Key: key, Public: point, Private: pin, Password: pin}
}
func hold(seconds int64, names ...string) request {
	return request{Do: "hold", Keys: names, Seconds: seconds}
}

func TestOnlyWhoOpenedIt(t *testing.T) {
	w := start(t)
	p := w.program("Mail")
	p.want(Shut, add("a"))
	p.want(Shut, request{Do: "make", Key: "a", Password: pin})
	if a := p.want("", open); a.Seconds != 300 {
		t.Error(a.Seconds)
	}
	if a := p.want("", add("a")); len(a.Point) != 65 || a.Private != nil {
		t.Error(a)
	}
	if a := p.want("", sign("a")); len(a.Sig) != 64 {
		t.Error(a.Sig)
	}

	same, other := w.program("Mail"), w.program("Chat")
	same.want(Shut, sign("a"))
	same.want(Shut, hold(60, "a"))
	other.want("", open)
	other.want(Unknown, sign("a"))
	other.want(Unknown, hold(60, "a"))
	if a := other.want("", request{Do: "hello", Program: "Chat"}); len(a.Keys) != 0 {
		t.Error("it's told about another program's keys")
	}
	other.want(Bad, request{Do: "hello", Program: "Mail"}) // opened as Chat, so it stays Chat
	other.want("", request{Do: "forget", All: true})
	if a := same.want("", request{Do: "hello", Program: "Mail"}); len(a.Keys["a"]) != 65 || a.Why != "" || a.Protocol != Protocol || a.Version != "test" {
		t.Error(a)
	}
	if !slices.Equal(w.host.asked, []string{"Mail", "Chat"}) {
		t.Error("the message named", w.host.asked)
	}
	p.c.Close()
	w.program("Mail").want(Shut, sign("a"))
}

func TestItEnds(t *testing.T) {
	w := start(t)
	p := w.program("Mail")
	p.want("", open)
	p.want("", add("a"))
	p.want("", add("b"))
	p.want("", add("c"))
	p.want(Unknown, hold(60, "a", "nothing"))
	p.want(Shut, func() request { w.later(OpenFor); return hold(60, "a") }())
	p.want("", open)
	if a := p.want("", hold(1<<40, "a")); a.Seconds != 8*3600 {
		t.Error("held for", a.Seconds)
	}
	p.want("", hold(600, "b"))
	w.later(OpenFor - 1)
	p.want("", sign("c"))
	w.later(1)
	p.want(Shut, sign("c"))
	p.want("", sign("a"))
	p.want("", sign("b"))
	p.want(Shut, add("d"))
	p.want(Shut, hold(8*3600, "a")) // it can't go on for ever
	w.later(5 * time.Minute)
	p.want(Shut, sign("b"))
	p.want("", hold(0, "b"))
	w.later(HoldAtMost - 10*time.Minute - 1)
	p.want("", sign("a"))
	w.later(1)
	p.want(Shut, sign("a"))

	p.want("", open)
	p.want("", hold(600, "a", "b"))
	p.want("", hold(0, "a"))
	p.want("", request{Do: "close"})
	p.want(Shut, sign("a"))
	p.want(Shut, sign("b"))
}

func TestWhenItCantBe(t *testing.T) {
	w := start(t)
	w.host.disk = Disk
	p := w.program("Mail")
	if a := p.say(request{Do: "hello", Program: "Mail"}); a.Why != Disk {
		t.Error(a.Why)
	}
	p.want(Disk, open)
	w.host.set(func() { w.host.disk = nil; w.host.fingers = nil })
	p.want(NoReader, open)
	w.host.set(func() { w.host.fingers = []string{"left-thumb"} })
	if n := w.host.count(); n != 0 {
		t.Errorf("asked %d times for nothing", n)
	}
	p.want("", open)
	w.host.set(func() { w.host.disk = Disk })
	p.want(Disk, add("a"))
	p.want(Disk, request{Do: "make", Key: "a", Password: pin})
	w.host.set(func() {
		w.host.disk = nil
		w.host.answer = func(context.Context) error { return errors.New("the bus is gone") }
	})
	p.want(Failed, open)
	w.host.set(func() { w.host.answer = func(context.Context) error { return Away } })
	for range 2 * triesInARow { // it can't be held against them
		p.want(Away, open)
	}

	nobody := w.program("")
	for _, r := range []request{open, sign("a"), add("a"), hold(9, "a"), {Do: "close"}, {Do: "forget", All: true}, {Do: "trust", Password: pin}} {
		nobody.want(Bad, r)
	}
	for _, name := range []string{"", " Mail", "Mail\n", "“Mail”", "Mail ", "<b>Mail</b>", strings.Repeat("a", 33), "Mаil" /* with a Cyrillic a */} {
		nobody.want(Bad, request{Do: "hello", Program: name})
	}
}

func TestBlocked(t *testing.T) {
	for _, how := range []Err{Wrong, Refused} {
		w := start(t)
		p := w.program("Mail")
		w.host.answer = func(context.Context) error { return how }
		p.want(how, open)
		p.want(how, open)
		w.program("Chat").want(how, open) // whoever asks
		p.want(Blocked, open)
		w.later(blockedFor - 1)
		w.program("Other").want(Blocked, open)
		if n := w.host.count(); n != 3 {
			t.Errorf("asked %d times", n)
		}
		w.later(1)
		p.want(how, open)
		w.host.set(func() { w.host.answer = nil })
		p.want("", open)
		w.host.set(func() { w.host.answer = func(context.Context) error { return how } })
		p.want(how, open) // the right one began the count again
		p.want(how, open)
	}
}

func TestCalledOff(t *testing.T) {
	w := start(t)
	p := w.program("Mail")
	p.want("", open)
	p.want("", add("a"))
	p.want("", hold(600, "a"))
	waiting := make(chan struct{})
	w.host.set(func() {
		w.host.answer = func(ctx context.Context) error { waiting <- struct{}{}; <-ctx.Done(); return ctx.Err() }
	})
	send := func(id int64, r request) { r.ID = id; p.send(r) }
	send(1, open)
	<-waiting
	send(2, sign("a"))
	if a := p.hear(); a.ID != 2 || a.Error != Busy {
		t.Error(a)
	}
	send(3, request{Do: "close"})
	if a := p.hear(); a.ID != 1 || a.Error != Stopped {
		t.Error(a)
	}
	if a := p.hear(); a.ID != 3 || !a.OK {
		t.Error(a)
	}
	p.want(Shut, sign("a"))

	// The finger was right, just as they called it off.
	w.host.set(func() {
		w.host.answer = func(ctx context.Context) error { waiting <- struct{}{}; <-ctx.Done(); return nil }
	})
	send(4, open)
	<-waiting
	send(5, request{Do: "close"})
	if a, b := p.hear(), p.hear(); a.Error != Stopped || !b.OK {
		t.Error(a, b)
	}
	p.want(Shut, sign("a"))

	// The program is gone: so is the question.
	gone := make(chan struct{})
	w.host.set(func() {
		w.host.answer = func(ctx context.Context) error { waiting <- struct{}{}; <-ctx.Done(); close(gone); return ctx.Err() }
	})
	send(6, open)
	<-waiting
	p.c.Close()
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Error("it's still asking")
	}
}

func TestChangedFingers(t *testing.T) {
	w := start(t)
	p := w.program("Mail")
	p.want("", open)
	p.want("", add("a"))
	p.want("", request{Do: "close"})
	w.host.set(func() { w.host.fingers = []string{"left-thumb", "right-index-finger"} })
	n := w.host.count()
	p.want(Fingers, open)
	if a := p.say(request{Do: "hello", Program: "Mail"}); a.Why != Fingers {
		t.Error(a.Why)
	}
	p.want(Password, request{Do: "trust", Password: []byte("mine")})
	if w.keys.opened.Load() != 1 {
		t.Error("the TPM didn't get to count it")
	}
	p.want(Fingers, open)
	if w.host.count() != n {
		t.Error("it asked for a finger that may not be theirs")
	}
	p.want("", request{Do: "trust", Password: pin})
	p.want(Shut, sign("a")) // that opens nothing yet
	p.want("", open)
	p.want("", sign("a"))

	// Changed while the message was shown.
	w.host.set(func() {
		w.host.answer = func(context.Context) error {
			w.host.set(func() { w.host.fingers = []string{"left-thumb"} })
			return nil
		}
	})
	p.want("", request{Do: "close"})
	p.want(Fingers, open)
	p.want(Shut, sign("a"))
	w.program("Chat").want(Unknown, request{Do: "trust", Password: pin})
}

func TestMake(t *testing.T) {
	w := start(t)
	p := w.program("Mail")
	p.want("", open)
	p.want(Bad, request{Do: "make", Key: "a"}) // nothing would open the copy
	a := p.want("", request{Do: "make", Key: "a", Password: pin})
	if !bytes.Equal(a.Private, pin) || !bytes.Equal(a.Public, point) || len(a.Point) != 65 {
		t.Error(a)
	}
	// Later copies open with the first one's password, whatever a program says, and it isn't told that it was another.
	for _, other := range [][]byte{nil, pin, []byte("mine")} {
		if a := p.want("", request{Do: "make", Key: "b", Password: other}); !bytes.Equal(a.Private, pin) {
			t.Errorf("a copy for %q", a.Private)
		}
	}
	p.want("", sign("b"))
	p.want(Password, request{Do: "add", Key: "c", Public: point, Private: pin, Password: []byte("no")})
	p.want("", request{Do: "forget", Keys: []string{"a", "nothing"}})
	p.want(Unknown, sign("a"))
	p.want("", sign("b"))
	p.want(Bad, request{Do: "forget"})
	p.want(Bad, request{Do: "forget", All: true, Keys: []string{"b"}})
	p.want("", request{Do: "forget", All: true})
	p.want(Unknown, sign("b"))
	if b, _ := os.ReadFile(w.d.Store.Path); string(b) != "{}" {
		t.Errorf("left: %s", b)
	}
}

// Whatever a program does with keys of its own, each guess at the password goes to the TPM, and the answers are the same.
func TestGuessesAreCounted(t *testing.T) {
	w := start(t)
	p := w.program("Mail")
	p.want("", open)
	p.want("", add("honest"))
	mine := func(key, password string) request {
		return request{Do: "add", Key: key, Public: point, Private: []byte(password), Password: []byte(password)}
	}
	p.want("", mine("junk", "junk"))
	p.want("", request{Do: "forget", Keys: []string{"honest"}}) // the program's password stays
	for i, guess := range []string{"one", "two", string(pin)} {
		p.want("", mine("t", guess))
		a := p.say(request{Do: "trust", Password: []byte("not " + guess)})
		if a.Error != Password || w.keys.opened.Load() != int64(i+1) {
			t.Errorf("%q: %q, and the TPM saw %d", guess, a.Error, w.keys.opened.Load())
		}
	}
	p.want("", request{Do: "trust", Password: pin}) // the TPM saw that one as well
	if n := w.keys.opened.Load(); n != 4 {
		t.Error(n)
	}
	// With the last key goes the password.
	p.want("", request{Do: "forget", All: true})
	p.want(Unknown, request{Do: "trust", Password: pin})
	p.want("", mine("new", "new"))
	p.want("", request{Do: "trust", Password: []byte("new")})
}

func TestFull(t *testing.T) {
	w := start(t)
	all := map[string]*Program{}
	for i := range programsAtMost {
		all[fmt.Sprint("P", i)] = &Program{Password: pin, Fingers: w.host.fingers, Keys: map[string]Key{}}
	}
	for i := range keysAtMost {
		all["P0"].Keys[fmt.Sprint(i)] = Key{Ours: keys.Key{Public: point, Private: []byte("ours")}}
	}
	if err := w.d.Store.change(func(m map[string]*Program) error {
		for k, v := range all {
			m[k] = v
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p := w.program("P0")
	p.want("", open)
	p.want(Full, add("one more"))
	p.want("", add("7"))
	p = w.program("Another")
	p.want("", open)
	p.want(Full, add("a"))
}

func TestBrokenStore(t *testing.T) {
	w := start(t)
	p := w.program("Mail")
	p.want("", open)
	p.want("", add("a"))
	if err := os.WriteFile(w.d.Store.Path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.want(Failed, sign("a"))
	p.want(Failed, add("b"))
	p.want(Failed, open)
	if b, _ := os.ReadFile(w.d.Store.Path); string(b) != "{" {
		t.Error("it wrote over what it couldn't read")
	}
}

func TestNonsense(t *testing.T) {
	w := start(t)
	for _, line := range []string{"", "x", "[]", `{"id":"1"}`, `{"digest":"%"}`} {
		p := w.program("")
		fmt.Fprintln(p.c, line)
		if a := p.hear(); a.Error != Bad {
			t.Errorf("%q: %v", line, a)
		}
		if _, err := p.in.ReadByte(); err == nil {
			t.Errorf("%q: it went on", line)
		}
	}
	p := w.program("Mail")
	_, _ = p.c.Write(bytes.Repeat([]byte("a"), lineAtMost+1))
	if _, err := p.in.ReadByte(); err == nil {
		t.Error("a line without an end")
	}
	p = w.program("Mail")
	p.want("", open)
	for _, r := range []request{{Do: "dance"}, {Do: "sign", Key: "a"}, {Do: "sign", Key: "a", Digest: digest[1:]}, add(""), add(" a"), add("a\nb"),
		add(strings.Repeat("a", 201)), {Do: "add", Key: "a", Public: point, Private: pin}, {Do: "hold"}, hold(-1, "a"), {Do: "trust"}, {Do: "trust", Password: make([]byte, 33)}} {
		p.want(Bad, r)
	}
}

// Whatever comes in, nothing is signed without a finger, and it doesn't fall over.
func FuzzServe(f *testing.F) {
	f.Add([]byte(`{"do":"hello","program":"Mail"}` + "\n" + `{"do":"sign","key":"a","digest":"BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU="}`))
	f.Add([]byte(`{"do":"hello","program":"Mail"}` + "\n" + `{"do":"open"}` + "\n" + `{"do":"close"}` + "\n" + `{"do":"hold","keys":["a"],"seconds":9}`))
	f.Add([]byte(`{"do":"hello","program":"Mail"}` + "\n" + `{"do":"trust","password":"AAAA"}` + "\n" + `{"do":"forget","all":true}`))
	log.SetOutput(io.Discard)
	path := filepath.Join(f.TempDir(), "programs-1")
	f.Fuzz(func(t *testing.T, in []byte) {
		host := &pretendHost{fingers: []string{"a"}, answer: func(context.Context) error { return NoFinger }}
		d := &Door{Keys: &pretendKeys{}, Host: host, Store: &Store{Path: path}, Now: func() time.Duration { return time.Hour }}
		if err := d.Store.add("Mail", "a", Key{Ours: keys.Key{Public: point, Private: []byte("ours")}}, &Program{Password: pin, Fingers: host.fingers}); err != nil {
			t.Fatal(err)
		}
		here, there := net.Pipe()
		done := make(chan struct{})
		go func() { d.Serve(context.Background(), there); close(done) }()
		go func() { _, _ = here.Write(append(in, '\n')); time.Sleep(5 * time.Millisecond); here.Close() }()
		out, _ := io.ReadAll(here)
		<-done
		if bytes.Contains(out, []byte(`"sig"`)) {
			t.Fatalf("signed: %s", out)
		}
	})
}
