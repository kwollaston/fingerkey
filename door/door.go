// Package door lets programs use keys that this service holds, without ever having them. A program connects, the person puts their
// finger on the reader, and then the program can have things signed for a while: over that connection only, with its own keys only.
//
// This is the part that's the same on every system: the messages, and the rules. Each message is a line of JSON, and gets one line
// back. README.md lists them.
package door

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/kwollaston/fingerkey/keys"
)

const (
	Protocol = 1

	OpenFor     = 5 * time.Minute
	HoldAtMost  = 8 * time.Hour
	blockedFor  = 2 * time.Minute
	triesInARow = 3
	lineAtMost  = 16 << 10
	writeWithin = 10 * time.Second
)

// Err is why something wasn't done, as programs hear it.
type Err string

func (e Err) Error() string { return string(e) }

const (
	Disk     Err = "disk"     // the disk isn't encrypted, and no administrator said that's fine
	NoReader Err = "reader"   // no reader, or no finger added to it
	Fingers  Err = "fingers"  // a finger was added or taken away: "trust" first
	Busy     Err = "busy"     // the reader is in use, or a finger is being waited for already
	Away     Err = "away"     // they aren't at the screen, or it's locked: nothing was asked
	Refused  Err = "refused"  // they closed the message
	NoFinger Err = "nofinger" // nobody put one on it
	Wrong    Err = "wrong"    // not their finger
	Blocked  Err = "blocked"  // too often in a row: in two minutes again
	Stopped  Err = "stopped"  // the program itself called it off
	Shut     Err = "shut"     // needs "open" first
	Unknown  Err = "unknown"  // no such key
	Gone     Err = "gone"     // the TPM no longer has the key
	Password Err = "password" // the wrong password, which the TPM counts
	Locked   Err = "locked"   // the TPM takes no passwords for now
	Full     Err = "full"     // too many keys
	Bad      Err = "bad"      // not a message this understands
	Failed   Err = "failed"   // anything else; it's in the service's log
)

// Keys is what the TPM does (keys.TPM).
type Keys interface {
	Adopt(k keys.Key, password []byte) (keys.Key, error)
	MakeShared(password []byte) (ours, theirs keys.Key, err error)
	Opens(k keys.Key, password []byte) error
	SignBytes(k keys.Key, digest []byte) ([]byte, error)
}

// Host is what the system does.
type Host interface {
	// Disk is nil if what's kept here is on an encrypted disk, or if an administrator allows any.
	Disk() error
	// Fingers are the fingers added to the reader, by name.
	Fingers(ctx context.Context) ([]string, error)
	// Ask is nil once the person's finger was on the reader, after a message that says it's for program's keys.
	Ask(ctx context.Context, program string) error
}

// Door is the rules, for one person.
type Door struct {
	Keys    Keys
	Host    Host
	Store   *Store
	Version string
	// Now is a clock that also runs while the computer sleeps, and that nobody can set.
	Now func() time.Duration

	mu      sync.Mutex // for these
	misses  int
	blocked time.Duration // until then
}

type request struct {
	ID       int64    `json:"id"`
	Do       string   `json:"do"`
	Program  string   `json:"program"`
	Key      string   `json:"key"`
	Keys     []string `json:"keys"`
	All      bool     `json:"all"`
	Public   []byte   `json:"public"`
	Private  []byte   `json:"private"`
	Password []byte   `json:"password"`
	Digest   []byte   `json:"digest"`
	Seconds  int64    `json:"seconds"`
}

type answer struct {
	ID    int64 `json:"id"`
	OK    bool  `json:"ok"`
	Error Err   `json:"error,omitempty"`

	Version  string            `json:"version,omitempty"`
	Protocol int               `json:"protocol,omitempty"`
	Why      Err               `json:"why,omitempty"`     // why "open" would be refused now
	Keys     map[string][]byte `json:"keys,omitempty"`    // the points of the program's keys
	Seconds  int64             `json:"seconds,omitempty"` // how long it stays open, or held
	Point    []byte            `json:"point,omitempty"`   // 4, x, y
	Public   []byte            `json:"public,omitempty"`  // the program's own copy
	Private  []byte            `json:"private,omitempty"`
	Sig      []byte            `json:"sig,omitempty"` // r, then s
}

var (
	// A program's name is shown in the message, so it has nothing in it that looks like something else.
	programName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9 ._-]{0,30}[A-Za-z0-9])?$`)
	keyName     = regexp.MustCompile(`^[!-~]([ -~]{0,198}[!-~])?$`)
)

// visit is one connection. What's opened is opened for it alone, and ends with it.
type visit struct {
	d       *Door
	program string
	until   time.Duration            // open until then
	held    map[string]time.Duration // and these keys until then
}

// Serve talks with one program until it goes. Whoever calls this knows that it's a program of the right person.
func (d *Door) Serve(ctx context.Context, c net.Conn) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	defer c.Close()
	go func() { <-ctx.Done(); c.Close() }()
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		defer stop() // it's gone: nobody has to put a finger on anything for it
		in := bufio.NewScanner(c)
		in.Buffer(make([]byte, 0, 4096), lineAtMost)
		for in.Scan() {
			select {
			case lines <- slices.Clone(in.Bytes()):
			case <-ctx.Done():
				return
			}
		}
	}()
	say := func(a answer) bool {
		b, err := json.Marshal(a)
		if err != nil {
			return false
		}
		_ = c.SetWriteDeadline(time.Now().Add(writeWithin))
		_, err = c.Write(append(b, '\n'))
		return err == nil
	}
	v := &visit{d: d, held: map[string]time.Duration{}}
	for line := range lines {
		var r request
		if json.Unmarshal(line, &r) != nil {
			say(answer{Error: Bad})
			return // there's no telling what the rest would mean
		}
		var ok bool
		if r.Do == "open" {
			ok = v.open(ctx, r, lines, say)
		} else {
			ok = say(v.answer(ctx, r))
		}
		if !ok {
			return
		}
	}
}

// open waits for the finger. Meanwhile the program can only call it off.
func (v *visit) open(ctx context.Context, r request, lines <-chan []byte, say func(answer) bool) bool {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan answer, 1)
	go func() { done <- v.finish(r, v.unlock(ctx)) }()
	for {
		select {
		case a := <-done:
			return say(a)
		case line, ok := <-lines:
			if !ok {
				stop()
				<-done
				return false
			}
			var other request
			if json.Unmarshal(line, &other) != nil {
				stop()
				<-done
				return false
			}
			if other.Do != "close" {
				if !say(answer{ID: other.ID, Error: Busy}) {
					return false
				}
				continue
			}
			stop()
			<-done // also if the finger was just right: it's closed again
			v.shut()
			return say(answer{ID: r.ID, Error: Stopped}) && say(answer{ID: other.ID, OK: true})
		}
	}
}

func (v *visit) finish(r request, err error) answer {
	if err != nil {
		return answer{ID: r.ID, Error: v.known(r.Do, err)}
	}
	return answer{ID: r.ID, OK: true, Seconds: int64(OpenFor / time.Second)}
}

// known is err as the program hears it. What it shouldn't hear, or can't do anything about, is in the log.
func (v *visit) known(what string, err error) Err {
	var e Err
	switch {
	case errors.As(err, &e):
		return e
	case errors.Is(err, keys.ErrGone):
		return Gone
	case errors.Is(err, keys.ErrPassword):
		return Password
	case errors.Is(err, keys.ErrLocked):
		return Locked
	case errors.Is(err, keys.ErrKind):
		return Bad
	}
	log.Printf("%s, for “%s”: %v", what, v.program, err)
	return Failed
}

// ready is nil if a finger would open the program's keys.
func (v *visit) ready(ctx context.Context) error {
	if err := v.d.Host.Disk(); err != nil {
		return err
	}
	now, err := v.d.Host.Fingers(ctx)
	if err != nil {
		return err
	}
	if len(now) == 0 {
		return NoReader
	}
	p, err := v.d.Store.program(v.program)
	if err != nil {
		return err
	}
	if p != nil && !slices.Equal(p.Fingers, now) {
		return Fingers
	}
	return nil
}

func (v *visit) unlock(ctx context.Context) error {
	if v.program == "" {
		return Bad
	}
	d := v.d
	d.mu.Lock()
	blocked := d.Now() < d.blocked
	d.mu.Unlock()
	if blocked {
		return Blocked
	}
	if err := v.ready(ctx); err != nil {
		return err
	}
	err := d.Host.Ask(ctx, v.program)
	if ctx.Err() != nil && !errors.Is(err, Wrong) {
		return Stopped
	}
	d.mu.Lock()
	switch {
	case err == nil:
		d.misses = 0
	case errors.Is(err, Wrong), errors.Is(err, Refused):
		// Also a no counts. A program that goes on asking could otherwise wear them down.
		if d.misses++; d.misses >= triesInARow {
			d.misses, d.blocked = 0, d.Now()+blockedFor
		}
	}
	d.mu.Unlock()
	if err != nil {
		return err
	}
	if err := v.ready(ctx); err != nil { // it may have changed while they looked for the reader
		return err
	}
	v.until = d.Now() + OpenFor
	log.Printf("the keys of “%s” are open for %v", v.program, OpenFor)
	return nil
}

func (v *visit) isOpen() bool { return v.d.Now() < v.until }

func (v *visit) shut() {
	v.until = 0
	clear(v.held)
}

func (v *visit) answer(ctx context.Context, r request) answer {
	a, err := v.do(ctx, r)
	if err != nil {
		return answer{ID: r.ID, Error: v.known(r.Do, err)}
	}
	a.ID, a.OK = r.ID, true
	return a
}

func (v *visit) do(ctx context.Context, r request) (a answer, err error) {
	if r.Do == "hello" {
		if !programName.MatchString(r.Program) || v.program != "" && v.program != r.Program {
			return a, Bad
		}
		v.program = r.Program
		a = answer{Version: v.d.Version, Protocol: Protocol}
		if err := v.ready(ctx); err != nil {
			a.Why = v.known("hello", err)
		}
		a.Keys, err = v.d.Store.points(v.program)
		return a, err
	}
	if v.program == "" {
		return a, Bad
	}
	s := v.d.Store
	switch r.Do {
	case "sign":
		if len(r.Digest) != 32 {
			return a, Bad
		}
		if !v.isOpen() && v.d.Now() >= v.held[r.Key] {
			return a, Shut
		}
		k, err := s.key(v.program, r.Key)
		if err != nil {
			return a, err
		}
		a.Sig, err = v.d.Keys.SignBytes(k.Ours, r.Digest)
		return a, err

	case "add", "make":
		if !keyName.MatchString(r.Key) || len(r.Password) > 32 || r.Do == "add" && len(r.Password) == 0 {
			return a, Bad
		}
		if !v.isOpen() {
			return a, Shut
		}
		if err := v.d.Host.Disk(); err != nil {
			return a, err
		}
		// Passwords are never compared here. That would be a way to guess one without the TPM counting.
		p, err := s.program(v.program)
		if err != nil {
			return a, err
		}
		if p == nil && len(r.Password) == 0 {
			return a, Bad
		}
		var ours keys.Key
		if r.Do == "add" {
			ours, err = v.d.Keys.Adopt(keys.Key{Public: r.Public, Private: r.Private}, r.Password)
		} else {
			// Every copy made here opens with the password that the program's first key came with.
			password := r.Password
			if p != nil {
				password = p.Password
			}
			var theirs keys.Key
			ours, theirs, err = v.d.Keys.MakeShared(password)
			a.Public, a.Private = theirs.Public, theirs.Private
		}
		if err != nil {
			return a, err
		}
		if a.Point, err = ours.Point(); err != nil {
			return a, err
		}
		var fresh *Program
		if p == nil {
			fresh = &Program{Password: r.Password}
			if fresh.Fingers, err = v.d.Host.Fingers(ctx); err != nil {
				return a, err
			}
			if _, fresh.Check, err = v.d.Keys.MakeShared(r.Password); err != nil {
				return a, err
			}
		}
		return a, s.add(v.program, r.Key, Key{Ours: ours}, fresh)

	case "hold":
		if len(r.Keys) == 0 || r.Seconds < 0 {
			return a, Bad
		}
		if r.Seconds == 0 { // no longer, which needs no finger
			for _, k := range r.Keys {
				delete(v.held, k)
			}
			return a, nil
		}
		if !v.isOpen() {
			return a, Shut
		}
		for _, k := range r.Keys {
			if _, err := s.key(v.program, k); err != nil {
				return a, err
			}
		}
		a.Seconds = min(r.Seconds, int64(HoldAtMost/time.Second))
		for _, k := range r.Keys {
			v.held[k] = v.d.Now() + time.Duration(a.Seconds)*time.Second
		}
		return a, nil

	case "trust":
		// The fingers changed. Whoever knows the program's password says that's right, and the TPM checks it and counts.
		if len(r.Password) == 0 || len(r.Password) > 32 {
			return a, Bad
		}
		fingers, err := v.d.Host.Fingers(ctx)
		if err != nil {
			return a, err
		}
		if len(fingers) == 0 {
			return a, NoReader
		}
		p, err := s.program(v.program)
		if err != nil {
			return a, err
		}
		if p == nil {
			return a, Unknown
		}
		if err := v.d.Keys.Opens(p.Check, r.Password); err != nil {
			return a, err
		}
		return a, s.trust(v.program, fingers)

	case "close":
		v.shut()
		return a, nil

	case "forget":
		if r.All == (len(r.Keys) > 0) { // one or the other
			return a, Bad
		}
		return a, s.forget(v.program, r.Keys, r.All)
	}
	return a, Bad
}
