//go:build linux

package main

// The way in for programs that keep their keys here (door/), and what an administrator can say about it.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/sys/unix"

	"github.com/kwollaston/fingerkey/ctap2"
	"github.com/kwollaston/fingerkey/disk"
	"github.com/kwollaston/fingerkey/door"
	"github.com/kwollaston/fingerkey/finger"
	"github.com/kwollaston/fingerkey/keys"
)

const (
	socket       = "/run/fingerkey/keys.sock"
	visitsAtMost = 16
)

var anyDisk = filepath.Join(folder, "any-disk")

func programsOf(who *user.User) string { return filepath.Join(folder, "programs-"+who.Uid) }

type host struct {
	who *user.User
	uid uint32
}

func (h host) Disk() error {
	switch _, err := os.Lstat(anyDisk); {
	case err == nil:
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	yes, err := disk.Encrypted(folder)
	if err != nil {
		log.Print("the disk: ", err)
	}
	if !yes || err != nil {
		return door.Disk
	}
	return nil
}

func (h host) Fingers(ctx context.Context) ([]string, error) {
	ctx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	all, err := finger.Added(ctx, h.who.Username)
	if errors.Is(err, finger.ErrNone) {
		return nil, nil
	}
	return all, err
}

func (h host) Ask(ctx context.Context, program string) error {
	err := ask(ctx, h.who, h.uid, words{
		"“" + program + "” wants to use its keys",
		"Put your finger on the reader. It can then use them for 5 minutes, and some of them for up to 8 hours.",
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ctap2.ErrWrongFinger):
		return door.Wrong
	case errors.Is(err, ctap2.ErrNoAnswer):
		return door.NoFinger
	case errors.Is(err, finger.ErrBusy):
		return door.Busy
	case errors.Is(err, finger.ErrNone):
		return door.NoReader
	}
	log.Printf("“%s” asked for its keys: %v", program, err)
	if errors.Is(err, errAway) || errors.Is(err, errLocked) || errors.Is(err, errUnseen) {
		return door.Away
	}
	return door.Refused
}

// awake is a clock that goes on while the computer sleeps, unlike Go's: a lid closed for the night mustn't leave the keys open.
func awake() time.Duration {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &t); err != nil {
		log.Fatal(err) // it can't happen, and without it nothing would ever shut
	}
	return time.Duration(t.Nano())
}

// openDoor lets this person's programs in until ctx ends.
func openDoor(ctx context.Context, who *user.User, uid uint32, open func() (transport.TPMCloser, error), secret []byte) error {
	d := &door.Door{
		Keys: keys.NewForPrograms(open, secret), Host: host{who, uid}, Store: &door.Store{Path: programsOf(who)},
		Version: version, Now: awake,
	}
	if _, err := d.Store.Programs(); err != nil { // better now than at each question
		return err
	}
	if err := os.Remove(socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	// Anyone may knock. Who it is, the system says.
	if err := os.Chmod(socket, 0o666); err != nil {
		return err
	}
	go func() { <-ctx.Done(); l.Close() }()
	go func() {
		room := make(chan struct{}, visitsAtMost)
		for {
			c, err := l.AcceptUnix()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				log.Print("a program couldn't come in: ", err)
				time.Sleep(time.Second)
				continue
			}
			if from, err := caller(c); err != nil || from != uid {
				c.Close()
				continue
			}
			select {
			case room <- struct{}{}:
				go func() { defer func() { <-room }(); d.Serve(ctx, c) }()
			default:
				c.Close()
			}
		}
	}()
	return nil
}

// caller is who started the program at the other end.
func caller(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var who *unix.Ucred
	var failed error
	if err := raw.Control(func(fd uintptr) { who, failed = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, err
	}
	if failed != nil {
		return 0, failed
	}
	return who.Uid, nil
}

// ---- For whoever looks after the computer ----

func listPrograms() (count int, err error) {
	paths, err := filepath.Glob(filepath.Join(folder, "programs-*[0-9]"))
	if err != nil {
		return 0, err
	}
	for _, path := range paths {
		all, err := (&door.Store{Path: path}).Programs()
		if err != nil {
			return count, err
		}
		for _, name := range slices.Sorted(maps.Keys(all)) {
			count++
			fmt.Printf("%s  for the program “%s”\n", plural(len(all[name].Keys), "key"), name)
		}
	}
	return count, nil
}

func plural(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

func allowAnyDisk(yes bool) error {
	if os.Geteuid() != 0 {
		return errors.New("only an administrator decides that: use sudo")
	}
	if yes {
		if err := keys.WriteFile(anyDisk, nil); err != nil {
			return err
		}
		fmt.Println("Programs can keep keys here now, also if the disk isn't encrypted. Then whoever has the computer can start it from a USB\nstick and use those keys. To undo this: sudo fingerkey allow-any-disk no")
		return nil
	}
	if err := os.Remove(anyDisk); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	fmt.Println("Programs can only keep and use keys here if the disk is encrypted.")
	return nil
}
