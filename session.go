//go:build linux

package main

// Whether the person is at the computer, and telling them what a finger is asked for.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
)

const logind = "org.freedesktop.login1"

var (
	errAway   = errors.New("they aren't the one using this computer now")
	errLocked = errors.New("the screen is locked")
	errUnseen = errors.New("the message couldn't be shown")
)

// atComputer is nil if theirs is the session on the screen, and it isn't locked. A finger for the lock screen, or someone
// else's, must never count for a passkey.
func atComputer(ctx context.Context, uid uint32) error {
	bus, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer bus.Close()
	get := func(path dbus.ObjectPath, name string, into any) error {
		v, err := dbus.Variant{}, error(nil)
		if err = bus.Object(logind, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, logind+".Session", name).Store(&v); err != nil {
			return err
		}
		return v.Store(into)
	}
	var active struct {
		ID   string
		Path dbus.ObjectPath
	}
	var seat dbus.Variant
	if err := bus.Object(logind, "/org/freedesktop/login1/seat/seat0").CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, logind+".Seat", "ActiveSession").Store(&seat); err != nil {
		return err
	}
	if err := seat.Store(&active); err != nil {
		return err
	}
	if active.ID == "" {
		return errAway
	}
	var who struct {
		UID  uint32
		Path dbus.ObjectPath
	}
	if err := get(active.Path, "User", &who); err != nil {
		return err
	}
	if who.UID != uid {
		return errAway
	}
	var locked bool
	if err := get(active.Path, "LockedHint", &locked); err != nil {
		return err
	}
	if locked {
		return errLocked
	}
	return nil
}

// ---- Telling them ----

// notice is a message on their screen. It's shown by this same program running as them: root has no business in their session.
type notice struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	gone  chan struct{} // closed as soon as it isn't shown any more
	ended chan struct{} // closed when the program that showed it has ended
}

type words struct{ Title, Text string }

// tell shows a message. It fails if their screen turns out to be locked, or if nothing can be shown: a finger is never asked for
// without saying what for.
func tell(who *user.User, w words) (*notice, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	uid, err := strconv.ParseUint(who.Uid, 10, 32)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.ParseUint(who.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	run := "/run/user/" + who.Uid
	cmd := exec.Command(self, "show")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "XDG_RUNTIME_DIR=" + run, "DBUS_SESSION_BUS_ADDRESS=unix:path=" + run + "/bus"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, Pdeathsig: syscall.SIGTERM}
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	n := &notice{cmd, in, make(chan struct{}), make(chan struct{})}
	n.say(w)
	said := make(chan string, 1)
	go func() {
		r := bufio.NewReader(io.LimitReader(out, 100))
		line, _ := r.ReadString('\n')
		said <- line
		_, _ = io.Copy(io.Discard, r) // until it closes its side
		close(n.gone)
		_ = cmd.Wait()
		close(n.ended)
	}()
	select {
	case line := <-said:
		if line == "shown\n" {
			return n, nil
		}
		n.close()
		if line == "locked\n" {
			return nil, errLocked
		}
		return nil, errUnseen
	case <-time.After(5 * time.Second):
		n.close()
		return nil, fmt.Errorf("%w: their desktop doesn't answer", errUnseen)
	}
}

func (n *notice) say(w words) { _ = json.NewEncoder(n.in).Encode(w) }

// close takes the message away.
func (n *notice) close() {
	n.in.Close()
	late := time.AfterFunc(2*time.Second, func() { _ = n.cmd.Process.Kill() })
	defer late.Stop()
	select {
	case <-n.ended:
	case <-time.After(4 * time.Second): // someone else holds on to what it writes to
	}
}

// show is the part that runs as them. What to say comes in line by line, and the message goes when there's no more.
func show() error {
	bus, err := dbus.ConnectSessionBus()
	if err != nil {
		return err
	}
	defer bus.Close()
	const name = "org.freedesktop.Notifications"
	heard := make(chan *dbus.Signal, 16)
	bus.Signal(heard)
	for _, match := range [][]dbus.MatchOption{
		{dbus.WithMatchInterface(name), dbus.WithMatchMember("NotificationClosed")},
		{dbus.WithMatchMember("ActiveChanged")}, // the lock screens'
		{dbus.WithMatchInterface("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, name)},
	} {
		if err := bus.AddMatchSignal(match...); err != nil {
			return err
		}
	}
	if locked(bus) {
		fmt.Println("locked")
		return nil
	}
	look := time.NewTicker(time.Second)
	defer look.Stop()
	desktop := bus.Object(name, "/org/freedesktop/Notifications")
	var id uint32
	defer func() {
		os.Stdout.Close() // that says it's over, before anything that can take time
		if id != 0 {
			ctx, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			desktop.CallWithContext(ctx, name+".CloseNotification", dbus.FlagNoAutoStart, id)
		}
	}()
	next := make(chan words)
	go func() {
		defer close(next)
		for in := json.NewDecoder(os.Stdin); ; {
			var w words
			if in.Decode(&w) != nil {
				return
			}
			next <- w
		}
	}()
	var w words
	var shown time.Time
	atOnce := 0
	for first := true; ; first = false {
	wait:
		for {
			select {
			case more, ok := <-next:
				if !ok {
					return nil
				}
				w = more
				break wait
			case <-look.C:
				if locked(bus) {
					return nil // the next finger is for the lock screen
				}
			case s, ok := <-heard:
				if !ok {
					return nil
				}
				if s.Name == "org.freedesktop.DBus.NameOwnerChanged" {
					if len(s.Body) == 3 && s.Body[1] != "" { // what showed the message is gone, and so is the message
						id = 0
						return nil
					}
					continue
				}
				if strings.HasSuffix(s.Name, ".ScreenSaver.ActiveChanged") && len(s.Body) == 1 && s.Body[0] == true {
					return nil
				}
				var which, why uint32
				if s.Name != name+".NotificationClosed" || dbus.Store(s.Body, &which, &why) != nil || which != id || id == 0 {
					continue
				}
				id = 0
				if why != 1 { // they closed it, which is a no
					return nil
				}
				// It only went by itself: again, as long as a finger is waited for. But not if this desktop never lets it stay.
				if atOnce++; time.Since(shown) > time.Second {
					atOnce = 0
				}
				if atOnce == 3 {
					return nil
				}
				break wait
			}
		}
		hints := map[string]dbus.Variant{"urgency": dbus.MakeVariant(byte(2)), "transient": dbus.MakeVariant(true)}
		if err := desktop.Call(name+".Notify", 0, "Fingerprint", id, "fingerprint", w.Title, plain(w.Text), []string{}, hints, int32(0)).Store(&id); err != nil {
			return err
		}
		shown = time.Now()
		if first {
			fmt.Println("shown")
		}
	}
}

// locked asks the lock screens themselves. Not all of them tell the system that they're there: Cinnamon's doesn't.
func locked(bus *dbus.Conn) bool {
	for _, saver := range []string{"org.cinnamon.ScreenSaver", "org.gnome.ScreenSaver", "org.freedesktop.ScreenSaver", "org.mate.ScreenSaver"} {
		path := dbus.ObjectPath("/" + strings.ReplaceAll(saver, ".", "/"))
		ctx, stop := context.WithTimeout(context.Background(), time.Second)
		var active bool
		err := bus.Object(saver, path).CallWithContext(ctx, saver+".GetActive", dbus.FlagNoAutoStart).Store(&active)
		stop()
		if err == nil && active {
			return true
		}
	}
	return false
}

// plain keeps a site's name from being read as markup.
func plain(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
