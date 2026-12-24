//go:build linux

// Package finger asks fprintd, Linux's fingerprint service, whether a finger is this person's.
package finger

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	service = "net.reactivated.Fprint"
	manager = service + ".Manager"
	device  = service + ".Device"
)

var (
	ErrWrong = errors.New("not their finger")
	ErrBusy  = errors.New("the fingerprint reader is in use")
	ErrNone  = errors.New("there's no fingerprint reader, or no finger was added to it")
)

func known(err error) error {
	var e dbus.Error
	if !errors.As(err, &e) {
		return err
	}
	switch e.Name {
	case service + ".Error.AlreadyInUse":
		return ErrBusy
	case service + ".Error.NoSuchDevice", service + ".Error.NoEnrolledPrints", "org.freedesktop.DBus.Error.ServiceUnknown":
		return ErrNone
	}
	return err
}

// find is the reader, and who speaks for it on the bus.
func find(ctx context.Context, bus *dbus.Conn) (dbus.BusObject, string, error) {
	var at dbus.ObjectPath
	if err := bus.Object(service, "/net/reactivated/Fprint/Manager").CallWithContext(ctx, manager+".GetDefaultDevice", 0).Store(&at); err != nil {
		return nil, "", known(err)
	}
	// Only the service itself is believed, and only when it's root's. The bus says who sent something, so nobody can pretend.
	var owner string
	if err := bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, service).Store(&owner); err != nil {
		return nil, "", err
	}
	var uid uint32
	if err := bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixUser", 0, owner).Store(&uid); err != nil || uid != 0 {
		return nil, "", fmt.Errorf("the fingerprint service isn't root's (%d, %v)", uid, err)
	}
	return bus.Object(owner, at), owner, nil
}

// Added is which of user's fingers were added to the reader, by name and in order: ErrNone if there are none. One that was added
// again under the same name can't be told from the first.
func Added(ctx context.Context, user string) ([]string, error) {
	bus, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	defer bus.Close()
	reader, _, err := find(ctx, bus)
	if err != nil {
		return nil, err
	}
	var all []string
	if err := reader.CallWithContext(ctx, device+".ListEnrolledFingers", 0, user).Store(&all); err != nil {
		return nil, known(err)
	}
	if len(all) == 0 {
		return nil, ErrNone
	}
	slices.Sort(all)
	return all, nil
}

// Check waits for a finger, and is nil if it's one of user's. hint hears what the reader asks for meanwhile. This has to run as
// root, which may ask about anyone.
func Check(ctx context.Context, user string, hint func(string)) error {
	bus, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer bus.Close()
	reader, owner, err := find(ctx, bus)
	if err != nil {
		return err
	}
	at := reader.Path()
	heard := make(chan *dbus.Signal, 16)
	if err := bus.AddMatchSignalContext(ctx, dbus.WithMatchSender(owner), dbus.WithMatchObjectPath(at), dbus.WithMatchInterface(device), dbus.WithMatchMember("VerifyStatus")); err != nil {
		return err
	}
	bus.Signal(heard)
	if err := reader.CallWithContext(ctx, device+".Claim", 0, user).Err; err != nil {
		return known(err)
	}
	// Also when ctx has ended by then.
	last := func(method string) {
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		reader.CallWithContext(ctx, device+"."+method, 0)
	}
	defer last("Release")
	started := reader.CallWithContext(ctx, device+".VerifyStart", 0, "any")
	if started.Err != nil {
		return known(started.Err)
	}
	defer last("VerifyStop")
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case s, ok := <-heard:
			if !ok {
				return errors.New("the system bus went away")
			}
			// fprintd tells everyone about every finger. One from before this began was for something else, such as sudo.
			if s.Sequence < started.ResponseSequence {
				continue
			}
			if s.Sender != owner || s.Path != at || s.Name != device+".VerifyStatus" || len(s.Body) != 2 {
				continue
			}
			result, _ := s.Body[0].(string)
			done, _ := s.Body[1].(bool)
			switch {
			case result == "verify-match" && done:
				return nil
			case result == "verify-no-match" && done:
				return ErrWrong
			case done:
				return fmt.Errorf("the fingerprint reader: %s", result)
			}
			hint(words(result))
		}
	}
}

func words(result string) string {
	switch result {
	case "verify-swipe-too-short":
		return "That was too short. Swipe again."
	case "verify-finger-not-centered":
		return "Put your finger in the middle of the reader."
	case "verify-remove-and-retry":
		return "Lift your finger, and try again."
	}
	return "Try again."
}
