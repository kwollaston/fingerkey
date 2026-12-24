//go:build linux

// Fingerkey is a security key made of this computer's fingerprint reader and its TPM. Browsers see a USB security key. When a site
// asks for a passkey, a finger on the reader answers.
//
// It's a service that runs as root, and that's what makes the finger count. The keys in the TPM need a password, only root can
// read what that's made from, and this uses them only after fprintd said that the finger is right. So a program that runs as the
// person can ask, as with any security key, but it can't sign.
//
// Programs can keep keys here too, and have them used the same way (door/).
package main

import (
	"context"
	"encoding/base32"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"

	"github.com/kwollaston/fingerkey/ctap2"
	"github.com/kwollaston/fingerkey/ctaphid"
	"github.com/kwollaston/fingerkey/disk"
	"github.com/kwollaston/fingerkey/finger"
	"github.com/kwollaston/fingerkey/hid"
	"github.com/kwollaston/fingerkey/keys"
)

const (
	version = "0.2.0"
	folder  = "/var/lib/fingerkey"
	waitFor = 25 * time.Second
	tries   = 3
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("fingerkey: ")
	flag.Usage = func() {
		fmt.Fprint(os.Stderr, "sudo fingerkey list          the passkeys on this computer\nsudo fingerkey remove <id>   take one away\nsudo fingerkey allow-any-disk [no]\n                             let programs keep keys here without disk encryption, or not\nfingerkey version\n")
	}
	who := flag.String("user", "", "whose fingers count (for the service)")
	flag.Parse()
	var err error
	switch flag.Arg(0) {
	case "serve":
		err = serve(*who)
	case "show":
		err = show()
	case "list":
		err = list()
	case "remove":
		err = remove(flag.Arg(1))
	case "allow-any-disk":
		switch flag.Arg(1) {
		case "":
			err = allowAnyDisk(true)
		case "no":
			err = allowAnyDisk(false)
		default:
			flag.Usage()
			os.Exit(2)
		}
	case "encrypted": // for install.sh
		if yes, err := disk.Encrypted(folder); !yes || err != nil {
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func serve(name string) error {
	if os.Geteuid() != 0 {
		return errors.New("this has to run as root, or the finger wouldn't count for anything")
	}
	who, err := user.Lookup(name)
	if err != nil {
		return err
	}
	uid, err := strconv.ParseUint(who.Uid, 10, 32)
	if err != nil || uid == 0 {
		return errors.New("it's for one person, not for root")
	}
	secret, err := keys.Secret(filepath.Join(folder, "secret"))
	if err != nil {
		return err
	}
	store, err := keys.OpenStore(storeOf(who))
	if err != nil {
		return err
	}
	openTPM := func() (transport.TPMCloser, error) { return linuxtpm.Open("/dev/tpmrm0") }
	tpm := keys.New(openTPM, secret)
	key, err := ctap2.New(tpm, store, func(ctx context.Context, what string) error {
		return ask(ctx, who, uint32(uid), words{what, "Put your finger on the reader."})
	})
	if err != nil {
		return err
	}
	device, err := hid.Open("Fingerprint reader (fingerkey)")
	if err != nil {
		return err
	}
	defer device.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := openDoor(ctx, who, uint32(uid), openTPM, secret); err != nil {
		log.Print("programs can't use their keys, but passkeys work: ", err)
	}
	log.Printf("ready, for %s, with %d passkeys", who.Username, len(store.All))
	if err := ctaphid.NewServer(device, key).Run(ctx); ctx.Err() == nil {
		return err
	}
	return nil
}

func storeOf(who *user.User) string { return filepath.Join(folder, "passkeys-"+who.Uid) }

// asking is held while a message is shown: with two, a finger meant for one could count for the other.
var asking sync.Mutex

// ask says what a finger is for, and waits for theirs.
func ask(ctx context.Context, who *user.User, uid uint32, what words) error {
	if !asking.TryLock() {
		return finger.ErrBusy
	}
	defer asking.Unlock()
	ctx, stop := context.WithTimeout(ctx, waitFor)
	defer stop()
	if err := atComputer(ctx, uid); err != nil {
		return err
	}
	n, err := tell(who, what)
	if err != nil {
		return err
	}
	defer n.close()
	// The message is gone when they closed it, or locked the screen. Then nobody knows what the finger is for, and the reader has to
	// be free for the lock screen.
	go func() {
		defer stop()
		again := time.NewTicker(time.Second)
		defer again.Stop()
		for {
			select {
			case <-n.gone:
				return
			case <-ctx.Done():
				return
			case <-again.C:
				if atComputer(ctx, uid) != nil {
					return
				}
			}
		}
	}()
	for try := 1; ; try++ {
		notYet := func(err error) error { // called off, or nothing came. A wrong finger before that still counts
			if try > 1 {
				return ctap2.ErrWrongFinger
			}
			return err
		}
		err := finger.Check(ctx, who.Username, func(hint string) { n.say(words{what.Title, hint}) })
		switch {
		case ctx.Err() == context.DeadlineExceeded:
			return notYet(ctap2.ErrNoAnswer)
		case errors.Is(err, finger.ErrWrong):
			if try == tries {
				return ctap2.ErrWrongFinger
			}
			n.say(words{what.Title, "That finger isn’t known here. Try again."})
		case err != nil:
			return notYet(err)
		default:
			// It may have been locked meanwhile.
			select {
			case <-n.gone:
				return errors.New("the message was gone")
			default:
				return atComputer(ctx, uid)
			}
		}
	}
}

// ---- For whoever looks after the computer ----

var short = base32.StdEncoding.WithPadding(base32.NoPadding)

func idOf(k keys.Passkey) string { return strings.ToLower(short.EncodeToString(k.ID[:5])) }

func each(f func(path string, s *keys.Store) error) error {
	paths, err := filepath.Glob(filepath.Join(folder, "passkeys-*[0-9]"))
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("only root can read them: use sudo")
	}
	for _, path := range paths {
		s, err := keys.OpenStore(path)
		if err != nil {
			return err
		}
		if err := f(path, s); err != nil {
			return err
		}
	}
	return nil
}

func list() error {
	count := 0
	err := each(func(_ string, s *keys.Store) error {
		for _, k := range s.All {
			count++
			fmt.Printf("%s  %s  %s  %s\n", idOf(k), k.Made.Local().Format("2006-01-02"), ctap2.ShownSite(k.Site), ctap2.Shown(k.UserName))
		}
		return nil
	})
	if err != nil {
		return err
	}
	programs, err := listPrograms()
	if err == nil && count+programs == 0 {
		fmt.Println("There are no passkeys on this computer yet.")
	}
	return err
}

func remove(id string) error {
	found := false
	err := each(func(_ string, s *keys.Store) error {
		for _, k := range s.All {
			if idOf(k) == id {
				found = true
				return s.Remove(k.ID)
			}
		}
		return nil
	})
	if err == nil && !found {
		err = errors.New("there's no passkey with that ID. See: sudo fingerkey list")
	}
	if err == nil {
		fmt.Println("It's gone here. The site still lists it, so remove it there too.")
	}
	return err
}
