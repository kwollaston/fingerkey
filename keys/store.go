//go:build linux

package keys

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

// Passkey is one passkey of the person's. Its ID is only a number: what the TPM needs stays here.
type Passkey struct {
	ID          []byte    `json:"id"`
	Site        string    `json:"site"`
	UserID      []byte    `json:"userId"`
	UserName    string    `json:"userName,omitempty"`
	DisplayName string    `json:"displayName,omitempty"`
	Listed      bool      `json:"listed"` // the site can ask for it without knowing its ID
	Protect     int       `json:"protect"`
	Made        time.Time `json:"made"`
	Key         Key       `json:"key"`
}

// Store is their passkeys, in a file only root can read.
type Store struct {
	path string
	All  []Passkey
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path}
	return s, s.Read()
}

// Read reads it again: one can be taken away while the service runs.
func (s *Store) Read() error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		s.All = nil
		return nil
	}
	if err != nil {
		return err
	}
	var all []Passkey
	if err := json.Unmarshal(b, &all); err != nil {
		return fmt.Errorf("%s: %w", s.path, err)
	}
	s.All = all
	return nil
}

// change reads it again before it writes: one that was taken away while the service waited for a finger must stay away.
func (s *Store) change(f func(all []Passkey) []Passkey) error {
	lock, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	if err := s.Read(); err != nil {
		return err
	}
	all := f(slices.Clone(s.All))
	b, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteFile(s.path, b); err != nil {
		return err
	}
	s.All = all
	return nil
}

// Add keeps a new one, in place of the one this person already had at that site.
func (s *Store) Add(k Passkey) error {
	return s.change(func(all []Passkey) []Passkey {
		return append(slices.DeleteFunc(all, func(o Passkey) bool {
			return k.Listed && o.Listed && o.Site == k.Site && bytes.Equal(o.UserID, k.UserID)
		}), k)
	})
}

func (s *Store) Remove(id []byte) error {
	return s.change(func(all []Passkey) []Passkey {
		return slices.DeleteFunc(all, func(o Passkey) bool { return bytes.Equal(o.ID, id) })
	})
}

// WriteFile writes a file for root alone, whole or not at all, also when the power goes.
func WriteFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Secret is the secret in a file, made the first time.
func Secret(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		b = make([]byte, 32)
		_, _ = rand.Read(b)
		return b, WriteFile(path, b)
	}
	if err == nil && len(b) != 32 {
		err = errors.New(path + " isn't what it should be")
	}
	return b, err
}
