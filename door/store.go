package door

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/kwollaston/fingerkey/keys"
)

const (
	programsAtMost = 20
	keysAtMost     = 300
)

// Key is a key held for a program.
type Key struct {
	Ours   keys.Key  `json:"ours"`   // opens with the service's password
	Theirs keys.Key  `json:"theirs"` // opens with the program's
	Made   time.Time `json:"made"`
	// Checks says that Theirs opens with the password of all of the program's copies.
	Checks bool `json:"checks"`
}

// Program is what's held for one program.
type Program struct {
	Password []byte         `json:"password"` // what opens its copies
	Fingers  []string       `json:"fingers"`  // the ones that count for it
	Keys     map[string]Key `json:"keys"`
}

// Store is the keys held for one person's programs, in a file only root can read. Only the service writes it.
type Store struct {
	Path string
	mu   sync.Mutex
}

func (s *Store) read() (map[string]*Program, error) {
	all := map[string]*Program{}
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return all, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, fmt.Errorf("%s: %w", s.Path, err)
	}
	return all, nil
}

// Programs is everything that's held.
func (s *Store) Programs() (map[string]*Program, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

// program is nil if nothing is held for it.
func (s *Store) program(name string) (*Program, error) {
	all, err := s.Programs()
	return all[name], err
}

func (s *Store) change(f func(all map[string]*Program) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.read()
	if err != nil {
		return err
	}
	if err := f(all); err != nil {
		return err
	}
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return keys.WriteFile(s.Path, b)
}

func (s *Store) points(program string) (map[string][]byte, error) {
	p, err := s.program(program)
	if err != nil || p == nil {
		return nil, err
	}
	out := map[string][]byte{}
	for name, k := range p.Keys {
		if out[name], err = k.Ours.Point(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) key(program, name string) (Key, error) {
	p, err := s.program(program)
	if err != nil {
		return Key{}, err
	}
	if p == nil {
		return Key{}, Unknown
	}
	k, ok := p.Keys[name]
	if !ok {
		return Key{}, Unknown
	}
	return k, nil
}

// password is what opens the program's copies: nil if it has none yet.
func (s *Store) password(program string) ([]byte, error) {
	p, err := s.program(program)
	if err != nil || p == nil {
		return nil, err
	}
	return p.Password, nil
}

// add keeps a key, in place of one by that name. The program's first one settles the password and the fingers.
func (s *Store) add(program, name string, k Key, password []byte, fingers []string) error {
	return s.change(func(all map[string]*Program) error {
		p := all[program]
		if p == nil {
			if len(all) >= programsAtMost {
				return Full
			}
			p = &Program{Password: password, Fingers: fingers, Keys: map[string]Key{}}
			all[program] = p
		}
		if _, again := p.Keys[name]; !again && len(p.Keys) >= keysAtMost {
			return Full
		}
		k.Made, k.Checks = time.Now(), bytes.Equal(password, p.Password)
		p.Keys[name] = k
		return nil
	})
}

// checkable is a copy that the program's password opens.
func (s *Store) checkable(program string) (*keys.Key, error) {
	p, err := s.program(program)
	if err != nil {
		return nil, err
	}
	if p != nil {
		for _, k := range p.Keys {
			if k.Checks {
				return &k.Theirs, nil
			}
		}
	}
	return nil, Unknown
}

func (s *Store) trust(program string, fingers []string) error {
	return s.change(func(all map[string]*Program) error {
		p := all[program]
		if p == nil {
			return Unknown
		}
		p.Fingers = fingers
		return nil
	})
}

// forget takes keys away. With the last one goes all that was held for the program.
func (s *Store) forget(program string, names []string, all bool) error {
	return s.change(func(programs map[string]*Program) error {
		p := programs[program]
		if p == nil {
			return nil
		}
		for name := range p.Keys {
			if all || slices.Contains(names, name) {
				delete(p.Keys, name)
			}
		}
		if len(p.Keys) == 0 {
			delete(programs, program)
		}
		return nil
	})
}
