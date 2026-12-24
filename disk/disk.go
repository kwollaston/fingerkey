//go:build linux

// Package disk finds out whether a folder is on an encrypted disk.
package disk

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// ErrNotKnown is for a disk that this can't tell about, such as ZFS. It's as good as not encrypted.
var ErrNotKnown = errors.New("there's no telling whether this disk is encrypted")

// Encrypted says whether everything under folder's file system is LUKS.
func Encrypted(folder string) (bool, error) {
	var about syscall.Stat_t
	if err := syscall.Stat(folder, &about); err != nil {
		return false, err
	}
	at := number(about.Dev)
	if unix.Major(about.Dev) != 0 {
		return allLUKS("/sys", at, 0)
	}
	// Btrfs has a number of its own for each subvolume. What it's on is in the list of mounts.
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	source := btrfsOn(string(mounts), at)
	if source == "" {
		return false, ErrNotKnown
	}
	if err := syscall.Stat(source, &about); err != nil {
		return false, err
	}
	return allOfBtrfs("/sys", number(about.Rdev))
}

func number(dev uint64) string { return fmt.Sprintf("%d:%d", unix.Major(dev), unix.Minor(dev)) }

// btrfsOn is the device of the btrfs that has this number, or "".
func btrfsOn(mounts, at string) string {
	for in := bufio.NewScanner(strings.NewReader(mounts)); in.Scan(); {
		// 36 35 0:31 /@ / rw,noatime shared:1 - btrfs /dev/mapper/root rw
		before, after, _ := strings.Cut(in.Text(), " - ")
		b, a := strings.Fields(before), strings.Fields(after)
		if len(b) > 2 && b[2] == at && len(a) > 1 && a[0] == "btrfs" && strings.HasPrefix(a[1], "/") {
			return a[1]
		}
	}
	return ""
}

// allOfBtrfs also looks at the other devices of a file system that is on several.
func allOfBtrfs(sys, at string) (bool, error) {
	folders, err := filepath.Glob(filepath.Join(sys, "fs/btrfs/*/devices"))
	if err != nil {
		return false, err
	}
	for _, folder := range folders {
		devices, err := numbersIn(folder)
		if err != nil {
			return false, err
		}
		ours := false
		for _, d := range devices {
			ours = ours || d == at
		}
		if !ours {
			continue
		}
		for _, d := range devices {
			if yes, err := allLUKS(sys, d, 0); !yes || err != nil {
				return false, err
			}
		}
		return true, nil
	}
	return false, ErrNotKnown
}

// allLUKS says whether a device is LUKS, or is made of devices that all are: LVM, say.
func allLUKS(sys, at string, deep int) (bool, error) {
	if deep > 8 {
		return false, ErrNotKnown
	}
	here := filepath.Join(sys, "dev/block", at)
	if _, err := os.Stat(here); err != nil {
		return false, err
	}
	what, err := os.ReadFile(filepath.Join(here, "dm/uuid"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	// The other CRYPT- ones needn't be secret: verity and integrity only say whether something was changed.
	if s := string(what); strings.HasPrefix(s, "CRYPT-LUKS1-") || strings.HasPrefix(s, "CRYPT-LUKS2-") {
		return true, nil
	}
	under, err := numbersIn(filepath.Join(here, "slaves"))
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(under) == 0 {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, d := range under {
		if yes, err := allLUKS(sys, d, deep+1); !yes || err != nil {
			return false, err
		}
	}
	return true, nil
}

func numbersIn(folder string) ([]string, error) {
	all, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range all {
		b, err := os.ReadFile(filepath.Join(folder, d.Name(), "dev"))
		if err != nil {
			return nil, err
		}
		out = append(out, strings.TrimSpace(string(b)))
	}
	return out, nil
}
