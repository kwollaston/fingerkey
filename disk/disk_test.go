//go:build linux

package disk

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLUKS(t *testing.T) {
	sys := t.TempDir()
	put := func(path, what string) {
		t.Helper()
		path = filepath.Join(sys, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(what), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dev := func(at, uuid string, under ...string) {
		put("dev/block/"+at+"/dev", at+"\n")
		if uuid != "" {
			put("dev/block/"+at+"/dm/uuid", uuid+"\n")
		}
		for _, u := range under {
			put("dev/block/"+at+"/slaves/on-"+u+"/dev", u+"\n")
		}
	}
	dev("8:1", "")
	dev("8:2", "")
	dev("252:0", "CRYPT-LUKS2-0123-luks", "8:1")
	dev("252:1", "LVM-abc", "252:0")          // LVM on LUKS
	dev("252:2", "LVM-def", "252:0", "8:2")   // and also on a disk that isn't
	dev("252:3", "LVM-ghi", "8:2")            // plain LVM
	dev("252:4", "CRYPT-VERITY-0-x", "8:2")   // signed, not secret
	dev("252:5", "CRYPT-LUKS1-9-old", "8:2")  //
	dev("252:6", "CRYPT-VERITY-0-y", "252:0") // on LUKS after all
	dev("252:7", "LVM-loop", "252:7")         // nonsense
	dev("9:0", "", "252:0", "252:5")          // RAID
	put("dev/block/7:0/dev", "7:0\n")
	if err := os.MkdirAll(filepath.Join(sys, "dev/block/7:0/slaves"), 0o755); err != nil {
		t.Fatal(err)
	}
	for at, want := range map[string]bool{
		"8:1": false, "252:0": true, "252:1": true, "252:2": false, "252:3": false, "252:4": false, "252:5": true, "252:6": true, "9:0": true, "7:0": false,
	} {
		if got, err := allLUKS(sys, at, 0); got != want || err != nil {
			t.Errorf("%s: %v, %v", at, got, err)
		}
	}
	for _, at := range []string{"252:7", "1:1"} {
		if got, err := allLUKS(sys, at, 0); got || err == nil {
			t.Errorf("%s: %v, %v", at, got, err)
		}
	}

	put("fs/btrfs/one/devices/dm-0/dev", "252:0\n")
	put("fs/btrfs/two/devices/dm-5/dev", "252:5\n")
	put("fs/btrfs/two/devices/sda2/dev", "8:2\n")
	for at, want := range map[string]bool{"252:0": true, "252:5": false, "8:2": false} {
		if got, err := allOfBtrfs(sys, at); got != want || err != nil {
			t.Errorf("btrfs on %s: %v, %v", at, got, err)
		}
	}
	if got, err := allOfBtrfs(sys, "8:1"); got || !errors.Is(err, ErrNotKnown) {
		t.Error(got, err)
	}
}

func TestMounts(t *testing.T) {
	const mounts = `22 1 0:20 / /proc rw - proc proc rw
30 1 0:31 /@ / rw,noatime shared:1 - btrfs /dev/mapper/root rw,subvol=/@
31 30 0:31 /@/var/lib/fingerkey /var/lib/fingerkey rw - btrfs /dev/mapper/root rw
40 30 0:44 / /tank rw - zfs tank/home rw
41 30 0:45 / /tmp rw - tmpfs tmpfs rw
`
	for at, want := range map[string]string{"0:31": "/dev/mapper/root", "0:44": "", "0:45": "", "0:99": ""} {
		if got := btrfsOn(mounts, at); got != want {
			t.Errorf("%s: %q", at, got)
		}
	}
	if yes, err := Encrypted("/proc"); yes || !errors.Is(err, ErrNotKnown) {
		t.Error(yes, err)
	}
}
