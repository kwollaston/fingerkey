# Fingerkey

Makes a Linux computer's fingerprint reader a security key, so that browsers can use it for passkeys. Firefox and Chromium on Linux have no way to ask the reader themselves. This looks to them like a security key plugged into USB, and answers with a signature once your finger was on the reader. Programs can keep keys of their own in it too.

**This is a prototype.** It was tried on one laptop with Linux Mint, in Firefox, and in Firefox and Chrome on a test machine with a pretend reader. The part for programs is new, and was only tried on that test machine. No outside expert has reviewed any of it. Keep another way to sign in for each site.

## Install

It needs a TPM 2.0, fprintd with a finger added to it, and Linux Mint 22 or Ubuntu 24.04 or newer. Build it with [Go](https://go.dev/dl) 1.27 or newer, on any system, and install it on the computer with the reader:

```bash
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o fingerkey .
sudo ./install.sh
```

Then try it at https://webauthn.io, or make a passkey in a site's settings. `sudo fingerkey list` shows the passkeys, and `sudo fingerkey remove <id>` takes one away. `sudo ./install.sh --remove` takes it off the computer and keeps the keys. With `--forget` they go too.

## What makes the finger count

fprintd only says whether a finger is right. It gives no secret, so a program that runs as you could leave out the question, if it could use the key. So it can't:

- Each passkey is a key in the TPM, which signs only for whoever has its password. The password is made from a secret in `/var/lib/fingerkey` that only root can read.
- The service runs as root. It uses a key only after fprintd, running as root too, said that the finger is yours. One finger is good for one sign-in, at one site.
- It asks only while you're the one at the screen, as far as the system knows. It says which site it's for. Closing that message or locking the screen is a no.
- It has no network, no home folders, and no devices but the TPM and the one it makes.

So a program that runs as you can't sign in anywhere with your passkeys by itself, and can't take them to another computer.

## What it doesn't protect against

- **Being tricked into a finger.** A program that runs as you can ask for a signature for any site, as with any security key. It can also hide or fake the message, and the lock screen, as those are yours and not the system's. So a finger you give for something else, such as `sudo`, could sign in to one site once. That's a real difference from Windows Hello, whose window other programs can't touch.
- **Root**, or whoever has your sudo password. Installing is done as root too, so do that from a folder you trust: whatever is in it by then gets run.
- **Someone who has the computer and can start it from a USB stick**, if the disk isn't encrypted: they can read the secret, or add a finger. The same goes for someone who can change what goes over the wires to the TPM. Listening in is not enough.
- **Whoever knows your password**, and is at your computer: that's all it takes to add a finger.
- **Losing them.** The keys can't leave the TPM, so there's no copy. Clearing the TPM loses them. Some BIOS updates do that, and on most computers a program that may use the TPM can too.

It has no PIN for when the reader doesn't work, and doesn't do U2F or `hmac-secret`.

## Keys for programs

A program can keep its P-256 signing keys here, so that they're used only after your finger. The program never has what opens the ones here, only a copy that needs its PIN. It connects to `/run/fingerkey/keys.sock` and sends lines of JSON. Each gets one line back, with the same `id`, and `ok` or an `error`. Bytes are in base64.

| `do` | With | |
|---|---|---|
| `hello` | `program` | First. Gives the `version`, the program's `keys` with their public halves, and `why` they can't be opened now |
| `open` | | Shows a message with the program's name and waits for your finger. Then its keys can be used for 5 minutes. `close` calls it off |
| `sign` | `key`, `digest` | Signs a SHA-256 sum: r, then s |
| `make` | `key`, `password` | Makes a key. Gives the program a copy (`public`, `private`) that the password opens |
| `add` | `key`, `public`, `private`, `password` | Takes a key that the program made in this TPM. Its own copy goes on working |
| `hold` | `keys`, `seconds` | Lets some keys be used for longer: 8 hours at most, or 0 to end it |
| `trust` | `password` | Says that a changed list of fingers is right |
| `close` | | Ends all of it |
| `forget` | `keys`, or `all` | Takes keys away |

- **What's open is open for that connection only**, and ends with it. Another program that connects has to ask you itself. The time also runs while the computer sleeps.
- **The message names the keys that it opens.** A program can call itself whatever it likes, but it can't show one name and open another's keys.
- **The program's copies are for when the reader doesn't work.** Their password should come from a PIN. The TPM counts wrong ones, and refuses all for a while after too many, your finger's way too. That only helps if the TPM's lockout password is set, which most Linux systems don't do: without it, a program that may use the TPM can set the count back, and guess on. All copies made here open with the password that came with the program's first key. The program should check that a new copy does.
- **If a finger was added or taken away, the keys stay shut** until the program sends the password once. fprintd only gives the fingers' names, so one that was replaced under the same name isn't noticed. That takes your password too, as adding one does.
- **After three wrong or refused tries in a row**, nothing is asked for two minutes.
- **It only works on an encrypted disk (LUKS).** Otherwise whoever has the computer could start it from a USB stick and use the keys. `sudo fingerkey allow-any-disk` allows it anyway. Passkeys work on any disk, with that same risk.

A finger says that you were there, not that you agreed to exactly what gets signed. A program that runs as you can ask for one too, and it has the keys it named for as long as they're open. It can also have a program's keys forgotten, without your finger.

The errors: `disk` (it isn't encrypted), `reader` (none, or no finger added), `fingers` (they changed), `busy`, `away` (you aren't at the screen, or it's locked), `refused` (you closed the message), `nofinger`, `wrong`, `blocked`, `stopped` (the program called it off), `shut` (it needs `open`), `unknown` (no such key), `gone` (the TPM was cleared), `password`, `locked` (the TPM takes no passwords for now), `full`, `bad` (not understood) and `failed` (see `journalctl -u fingerkey`).

## How it's made

| | |
|---|---|
| `main.go`, `session.go` | The service, whether you're at the screen, and the message |
| `programs.go`, `door/` | The way in for programs, and its rules. `door/` doesn't need Linux |
| `finger/` | Asks fprintd |
| `disk/` | Whether the disk is encrypted |
| `keys/` | The keys in the TPM, and the list of passkeys |
| `ctap2/`, `ctaphid/` | What browsers say to a security key. From [tpm-fido2](https://github.com/monperrus/tpm-fido2) (MIT, see `LICENSE-tpm-fido2`), with PINs, U2F and more taken out, and the finger put in |
| `hid/` | The USB device that isn't there |

The tests run on Linux: `go test ./...`. The ones for the TPM need `swtpm`, a pretend one.

Before others use it, it needs a USB number of its own: `1209:0001` is for tests.

## Licence

MIT, see `LICENSE`. The parts from tpm-fido2 are under `LICENSE-tpm-fido2`, which is MIT as well.
