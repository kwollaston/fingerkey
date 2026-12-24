# Fingerkey

Makes a Linux computer's fingerprint reader a security key, so that browsers can use it for passkeys. Firefox and Chromium on Linux have no way to ask the reader themselves. This looks to them like a security key plugged into USB, and answers with a signature once your finger was on the reader.

**This is a prototype.** It was tried on one laptop with Linux Mint, in Firefox, and in Firefox and Chrome on a test machine with a pretend reader. No outside expert has reviewed it. Keep another way to sign in for each site.

## Install

It needs a TPM 2.0, fprintd with a finger added to it, and Linux Mint 22 or Ubuntu 24.04 or newer. Build it with [Go](https://go.dev/dl) 1.27 or newer, on any system, and install it on the computer with the reader:

```bash
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o fingerkey .
sudo ./install.sh
```

Then try it at https://webauthn.io, or make a passkey in a site's settings. `sudo fingerkey list` shows the passkeys, and `sudo fingerkey remove <id>` takes one away. `sudo ./install.sh --remove` takes it off the computer and keeps the passkeys. With `--forget` they go too.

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

## How it's made

| | |
|---|---|
| `main.go`, `session.go` | The service, whether you're at the screen, and the message |
| `finger/` | Asks fprintd |
| `keys/` | The keys in the TPM, and the list of passkeys |
| `ctap2/`, `ctaphid/` | What browsers say to a security key. From [tpm-fido2](https://github.com/monperrus/tpm-fido2) (MIT, see `LICENSE-tpm-fido2`), with PINs, U2F and more taken out, and the finger put in |
| `hid/` | The USB device that isn't there |

The tests run on Linux: `go test ./...`. The ones for the TPM need `swtpm`, a pretend one.

Before others use it, it needs a USB number of its own: `1209:0001` is for tests.

## Licence

MIT, see `LICENSE`. The parts from tpm-fido2 are under `LICENSE-tpm-fido2`, which is MIT as well.
