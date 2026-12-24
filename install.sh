#!/bin/bash
# Makes this computer's fingerprint reader a security key, for the person who runs this:
#   sudo ./install.sh            also to update
#   sudo ./install.sh --remove   takes it off again, and keeps the keys
#   sudo ./install.sh --forget   takes it off, and the keys with it
set -euo pipefail
cd "$(dirname "$0")"
unit=/etc/systemd/system/fingerkey.service

[ "$(id -u)" = 0 ] || { echo "Run this with sudo: sudo $0" >&2; exit 1; }

case "${1:-}" in
--remove | --forget)
	systemctl disable --now fingerkey 2>/dev/null || true
	rm -f "$unit" /usr/local/bin/fingerkey
	systemctl daemon-reload
	if [ "$1" = --forget ]; then
		rm -rf /var/lib/fingerkey
		echo "It's off this computer, and so are its keys. Remove the passkeys at the sites too."
	else
		echo "It's off this computer. The keys are still in /var/lib/fingerkey, for if you install it again."
	fi
	exit 0
	;;
"") ;;
*)
	sed -n '2,5s/^# *//p' "$0"
	exit 2
	;;
esac

who=${SUDO_USER:-}
if [ -z "$who" ] || [ "$who" = root ] || ! [[ $who =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]]; then
	echo "Run this with sudo from your own account: it's your finger that counts." >&2
	exit 1
fi
[ -e /dev/tpmrm0 ] || { echo "This computer has no TPM 2.0, or it's turned off in the BIOS." >&2; exit 1; }
command -v fprintd-list >/dev/null || { echo "This needs fprintd: sudo apt install fprintd" >&2; exit 1; }
if ! fprintd-list "$who" 2>/dev/null | grep -q '#[0-9]'; then
	echo "Add a fingerprint first, in the settings or with fprintd-enroll." >&2
	exit 1
fi

install -m 755 -o root -g root fingerkey /usr/local/bin/fingerkey
sed "s/@USER@/$who/" fingerkey.service >"$unit"
chmod 644 "$unit"
systemctl daemon-reload
systemctl enable -q fingerkey
systemctl restart fingerkey
sleep 1
if ! systemctl is-active -q fingerkey; then
	journalctl -u fingerkey -n 10 --no-pager -o cat >&2
	echo "It doesn't start. sudo $0 --remove takes it off again." >&2
	exit 1
fi
echo "The fingerprint reader is a security key now, for $who. Sites see it when they ask for a passkey."
if ! /usr/local/bin/fingerkey encrypted; then
	echo "The disk isn't encrypted, as far as this can tell, so programs can't keep their keys here. To allow it anyway: sudo fingerkey allow-any-disk"
fi
