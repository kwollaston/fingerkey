package ctap2

// How a browser and the key agree on a secret, and show each other that they have it (CTAP 2.1, 6.5.6 and 6.5.7).
//
// From github.com/monperrus/tpm-fido2 (MIT, see LICENSE-tpm-fido2).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
)

// pinProtocol is a PIN/UV auth protocol (CTAP 2.1 §6.5.6, §6.5.7).
type pinProtocol interface {
	kdf(z []byte) []byte
	encrypt(key, pt []byte) ([]byte, error)
	decrypt(key, ct []byte) ([]byte, error)
	authenticate(key, msg []byte) []byte
	verify(key, msg, sig []byte) bool
}

type pinV1 struct{}

func (pinV1) kdf(z []byte) []byte { h := sha256.Sum256(z); return h[:] }
func (pinV1) encrypt(key, pt []byte) ([]byte, error) {
	return cbcEncrypt(key, make([]byte, 16), pt)
}
func (pinV1) decrypt(key, ct []byte) ([]byte, error) {
	return cbcDecrypt(key, make([]byte, 16), ct)
}
func (pinV1) authenticate(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)[:16]
}
func (p pinV1) verify(key, msg, sig []byte) bool {
	return len(sig) == 16 && subtle.ConstantTimeCompare(p.authenticate(key, msg), sig) == 1
}

type pinV2 struct{}

func (pinV2) kdf(z []byte) []byte {
	salt := make([]byte, 32)
	mac, err := hkdf.Key(sha256.New, z, salt, "CTAP2 HMAC key", 32)
	if err != nil {
		panic(err) // only for lengths that can't be
	}
	aes, err := hkdf.Key(sha256.New, z, salt, "CTAP2 AES key", 32)
	if err != nil {
		panic(err)
	}
	return append(mac, aes...)
}
func aesKeyV2(key []byte) []byte {
	if len(key) == 64 {
		return key[32:]
	}
	return key
}
func hmacKeyV2(key []byte) []byte {
	if len(key) == 64 {
		return key[:32]
	}
	return key
}
func (pinV2) encrypt(key, pt []byte) ([]byte, error) {
	iv := make([]byte, 16)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	ct, err := cbcEncrypt(aesKeyV2(key), iv, pt)
	if err != nil {
		return nil, err
	}
	return append(iv, ct...), nil
}
func (pinV2) decrypt(key, ct []byte) ([]byte, error) {
	if len(ct) < 16 {
		return nil, errInvalidParameter
	}
	return cbcDecrypt(aesKeyV2(key), ct[:16], ct[16:])
}
func (pinV2) authenticate(key, msg []byte) []byte {
	m := hmac.New(sha256.New, hmacKeyV2(key))
	m.Write(msg)
	return m.Sum(nil)
}
func (p pinV2) verify(key, msg, sig []byte) bool {
	return len(sig) == 32 && subtle.ConstantTimeCompare(p.authenticate(key, msg), sig) == 1
}

func cbcEncrypt(key, iv, pt []byte) ([]byte, error) {
	if len(pt)%16 != 0 {
		return nil, errInvalidParameter
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(pt))
	cipher.NewCBCEncrypter(b, iv).CryptBlocks(out, pt)
	return out, nil
}

func cbcDecrypt(key, iv, ct []byte) ([]byte, error) {
	if len(ct) == 0 || len(ct)%16 != 0 {
		return nil, errInvalidParameter
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(b, iv).CryptBlocks(out, ct)
	return out, nil
}

var pinProtocols = map[int]pinProtocol{1: pinV1{}, 2: pinV2{}}

// coseKey is an EC2 P-256 COSE_Key.
type coseKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}
