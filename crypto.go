package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// Signing is HMAC-SHA256 with a secret that you copy between your own machines.
// The hub never sees the key, so it cannot forge or re-sign anything.

var keyRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func newKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// keyID is a short public fingerprint of the key, safe to show and compare between machines.
func keyID(key string) string {
	raw, _ := hex.DecodeString(key)
	sum := sha256.Sum256(append([]byte("ferry-keyid\n"), raw...))
	return hex.EncodeToString(sum[:4])
}

func signMsg(key, msg string) string {
	raw, _ := hex.DecodeString(key)
	m := hmac.New(sha256.New, raw)
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

func verifyMsg(key, msg, sig string) bool {
	want, err := hex.DecodeString(signMsg(key, msg))
	got, err2 := hex.DecodeString(sig)
	return err == nil && err2 == nil && hmac.Equal(want, got)
}

func sessionMsg(project, id, sha string) string {
	return "ferry-v1\nsession\n" + project + "\n" + id + "\n" + sha
}

func fileMsg(kind, project, path, sha string) string {
	return "ferry-v1\nfile\n" + kind + "\n" + project + "\n" + path + "\n" + sha
}

// ---- pairing codes ----
// A pairing code is a short-lived secret typed from one machine to another. The hub only ever sees
// an id derived from it and a blob encrypted with a key derived from it, so it cannot read the blob.

const pairAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // no 0/O/1/I/L

func newPairCode() string {
	b := make([]byte, 12)
	rand.Read(b)
	out := make([]byte, 0, 14)
	for i, x := range b {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, pairAlphabet[int(x)%len(pairAlphabet)])
	}
	return string(out)
}

func normCode(s string) string {
	s = strings.ToUpper(s)
	return strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1").Replace(s)
}

func pairKDF(code, label string, iter int) []byte {
	k, _ := pbkdf2.Key(sha256.New, normCode(code), []byte("ferry-pair-"+label), iter, 32)
	return k
}

func pairID(code string) string {
	sum := sha256.Sum256(pairKDF(code, "id", 100000))
	return hex.EncodeToString(sum[:])
}

func pairSeal(code string, plain []byte) string {
	blk, _ := aes.NewCipher(pairKDF(code, "key", 200000))
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, nil))
}

func pairOpen(code, blob string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(blob)
	blk, _ := aes.NewCipher(pairKDF(code, "key", 200000))
	gcm, _ := cipher.NewGCM(blk)
	if err != nil || len(raw) < gcm.NonceSize() {
		return nil, fmt.Errorf("bad pairing data")
	}
	return gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
}
