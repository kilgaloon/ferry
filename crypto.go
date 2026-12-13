package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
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
