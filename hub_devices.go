package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Every machine gets its own named token so one can be revoked without touching the others.
// The token printed when the hub first starts is the "admin" device and cannot be revoked (rotate it with --new-token).

type Device struct {
	Name     string `json:"name"`
	Hash     string `json:"hash"`
	Created  string `json:"created"`
	LastUsed string `json:"lastUsed,omitempty"`
}

type hubState struct {
	TokenHash string   `json:"tokenHash"` // the admin token
	Devices   []Device `json:"devices,omitempty"`
}

type pairOffer struct {
	blob    string
	expires time.Time
	by      string
}

type ctxKey struct{}

// pairTTL is how long a pairing code works (FERRY_PAIR_TTL overrides it, mainly for tests).
var pairTTL = func() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("FERRY_PAIR_TTL")); err == nil && d > 0 {
		return d
	}
	return 10 * time.Minute
}()

const (
	adminName   = "admin"
	maxOffers   = 20
	maxFailures = 10 // wrong pairing ids per client address per window
	failWindow  = 10 * time.Minute
)

func newToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func (h *Hub) statePath() string { return filepath.Join(h.dir, "ferry.json") }

func (h *Hub) loadState() {
	if b, err := os.ReadFile(h.statePath()); err == nil {
		json.Unmarshal(b, &h.st)
	}
}

// saveState persists the token store; the caller holds h.dmu.
func (h *Hub) saveState() error {
	b, _ := json.Marshal(h.st)
	tmp := h.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	h.lastSave = time.Now()
	return os.Rename(tmp, h.statePath())
}

// auth returns the name of the device whose token the request carries.
func (h *Hub) auth(r *http.Request) (string, bool) {
	got := hashToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	h.dmu.Lock()
	defer h.dmu.Unlock()
	eq := func(a, b string) bool { return b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
	if eq(got, h.st.TokenHash) {
		return adminName, true
	}
	for i := range h.st.Devices {
		if eq(got, h.st.Devices[i].Hash) {
			h.st.Devices[i].LastUsed = time.Now().UTC().Format(time.RFC3339)
			if time.Since(h.lastSave) > 5*time.Minute {
				h.saveState()
			}
			return h.st.Devices[i].Name, true
		}
	}
	return "", false
}

func deviceOf(r *http.Request) string {
	d, _ := r.Context().Value(ctxKey{}).(string)
	return d
}

func withDevice(r *http.Request, name string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ctxKey{}, name))
}

// addDevice creates a device with a unique name and returns its (name, one-time token).
func (h *Hub) addDevice(want string) (string, string, error) {
	if !validName.MatchString(want) || want == adminName {
		return "", "", fmt.Errorf("invalid device name %q (letters, digits, . _ - only)", want)
	}
	h.dmu.Lock()
	defer h.dmu.Unlock()
	name := want
	taken := func(n string) bool {
		if n == adminName {
			return true
		}
		for _, d := range h.st.Devices {
			if d.Name == n {
				return true
			}
		}
		return false
	}
	for i := 2; taken(name); i++ {
		name = fmt.Sprintf("%s-%d", want, i)
	}
	tok := newToken()
	h.st.Devices = append(h.st.Devices, Device{Name: name, Hash: hashToken(tok), Created: time.Now().UTC().Format(time.RFC3339)})
	if err := h.saveState(); err != nil {
		return "", "", err
	}
	return name, tok, nil
}

func (h *Hub) listDevices(w http.ResponseWriter, r *http.Request) {
	type D struct {
		Name     string `json:"name"`
		Created  string `json:"created,omitempty"`
		LastUsed string `json:"lastUsed,omitempty"`
		Admin    bool   `json:"admin,omitempty"`
		Current  bool   `json:"current,omitempty"`
	}
	me := deviceOf(r)
	out := []D{{Name: adminName, Admin: true, Current: me == adminName}}
	h.dmu.Lock()
	for _, d := range h.st.Devices {
		out = append(out, D{Name: d.Name, Created: d.Created, LastUsed: d.LastUsed, Current: d.Name == me})
	}
	h.dmu.Unlock()
	jsonOut(w, out)
}

func (h *Hub) createDevice(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		httpErr(w, 400, "bad body")
		return
	}
	name, tok, err := h.addDevice(body.Name)
	if err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	m, remote, dev := h.who(r)
	h.audit(AuditEntry{Op: "device-add", ID: name, Machine: m, Remote: remote, Device: dev})
	jsonOut(w, map[string]string{"name": name, "token": tok})
}

func (h *Hub) deleteDevice(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == adminName {
		httpErr(w, 400, "the admin token cannot be revoked; rotate it with `ferry serve --new-token`")
		return
	}
	h.dmu.Lock()
	idx := -1
	for i, d := range h.st.Devices {
		if d.Name == name {
			idx = i
		}
	}
	if idx < 0 {
		h.dmu.Unlock()
		httpErr(w, 404, "no such device")
		return
	}
	h.st.Devices = append(h.st.Devices[:idx], h.st.Devices[idx+1:]...)
	err := h.saveState()
	h.dmu.Unlock()
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	m, remote, dev := h.who(r)
	h.audit(AuditEntry{Op: "device-revoke", ID: name, Machine: m, Remote: remote, Device: dev})
	jsonOut(w, map[string]string{"ok": "revoked"})
}

// ---- pairing: a short-lived one-time code lets a new machine join without handling any secret by hand ----

func (h *Hub) createOffer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID   string `json:"id"`
		Blob string `json:"blob"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.ID) != 64 || len(body.Blob) > 8192 {
		httpErr(w, 400, "bad offer")
		return
	}
	if _, err := base64.StdEncoding.DecodeString(body.Blob); err != nil {
		httpErr(w, 400, "bad offer")
		return
	}
	h.omu.Lock()
	defer h.omu.Unlock()
	now := time.Now()
	for k, o := range h.offers {
		if now.After(o.expires) {
			delete(h.offers, k)
		}
	}
	if len(h.offers) >= maxOffers {
		httpErr(w, 429, "too many open pairing offers; wait for them to expire")
		return
	}
	h.offers[body.ID] = pairOffer{blob: body.Blob, expires: now.Add(pairTTL), by: deviceOf(r)}
	m, remote, dev := h.who(r)
	h.audit(AuditEntry{Op: "pair-offer", Machine: m, Remote: remote, Device: dev})
	jsonOut(w, map[string]any{"ok": "offered", "expiresInSeconds": int(pairTTL.Seconds())})
}

// redeem is deliberately unauthenticated: the pairing id (derived from a secret code) is the credential.
func (h *Hub) redeem(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	var body struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.ID) != 64 {
		httpErr(w, 400, "bad request")
		return
	}
	h.omu.Lock()
	now := time.Now()
	recent := h.fails[ip][:0]
	for _, t := range h.fails[ip] {
		if now.Sub(t) < failWindow {
			recent = append(recent, t)
		}
	}
	h.fails[ip] = recent
	if len(recent) >= maxFailures {
		h.omu.Unlock()
		httpErr(w, 429, "too many failed attempts; try again later")
		return
	}
	o, ok := h.offers[body.ID]
	if !ok || now.After(o.expires) {
		h.fails[ip] = append(h.fails[ip], now)
		delete(h.offers, body.ID)
		h.omu.Unlock()
		time.Sleep(300 * time.Millisecond)
		httpErr(w, 404, "invalid or expired pairing code")
		return
	}
	delete(h.offers, body.ID) // single use
	h.omu.Unlock()

	name := body.Name
	if !validName.MatchString(name) || name == adminName {
		name = "device-" + newToken()[:4]
	}
	name, tok, err := h.addDevice(name)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	h.audit(AuditEntry{Op: "pair-redeem", ID: name, Remote: ip, Device: o.by})
	jsonOut(w, map[string]string{"name": name, "token": tok, "blob": o.blob})
}
