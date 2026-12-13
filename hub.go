package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui/index.html
var uiHTML []byte

type Hub struct {
	dir       string
	tokenHash [32]byte
	ui        bool
	mu        sync.Mutex
	auditMu   sync.Mutex
}

func (h *Hub) sessDir(p string) string { return filepath.Join(h.dir, "projects", p, "sessions") }

func (h *Hub) bundleRoot(kind, project string) (string, func(string) bool, bool) {
	switch kind {
	case "memory":
		return filepath.Join(h.dir, "projects", project, "memory"), allowMemory, validName.MatchString(project)
	case "files":
		return filepath.Join(h.dir, "projects", project, "files"), allowProjectFile, validName.MatchString(project)
	case "user":
		return filepath.Join(h.dir, "user"), allowUserFile, true
	}
	return "", nil, false
}

func (h *Hub) authed(r *http.Request) bool {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	sum := sha256.Sum256([]byte(tok))
	return subtle.ConstantTimeCompare(sum[:], h.tokenHash[:]) == 1
}

func jsonOut(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, code int, msg string) { http.Error(w, msg, code) }

func (h *Hub) routes() http.Handler {
	mux := http.NewServeMux()
	if h.ui {
		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
			w.Write(uiHTML)
		})
	}
	api := func(pattern string, f http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !h.authed(r) {
				httpErr(w, 401, "unauthorized")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 2<<30)
			f(w, r)
		})
	}
	api("GET /api/ping", func(w http.ResponseWriter, r *http.Request) { jsonOut(w, map[string]string{"ok": "ferry"}) })
	api("GET /api/projects", h.listProjects)
	api("GET /api/projects/{p}/sessions", h.listSessions)
	api("GET /api/projects/{p}/sessions/{id}/tar", h.getTar)
	api("GET /api/projects/{p}/sessions/{id}/raw", h.getRaw)
	api("GET /api/projects/{p}/sessions/{id}/hash", h.getHash)
	api("PUT /api/projects/{p}/sessions/{id}", h.putSession)
	api("PATCH /api/projects/{p}/sessions/{id}", h.renameSession)
	api("DELETE /api/projects/{p}/sessions/{id}", h.deleteSession)
	api("GET /api/bundle/{kind}/manifest", h.bundleManifest)
	api("POST /api/bundle/{kind}/fetch", h.bundleFetch)
	api("PUT /api/bundle/{kind}", h.bundlePut)
	api("PUT /api/bundle/{kind}/sigs", h.bundleSigs)
	api("GET /api/projects/{p}/sessions/{id}/history", h.sessionHistory)
	api("GET /api/audit", h.auditList)
	api("GET /api/bundle/{kind}/file", h.bundleFile)
	api("DELETE /api/bundle/{kind}/file", h.bundleFileDelete)
	return mux
}

func (h *Hub) sess(w http.ResponseWriter, r *http.Request) (dir, id string, ok bool) {
	p, id := r.PathValue("p"), r.PathValue("id")
	if !validName.MatchString(p) || !validID.MatchString(id) {
		httpErr(w, 400, "bad project or session id")
		return "", "", false
	}
	return h.sessDir(p), id, true
}

func (h *Hub) listProjects(w http.ResponseWriter, r *http.Request) {
	type P struct {
		Name     string `json:"name"`
		Sessions int    `json:"sessions"`
	}
	out := []P{}
	ents, _ := os.ReadDir(filepath.Join(h.dir, "projects"))
	for _, e := range ents {
		if e.IsDir() {
			n, _ := filepath.Glob(filepath.Join(h.sessDir(e.Name()), "*.jsonl"))
			out = append(out, P{e.Name(), len(n)})
		}
	}
	jsonOut(w, out)
}

func (h *Hub) getRaw(w http.ResponseWriter, r *http.Request) {
	dir, id, ok := h.sess(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.jsonl"`)
	http.ServeFile(w, r, filepath.Join(dir, id+".jsonl"))
}

func (h *Hub) getHash(w http.ResponseWriter, r *http.Request) {
	dir, id, ok := h.sess(w, r)
	if !ok {
		return
	}
	n, err := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
	if err != nil || n < 0 {
		httpErr(w, 400, "bad n")
		return
	}
	sum, err := prefixHash(filepath.Join(dir, id+".jsonl"), n)
	if err != nil {
		httpErr(w, 404, "cannot hash")
		return
	}
	jsonOut(w, map[string]string{"sha": sum})
}

func (h *Hub) bundle(w http.ResponseWriter, r *http.Request) (string, func(string) bool, bool) {
	root, allow, ok := h.bundleRoot(r.PathValue("kind"), r.URL.Query().Get("project"))
	if !ok {
		httpErr(w, 400, "bad bundle kind or project")
	}
	return root, allow, ok
}

func (h *Hub) bundleFetch(w http.ResponseWriter, r *http.Request) {
	root, allow, ok := h.bundle(w, r)
	if !ok {
		return
	}
	var body struct {
		Paths []string `json:"paths"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		httpErr(w, 400, "bad body")
		return
	}
	var rels []string
	for _, p := range body.Paths {
		if allow(p) && !strings.Contains(p, "..") {
			rels = append(rels, p)
		}
	}
	w.Header().Set("Content-Type", "application/x-tar")
	writeTar(w, root, rels)
}

// bundlePath resolves ?path= inside a bundle root, enforcing the allowlist.
func (h *Hub) bundlePath(w http.ResponseWriter, r *http.Request) (root, rel, full string, ok bool) {
	root, allow, ok := h.bundle(w, r)
	if !ok {
		return
	}
	rel = r.URL.Query().Get("path")
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if rel == "" || clean != rel || strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") || !allow(rel) {
		httpErr(w, 400, "bad path")
		return "", "", "", false
	}
	return root, rel, filepath.Join(root, filepath.FromSlash(rel)), true
}

func (h *Hub) bundleFile(w http.ResponseWriter, r *http.Request) {
	_, rel, full, ok := h.bundlePath(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(rel)+`"`)
	}
	http.ServeFile(w, r, full)
}

func (h *Hub) bundleFileDelete(w http.ResponseWriter, r *http.Request) {
	_, rel, full, ok := h.bundlePath(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	dest := filepath.Join(h.dir, ".trash", "files", time.Now().Format("20060102-150405"), r.PathValue("kind"), r.URL.Query().Get("project"), filepath.FromSlash(rel))
	os.MkdirAll(filepath.Dir(dest), 0o755)
	if err := os.Rename(full, dest); err != nil {
		httpErr(w, 404, "no such file")
		return
	}
	jsonOut(w, map[string]string{"ok": "moved to trash"})
}

// ---- serve command ----

type hubState struct {
	TokenHash string `json:"tokenHash"`
}

func newToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func runServe(args []string) {
	fs := newFlags("serve")
	dir := fs.String("dir", env("FERRY_DIR", "~/.ferry"), "hub storage directory")
	port := fs.Int("port", 7777, "listen port")
	bind := fs.String("bind", "127.0.0.1", "bind address")
	ui := fs.Bool("ui", false, "serve the web UI")
	cert := fs.String("tls-cert", "", "TLS certificate file")
	key := fs.String("tls-key", "", "TLS key file")
	newTok := fs.Bool("new-token", false, "generate a new token (invalidates the old one)")
	install := fs.Bool("install", false, "install as a systemd/launchd service")
	dry := fs.Bool("dry-run", false, "with --install: print what would be installed")
	parseArgs(fs, args)

	d := expandHome(*dir)
	os.MkdirAll(filepath.Join(d, "projects"), 0o700)
	if *install {
		installService(d, *port, *bind, *ui, *cert, *key, *dry)
		return
	}
	statePath := filepath.Join(d, "ferry.json")
	var st hubState
	if b, err := os.ReadFile(statePath); err == nil {
		json.Unmarshal(b, &st)
	}
	if st.TokenHash == "" || *newTok {
		tok := newToken()
		sum := sha256.Sum256([]byte(tok))
		st.TokenHash = hex.EncodeToString(sum[:])
		b, _ := json.Marshal(st)
		os.WriteFile(statePath, b, 0o600)
		fmt.Printf("\nNew hub token (shown once, store it with `ferry init`):\n\n  %s\n\n", tok)
	}
	h := &Hub{dir: d, ui: *ui}
	raw, _ := hex.DecodeString(st.TokenHash)
	copy(h.tokenHash[:], raw)

	addr := net.JoinHostPort(*bind, strconv.Itoa(*port))
	scheme := "http"
	if *cert != "" {
		scheme = "https"
	}
	if ip := net.ParseIP(*bind); (ip == nil || !ip.IsLoopback()) && *cert == "" {
		fmt.Fprintln(os.Stderr, "warning: listening on a non-loopback address without TLS; tokens and sessions travel unencrypted. Use an SSH tunnel, Tailscale, or --tls-cert/--tls-key.")
	}
	fmt.Printf("ferry hub: %s://%s  dir=%s ui=%v\n", scheme, addr, d, *ui)
	srv := &http.Server{Addr: addr, Handler: h.routes(), ReadHeaderTimeout: 10 * time.Second}
	var err error
	if *cert != "" {
		err = srv.ListenAndServeTLS(*cert, *key)
	} else {
		err = srv.ListenAndServe()
	}
	die("%v", err)
}
