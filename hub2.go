package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (h *Hub) who(r *http.Request) (machine, remote string) {
	machine = strings.Map(func(c rune) rune {
		if c < 32 || c == 127 {
			return -1
		}
		return c
	}, r.Header.Get("X-Ferry-Machine"))
	if len(machine) > 64 {
		machine = machine[:64]
	}
	remote, _, _ = net.SplitHostPort(r.RemoteAddr)
	return
}

func sidecar(dir, id, kind string) string { return filepath.Join(dir, id+"."+kind+".json") }

func (h *Hub) listSessions(w http.ResponseWriter, r *http.Request) {
	p := r.PathValue("p")
	if !validName.MatchString(p) {
		httpErr(w, 400, "bad project")
		return
	}
	dir := h.sessDir(p)
	rows := scanSessions(dir, r.URL.Query().Get("g"))
	if q := strings.ToLower(r.URL.Query().Get("q")); q != "" {
		var f []Session
		for _, s := range rows {
			if strings.Contains(strings.ToLower(s.Title+" "+s.First), q) {
				f = append(f, s)
			}
		}
		rows = f
	}
	for i := range rows {
		var sm sigMeta
		if readJSON(sidecar(dir, rows[i].ID, "sig"), &sm) == nil {
			rows[i].Machine = sm.Machine
			if sm.SHA == rows[i].SHA {
				rows[i].Sig, rows[i].KeyID = sm.Sig, sm.KeyID
			} else {
				rows[i].Stale = true // the file changed after it was recorded: not through ferry
			}
		}
		var mt struct {
			Title string `json:"title"`
		}
		if readJSON(sidecar(dir, rows[i].ID, "meta"), &mt) == nil && mt.Title != "" {
			rows[i].Title = mt.Title
		}
	}
	if rows == nil {
		rows = []Session{}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].MTime > rows[j].MTime })
	jsonOut(w, rows)
}

func (h *Hub) getTar(w http.ResponseWriter, r *http.Request) {
	dir, id, ok := h.sess(w, r)
	if !ok {
		return
	}
	jp := filepath.Join(dir, id+".jsonl")
	sha, err := fileSHA(jp)
	if err != nil {
		httpErr(w, 404, "no such session")
		return
	}
	rels := []string{id + ".jsonl", id}
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("X-Ferry-Size", strconv.FormatInt(tarSize(dir, rels), 10))
	w.Header().Set("X-Ferry-SHA", sha)
	var sm sigMeta
	if readJSON(sidecar(dir, id, "sig"), &sm) == nil && sm.SHA == sha {
		w.Header().Set("X-Ferry-Sig", sm.Sig)
		w.Header().Set("X-Ferry-KeyID", sm.KeyID)
	}
	writeTar(w, dir, rels)
}

func (h *Hub) putSession(w http.ResponseWriter, r *http.Request) {
	dir, id, ok := h.sess(w, r)
	if !ok {
		return
	}
	want := r.Header.Get("X-Ferry-SHA")
	if want == "" {
		httpErr(w, 400, "X-Ferry-SHA header required")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	cur, err := fileSHA(filepath.Join(dir, id+".jsonl"))
	have := err == nil
	keep := r.URL.Query().Get("keep") == "1"
	expect := r.Header.Get("If-Match")
	if have && !keep && expect != cur && r.URL.Query().Get("force") != "1" {
		httpErr(w, 412, "hub copy changed since you looked; run again")
		return
	}
	if !have && expect != "none" && expect != "" && r.URL.Query().Get("force") != "1" {
		httpErr(w, 412, "hub copy appeared or vanished; run again")
		return
	}
	var size int64
	_, err = extractStaged(r.Body, dir, keep, func(n string) bool { return n == id+".jsonl" || strings.HasPrefix(n, id+"/") },
		func(stage string, _ []string) error {
			got, err := fileSHA(filepath.Join(stage, id+".jsonl"))
			if err != nil {
				return fmt.Errorf("%w: archive has no %s.jsonl", errIntegrity, id)
			}
			if got != want {
				return fmt.Errorf("%w: received %s, sender said %s", errIntegrity, got[:12], want[:min(12, len(want))])
			}
			if st, err := os.Stat(filepath.Join(stage, id+".jsonl")); err == nil {
				size = st.Size()
			}
			return nil
		})
	if err != nil {
		code := 400
		if errors.Is(err, errIntegrity) {
			code = 422
		}
		httpErr(w, code, err.Error())
		return
	}
	machine, remote := h.who(r)
	sig, kid := r.Header.Get("X-Ferry-Sig"), r.Header.Get("X-Ferry-KeyID")
	writeJSON(sidecar(dir, id, "sig"), sigMeta{SHA: want, Sig: sig, KeyID: kid, Machine: machine, Time: time.Now().UTC().Format(time.RFC3339)})
	h.audit(AuditEntry{Op: "push", Project: r.PathValue("p"), ID: id, Size: size, SHA: want, Signed: sig != "", KeyID: kid, Machine: machine, Remote: remote})
	jsonOut(w, map[string]string{"ok": "stored"})
}

// Titles set in the UI live in a sidecar, so the conversation file (and its signature) never changes.
func (h *Hub) renameSession(w http.ResponseWriter, r *http.Request) {
	dir, id, ok := h.sess(w, r)
	if !ok {
		return
	}
	var body struct {
		Title string `json:"title"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Title) == "" || len(body.Title) > 300 {
		httpErr(w, 400, "title required")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := os.Stat(filepath.Join(dir, id+".jsonl")); err != nil {
		httpErr(w, 404, "no such session")
		return
	}
	writeJSON(sidecar(dir, id, "meta"), map[string]string{"title": strings.TrimSpace(body.Title)})
	machine, remote := h.who(r)
	h.audit(AuditEntry{Op: "rename", Project: r.PathValue("p"), ID: id, Machine: machine, Remote: remote})
	jsonOut(w, map[string]string{"ok": "renamed"})
}

func (h *Hub) deleteSession(w http.ResponseWriter, r *http.Request) {
	dir, id, ok := h.sess(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	trash := filepath.Join(h.dir, ".trash", r.PathValue("p"), time.Now().Format("20060102-150405"))
	os.MkdirAll(trash, 0o755)
	if err := os.Rename(filepath.Join(dir, id+".jsonl"), filepath.Join(trash, id+".jsonl")); err != nil {
		httpErr(w, 404, "no such session")
		return
	}
	os.Rename(filepath.Join(dir, id), filepath.Join(trash, id))
	for _, k := range []string{"sig", "meta"} {
		os.Rename(sidecar(dir, id, k), sidecar(trash, id, k))
	}
	machine, remote := h.who(r)
	h.audit(AuditEntry{Op: "delete", Project: r.PathValue("p"), ID: id, Machine: machine, Remote: remote})
	jsonOut(w, map[string]string{"ok": "moved to trash", "trash": trash})
}

func (h *Hub) sessionHistory(w http.ResponseWriter, r *http.Request) {
	_, id, ok := h.sess(w, r)
	if !ok {
		return
	}
	jsonOut(w, h.readAudit(r.PathValue("p"), id, 50))
}

func (h *Hub) auditList(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 || n > 1000 {
		n = 200
	}
	jsonOut(w, h.readAudit(r.URL.Query().Get("project"), "", n))
}

// ---- bundles: manifest with signature records, staged put, signature upload ----

func (h *Hub) sigsPath(kind, project string) string {
	name := project
	if kind == "user" {
		name = "_user"
	}
	return filepath.Join(h.dir, "sigs", kind, name+".json")
}

func (h *Hub) loadSigs(kind, project string) map[string]sigMeta {
	m := map[string]sigMeta{}
	readJSON(h.sigsPath(kind, project), &m)
	return m
}

func (h *Hub) bundleManifest(w http.ResponseWriter, r *http.Request) {
	root, allow, ok := h.bundle(w, r)
	if !ok {
		return
	}
	project := r.URL.Query().Get("project")
	files := manifest(root, allow)
	sigs := h.loadSigs(r.PathValue("kind"), project)
	for i := range files {
		if sm, ok := sigs[files[i].Path]; ok {
			files[i].Machine = sm.Machine
			if sm.SHA == files[i].SHA {
				files[i].Sig, files[i].KeyID = sm.Sig, sm.KeyID
			} else {
				files[i].Stale = true
			}
		}
	}
	jsonOut(w, files)
}

func (h *Hub) bundlePut(w http.ResponseWriter, r *http.Request) {
	root, allow, ok := h.bundle(w, r)
	if !ok {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	written, err := extractStaged(r.Body, root, r.URL.Query().Get("keep") == "1", allow, nil)
	if err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	kind, project := r.PathValue("kind"), r.URL.Query().Get("project")
	sigs := h.loadSigs(kind, project) // replaced files lose their old signature record
	for _, n := range written {
		delete(sigs, n)
	}
	os.MkdirAll(filepath.Dir(h.sigsPath(kind, project)), 0o700)
	writeJSON(h.sigsPath(kind, project), sigs)
	machine, remote := h.who(r)
	h.audit(AuditEntry{Op: "bundle-push", Project: project, Kind: kind, Files: len(written), Machine: machine, Remote: remote})
	jsonOut(w, map[string]string{"ok": "stored"})
}

func (h *Hub) bundleSigs(w http.ResponseWriter, r *http.Request) {
	root, allow, ok := h.bundle(w, r)
	if !ok {
		return
	}
	var body struct {
		KeyID string `json:"keyid"`
		Files []struct {
			Path string `json:"path"`
			SHA  string `json:"sha"`
			Sig  string `json:"sig"`
		} `json:"files"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		httpErr(w, 400, "bad body")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	kind, project := r.PathValue("kind"), r.URL.Query().Get("project")
	sigs := h.loadSigs(kind, project)
	machine, _ := h.who(r)
	n := 0
	for _, f := range body.Files {
		if !allow(f.Path) || strings.Contains(f.Path, "..") {
			continue
		}
		if got, err := fileSHA(filepath.Join(root, filepath.FromSlash(f.Path))); err != nil || got != f.SHA {
			continue // only record signatures for exactly what is stored
		}
		sigs[f.Path] = sigMeta{SHA: f.SHA, Sig: f.Sig, KeyID: body.KeyID, Machine: machine, Time: time.Now().UTC().Format(time.RFC3339)}
		n++
	}
	os.MkdirAll(filepath.Dir(h.sigsPath(kind, project)), 0o700)
	writeJSON(h.sigsPath(kind, project), sigs)
	_, remote := h.who(r)
	h.audit(AuditEntry{Op: "bundle-sign", Project: project, Kind: kind, Files: n, Signed: n > 0, KeyID: body.KeyID, Machine: machine, Remote: remote})
	jsonOut(w, map[string]int{"recorded": n})
}
