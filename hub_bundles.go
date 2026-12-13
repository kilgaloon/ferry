package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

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
	machine, remote, device := h.who(r)
	h.audit(AuditEntry{Op: "bundle-push", Project: project, Kind: kind, Files: len(written), Machine: machine, Remote: remote, Device: device})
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
	machine, _, _ := h.who(r)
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
	_, remote, device := h.who(r)
	h.audit(AuditEntry{Op: "bundle-sign", Project: project, Kind: kind, Files: n, Signed: n > 0, KeyID: body.KeyID, Machine: machine, Remote: remote, Device: device})
	jsonOut(w, map[string]int{"recorded": n})
}
