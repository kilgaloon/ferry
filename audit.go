package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// AuditEntry is one line of the hub's append-only audit log (<dir>/audit.log).
type AuditEntry struct {
	Time    string `json:"time"`
	Op      string `json:"op"` // push | delete | rename | bundle-push
	Project string `json:"project,omitempty"`
	ID      string `json:"id,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Files   int    `json:"files,omitempty"`
	Size    int64  `json:"size,omitempty"`
	SHA     string `json:"sha,omitempty"`
	Signed  bool   `json:"signed"`
	KeyID   string `json:"keyid,omitempty"`
	Machine string `json:"machine,omitempty"`
	Remote  string `json:"remote,omitempty"`
	Device  string `json:"device,omitempty"` // which token was used (authoritative; Machine is self-reported)
}

func (h *Hub) audit(e AuditEntry) {
	e.Time = time.Now().UTC().Format(time.RFC3339)
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	f, err := os.OpenFile(filepath.Join(h.dir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(e)
	f.Write(append(b, '\n'))
}

// readAudit returns the newest entries (oldest first), optionally filtered by project/session.
func (h *Hub) readAudit(project, id string, limit int) []AuditEntry {
	f, err := os.Open(filepath.Join(h.dir, "audit.log"))
	out := []AuditEntry{}
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var e AuditEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if (project != "" && e.Project != project) || (id != "" && e.ID != id) {
			continue
		}
		out = append(out, e)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// sidecar metadata kept next to each hub session; never part of the conversation file.
type sigMeta struct {
	SHA     string `json:"sha"`
	Sig     string `json:"sig,omitempty"`
	KeyID   string `json:"keyid,omitempty"`
	Machine string `json:"machine,omitempty"`
	Time    string `json:"time,omitempty"`
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	b, _ := json.Marshal(v)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
