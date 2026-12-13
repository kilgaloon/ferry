package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

type Session struct {
	ID    string  `json:"id"`
	MTime float64 `json:"mtime"`
	Size  int64   `json:"size"`
	SHA   string  `json:"sha"`
	Title string  `json:"title"`
	First string  `json:"first"`
	Turns int     `json:"turns"`
	// filled by the hub from its sidecars
	Sig     string `json:"sig,omitempty"`
	KeyID   string `json:"keyid,omitempty"`
	Machine string `json:"machine,omitempty"`
	Stale   bool   `json:"stale,omitempty"` // file no longer matches what was recorded at push time
}

var (
	validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	validID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,99}$`)
	tagRe     = regexp.MustCompile(`(?s)<([\w-]+)>.*?</([\w-]+)>`)
	metaCache sync.Map
)

func sumBytes(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// scanSessions returns metadata for every <id>.jsonl in dir (optionally only those containing grep).
func scanSessions(dir, grep string) []Session {
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	out := []Session{}
	lg := []byte(strings.ToLower(grep))
	for _, p := range files {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		key := fmt.Sprintf("%s|%d|%d", p, st.Size(), st.ModTime().UnixNano())
		var s Session
		if v, ok := metaCache.Load(key); ok {
			s = v.(Session)
		} else {
			raw, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			s = parseSession(raw)
			s.ID = strings.TrimSuffix(filepath.Base(p), ".jsonl")
			s.Size = st.Size()
			s.MTime = float64(st.ModTime().UnixNano()) / 1e9
			metaCache.Store(key, s)
		}
		if grep != "" {
			raw, err := os.ReadFile(p)
			if err != nil || !bytes.Contains(bytes.ToLower(raw), lg) {
				continue
			}
		}
		out = append(out, s)
	}
	return out
}

func parseSession(raw []byte) Session {
	s := Session{SHA: sumBytes(raw)}
	var ai string
	for _, ln := range bytes.Split(raw, []byte("\n")) {
		switch {
		case bytes.Contains(ln, []byte(`"type":"custom-title"`)):
			var o struct {
				CustomTitle string `json:"customTitle"`
			}
			if json.Unmarshal(ln, &o) == nil && o.CustomTitle != "" {
				s.Title = o.CustomTitle
			}
		case bytes.Contains(ln, []byte(`"type":"ai-title"`)):
			var o struct {
				AiTitle string `json:"aiTitle"`
			}
			if json.Unmarshal(ln, &o) == nil && o.AiTitle != "" {
				ai = o.AiTitle
			}
		case bytes.HasPrefix(ln, []byte(`{"`)) && bytes.Contains(ln[:min(len(ln), 400)], []byte(`"type":"user"`)) && !bytes.Contains(ln, []byte(`"isSidechain":true`)):
			var o struct {
				Type    string `json:"type"`
				Message struct {
					Content json.RawMessage `json:"content"`
				} `json:"message"`
			}
			if json.Unmarshal(ln, &o) != nil || o.Type != "user" {
				continue
			}
			s.Turns++
			if s.First != "" {
				continue
			}
			var txt, str string
			if json.Unmarshal(o.Message.Content, &str) == nil {
				txt = str
			} else {
				var parts []struct {
					Text string `json:"text"`
				}
				if json.Unmarshal(o.Message.Content, &parts) == nil {
					for _, x := range parts {
						txt += x.Text + " "
					}
				}
			}
			s.First = strings.Join(strings.Fields(strings.TrimSpace(tagRe.ReplaceAllString(txt, ""))), " ")
		}
	}
	if s.Title == "" {
		s.Title = ai
	}
	return s
}

// prefixHash is the sha256 of the first n bytes of a file.
func prefixHash(path string, n int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.CopyN(h, f, n); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fileSHA(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
