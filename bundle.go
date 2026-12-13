package main

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type FileInfo struct {
	Path  string  `json:"path"` // slash-separated, relative to bundle root
	Size  int64   `json:"size"`
	SHA   string  `json:"sha"`
	MTime float64 `json:"mtime"`
	// filled by the hub from its signature records
	Sig     string `json:"sig,omitempty"`
	KeyID   string `json:"keyid,omitempty"`
	Machine string `json:"machine,omitempty"`
	Stale   bool   `json:"stale,omitempty"`
}

const maxFile = 64 << 20

// skipped collects things a scan ignored on purpose (symlinks that do not point to a regular file).
var skipped []string

// manifest lists regular files under root accepted by allow (rel path, slash separated).
// Symlinks that point to a regular file are followed and stored as that file's contents.
func manifest(root string, allow func(rel string) bool) []FileInfo {
	out := []FileInfo{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if allow != nil && !allow(rel) {
				return nil
			}
			st, serr := os.Stat(p)
			if serr != nil || !st.Mode().IsRegular() {
				tgt, _ := os.Readlink(p)
				skipped = append(skipped, rel+" -> "+tgt+" (not a regular file; sync that target another way)")
				return nil
			}
			if st.Size() > maxFile {
				return nil
			}
			sha, herr := fileSHA(p)
			if herr != nil {
				return nil
			}
			out = append(out, FileInfo{Path: rel, Size: st.Size(), SHA: sha, MTime: float64(st.ModTime().UnixNano()) / 1e9})
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || (allow != nil && !allow(rel)) {
			return nil
		}
		st, err := d.Info()
		if err != nil || st.Size() > maxFile {
			return nil
		}
		sha, err := fileSHA(p)
		if err != nil {
			return nil
		}
		out = append(out, FileInfo{Path: rel, Size: st.Size(), SHA: sha, MTime: float64(st.ModTime().UnixNano()) / 1e9})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// writeTar archives the given relative paths (files or directories) under root; missing ones are skipped.
func writeTar(w io.Writer, root string, rels []string) error {
	tw := tar.NewWriter(w)
	for _, rel := range rels {
		base := filepath.Join(root, filepath.FromSlash(rel))
		if _, err := os.Lstat(base); err != nil {
			continue
		}
		err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			var st os.FileInfo
			if d.Type()&fs.ModeSymlink != 0 {
				st, err = os.Stat(p) // follow: store the target's contents
				if err != nil || !st.Mode().IsRegular() {
					return nil
				}
			} else if d.Type().IsRegular() {
				st, err = d.Info()
				if err != nil {
					return nil
				}
			} else {
				return nil
			}
			r, _ := filepath.Rel(root, p)
			hdr := &tar.Header{Name: filepath.ToSlash(r), Mode: 0o644, Size: st.Size(), ModTime: st.ModTime(), Typeflag: tar.TypeReg}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = io.Copy(tw, f)
			return err
		})
		if err != nil {
			return err
		}
	}
	return tw.Close()
}

var errIntegrity = errors.New("integrity check failed")

// extractTar writes accepted regular entries under root (callers normally pass a staging dir).
func extractTar(r io.Reader, root string, accept func(name string) bool) ([]string, error) {
	tr := tar.NewReader(r)
	var written []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return written, nil
		}
		if err != nil {
			return written, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(hdr.Name)
		if name == "." || name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) || strings.Contains(name, "\\") {
			return written, fmt.Errorf("unsafe path in archive: %q", hdr.Name)
		}
		if accept != nil && !accept(name) {
			return written, fmt.Errorf("unexpected path in archive: %q", name)
		}
		if hdr.Size > maxFile*16 {
			return written, fmt.Errorf("file too large: %q", name)
		}
		dest := filepath.Join(root, filepath.FromSlash(name))
		if rel, err := filepath.Rel(root, dest); err != nil || strings.HasPrefix(rel, "..") {
			return written, fmt.Errorf("unsafe path in archive: %q", hdr.Name)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return written, err
		}
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return written, err
		}
		_, err = io.Copy(f, tr)
		f.Close()
		if err != nil {
			return written, err
		}
		os.Chtimes(dest, hdr.ModTime, hdr.ModTime)
		written = append(written, name)
	}
}

// extractStaged extracts into a hidden staging dir inside root, lets verify inspect the result, and only then
// moves the files into place. If keep is set, a differing existing file is preserved as <name>.conflict-<time>.
// A symlink at the destination is never replaced: the file it points to is updated instead.
func extractStaged(r io.Reader, root string, keep bool, accept func(string) bool, verify func(stage string, written []string) error) ([]string, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(root, ".ferry-stage-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	written, err := extractTar(r, stage, accept)
	if err != nil {
		return nil, err
	}
	if verify != nil {
		if err := verify(stage, written); err != nil {
			return nil, err
		}
	}
	ts := time.Now().Format("20060102-150405")
	var done []string
	for _, name := range written {
		src := filepath.Join(stage, filepath.FromSlash(name))
		dest := filepath.Join(root, filepath.FromSlash(name))
		if li, lerr := os.Lstat(dest); lerr == nil && li.Mode()&fs.ModeSymlink != 0 {
			real, rerr := filepath.EvalSymlinks(dest)
			if rerr != nil {
				fmt.Fprintf(os.Stderr, "  ! %s is a dangling symlink; skipped (create its target first)\n", name)
				continue
			}
			dest = real
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return done, err
		}
		if keep {
			if old, err := fileSHA(dest); err == nil {
				if nw, _ := fileSHA(src); nw != old {
					os.Rename(dest, dest+".conflict-"+ts)
				}
			}
		}
		if err := os.Rename(src, dest); err != nil {
			return done, err
		}
		done = append(done, name)
	}
	return done, nil
}

// ---- allowlists ----

// junk is never synced: caches, compiled files, Claude Desktop's synced skill bucket.
func junk(rel string) bool {
	return strings.Contains(rel, ".conflict-") || strings.HasSuffix(rel, ".DS_Store") ||
		strings.Contains(rel, ".ferry-stage-") || strings.Contains(rel, "__pycache__/") || strings.HasSuffix(rel, ".pyc") ||
		strings.HasPrefix(rel, "skills/synced/")
}

func allowMemory(rel string) bool { return !junk(rel) }

func allowProjectFile(rel string) bool {
	if junk(rel) {
		return false
	}
	switch rel {
	case "CLAUDE.md", "AGENTS.md", "CLAUDE.local.md":
		return true
	}
	return strings.HasPrefix(rel, ".claude/") && rel != ".claude/settings.local.json"
}

func allowUserFile(rel string) bool {
	if junk(rel) {
		return false
	}
	switch rel {
	case "CLAUDE.md", "AGENTS.md", "keybindings.json":
		return true
	}
	for _, p := range []string{"skills/", "agents/", "commands/"} {
		if strings.HasPrefix(rel, p) {
			return true
		}
	}
	return false
}
