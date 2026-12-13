package main

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func stderrIsTTY() bool {
	st, err := os.Stderr.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// progress draws a one-line bar on stderr for transfers of at least minBar bytes, only on a terminal.
type progress struct {
	total, done int64
	start, last time.Time
	on          bool
}

const minBar = 1 << 20

func newProgress(total int64) *progress {
	return &progress{total: total, start: time.Now(), on: total >= minBar && stderrIsTTY()}
}

func (p *progress) add(n int) {
	p.done += int64(n)
	if p.on && time.Since(p.last) > 100*time.Millisecond {
		p.last = time.Now()
		p.render()
	}
}

func (p *progress) render() {
	const width = 24
	frac := 1.0
	if p.total > 0 {
		frac = float64(p.done) / float64(p.total)
	}
	if frac > 1 {
		frac = 1
	}
	fill := int(frac * width)
	rate := float64(p.done) / max(time.Since(p.start).Seconds(), 0.001)
	fmt.Fprintf(os.Stderr, "\r  %s%s %3.0f%%  %s / %s  %s/s\x1b[K",
		strings.Repeat("█", fill), strings.Repeat("░", width-fill), frac*100, human(p.done), human(p.total), human(int64(rate)))
}

// finish clears the bar line.
func (p *progress) finish() {
	if p.on {
		fmt.Fprint(os.Stderr, "\r\x1b[K")
	}
}

type countWriter struct {
	w io.Writer
	p *progress
}

func (c countWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.p.add(n)
	return n, err
}

type countReader struct {
	r io.Reader
	p *progress
}

func (c countReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.p.add(n)
	return n, err
}

// tarSize estimates the archive size writeTar would produce (512-byte headers, 512-byte padding, trailer).
func tarSize(root string, rels []string) int64 {
	total := int64(1024)
	for _, rel := range rels {
		filepath.WalkDir(filepath.Join(root, filepath.FromSlash(rel)), func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			if st, err := d.Info(); err == nil {
				total += 512 + (st.Size()+511)/512*512
			}
			return nil
		})
	}
	return total
}

// scanner shows "scanning n/N" on a terminal while comparing sessions with the hub.
type scanner struct {
	n, total int
	on       bool
}

func newScanner(total int) *scanner { return &scanner{total: total, on: total > 8 && stderrIsTTY()} }
func (s *scanner) tick() {
	s.n++
	if s.on {
		fmt.Fprintf(os.Stderr, "\r  comparing with hub… %d/%d\x1b[K", s.n, s.total)
	}
}
func (s *scanner) done() {
	if s.on {
		fmt.Fprint(os.Stderr, "\r\x1b[K")
	}
}
