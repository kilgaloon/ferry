// ferry — carry Claude Code conversations between machines through a hub you control.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const version = "0.3.0-alpha"

const usage = `ferry — carry Claude Code conversations between machines through a hub you control

  ferry serve [--dir D] [--port P] [--bind ADDR] [--ui] [--tls-cert F --tls-key F] [--new-token]
  ferry serve --install [--dry-run]        install the hub as a systemd/launchd service
  ferry init                               save hub URL + token for this machine
  ferry join --from HOST | HUB_URL CODE    connect a new machine (over SSH, or with a one-time code)
  ferry pair                               print a one-time join command for a new machine
  ferry devices [revoke NAME]              list / revoke the machines that can use the hub
  ferry ls   [--hub] [-q TEXT] [-g TEXT]   list sessions (local, or on the hub)
  ferry push [ID...] [--all] [-q|-g TEXT]  upload sessions (no IDs = pick interactively)
  ferry pull [ID...] [--all] [-q|-g TEXT]  download sessions (no IDs = pick interactively)
  ferry rm ID                              move a hub session to the hub trash
  ferry projects                           show project mappings and hub projects
  ferry map [NAME]                         map the current directory to a hub project

push/pull flags:
  -n                 dry run: show the plan, change nothing
  -p NAME            hub project name for this run
  --yes              accept the default answer to every prompt (never overwrites)
  --resolve MODE     answer conflicts: local | hub | both | skip
  --memory  yes|no   also sync the project's memory folder
  --files   yes|no   also sync CLAUDE.md, AGENTS.md, CLAUDE.local.md, .claude/ (git-tracked files skipped)
  --user    yes|no   also sync ~/.claude CLAUDE.md, AGENTS.md, skills/, agents/, commands/, keybindings.json
  --no-sessions      sync only the extras above
  --force-live       don't ask about sessions modified in the last 60s

Run inside the project directory. Nothing is deleted by push/pull.
`

// ---------- small helpers ----------

var (
	in  = bufio.NewReader(os.Stdin)
	yes bool
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") || p == "~" {
		h, _ := os.UserHomeDir()
		return filepath.Join(h, p[1:])
	}
	return p
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "ferry: "+f+"\n", a...)
	os.Exit(1)
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	return fs
}

// parseArgs parses flags anywhere among the arguments and returns the positionals.
func parseArgs(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func readLine() (string, bool) {
	s, err := in.ReadString('\n')
	if err != nil && s == "" {
		return "", false
	}
	return strings.TrimSpace(s), true
}

func ask(q, def string) string {
	if yes {
		return def
	}
	fmt.Printf("%s [%s] ", q, def)
	s, ok := readLine()
	if !ok {
		die("no answer available (stdin closed); use flags such as --yes or --resolve")
	}
	if s == "" {
		return def
	}
	return s
}

func confirm(q string, def bool) bool {
	d := "y/N"
	if def {
		d = "Y/n"
	}
	if yes {
		return def
	}
	fmt.Printf("%s [%s] ", q, d)
	s, ok := readLine()
	if !ok {
		die("no answer available (stdin closed); use flags such as --yes")
	}
	switch strings.ToLower(s) {
	case "y", "yes":
		return true
	case "n", "no":
		return false
	}
	return def
}

// choose asks for one of the letters in keys (e.g. "lhbs"); def is used on enter / --yes.
func choose(q, keys string, def byte) byte {
	if yes {
		return def
	}
	for {
		fmt.Printf("%s [%s, default %c] ", q, keys, def)
		s, ok := readLine()
		if !ok {
			die("no answer available (stdin closed); use flags such as --resolve or --yes")
		}
		if s == "" {
			return def
		}
		if len(s) == 1 && strings.IndexByte(keys, s[0]) >= 0 {
			return s[0]
		}
	}
}

// ---------- config ----------

type Config struct {
	Hub      string            `json:"hub"`
	Token    string            `json:"token"`
	Projects map[string]string `json:"projects"`
	Sync     []string          `json:"sync"` // default answers for the extras: memory, files, user
	Machine  string            `json:"machine,omitempty"`
	SignKey  string            `json:"signKey,omitempty"` // secret: never sent to the hub
}

// machineName is recorded in the hub's audit log with every push.
func (c *Config) machineName() string {
	if c.Machine != "" {
		return c.Machine
	}
	h, _ := os.Hostname()
	return strings.SplitN(h, ".", 2)[0]
}

// sigStatus judges a hub session's signature against this machine's key: ok | unsigned | otherkey | BADSIG | TAMPERED?
// It returns "" when no signing key is configured here.
func sigStatus(cfg *Config, project string, hs Session) string {
	if cfg.SignKey == "" {
		return ""
	}
	switch {
	case hs.Stale:
		return "TAMPERED?"
	case hs.Sig == "":
		return "unsigned"
	case hs.KeyID != keyID(cfg.SignKey):
		return "otherkey"
	case verifyMsg(cfg.SignKey, sessionMsg(project, hs.ID, hs.SHA), hs.Sig):
		return "ok"
	}
	return "BADSIG"
}

func fileSigStatus(cfg *Config, kind, project string, f FileInfo) string {
	if cfg.SignKey == "" {
		return ""
	}
	switch {
	case f.Stale:
		return "TAMPERED?"
	case f.Sig == "":
		return "unsigned"
	case f.KeyID != keyID(cfg.SignKey):
		return "otherkey"
	case verifyMsg(cfg.SignKey, fileMsg(kind, project, f.Path, f.SHA), f.Sig):
		return "ok"
	}
	return "BADSIG"
}

func configPath() string {
	if p := os.Getenv("FERRY_CONFIG"); p != "" {
		return p
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".config", "ferry", "config.json")
}

func loadConfig() *Config {
	c := &Config{Projects: map[string]string{}}
	if b, err := os.ReadFile(configPath()); err == nil {
		json.Unmarshal(b, c)
	}
	if c.Projects == nil {
		c.Projects = map[string]string{}
	}
	if v := os.Getenv("FERRY_HUB"); v != "" {
		c.Hub = v
	}
	if v := os.Getenv("FERRY_TOKEN"); v != "" {
		c.Token = v
	}
	return c
}

func (c *Config) save() {
	p := configPath()
	os.MkdirAll(filepath.Dir(p), 0o700)
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		die("cannot save config: %v", err)
	}
}

func (c *Config) syncDefault(kind string) bool {
	for _, k := range c.Sync {
		if k == kind {
			return true
		}
	}
	return false
}

func mustClient() (*Config, *Client) {
	c := loadConfig()
	if c.Hub == "" || c.Token == "" {
		die("not configured: run `ferry init`")
	}
	return c, newClient(c)
}

// ---------- paths ----------

func localProjectDir(cwd string) string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".claude", "projects", regexp.MustCompile(`[^A-Za-z0-9]`).ReplaceAllString(cwd, "-"))
}

func resolveProject(cfg *Config, cl *Client, cwd, override string) string {
	if override != "" {
		return override
	}
	if p, ok := cfg.Projects[cwd]; ok {
		return p
	}
	suggest := filepath.Base(cwd)
	if ps, err := cl.projects(); err == nil && len(ps) > 0 {
		fmt.Println("Projects on the hub:")
		for _, p := range ps {
			fmt.Printf("  %-30s %d sessions\n", p.Name, p.Sessions)
		}
	}
	fmt.Printf("%s is not mapped to a hub project yet.\n", cwd)
	name := ask("Hub project name for this directory?", suggest)
	if !validName.MatchString(name) {
		die("invalid project name %q (letters, digits, . _ - only)", name)
	}
	cfg.Projects[cwd] = name
	cfg.save()
	return name
}

// ---------- listing / classification ----------

type side struct {
	list   func(g string) []Session
	prefix func(id string, n int64) (string, error)
}

func human(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "K", "M", "G"} {
		if f < 1024 || u == "G" {
			if u == "B" {
				return fmt.Sprintf("%.0fB", f)
			}
			return fmt.Sprintf("%.1f%s", f, u)
		}
		f /= 1024
	}
	return ""
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func line(i int, s Session, mark string) string {
	when := time.Unix(int64(s.MTime), 0).Format("01-02 15:04")
	label, extra := s.Title, ""
	if label == "" {
		label = trunc(s.First, 50)
	} else if s.First != "" {
		extra = " — " + trunc(s.First, 60)
	}
	return trunc(fmt.Sprintf("%3d  %s  %3dt %6s  %s  %-8s %s%s", i, when, s.Turns, human(s.Size), trunc(s.ID, 8), mark, label, extra), 200)
}

// classify compares a source session with the destination's copy:
// new | same | ahead (dest is a prefix of source) | behind (source is a prefix of dest) | DIVERGED
func classify(s Session, d *Session, src, dst side) string {
	switch {
	case d == nil:
		return "new"
	case s.SHA == d.SHA:
		return "same"
	case s.Size > d.Size:
		if p, err := src.prefix(s.ID, d.Size); err == nil && p == d.SHA {
			return "ahead"
		}
	case s.Size < d.Size:
		if p, err := dst.prefix(s.ID, s.Size); err == nil && p == s.SHA {
			return "behind"
		}
	}
	return "DIVERGED"
}

func filterQ(rows []Session, q string) []Session {
	if q == "" {
		return rows
	}
	var o []Session
	for _, r := range rows {
		if strings.Contains(strings.ToLower(r.Title+" "+r.First), strings.ToLower(q)) {
			o = append(o, r)
		}
	}
	return o
}

func newest(r []Session) { sort.Slice(r, func(i, j int) bool { return r[i].MTime > r[j].MTime }) }

func pick(rows []Session, mk map[string]string, verb string) []Session { // mk: text shown in the mark column
	newest(rows)
	filt := ""
	for {
		var view []Session
		for _, r := range rows {
			if strings.Contains(strings.ToLower(r.Title+" "+r.First+" "+r.ID), strings.ToLower(filt)) {
				view = append(view, r)
			}
		}
		shown := view[:min(len(view), 30)]
		fmt.Println()
		for i, r := range shown {
			fmt.Println(line(i+1, r, mk[r.ID]))
		}
		if len(view) > len(shown) {
			fmt.Printf("     … %d more, type text to filter\n", len(view)-len(shown))
		}
		fmt.Printf("\n[%s] numbers (1,3,5-7) · a=all shown · text=filter · /=clear · q=quit > ", verb)
		s, ok := readLine()
		if !ok || s == "q" || s == "quit" {
			os.Exit(0)
		}
		switch {
		case s == "/":
			filt = ""
		case s == "a":
			return shown
		case regexp.MustCompile(`^[\d,\s-]+$`).MatchString(s):
			var out []Session
			for _, part := range regexp.MustCompile(`[,\s]+`).Split(s, -1) {
				lo, hi := part, part
				if k := strings.Index(part, "-"); k > 0 {
					lo, hi = part[:k], part[k+1:]
				}
				a, e1 := strconv.Atoi(lo)
				b, e2 := strconv.Atoi(hi)
				if e1 != nil || e2 != nil {
					continue
				}
				for n := a; n <= b; n++ {
					if n >= 1 && n <= len(shown) {
						out = append(out, shown[n-1])
					}
				}
			}
			return out
		case s != "":
			filt = s
		}
	}
}

// ---------- commands ----------

type opts struct {
	hub, local, full, allowUnsigned bool
	all, dry, forceLive, noSessions bool
	q, g, p, resolve                string
	memory, files, user             string
}

func flagsFor(name string, o *opts) *flag.FlagSet {
	fs := newFlags(name)
	fs.BoolVar(&o.hub, "hub", false, "")
	fs.BoolVar(&o.all, "all", false, "")
	fs.BoolVar(&o.dry, "n", false, "")
	fs.BoolVar(&yes, "yes", false, "")
	fs.BoolVar(&o.forceLive, "force-live", false, "")
	fs.BoolVar(&o.noSessions, "no-sessions", false, "")
	fs.BoolVar(&o.local, "local", false, "")
	fs.BoolVar(&o.full, "full", false, "")
	fs.BoolVar(&o.allowUnsigned, "allow-unsigned", false, "")
	fs.StringVar(&o.q, "q", "", "")
	fs.StringVar(&o.g, "g", "", "")
	fs.StringVar(&o.p, "p", "", "")
	fs.StringVar(&o.resolve, "resolve", "", "")
	fs.StringVar(&o.memory, "memory", "", "")
	fs.StringVar(&o.files, "files", "", "")
	fs.StringVar(&o.user, "user", "", "")
	return fs
}

func cmdList(args []string) {
	var o opts
	parseArgs(flagsFor("ls", &o), args)
	cfg, cl := mustClient()
	cwd, _ := os.Getwd()
	project := resolveProject(cfg, cl, cwd, o.p)
	local, hub := sides(cl, project, localProjectDir(cwd))

	// unfiltered lists decide each session's state; -g/-q only decide which rows are shown
	lall, hall := local.list(""), hub.list("")
	lm, hm := map[string]Session{}, map[string]Session{}
	for _, s := range lall {
		lm[s.ID] = s
	}
	for _, s := range hall {
		hm[s.ID] = s
	}
	match := map[string]bool{}
	if o.g != "" {
		for _, s := range local.list(o.g) {
			match[s.ID] = true
		}
		for _, s := range hub.list(o.g) {
			match[s.ID] = true
		}
	}
	type row struct {
		s     Session
		state string
		sig   string
		where string
	}
	var rows []row
	ids := map[string]bool{}
	for id := range lm {
		ids[id] = true
	}
	for id := range hm {
		ids[id] = true
	}
	sc := newScanner(len(ids))
	for id := range ids {
		sc.tick()
		l, inL := lm[id]
		h, inH := hm[id]
		if o.g != "" && !match[id] {
			continue
		}
		if (o.hub && !inH) || (o.local && !inL) {
			continue
		}
		r := row{}
		switch {
		case inL && inH:
			r.s, r.where = l, "both"
			if h.MTime > l.MTime {
				r.s.MTime = h.MTime
			}
			if h.Title != "" {
				r.s.Title = h.Title
			}
			switch classify(l, &h, local, hub) {
			case "same":
				r.state = "synced"
			case "ahead":
				r.state = "local ahead → push"
			case "behind":
				r.state = "hub ahead → pull"
			default:
				r.state = "DIVERGED"
			}
		case inL:
			r.s, r.where, r.state = l, "local", "only local → push"
		default:
			r.s, r.where, r.state = h, "hub", "only hub → pull"
		}
		if inH {
			r.sig = sigStatus(cfg, project, h)
		}
		if o.q != "" && !strings.Contains(strings.ToLower(r.s.Title+" "+r.s.First), strings.ToLower(o.q)) {
			continue
		}
		rows = append(rows, r)
	}
	sc.done()
	sort.Slice(rows, func(i, j int) bool { return rows[i].s.MTime > rows[j].s.MTime })
	fmt.Printf("project %q — %d local, %d on hub, %d shown   (machine: %s)\n", project, len(lm), len(hm), len(rows), cfg.machineName())
	if len(rows) == 0 {
		return
	}
	fmt.Printf("%3s  %-11s %5s %6s  %-8s  %-19s %-9s %s\n", "#", "updated", "turns", "size", "id", "state", "signature", "title")
	for i, r := range rows {
		id := trunc(r.s.ID, 8)
		if o.full {
			id = r.s.ID
		}
		label := r.s.Title
		if label == "" {
			label = trunc(r.s.First, 60)
		} else if r.s.First != "" && !strings.HasPrefix(r.s.First, label) {
			label += " — " + trunc(r.s.First, 50)
		}
		sig := r.sig
		if sig == "" {
			sig = "-"
		}
		fmt.Println(trunc(fmt.Sprintf("%3d  %-11s %5d %6s  %-8s  %-19s %-9s %s", i+1, time.Unix(int64(r.s.MTime), 0).Format("01-02 15:04"), r.s.Turns, human(r.s.Size), id, r.state, sig, label), 220))
	}
	fmt.Println("\nUse the id with: ferry pull <id>   ferry push <id>   ferry rm <id>   (a unique prefix is enough; --full shows whole ids)")
}

func sides(cl *Client, project, localDir string) (local, hub side) {
	os.MkdirAll(localDir, 0o755)
	local = side{
		list:   func(g string) []Session { return scanSessions(localDir, g) },
		prefix: func(id string, n int64) (string, error) { return prefixHash(filepath.Join(localDir, id+".jsonl"), n) },
	}
	hub = side{
		list: func(g string) []Session {
			r, err := cl.sessions(project, g)
			if err != nil {
				die("%v", err)
			}
			return r
		},
		prefix: func(id string, n int64) (string, error) { return cl.prefix(project, id, n) },
	}
	return
}

// resolveConflict returns "src", "dst", "both" or "skip".
func resolveConflict(o *opts, push bool, desc string) string {
	toSide := func(local bool) string { // does the winner equal the source?
		if local == push {
			return "src"
		}
		return "dst"
	}
	switch o.resolve {
	case "local":
		return toSide(true)
	case "hub":
		return toSide(false)
	case "both":
		return "both"
	case "skip":
		return "skip"
	case "":
	default:
		die("--resolve must be local, hub, both or skip")
	}
	fmt.Println("  !", desc)
	switch choose("    [l]ocal wins · [h]ub wins · [b]oth (loser kept as a .conflict- copy) · [s]kip", "lhbs", 's') {
	case 'l':
		return toSide(true)
	case 'h':
		return toSide(false)
	case 'b':
		return "both"
	}
	return "skip"
}

func cmdSync(verb string, args []string) {
	push := verb == "push"
	var o opts
	ids := parseArgs(flagsFor(verb, &o), args)
	cfg, cl := mustClient()
	cwd, _ := os.Getwd()
	project := resolveProject(cfg, cl, cwd, o.p)
	localDir := localProjectDir(cwd)
	local, hub := sides(cl, project, localDir)
	src, dst := local, hub
	if !push {
		src, dst = hub, local
	}
	if o.dry {
		fmt.Println("(dry run: nothing will be changed)")
	}

	if !o.noSessions {
		syncSessions(cfg, &o, cl, project, localDir, push, src, dst, ids)
	}
	for _, kind := range []string{"memory", "files", "user"} {
		var flagv string
		switch kind {
		case "memory":
			flagv = o.memory
		case "files":
			flagv = o.files
		case "user":
			flagv = o.user
		}
		want := false
		switch flagv {
		case "yes":
			want = true
		case "no":
		case "":
			label := map[string]string{
				"memory": "the project's memory folder",
				"files":  "project CLAUDE.md / AGENTS.md / .claude/ files",
				"user":   "your user config (~/.claude CLAUDE.md, skills, agents, commands)",
			}[kind]
			want = confirm(fmt.Sprintf("\nAlso %s %s?", verb, label), cfg.syncDefault(kind))
		default:
			die("--%s must be yes or no", kind)
		}
		if want {
			syncBundle(cfg, &o, cl, kind, project, cwd, localDir, push)
		}
	}
}

func syncSessions(cfg *Config, o *opts, cl *Client, project, localDir string, push bool, src, dst side, ids []string) {
	g := ""
	if push {
		g = o.g
	}
	rows := filterQ(src.list(g), o.q)
	if !push && o.g != "" {
		rows = filterQ(src.list(o.g), o.q)
	}
	dm := map[string]Session{}
	for _, d := range dst.list("") {
		dm[d.ID] = d
	}
	mk := map[string]string{}
	sc := newScanner(len(rows))
	for _, r := range rows {
		var dp *Session
		if d, ok := dm[r.ID]; ok {
			dp = &d
		}
		mk[r.ID] = classify(r, dp, src, dst)
		sc.tick()
	}
	sc.done()
	var chosen []Session
	switch {
	case len(ids) > 0:
		for _, id := range ids {
			var m []Session
			for _, r := range rows {
				if strings.HasPrefix(r.ID, id) {
					m = append(m, r)
				}
			}
			if len(m) != 1 {
				die("'%s' matches %d sessions on the source side", id, len(m))
			}
			chosen = append(chosen, m[0])
		}
	case o.all:
		chosen = rows
	default:
		if len(rows) == 0 {
			fmt.Println("no sessions on the source side")
			return
		}
		disp := map[string]string{}
		for _, r := range rows {
			disp[r.ID] = mk[r.ID]
			if !push {
				if st := sigStatus(cfg, project, r); st != "" {
					disp[r.ID] += " sig:" + st
				}
			}
		}
		chosen = pick(rows, disp, map[bool]string{true: "push", false: "pull"}[push])
	}
	if len(chosen) == 0 {
		fmt.Println("no sessions selected")
		return
	}
	var okN, skipN, failN, wouldN int
	var bytes int64
	started := time.Now()
	for i, s := range chosen {
		label := s.Title
		if label == "" {
			label = trunc(s.First, 60)
		}
		fmt.Printf("\n[%d/%d] • %s  %s  [%s]\n", i+1, len(chosen), trunc(s.ID, 8), label, mk[s.ID])
		var dp *Session
		if d, ok := dm[s.ID]; ok {
			dp = &d
		}
		keep := false
		switch mk[s.ID] {
		case "same":
			fmt.Println("  already in sync")
			skipN++
			continue
		case "new", "ahead":
		case "behind":
			if o.dry {
				fmt.Println("  would ask: destination is ahead of the source copy")
				skipN++
				continue
			}
			switch resolveConflict(o, push, fmt.Sprintf("the destination copy is AHEAD of the source (%s vs %s): transferring would roll it back", human(dp.Size), human(s.Size))) {
			case "skip", "dst":
				fmt.Println("  skipped")
				skipN++
				continue
			case "both":
				keep = true
			}
		default: // DIVERGED
			if o.dry {
				fmt.Println("  would ask: both sides changed")
				skipN++
				continue
			}
			switch resolveConflict(o, push, "DIVERGED: both sides have changes the other lacks") {
			case "skip", "dst":
				fmt.Println("  skipped")
				skipN++
				continue
			case "both":
				keep = true
			}
		}
		allowUnsigned := o.allowUnsigned
		if !push && cfg.SignKey != "" {
			switch st := sigStatus(cfg, project, s); st {
			case "ok":
			case "unsigned":
				if !allowUnsigned {
					if o.dry {
						fmt.Println("  would ask: the hub copy is not signed")
						skipN++
						continue
					}
					if !confirm("  the hub copy is NOT signed, so it could have been changed by anyone with hub access. Install anyway?", false) {
						fmt.Println("  skipped")
						skipN++
						continue
					}
					allowUnsigned = true
				}
			default:
				fmt.Printf("  REFUSED: signature check failed (%s). The hub copy was not made with your key or was altered.\n", st)
				failN++
				continue
			}
		}
		// live-session guard: the file that would be written or read while a Claude may be appending
		live := s.MTime
		if !push && dp != nil {
			live = dp.MTime
		}
		if age := time.Since(time.Unix(int64(live), 0)); age < 60*time.Second && !o.forceLive {
			if o.dry {
				fmt.Printf("  would ask: modified %ds ago, may still be running\n", int(age.Seconds()))
				skipN++
				continue
			}
			if !confirm(fmt.Sprintf("  this session was modified %ds ago and may still be running. Continue?", int(age.Seconds())), false) {
				fmt.Println("  skipped")
				skipN++
				continue
			}
		}
		if o.dry {
			fmt.Printf("  would %s (%s)\n", map[bool]string{true: "push", false: "pull"}[push], human(s.Size))
			wouldN++
			continue
		}
		var err error
		if push {
			err = pushSession(cfg, cl, project, localDir, s, dp, keep)
		} else {
			err = pullSession(cfg, cl, project, localDir, s, keep, allowUnsigned)
		}
		if err != nil {
			fmt.Println("  FAILED:", err)
			skipN++
			continue
		}
		okN++
		bytes += s.Size
		fmt.Printf("  %sed %s%s\n", verbOf(push), human(s.Size), map[bool]string{true: " (other copy kept as .conflict-…)", false: ""}[keep])
	}
	if o.dry {
		fmt.Printf("\n%s (dry run): %d would transfer, %d need a decision or are in sync\n", verbOf(push), wouldN, skipN)
		return
	}
	if push && okN > 0 && cfg.SignKey == "" {
		fmt.Println("\nnote: pushed UNSIGNED (no signing key on this machine). Run `ferry key new` to sign pushes.")
	}
	fmt.Printf("\n%s: %d done, %d skipped, %d failed · %s in %s\n", verbOf(push), okN, skipN, failN, human(bytes), time.Since(started).Round(100*time.Millisecond))
}

func verbOf(push bool) string {
	if push {
		return "push"
	}
	return "pull"
}

func pushSession(cfg *Config, cl *Client, project, localDir string, s Session, dp *Session, keep bool) error {
	match := "none"
	if dp != nil {
		match = dp.SHA
	}
	sha, err := fileSHA(filepath.Join(localDir, s.ID+".jsonl")) // fresh hash: the session may have grown since listing
	if err != nil {
		return err
	}
	hdr := map[string]string{"If-Match": match, "X-Ferry-SHA": sha}
	if cfg.SignKey != "" {
		hdr["X-Ferry-Sig"] = signMsg(cfg.SignKey, sessionMsg(project, s.ID, sha))
		hdr["X-Ferry-KeyID"] = keyID(cfg.SignKey)
	}
	path := fmt.Sprintf("/api/projects/%s/sessions/%s", project, s.ID)
	if keep {
		path += "?keep=1"
	}
	rels := []string{s.ID + ".jsonl", s.ID}
	p := newProgress(tarSize(localDir, rels))
	defer p.finish()
	return cl.putTar(path, hdr, func(w io.Writer) error {
		return writeTar(countWriter{w, p}, localDir, rels)
	})
}

func pullSession(cfg *Config, cl *Client, project, localDir string, s Session, keep, allowUnsigned bool) error {
	resp, err := cl.do("GET", fmt.Sprintf("/api/projects/%s/sessions/%s/tar", project, s.ID), nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	total, _ := strconv.ParseInt(resp.Header.Get("X-Ferry-Size"), 10, 64)
	p := newProgress(total)
	defer p.finish()
	verify := func(stage string, _ []string) error {
		got, err := fileSHA(filepath.Join(stage, s.ID+".jsonl"))
		if err != nil {
			return fmt.Errorf("%w: archive has no %s.jsonl", errIntegrity, s.ID)
		}
		if got != resp.Header.Get("X-Ferry-SHA") || got != s.SHA {
			return fmt.Errorf("%w: downloaded content does not match the hub's listing (changed meanwhile, or corrupted); run again", errIntegrity)
		}
		if cfg.SignKey == "" {
			return nil
		}
		sig, kid := resp.Header.Get("X-Ferry-Sig"), resp.Header.Get("X-Ferry-KeyID")
		if sig == "" {
			if allowUnsigned {
				return nil
			}
			return fmt.Errorf("refusing unsigned content")
		}
		if kid != keyID(cfg.SignKey) || !verifyMsg(cfg.SignKey, sessionMsg(project, s.ID, got), sig) {
			return fmt.Errorf("signature check failed: content was not signed with your key")
		}
		return nil
	}
	_, err = extractStaged(countReader{resp.Body, p}, localDir, keep, func(n string) bool { return n == s.ID+".jsonl" || strings.HasPrefix(n, s.ID+"/") }, verify)
	return err
}

// ---------- extras: memory / project files / user config ----------

func gitTracked(cwd string) map[string]bool {
	out, err := exec.Command("git", "-C", cwd, "ls-files", "-z").Output()
	m := map[string]bool{}
	if err != nil {
		return m
	}
	for _, f := range strings.Split(string(out), "\x00") {
		if f != "" {
			m[f] = true
		}
	}
	return m
}

func syncBundle(cfg *Config, o *opts, cl *Client, kind, project, cwd, localDir string, push bool) {
	var root string
	var allow func(string) bool
	switch kind {
	case "memory":
		root, allow = filepath.Join(localDir, "memory"), allowMemory
	case "files":
		root, allow = cwd, allowProjectFile
		tracked := gitTracked(cwd)
		a := allowProjectFile
		allow = func(rel string) bool { return a(rel) && !tracked[rel] }
	case "user":
		h, _ := os.UserHomeDir()
		root, allow = filepath.Join(h, ".claude"), allowUserFile
	}
	proj := project
	if kind == "user" {
		proj = ""
	}
	fmt.Printf("\n== %s ==\n", kind)
	skipped = nil
	lm := manifest(root, allow)
	for _, s := range skipped {
		fmt.Println("  ! skipped symlink:", s)
	}
	hm, err := cl.manifest(kind, proj)
	if err != nil {
		fmt.Println("  FAILED:", err)
		return
	}
	srcM, dstM := lm, hm
	if !push {
		srcM, dstM = hm, lm
	}
	dmap := map[string]FileInfo{}
	for _, f := range dstM {
		dmap[f.Path] = f
	}
	var newF, diffF []FileInfo
	for _, f := range srcM {
		if !push && !allow(f.Path) { // when pulling, never write paths the local allowlist (incl. git-tracked skip) rejects
			continue
		}
		d, ok := dmap[f.Path]
		switch {
		case !ok:
			newF = append(newF, f)
		case d.SHA != f.SHA:
			diffF = append(diffF, f)
		}
	}
	if len(newF)+len(diffF) == 0 {
		fmt.Println("  in sync")
		return
	}
	for _, f := range newF {
		fmt.Printf("  + %s (new on destination)\n", f.Path)
	}
	for _, f := range diffF {
		d := dmap[f.Path]
		rel := "source is newer"
		if f.MTime < d.MTime {
			rel = "DESTINATION is newer"
		}
		fmt.Printf("  ~ %s (differs; %s)\n", f.Path, rel)
	}
	if o.dry {
		fmt.Println("  (dry run)")
		return
	}
	var paths []string
	keep := false
	if len(newF) > 0 && confirm(fmt.Sprintf("  copy %d new file(s)?", len(newF)), true) {
		for _, f := range newF {
			paths = append(paths, f.Path)
		}
	}
	if len(diffF) > 0 {
		switch resolveConflict(o, push, fmt.Sprintf("%d file(s) differ between the two sides", len(diffF))) {
		case "src":
			for _, f := range diffF {
				paths = append(paths, f.Path)
			}
		case "both":
			keep = true
			for _, f := range diffF {
				paths = append(paths, f.Path)
			}
		}
	}
	// pulling: only install files whose signature checks out against this machine's key
	srcBy := map[string]FileInfo{}
	for _, f := range srcM {
		srcBy[f.Path] = f
	}
	if !push && cfg.SignKey != "" {
		var okP, unsigned []string
		for _, p := range paths {
			switch st := fileSigStatus(cfg, kind, proj, srcBy[p]); st {
			case "ok":
				okP = append(okP, p)
			case "unsigned":
				unsigned = append(unsigned, p)
			default:
				fmt.Printf("  REFUSED %s: signature check failed (%s)\n", p, st)
			}
		}
		paths = okP
		if len(unsigned) > 0 {
			if o.allowUnsigned || confirm(fmt.Sprintf("  %d file(s) on the hub are NOT signed (anyone with hub access could have changed them). Install anyway?", len(unsigned)), false) {
				paths = append(paths, unsigned...)
			}
		}
	}
	if len(paths) == 0 {
		fmt.Println("  nothing transferred")
		return
	}
	if push {
		q := "?project=" + proj
		if keep {
			q += "&keep=1"
		}
		err = cl.putTar("/api/bundle/"+kind+q, nil, func(w io.Writer) error { return writeTar(w, root, paths) })
		if err == nil { // integrity: read the hub's manifest back and compare every pushed file
			var back []FileInfo
			if back, err = cl.manifest(kind, proj); err == nil {
				got := map[string]string{}
				for _, f := range back {
					got[f.Path] = f.SHA
				}
				var sigs []map[string]string
				for _, p := range paths {
					if got[p] != srcBy[p].SHA {
						err = fmt.Errorf("%w: %s on the hub does not match what was sent", errIntegrity, p)
						break
					}
					if cfg.SignKey != "" {
						sigs = append(sigs, map[string]string{"path": p, "sha": srcBy[p].SHA, "sig": signMsg(cfg.SignKey, fileMsg(kind, proj, p, srcBy[p].SHA))})
					}
				}
				if err == nil && len(sigs) > 0 {
					b, _ := json.Marshal(map[string]any{"keyid": keyID(cfg.SignKey), "files": sigs})
					var resp *http.Response
					if resp, err = cl.do("PUT", "/api/bundle/"+kind+"/sigs?project="+url.QueryEscape(proj), bytes.NewReader(b), nil); err == nil {
						resp.Body.Close()
					}
				}
			}
		}
	} else {
		var rc io.ReadCloser
		rc, err = cl.fetchBundle(kind, proj, paths)
		if err == nil {
			_, err = extractStaged(rc, root, keep, allow, func(stage string, written []string) error {
				for _, n := range written {
					got, e := fileSHA(filepath.Join(stage, filepath.FromSlash(n)))
					if e != nil || got != srcBy[n].SHA {
						return fmt.Errorf("%w: %s does not match the hub's listing", errIntegrity, n)
					}
				}
				return nil
			})
			rc.Close()
		}
	}
	if err != nil {
		fmt.Println("  FAILED:", err)
		return
	}
	fmt.Printf("  %sed %d file(s)\n", verbOf(push), len(paths))
	if push && cfg.SignKey == "" {
		fmt.Println("  (unsigned: run `ferry key new` to sign pushes)")
	}
}

func cmdInit(args []string) {
	fs := newFlags("init")
	hubURL := fs.String("hub-url", "", "")
	tok := fs.String("token", "", "")
	machine := fs.String("machine", "", "name recorded in the hub audit log (default: hostname)")
	sign := fs.Bool("sign", false, "create a signing key if this machine has none")
	parseArgs(fs, args)
	c := loadConfig()
	if *hubURL == "" {
		*hubURL = ask("Hub URL?", orDefault(c.Hub, "http://localhost:7777"))
	}
	if *tok == "" {
		fmt.Print("Hub token: ")
		s, _ := readLine()
		*tok = s
	}
	c.Hub, c.Token = strings.TrimRight(*hubURL, "/"), *tok
	if *machine != "" {
		c.Machine = *machine
	}
	if *sign && c.SignKey == "" {
		c.SignKey = newKey()
		fmt.Printf("created signing key %s — copy it to your other machines with `ferry key show` / `ferry key import`\n", keyID(c.SignKey))
	}
	if c.Sync == nil {
		c.Sync = []string{"memory"}
	}
	cl := newClient(c)
	if err := cl.ping(); err != nil {
		die("cannot reach the hub with that URL/token: %v", err)
	}
	c.save()
	fmt.Println("saved", configPath(), "— hub reachable.")
}

func orDefault(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func cmdProjects() {
	cfg, cl := mustClient()
	fmt.Println("Mappings (this machine):")
	keys := make([]string, 0)
	for k := range cfg.Projects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %-50s → %s\n", k, cfg.Projects[k])
	}
	ps, err := cl.projects()
	if err != nil {
		die("%v", err)
	}
	fmt.Println("Projects on the hub:")
	for _, p := range ps {
		fmt.Printf("  %-30s %d sessions\n", p.Name, p.Sessions)
	}
}

func cmdMap(args []string) {
	cfg, cl := mustClient()
	cwd, _ := os.Getwd()
	name := ""
	if len(args) > 0 {
		name = args[0]
	} else {
		delete(cfg.Projects, cwd)
		name = resolveProject(cfg, cl, cwd, "")
		return
	}
	if !validName.MatchString(name) {
		die("invalid project name %q", name)
	}
	cfg.Projects[cwd] = name
	cfg.save()
	fmt.Printf("%s → %s\n", cwd, name)
}

func cmdRm(args []string) {
	var o opts
	ids := parseArgs(flagsFor("rm", &o), args)
	if len(ids) != 1 {
		die("usage: ferry rm ID")
	}
	cfg, cl := mustClient()
	cwd, _ := os.Getwd()
	project := resolveProject(cfg, cl, cwd, o.p)
	rows, err := cl.sessions(project, "")
	if err != nil {
		die("%v", err)
	}
	var m []Session
	for _, r := range rows {
		if strings.HasPrefix(r.ID, ids[0]) {
			m = append(m, r)
		}
	}
	if len(m) != 1 {
		die("'%s' matches %d hub sessions", ids[0], len(m))
	}
	if !confirm(fmt.Sprintf("Move hub session %s (%s) to the hub trash?", trunc(m[0].ID, 8), m[0].Title), false) {
		return
	}
	if err := cl.delete(project, m[0].ID); err != nil {
		die("%v", err)
	}
	fmt.Println("moved to trash on the hub")
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Print(usage)
		return
	}
	switch args[0] {
	case "serve":
		runServe(args[1:])
	case "init":
		cmdInit(args[1:])
	case "ls":
		cmdList(args[1:])
	case "push", "pull":
		cmdSync(args[0], args[1:])
	case "rm":
		cmdRm(args[1:])
	case "key":
		cmdKey(args[1:])
	case "join":
		cmdJoin(args[1:])
	case "pair":
		cmdPair(args[1:])
	case "devices":
		cmdDevices(args[1:])
	case "device-export": // internal: used by `ferry join --from` over ssh
		cmdDeviceExport(args[1:])
	case "projects":
		cmdProjects()
	case "map":
		cmdMap(args[1:])
	case "version":
		fmt.Println("ferry", version)
	default:
		die("unknown command %q (try `ferry help`)", args[0])
	}
}
