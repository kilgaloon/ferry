package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

const joinUsage = `ferry join — connect this machine to a hub without copying tokens or keys by hand

  ferry join --from HOST [--machine NAME] [--hub-url URL]   fetch everything over SSH from a machine that already has ferry set up
  ferry join HUB_URL CODE [--machine NAME]                  use a one-time code made by 'ferry pair' on a configured machine

  ferry pair                       (on a configured machine) print a one-time join command, valid for 10 minutes
  ferry devices                    list the machines that can use the hub
  ferry devices revoke NAME        cut one machine off without touching the others
`

func shortHost() string {
	h, _ := os.Hostname()
	return strings.SplitN(h, ".", 2)[0]
}

// ---------- ferry devices ----------

func cmdDevices(args []string) {
	fs := newFlags("devices")
	fs.BoolVar(&yes, "yes", false, "")
	args = parseArgs(fs, args)
	_, cl := mustClient()
	if len(args) >= 1 && args[0] == "revoke" {
		if len(args) != 2 {
			die("usage: ferry devices revoke NAME")
		}
		resp, err := cl.do("DELETE", "/api/devices/"+url.PathEscape(args[1]), nil, nil)
		if err != nil {
			die("%v", err)
		}
		resp.Body.Close()
		fmt.Printf("revoked %q: that machine can no longer use the hub (it can join again with `ferry pair`)\n", args[1])
		return
	}
	var ds []struct {
		Name     string `json:"name"`
		Created  string `json:"created"`
		LastUsed string `json:"lastUsed"`
		Admin    bool   `json:"admin"`
		Current  bool   `json:"current"`
	}
	if err := cl.getJSON("/api/devices", &ds); err != nil {
		die("%v", err)
	}
	fmt.Printf("%-18s %-17s %-17s\n", "device", "created", "last used")
	for _, d := range ds {
		when := func(s string) string {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				return t.Local().Format("2006-01-02 15:04")
			}
			return "-"
		}
		note := ""
		if d.Admin {
			note = "  (original token; rotate with `ferry serve --new-token`)"
		}
		if d.Current {
			note += "  ← this machine"
		}
		fmt.Printf("%-18s %-17s %-17s%s\n", d.Name, when(d.Created), when(d.LastUsed), note)
	}
}

// ---------- ferry pair / join <url> <code> ----------

func cmdPair(args []string) {
	cfg, cl := mustClient()
	code := newPairCode()
	secret, _ := json.Marshal(map[string]string{"signKey": cfg.SignKey})
	body, _ := json.Marshal(map[string]string{"id": pairID(code), "blob": pairSeal(code, secret)})
	resp, err := cl.do("POST", "/api/pair", bytes.NewReader(body), nil)
	if err != nil {
		die("%v", err)
	}
	var ack struct {
		Expires int `json:"expiresInSeconds"`
	}
	json.NewDecoder(resp.Body).Decode(&ack)
	resp.Body.Close()
	fmt.Printf("\nOn the new machine run (valid %s, works once):\n\n  ferry join %s %s\n\n", (time.Duration(ack.Expires) * time.Second).Round(time.Second), cfg.Hub, code)
	if cfg.SignKey == "" {
		fmt.Println("note: this machine has no signing key, so the new one will not get one either (`ferry key new` first if you want signing).")
	}
}

func cmdJoin(args []string) {
	fs := newFlags("join")
	from := fs.String("from", "", "ssh host of a machine that already has ferry configured")
	machine := fs.String("machine", "", "name for this machine (default: hostname)")
	hubURL := fs.String("hub-url", "", "override the hub URL (with --from)")
	remoteFerry := fs.String("remote-ferry", "ferry", "ferry command on the remote machine")
	pos := parseArgs(fs, args)
	name := *machine
	if name == "" {
		name = shortHost()
	}
	old := loadConfig()
	if old.Hub != "" && old.Token != "" && !confirm(fmt.Sprintf("This machine is already configured for %s. Replace that configuration?", old.Hub), false) {
		return
	}
	cfg := &Config{Projects: old.Projects, Machine: name, Sync: []string{"memory"}}
	if cfg.Projects == nil {
		cfg.Projects = map[string]string{}
	}

	switch {
	case *from != "":
		remote := *remoteFerry + " device-export --name " + shellQuote(name)
		if *hubURL != "" {
			remote += " --hub-url " + shellQuote(*hubURL)
		}
		cmd := exec.Command("ssh", *from, remote)
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		if err != nil {
			die("could not fetch the setup from %s over ssh (is ferry installed there and configured?): %v", *from, err)
		}
		var ex struct{ Hub, Token, SignKey, Name string }
		if json.Unmarshal(out, &ex) != nil || ex.Hub == "" || ex.Token == "" {
			die("unexpected answer from %s", *from)
		}
		cfg.Hub, cfg.Token, cfg.SignKey = ex.Hub, ex.Token, ex.SignKey
		if ex.Name != "" {
			cfg.Machine = ex.Name
		}
		// the remote already refused loopback addresses and applied --hub-url
	case len(pos) == 2:
		u := strings.TrimRight(pos[0], "/")
		code := pos[1]
		body, _ := json.Marshal(map[string]string{"id": pairID(code), "name": name})
		resp, err := http.Post(u+"/api/pair/redeem", "application/json", bytes.NewReader(body))
		if err != nil {
			die("cannot reach %s: %v", u, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		if resp.StatusCode != 200 {
			die("pairing failed: %s", strings.TrimSpace(string(raw)))
		}
		var got struct{ Name, Token, Blob string }
		if json.Unmarshal(raw, &got) != nil {
			die("unexpected answer from the hub")
		}
		plain, err := pairOpen(code, got.Blob)
		if err != nil {
			die("could not decrypt the key material: the code does not match")
		}
		var secret struct {
			SignKey string `json:"signKey"`
		}
		json.Unmarshal(plain, &secret)
		cfg.Hub, cfg.Token, cfg.SignKey, cfg.Machine = u, got.Token, secret.SignKey, got.Name
	default:
		fmt.Print(joinUsage)
		os.Exit(2)
	}

	if err := newClient(cfg).ping(); err != nil {
		die("joined, but the hub is not reachable with the new credentials: %v", err)
	}
	cfg.save()
	fmt.Printf("joined %s as %q", cfg.Hub, cfg.Machine)
	if cfg.SignKey != "" {
		fmt.Printf(" — signing key %s imported", keyID(cfg.SignKey))
	}
	fmt.Println(".\nNext: cd into a project and run `ferry ls`.")
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// cmdDeviceExport runs on a configured machine (called by `ferry join --from` over SSH): it mints a new
// device token for the joining machine and prints the connection details as JSON.
func cmdDeviceExport(args []string) {
	fs := newFlags("device-export")
	name := fs.String("name", "", "")
	hubURL := fs.String("hub-url", "", "")
	parseArgs(fs, args)
	cfg, cl := mustClient()
	if *hubURL == "" && isLoopbackURL(cfg.Hub) {
		fmt.Fprintf(os.Stderr, "this machine reaches the hub at %s, which only works here; run join again with --hub-url http://<hub address>:<port>\n", cfg.Hub)
		os.Exit(3)
	}
	body, _ := json.Marshal(map[string]string{"name": *name})
	resp, err := cl.do("POST", "/api/devices", bytes.NewReader(body), nil)
	if err != nil {
		die("%v", err)
	}
	defer resp.Body.Close()
	var got struct{ Name, Token string }
	if json.NewDecoder(resp.Body).Decode(&got) != nil {
		die("bad answer from the hub")
	}
	hub := cfg.Hub
	if *hubURL != "" {
		hub = strings.TrimRight(*hubURL, "/")
	}
	json.NewEncoder(os.Stdout).Encode(map[string]string{"hub": hub, "token": got.Token, "signKey": cfg.SignKey, "name": got.Name})
}
