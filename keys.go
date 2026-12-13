package main

import (
	"fmt"
	"os"
	"strings"
)

const keyUsage = `ferry key — the secret that signs your pushes (never sent to the hub)

  ferry key new [--force]   create a key on this machine
  ferry key show            print the key (to copy to your other machines) and its id
  ferry key import          paste a key from another machine
  ferry key id              print this machine's key id (compare it across machines)
  ferry key remove          forget the key (pushes become unsigned; signed hub data is refused/prompted)

All your machines must share the same key. Copy it yourself (password manager, scp) — not through the hub.
`

func cmdKey(args []string) {
	if len(args) == 0 {
		fmt.Print(keyUsage)
		return
	}
	cfg := loadConfig()
	switch args[0] {
	case "new":
		if cfg.SignKey != "" && !(len(args) > 1 && args[1] == "--force") {
			die("this machine already has key %s; use --force to replace it (existing hub signatures will stop verifying)", keyID(cfg.SignKey))
		}
		cfg.SignKey = newKey()
		cfg.save()
		fmt.Printf("created signing key %s\nCopy it to your other machines: run `ferry key show` here, `ferry key import` there.\n", keyID(cfg.SignKey))
	case "show":
		if cfg.SignKey == "" {
			die("no key on this machine: run `ferry key new`")
		}
		fmt.Fprintln(os.Stderr, "SECRET — anyone with this key can sign as you. Do not paste it into chats or tickets.")
		fmt.Printf("%s\nkey id: %s\n", cfg.SignKey, keyID(cfg.SignKey))
	case "import":
		if cfg.SignKey != "" && !confirm(fmt.Sprintf("replace the existing key %s?", keyID(cfg.SignKey)), false) {
			return
		}
		fmt.Print("Paste the 64-character key: ")
		s, _ := readLine()
		s = strings.ToLower(strings.TrimSpace(s))
		if !keyRe.MatchString(s) {
			die("not a valid key (expected 64 hex characters)")
		}
		cfg.SignKey = s
		cfg.save()
		fmt.Println("imported; key id:", keyID(s))
	case "id":
		if cfg.SignKey == "" {
			fmt.Println("(no key)")
			return
		}
		fmt.Println(keyID(cfg.SignKey))
	case "remove":
		if confirm("forget the signing key on this machine?", false) {
			cfg.SignKey = ""
			cfg.save()
			fmt.Println("removed")
		}
	default:
		fmt.Print(keyUsage)
	}
}
