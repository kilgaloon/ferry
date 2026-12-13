package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func installService(dir string, port int, bind string, ui bool, cert, key string, dry bool) {
	exe, err := os.Executable()
	if err != nil {
		die("%v", err)
	}
	args := []string{"serve", "--dir", dir, "--port", strconv.Itoa(port), "--bind", bind}
	if ui {
		args = append(args, "--ui")
	}
	if cert != "" {
		args = append(args, "--tls-cert", cert, "--tls-key", key)
	}
	home, _ := os.UserHomeDir()
	var path, content string
	var cmds [][]string
	switch runtime.GOOS {
	case "linux":
		path = filepath.Join(home, ".config/systemd/user/ferry.service")
		content = fmt.Sprintf("[Unit]\nDescription=ferry hub\nAfter=network-online.target\n\n[Service]\nExecStart=%s %s\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n", exe, strings.Join(args, " "))
		cmds = [][]string{{"systemctl", "--user", "daemon-reload"}, {"systemctl", "--user", "enable", "--now", "ferry.service"}}
	case "darwin":
		path = filepath.Join(home, "Library/LaunchAgents/io.ferry.hub.plist")
		var pa strings.Builder
		for _, a := range append([]string{exe}, args...) {
			pa.WriteString("    <string>" + a + "</string>\n")
		}
		content = fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n  <key>Label</key><string>io.ferry.hub</string>\n  <key>ProgramArguments</key><array>\n%s  </array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n</dict></plist>\n", pa.String())
		cmds = [][]string{{"launchctl", "load", "-w", path}}
	default:
		die("--install is supported on linux (systemd) and macOS (launchd) only")
	}
	fmt.Printf("service file: %s\n%s\n", path, content)
	for _, c := range cmds {
		fmt.Println("would run:", strings.Join(c, " "))
	}
	if dry {
		return
	}
	if !confirm("Install and start this service now?", false) {
		return
	}
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		die("%v", err)
	}
	for _, c := range cmds {
		cmd := exec.Command(c[0], c[1:]...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			die("%s: %v", strings.Join(c, " "), err)
		}
	}
	fmt.Println("installed. NOTE: the token is printed on first foreground start; run `ferry serve --dir", dir, "--new-token` once if you have not seen it.")
}
