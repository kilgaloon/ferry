package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	base, token, machine string
	http                 *http.Client
}

func newClient(cfg *Config) *Client {
	return &Client{base: strings.TrimRight(cfg.Hub, "/"), token: cfg.Token, machine: cfg.machineName(), http: &http.Client{Timeout: 30 * time.Minute}}
}

func (c *Client) do(method, path string, body io.Reader, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("X-Ferry-Machine", c.machine)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("hub %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func (c *Client) getJSON(path string, out any) error {
	resp, err := c.do("GET", path, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) ping() error {
	var o map[string]string
	return c.getJSON("/api/ping", &o)
}

func (c *Client) projects() (out []struct {
	Name     string `json:"name"`
	Sessions int    `json:"sessions"`
}, err error) {
	err = c.getJSON("/api/projects", &out)
	return
}

func (c *Client) sessions(project, g string) ([]Session, error) {
	var out []Session
	p := "/api/projects/" + project + "/sessions"
	if g != "" {
		p += "?g=" + url.QueryEscape(g)
	}
	return out, c.getJSON(p, &out)
}

func (c *Client) prefix(project, id string, n int64) (string, error) {
	var o struct {
		SHA string `json:"sha"`
	}
	err := c.getJSON(fmt.Sprintf("/api/projects/%s/sessions/%s/hash?n=%d", project, id, n), &o)
	return o.SHA, err
}

func (c *Client) delete(project, id string) error {
	resp, err := c.do("DELETE", "/api/projects/"+project+"/sessions/"+id, nil, nil)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func (c *Client) manifest(kind, project string) ([]FileInfo, error) {
	var out []FileInfo
	return out, c.getJSON("/api/bundle/"+kind+"/manifest?project="+url.QueryEscape(project), &out)
}

func (c *Client) fetchBundle(kind, project string, paths []string) (io.ReadCloser, error) {
	b, _ := json.Marshal(map[string]any{"paths": paths})
	resp, err := c.do("POST", "/api/bundle/"+kind+"/fetch?project="+url.QueryEscape(project), bytes.NewReader(b), nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// putTar streams a tar produced by write to the hub.
func (c *Client) putTar(path string, hdr map[string]string, write func(io.Writer) error) error {
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(write(pw)) }()
	resp, err := c.do("PUT", path, pr, hdr)
	if err != nil {
		pr.CloseWithError(err)
		return err
	}
	resp.Body.Close()
	return nil
}
