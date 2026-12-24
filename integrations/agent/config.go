package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// developmentKey is the key of a server that runs without a secret of its own. The matching private key is public.
const developmentKey = "2mlivJbIBZt8lFCIpXEL1/fpKnxpif5UVIKxSveQtXQ="

// Config is local to the lab host. The server cannot read or change it.
type Config struct {
	ServerURL         string `json:"server_url"`
	AgentID           string `json:"agent_id"`
	TokenFile         string `json:"token_file"`
	ServerPublicKey   string `json:"server_public_key"`
	CAFile            string `json:"ca_file"`
	AllowInsecureHTTP bool   `json:"allow_insecure_http"`

	TestsDir      string `json:"tests_dir"`
	AllowlistFile string `json:"allowlist_file"`
	StateFile     string `json:"state_file"`

	Scope Scope `json:"scope"`

	// Execute must be switched on here, by the owner of the host. The default is dry-run.
	Execute           bool `json:"execute"`
	AllowRoot         bool `json:"allow_root"`
	MaxTimeoutSeconds int  `json:"max_timeout_seconds"`
	MaxOutputBytes    int  `json:"max_output_bytes"`
	PollSeconds       int  `json:"poll_seconds"`

	token     string
	publicKey ed25519.PublicKey
	allowed   map[string]string // sha256 -> test id
}

// Scope says on which machines this agent may work. Both lists must match when both are given.
type Scope struct {
	Hostnames []string `json:"hostnames"`
	CIDRs     []string `json:"cidrs"`
}

type allowlist struct {
	Tests []struct {
		ID     string `json:"id"`
		SHA256 string `json:"sha256"`
		Note   string `json:"note"`
	} `json:"tests"`
}

func strictDecode(data []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("trailing data")
	}
	return nil
}

// readTrusted reads a file that decides what may run, and refuses it when other users could change it.
func readTrusted(name string) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is writable by group or others; run chmod go-w on it", name)
	}
	if info.Size() > 1<<20 {
		return nil, fmt.Errorf("%s is larger than 1 MiB", name)
	}
	return os.ReadFile(name)
}

// LoadConfig reads and checks the configuration. Relative paths start at the configuration file.
func LoadConfig(name string) (*Config, error) {
	data, err := readTrusted(name)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	if err := strictDecode(data, cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	base := filepath.Dir(name)
	for _, field := range []*string{&cfg.TokenFile, &cfg.CAFile, &cfg.TestsDir, &cfg.AllowlistFile, &cfg.StateFile} {
		if *field != "" && !filepath.IsAbs(*field) {
			*field = filepath.Join(base, *field)
		}
	}
	if err := cfg.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return cfg, nil
}

func (c *Config) check() error {
	server, err := url.Parse(c.ServerURL)
	if err != nil || server.Host == "" {
		return errors.New("server_url is not a URL")
	}
	switch server.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(server.Hostname())
		loopback := server.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
		if !loopback && !c.AllowInsecureHTTP {
			return errors.New("server_url uses http; use https, or set allow_insecure_http for an isolated lab")
		}
	default:
		return errors.New("server_url must use https")
	}
	if c.AgentID == "" || c.TokenFile == "" || c.TestsDir == "" || c.AllowlistFile == "" || c.StateFile == "" {
		return errors.New("agent_id, token_file, tests_dir, allowlist_file and state_file are required")
	}
	if len(c.Scope.Hostnames) == 0 {
		return errors.New("scope.hostnames is empty; name the lab hosts this agent may run on")
	}
	for _, pattern := range c.Scope.Hostnames {
		if _, err := path.Match(pattern, "x"); err != nil {
			return fmt.Errorf("scope.hostnames: bad pattern %q", pattern)
		}
		if strings.Trim(pattern, "*?") == "" {
			return errors.New("scope.hostnames must not match every host")
		}
	}
	for _, cidr := range c.Scope.CIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("scope.cidrs: %w", err)
		}
	}
	key, err := base64.StdEncoding.DecodeString(c.ServerPublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("server_public_key must be the base64 Ed25519 key shown by the platform")
	}
	if c.ServerPublicKey == developmentKey {
		return errors.New("server_public_key belongs to the published development secret, so anybody could sign jobs; " +
			"give the server a secret of its own with 'ptp init'")
	}
	c.publicKey = key
	limit(&c.MaxTimeoutSeconds, 60, 600)
	limit(&c.MaxOutputBytes, 64<<10, 1<<20)
	limit(&c.PollSeconds, 10, 3600)

	token, err := readTrusted(c.TokenFile)
	if err != nil {
		return err
	}
	c.token = strings.TrimSpace(string(token))
	if c.token == "" {
		return errors.New("the token file is empty")
	}
	return c.loadAllowlist()
}

func limit(value *int, fallback, most int) {
	if *value <= 0 {
		*value = fallback
	}
	if *value > most {
		*value = most
	}
}

func (c *Config) loadAllowlist() error {
	data, err := readTrusted(c.AllowlistFile)
	if err != nil {
		return err
	}
	var list allowlist
	if err := strictDecode(data, &list); err != nil {
		return fmt.Errorf("%s: %w", c.AllowlistFile, err)
	}
	c.allowed = map[string]string{}
	for _, test := range list.Tests {
		if len(test.SHA256) != 64 || test.ID == "" {
			return fmt.Errorf("%s: every entry needs id and sha256", c.AllowlistFile)
		}
		c.allowed[strings.ToLower(test.SHA256)] = test.ID
	}
	return nil
}

func (c *Config) maxTimeout() time.Duration {
	return time.Duration(c.MaxTimeoutSeconds) * time.Second
}
