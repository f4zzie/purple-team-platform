package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Envelope is what the server sends. Payload is signed as a whole.
type Envelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// Job names a test by id and digest. There is deliberately no field for a command: decoding is
// strict, so a payload that carries one is rejected as malformed.
type Job struct {
	Version          int            `json:"v"`
	JobID            string         `json:"job_id"`
	AgentID          string         `json:"agent_id"`
	RunID            string         `json:"run_id"`
	TestID           string         `json:"test_id"`
	DefinitionSHA256 string         `json:"definition_sha256"`
	Marker           string         `json:"marker"`
	Mode             string         `json:"mode"`
	IssuedAt         time.Time      `json:"issued_at"`
	ExpiresAt        time.Time      `json:"expires_at"`
	Authorization    *Authorization `json:"authorization"`
}

// Authorization is the written permission for a real execution.
type Authorization struct {
	ID         string    `json:"id"`
	IssuedBy   string    `json:"issued_by"`
	Statement  string    `json:"statement"`
	Targets    []string  `json:"targets"`
	Techniques []string  `json:"techniques"`
	NotBefore  time.Time `json:"not_before"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Definition is a test installed on this host.
type Definition struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Technique      string   `json:"technique"`
	Platform       string   `json:"platform"`
	Kind           string   `json:"kind"`
	Command        []string `json:"command"`
	Cleanup        []string `json:"cleanup"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

// Refusal explains why a job was not run. Code is stable and is reported to the server.
type Refusal struct {
	Code   string
	Detail string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Detail }

func refuse(code, format string, args ...any) *Refusal {
	return &Refusal{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// Host is what the policy needs to know about this machine.
type Host struct {
	Name     string
	IPs      []net.IP
	Platform string
	IsRoot   bool
}

const (
	maxJobLifetime = time.Hour
	clockTolerance = 2 * time.Minute
)

var (
	markerPattern = regexp.MustCompile(`^ptp-[0-9a-f]{12}$`)
	testIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,79}$`)
	placeholder   = regexp.MustCompile(`\{[^{}]*\}`)
)

// OpenJob checks the signature first and decodes afterwards.
func OpenJob(envelope Envelope, key ed25519.PublicKey) (*Job, *Refusal) {
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return nil, refuse("malformed", "payload is not base64")
	}
	signature, err := base64.StdEncoding.DecodeString(envelope.Signature)
	if err != nil || !ed25519.Verify(key, payload, signature) {
		return nil, refuse("bad_signature", "the job is not signed with the pinned server key")
	}
	job := &Job{}
	if err := strictDecode(payload, job); err != nil {
		return nil, refuse("malformed", "payload: %v", err)
	}
	return job, nil
}

// Decide applies every local rule. It returns the definition and whether it may really be executed.
func Decide(job *Job, cfg *Config, host Host, seen func(string) bool, now time.Time) (*Definition, bool, *Refusal) {
	if job.Version != 1 {
		return nil, false, refuse("malformed", "unknown payload version %d", job.Version)
	}
	if job.JobID == "" || job.AgentID != cfg.AgentID {
		return nil, false, refuse("wrong_agent", "the job is addressed to agent %q", job.AgentID)
	}
	if job.Mode != "dry_run" && job.Mode != "execute" {
		return nil, false, refuse("malformed", "unknown mode %q", job.Mode)
	}
	if now.Add(clockTolerance).Before(job.IssuedAt) {
		return nil, false, refuse("not_yet_valid", "the job is dated in the future")
	}
	if !now.Before(job.ExpiresAt) || job.ExpiresAt.Sub(job.IssuedAt) > maxJobLifetime {
		return nil, false, refuse("expired", "the job is no longer valid or its lifetime is too long")
	}
	if seen(job.JobID) {
		return nil, false, refuse("replayed", "job %s was already handled", job.JobID)
	}
	if !markerPattern.MatchString(job.Marker) {
		return nil, false, refuse("malformed", "the marker has the wrong format")
	}
	if refusal := checkScope(cfg.Scope, host); refusal != nil {
		return nil, false, refusal
	}
	definition, refusal := loadDefinition(job, cfg, host)
	if refusal != nil {
		return nil, false, refusal
	}
	if job.Mode == "dry_run" {
		return definition, false, nil
	}
	if refusal := checkAuthorization(job.Authorization, definition, host, now); refusal != nil {
		return nil, false, refusal
	}
	if !cfg.Execute {
		return definition, false, nil // the local switch wins: report a dry run
	}
	if host.IsRoot && !cfg.AllowRoot {
		return nil, false, refuse("runs_as_root", "start the agent as an ordinary user, or set allow_root")
	}
	return definition, true, nil
}

func checkScope(scope Scope, host Host) *Refusal {
	name := strings.ToLower(host.Name)
	short, _, _ := strings.Cut(name, ".")
	matched := false
	for _, pattern := range scope.Hostnames {
		pattern = strings.ToLower(pattern)
		full, _ := path.Match(pattern, name)
		part, _ := path.Match(pattern, short)
		matched = matched || full || part
	}
	if !matched {
		return refuse("out_of_scope", "host %q is not in the local scope", host.Name)
	}
	if len(scope.CIDRs) == 0 {
		return nil
	}
	for _, cidr := range scope.CIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		for _, ip := range host.IPs {
			if network.Contains(ip) {
				return nil
			}
		}
	}
	return refuse("out_of_scope", "no address of this host is in the local scope")
}

func loadDefinition(job *Job, cfg *Config, host Host) (*Definition, *Refusal) {
	digest := strings.ToLower(job.DefinitionSHA256)
	allowedID, ok := cfg.allowed[digest]
	if !ok || allowedID != job.TestID {
		return nil, refuse("not_allowed", "test %q with digest %.12s... is not on the local allow-list", job.TestID, digest)
	}
	if !testIDPattern.MatchString(job.TestID) {
		return nil, refuse("malformed", "the test id has the wrong format")
	}
	data, err := readTrusted(filepath.Join(cfg.TestsDir, job.TestID+".json"))
	if err != nil {
		return nil, refuse("not_installed", "%v", err)
	}
	// The digest is taken from the bytes that are decoded below, so the file cannot change in between.
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != digest {
		return nil, refuse("digest_mismatch", "the installed definition of %q differs from the approved one", job.TestID)
	}
	definition := &Definition{}
	if err := strictDecode(data, definition); err != nil {
		return nil, refuse("invalid_definition", "%v", err)
	}
	if err := definition.check(job.TestID); err != nil {
		return nil, refuse("invalid_definition", "%v", err)
	}
	if definition.Platform != host.Platform {
		return nil, refuse("wrong_platform", "the test is for %s, this host runs %s", definition.Platform, host.Platform)
	}
	return definition, nil
}

func (d *Definition) check(id string) error {
	if d.ID != id {
		return fmt.Errorf("the file defines %q", d.ID)
	}
	if d.Kind != "discovery" {
		return fmt.Errorf("kind %q is not supported; this agent runs discovery tests only", d.Kind)
	}
	for _, argv := range [][]string{d.Command, d.Cleanup} {
		if len(argv) == 0 {
			continue
		}
		if !isAbsolute(argv[0]) || placeholder.MatchString(argv[0]) {
			return fmt.Errorf("the program must be an absolute path")
		}
		for _, arg := range argv {
			for _, name := range placeholder.FindAllString(arg, -1) {
				if name != "{marker}" {
					return fmt.Errorf("unknown placeholder %s", name)
				}
			}
		}
	}
	if len(d.Command) == 0 {
		return fmt.Errorf("the command is empty")
	}
	return nil
}

// isAbsolute accepts the notation of the test's own platform, so that definitions can be checked anywhere.
func isAbsolute(name string) bool {
	return strings.HasPrefix(name, "/") || regexp.MustCompile(`^[A-Za-z]:\\`).MatchString(name)
}

func checkAuthorization(auth *Authorization, definition *Definition, host Host, now time.Time) *Refusal {
	if auth == nil || auth.ID == "" || auth.IssuedBy == "" {
		return refuse("not_authorized", "a real execution needs a signed authorisation")
	}
	if now.Before(auth.NotBefore) || !now.Before(auth.ExpiresAt) {
		return refuse("authorization_expired", "authorisation %s is not valid now", auth.ID)
	}
	target := false
	short, _, _ := strings.Cut(strings.ToLower(host.Name), ".")
	for _, name := range auth.Targets {
		wanted, _, _ := strings.Cut(strings.ToLower(name), ".")
		target = target || (wanted != "" && wanted == short)
	}
	if !target {
		return refuse("target_not_authorized", "authorisation %s does not name host %q", auth.ID, host.Name)
	}
	for _, technique := range auth.Techniques {
		if technique == definition.Technique || strings.HasPrefix(definition.Technique, technique+".") {
			return nil
		}
	}
	return refuse("technique_not_authorized", "authorisation %s does not cover %s", auth.ID, definition.Technique)
}

// LocalPlatform names this system the way definitions do.
func LocalPlatform() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}
