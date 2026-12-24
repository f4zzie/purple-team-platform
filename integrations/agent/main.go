// Command ptp-agent runs approved discovery tests on a lab host.
//
// The server can only name a test. What the test does is defined by a file on this host, whose digest
// the owner of the host has put on the local allow-list.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const version = "1.0.0"

var uuidPattern = regexp.MustCompile(`^[0-9a-f-]{36}$`)

func main() {
	configPath := flag.String("config", "agent.json", "path of the configuration file")
	once := flag.Bool("once", false, "poll once, handle at most one job and exit")
	digests := flag.String("digests", "", "print allow-list entries for the definitions in this directory and exit")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if *digests != "" {
		if err := printDigests(*digests); err != nil {
			logger.Error("cannot read definitions", "error", err)
			os.Exit(1)
		}
		return
	}
	cfg, err := LoadConfig(*configPath)
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, cfg, *once, logger); err != nil {
		logger.Error("agent stopped", "error", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, cfg *Config, once bool, logger *slog.Logger) error {
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	state, err := OpenState(cfg.StateFile)
	if err != nil {
		return err
	}
	logger.Info("agent started", "version", version, "execute", cfg.Execute, "allowed_tests", len(cfg.allowed))
	for {
		err := pollOnce(ctx, client, cfg, state, logger)
		if once {
			return err
		}
		if err != nil && ctx.Err() == nil {
			logger.Warn("poll failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Duration(cfg.PollSeconds) * time.Second):
		}
	}
}

func pollOnce(ctx context.Context, client *Client, cfg *Config, state *State, logger *slog.Logger) error {
	host := LocalHost()
	hello := map[string]any{
		"version": version, "hostname": host.Name, "platform": host.Platform,
		"execute_enabled": cfg.Execute, "agent_time": time.Now().UTC(),
	}
	envelope, err := client.Poll(ctx, hello)
	if err != nil || envelope == nil {
		return err
	}
	jobID, result, err := Handle(*envelope, cfg, host, state, time.Now().UTC())
	logger.Info("job handled", "job", jobID, "status", result.Status, "reason", result.Reason)
	if err != nil {
		return err
	}
	if jobID == "" {
		return errors.New("job rejected without a usable id: " + result.Reason)
	}
	return client.Report(ctx, jobID, result)
}

// Handle turns an envelope into a result. A job is recorded before it runs, so a crash cannot repeat it.
func Handle(envelope Envelope, cfg *Config, host Host, state *State, now time.Time) (string, Result, error) {
	base := Result{Hostname: host.Name, StartedAt: now, EndedAt: now, AgentTime: now}
	job, refusal := OpenJob(envelope, cfg.publicKey)
	if refusal != nil {
		base.Status, base.Reason, base.Detail = "refused", refusal.Code, refusal.Detail
		return "", base, nil
	}
	if !uuidPattern.MatchString(job.JobID) {
		base.Status, base.Reason, base.Detail = "refused", "malformed", "the job id has the wrong format"
		return "", base, nil
	}
	definition, execute, refusal := Decide(job, cfg, host, state.Seen, now)
	if refusal != nil {
		base.Status, base.Reason, base.Detail = "refused", refusal.Code, refusal.Detail
		return job.JobID, base, nil
	}
	if err := state.Add(job.JobID, job.ExpiresAt); err != nil {
		base.Status, base.Reason, base.Detail = "refused", "state_error", "the job could not be recorded"
		return job.JobID, base, nil
	}
	if !execute {
		base.Status = "dry_run"
		base.Detail = "Would run: " + strings.Join(fill(definition.Command, job.Marker), " ")
		return job.JobID, base, nil
	}
	result := Execute(definition, job.Marker, cfg)
	result.Hostname, result.AgentTime = host.Name, time.Now().UTC()
	return job.JobID, result, nil
}

// LocalHost describes this machine.
func LocalHost() Host {
	host := Host{Platform: LocalPlatform(), IsRoot: isRoot()}
	host.Name, _ = os.Hostname()
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		if network, ok := address.(*net.IPNet); ok && !network.IP.IsLoopback() {
			host.IPs = append(host.IPs, network.IP)
		}
	}
	return host
}

func printDigests(dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return err
	}
	type item struct {
		ID     string `json:"id"`
		SHA256 string `json:"sha256"`
		Note   string `json:"note"`
	}
	list := struct {
		Tests []item `json:"tests"`
	}{Tests: []item{}}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		definition := &Definition{}
		if err := strictDecode(data, definition); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := definition.check(strings.TrimSuffix(filepath.Base(name), ".json")); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		sum := sha256.Sum256(data)
		list.Tests = append(list.Tests, item{definition.ID, hex.EncodeToString(sum[:]), strings.Join(definition.Command, " ")})
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(list)
}
