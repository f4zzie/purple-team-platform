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

const version = "1.1.0"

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

// Agent holds what survives a restart, and the connection.
type Agent struct {
	cfg    *Config
	client *Client
	state  *State
	outbox *Outbox
	logger *slog.Logger
}

const maxPause = 5 * time.Minute

func serve(ctx context.Context, cfg *Config, once bool, logger *slog.Logger) error {
	guard, err := lock(cfg.StateFile + ".lock")
	if err != nil {
		return fmt.Errorf("another agent seems to use %s: %w", cfg.StateFile, err)
	}
	defer guard.Close()
	agent := &Agent{cfg: cfg, logger: logger}
	if agent.client, err = NewClient(cfg); err != nil {
		return err
	}
	if agent.state, err = OpenState(cfg.StateFile); err != nil {
		return err
	}
	if agent.outbox, err = OpenOutbox(cfg.StateFile); err != nil {
		return err
	}
	logger.Info("agent started", "version", version, "execute", cfg.Execute, "allowed_tests", len(cfg.allowed))
	if rejected := agent.outbox.Rejected(); len(rejected) > 0 {
		logger.Warn("results that the server refused are kept in the outbox directory", "jobs", rejected)
	}
	if err := agent.recover(time.Now().UTC()); err != nil {
		return err
	}
	usual := time.Duration(cfg.PollSeconds) * time.Second
	for failures := 0; ; {
		err := agent.turn(ctx)
		if once {
			return err
		}
		pause := usual
		if err != nil && ctx.Err() == nil {
			failures++
			pause = backoff(usual, max(usual, maxPause), failures)
			logger.Warn("no contact with the server", "error", err, "next_attempt_in", pause.Round(time.Second).String())
		} else {
			failures = 0
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pause):
		}
	}
}

// turn delivers waiting results, asks for a job and handles it. New work has to wait until old results are delivered.
func (a *Agent) turn(ctx context.Context) error {
	if err := a.outbox.Flush(ctx, a.client, a.logger); err != nil {
		return err
	}
	host := LocalHost()
	hello := map[string]any{
		"version": version, "hostname": host.Name, "platform": host.Platform, "protocol": 2,
		"instance": a.state.Instance, "execute_enabled": a.cfg.Execute, "agent_time": time.Now().UTC(),
	}
	envelope, err := a.client.Poll(ctx, hello)
	if err != nil || envelope == nil {
		return err
	}
	if err := a.handle(ctx, *envelope, host); err != nil {
		return err
	}
	return a.outbox.Flush(ctx, a.client, a.logger)
}

// recover answers for jobs that were cut off by a crash or a power failure. They are never run again.
func (a *Agent) recover(now time.Time) error {
	for id, record := range a.state.Jobs {
		if record.Phase == phaseFinished {
			continue
		}
		result := Result{Hostname: LocalHost().Name, StartedAt: record.At, EndedAt: record.At, AgentTime: now}
		if record.Phase == phaseStarted {
			result.Status, result.Reason = "unknown", "interrupted"
			result.Detail = "the agent was stopped while the test was running, so its outcome is not known"
			// The test had at most this long; a wider window would collect unrelated events.
			if result.EndedAt = record.At.Add(a.cfg.maxTimeout()); result.EndedAt.After(now) {
				result.EndedAt = now
			}
		} else {
			result.Status, result.Reason = "refused", "interrupted"
			result.Detail = "the agent was stopped before the test began; nothing was executed"
		}
		a.logger.Warn("a job was cut off", "job", id, "phase", record.Phase)
		if err := a.finish(id, record.Expires, result, now); err != nil {
			return err
		}
	}
	return nil
}

// finish stores the result first and closes the job afterwards. A crash in between is repaired by recover,
// which finds the stored result and leaves it as it is.
func (a *Agent) finish(jobID string, expires time.Time, result Result, now time.Time) error {
	if err := a.outbox.Put(jobID, result, now); err != nil {
		return err
	}
	return a.state.Set(jobID, phaseFinished, expires, now)
}

// handle takes a job through check, record, acknowledgement and execution. An error means that this agent could
// not keep its records; everything else is a result.
func (a *Agent) handle(ctx context.Context, envelope Envelope, host Host) error {
	now := time.Now().UTC()
	plan := Check(envelope, a.cfg, host, a.state, now)
	if plan.JobID == "" {
		return errors.New("job rejected without a usable id: " + plan.Result.Reason)
	}
	logged := a.logger.With("job", plan.JobID)
	if plan.Result.Reason == "replayed" {
		// Its result is delivered or waiting. Reporting a refusal here could replace what really happened.
		logged.Warn("the server sent a job again; it is ignored")
		return nil
	}
	if plan.Result.Status == "refused" {
		logged.Info("job refused", "reason", plan.Result.Reason, "detail", plan.Result.Detail)
		return a.finish(plan.JobID, plan.Expires, plan.Result, now)
	}
	if err := a.state.Set(plan.JobID, phaseAccepted, plan.Expires, now); err != nil {
		return err // not recorded, so not executed; the server sends it again
	}
	if err := a.client.retry(ctx, func() error { return a.client.Acknowledge(ctx, plan.JobID, a.state.Instance) }); err != nil {
		if !transient(err) {
			logged.Warn("the server withdrew the job; nothing was executed", "error", err)
			return a.state.Set(plan.JobID, phaseFinished, plan.Expires, now)
		}
		refused := plan.Result
		refused.Status, refused.Reason = "refused", "not_acknowledged"
		refused.Detail = "the server did not confirm the job; nothing was executed"
		logged.Warn("no acknowledgement; nothing was executed", "error", err)
		return a.finish(plan.JobID, plan.Expires, refused, now)
	}
	result := plan.Result
	if plan.Execute {
		now = time.Now().UTC()
		if !now.Before(plan.Expires) { // waiting for the acknowledgement took too long
			result.Status, result.Reason, result.Detail = "refused", "expired", "the job expired before it could start"
			return a.finish(plan.JobID, plan.Expires, result, now)
		}
		if err := a.state.Set(plan.JobID, phaseStarted, plan.Expires, now); err != nil {
			return err
		}
		result = Execute(plan.Definition, plan.Marker, a.cfg)
		result.Hostname, result.AgentTime = host.Name, time.Now().UTC()
	}
	logged.Info("job handled", "status", result.Status)
	return a.finish(plan.JobID, plan.Expires, result, time.Now().UTC())
}

// Plan is what is to be done about a job. Without Execute the Result is final: a refusal or a dry run.
type Plan struct {
	JobID      string
	Expires    time.Time
	Execute    bool
	Definition *Definition
	Marker     string
	Result     Result
}

// Check turns an envelope into a plan. It changes nothing.
func Check(envelope Envelope, cfg *Config, host Host, state *State, now time.Time) Plan {
	plan := Plan{Result: Result{Hostname: host.Name, StartedAt: now, EndedAt: now, AgentTime: now}}
	refused := func(refusal *Refusal) Plan {
		plan.Result.Status, plan.Result.Reason, plan.Result.Detail = "refused", refusal.Code, refusal.Detail
		return plan
	}
	job, refusal := OpenJob(envelope, cfg.publicKey)
	if refusal != nil {
		return refused(refusal)
	}
	if !uuidPattern.MatchString(job.JobID) {
		return refused(refuse("malformed", "the job id has the wrong format"))
	}
	plan.JobID, plan.Expires, plan.Marker = job.JobID, job.ExpiresAt, job.Marker
	definition, execute, refusal := Decide(job, cfg, host, state.Seen, now)
	if refusal != nil {
		return refused(refusal)
	}
	plan.Definition, plan.Execute = definition, execute
	if !execute {
		plan.Result.Status = "dry_run"
		plan.Result.Detail = "Would run: " + strings.Join(fill(definition.Command, job.Marker), " ")
	}
	return plan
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
