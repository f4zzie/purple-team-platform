package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"
)

// Result goes back to the server.
type Result struct {
	Status    string    `json:"status"` // completed | failed | timeout | dry_run | refused
	Reason    string    `json:"reason,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	ExitCode  *int      `json:"exit_code,omitempty"`
	Output    string    `json:"output,omitempty"`
	Truncated bool      `json:"truncated,omitempty"`
	PID       int       `json:"pid,omitempty"`
	Launcher  int       `json:"launcher_pid,omitempty"` // this agent; the parent of a program that was refused
	Hostname  string    `json:"hostname"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	AgentTime time.Time `json:"agent_time"`
}

// cappedBuffer keeps the first bytes and counts on without storing more.
type cappedBuffer struct {
	data      []byte
	max       int
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	room := b.max - len(b.data)
	if room < len(p) {
		b.truncated = true
		b.data = append(b.data, p[:max(room, 0)]...)
	} else {
		b.data = append(b.data, p...)
	}
	return len(p), nil
}

func fill(argv []string, marker string) []string {
	out := make([]string, len(argv))
	for i, arg := range argv {
		out[i] = strings.ReplaceAll(arg, "{marker}", marker)
	}
	return out
}

// Execute runs the argument vector directly, never through a shell.
func Execute(definition *Definition, marker string, cfg *Config) Result {
	timeout := time.Duration(definition.TimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > cfg.maxTimeout() {
		timeout = cfg.maxTimeout()
	}
	result := runOnce(fill(definition.Command, marker), marker, timeout, cfg.MaxOutputBytes)
	if len(definition.Cleanup) > 0 {
		cleanup := runOnce(fill(definition.Cleanup, marker), marker, timeout, cfg.MaxOutputBytes)
		if cleanup.Status != "completed" {
			result.Detail = strings.TrimSpace(result.Detail + " Cleanup did not succeed: " + cleanup.Detail)
		}
	}
	return result
}

func runOnce(argv []string, marker string, timeout time.Duration, maxOutput int) Result {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	output := &cappedBuffer{max: maxOutput}
	command := exec.CommandContext(ctx, argv[0], argv[1:]...)
	command.Env = minimalEnvironment(marker)
	command.Dir = os.TempDir()
	command.Stdout, command.Stderr = output, output
	command.WaitDelay = 2 * time.Second // do not hang on a child that keeps the pipe open
	isolate(command)

	result := Result{StartedAt: time.Now().UTC(), Launcher: os.Getpid()}
	err := command.Start()
	if err == nil {
		result.PID = command.Process.Pid
		err = command.Wait()
	}
	result.EndedAt = time.Now().UTC()
	result.Output, result.Truncated = strings.ToValidUTF8(string(output.data), string(utf8.RuneError)), output.truncated

	var exit *exec.ExitError
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		result.Status, result.Detail = "timeout", "stopped after "+timeout.String()
	case err == nil:
		code := 0
		result.Status, result.ExitCode = "completed", &code
	case errors.As(err, &exit):
		code := exit.ExitCode()
		result.Status, result.ExitCode = "failed", &code
		result.Detail = "the program ended with " + exit.String()
	default:
		result.Status, result.Detail = "failed", err.Error()
	}
	return result
}

// minimalEnvironment keeps the agent's own environment, which may hold secrets, away from the test.
func minimalEnvironment(marker string) []string {
	env := []string{"PTP_MARKER=" + marker, "LANG=C.UTF-8"}
	for _, name := range []string{"PATH", "SystemRoot", "TEMP", "TMP", "COMSPEC"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}
