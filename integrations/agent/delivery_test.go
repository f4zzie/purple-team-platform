package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeServer answers like the platform. Statuses are used up first, one per request to that path; then it says 200.
type fakeServer struct {
	*httptest.Server
	mutex    sync.Mutex
	statuses map[string][]int
	requests []string
	bodies   map[string][]map[string]any
	job      *Envelope
	drop     string // the answer to this path is lost: the server has worked, the agent sees a broken connection
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	f := &fakeServer{statuses: map[string][]int{}, bodies: map[string][]map[string]any{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mutex.Lock()
		defer f.mutex.Unlock()
		kind := r.URL.Path[strings.LastIndex(r.URL.Path, "/"):]
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.requests = append(f.requests, kind)
		f.bodies[kind] = append(f.bodies[kind], body)
		if f.drop == kind {
			f.drop = ""
			panic(http.ErrAbortHandler)
		}
		if queue := f.statuses[kind]; len(queue) > 0 {
			f.statuses[kind] = queue[1:]
			w.WriteHeader(queue[0])
			return
		}
		if kind == "/poll" {
			if f.job == nil {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_ = json.NewEncoder(w).Encode(f.job)
			f.job = nil
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeServer) count(kind string) int {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	n := 0
	for _, request := range f.requests {
		if request == kind {
			n++
		}
	}
	return n
}

// counting installs a test that leaves one line per execution, so that a second execution cannot hide.
func (b *bench) counting() (Job, func() int) {
	b.t.Helper()
	if runtime.GOOS == "windows" {
		b.t.Skip("uses /bin/sh")
	}
	trace := filepath.Join(b.dir, "trace")
	b.cfg.Execute = true
	job := b.job(b.install(func(d *Definition) { d.Command = []string{"/bin/sh", "-c", "echo x >> " + trace} }))
	return job, func() int {
		data, _ := os.ReadFile(trace)
		return strings.Count(string(data), "x")
	}
}

func (b *bench) offer(job Job) {
	payload, _ := json.Marshal(job)
	envelope := b.sign(payload)
	b.server.job = &envelope
}

func (b *bench) turn() error {
	// The job names the fictitious host lab-01, so the real name of this machine is not used here.
	if err := b.agent.outbox.Flush(context.Background(), b.agent.client, b.agent.logger); err != nil {
		return err
	}
	envelope, err := b.agent.client.Poll(context.Background(), map[string]any{})
	if err != nil || envelope == nil {
		return err
	}
	if err := b.agent.handle(context.Background(), *envelope, b.host); err != nil {
		return err
	}
	return b.agent.outbox.Flush(context.Background(), b.agent.client, b.agent.logger)
}

func (b *bench) phase() string { return b.state.Jobs[jobID].Phase }

func TestAResultSurvivesAnOutageAndARestart(t *testing.T) {
	b := newBench(t)
	job, executions := b.counting()
	b.offer(job)
	b.server.statuses["/result"] = []int{503, 502, 500, 429, 503, 503, 503, 503}
	if err := b.turn(); err == nil || !transient(err) {
		t.Fatalf("got %v", err)
	}
	b.restart()
	if err := b.turn(); err == nil {
		t.Fatal("the second round fails as well")
	}
	if err := b.turn(); err != nil {
		t.Fatal(err)
	}
	if n := b.server.count("/result"); n != 9 || executions() != 1 || b.agent.outbox.Has(jobID) {
		t.Fatalf("%d deliveries, %d executions", n, executions())
	}
	sent := b.server.bodies["/result"]
	if sent[0]["started_at"] != sent[8]["started_at"] || sent[0]["agent_time"] == sent[8]["agent_time"] {
		t.Fatal("a repeated delivery has the same content, but the time of its own sending")
	}
}

func TestALostAnswerDoesNotRepeatTheTest(t *testing.T) {
	for _, path := range []string{"/ack", "/result"} {
		b := newBench(t)
		job, executions := b.counting()
		b.offer(job)
		b.server.drop = path
		if err := b.turn(); err != nil {
			t.Fatal(err)
		}
		if n := b.server.count(path); n != 2 || executions() != 1 {
			t.Fatalf("%s: %d requests, %d executions", path, n, executions())
		}
	}
}

func TestNothingRunsWithoutAcknowledgement(t *testing.T) {
	b := newBench(t)
	job, executions := b.counting()
	b.server.statuses["/ack"] = []int{503, 503, 503, 503}
	result := b.handle(job)
	if result.Status != "refused" || result.Reason != "not_acknowledged" || executions() != 0 {
		t.Fatalf("got %+v, %d executions", result, executions())
	}

	b = newBench(t)
	job, executions = b.counting()
	b.server.statuses["/ack"] = []int{409} // another copy of the agent has it, or it was withdrawn
	payload, _ := json.Marshal(job)
	if err := b.agent.handle(context.Background(), b.sign(payload), b.host); err != nil {
		t.Fatal(err)
	}
	if executions() != 0 || b.agent.outbox.Has(jobID) || b.phase() != phaseFinished {
		t.Fatalf("%d executions, phase %s", executions(), b.phase())
	}
}

func TestAJobThatExpiresDuringTheAcknowledgementDoesNotRun(t *testing.T) {
	b := newBench(t)
	job, executions := b.counting()
	job.ExpiresAt = time.Now().Add(150 * time.Millisecond)
	b.agent.client.pause = 200 * time.Millisecond
	b.server.statuses["/ack"] = []int{503}
	if result := b.handle(job); result.Reason != "expired" || executions() != 0 {
		t.Fatalf("got %+v, %d executions", result, executions())
	}
}

func TestACrashIsReportedAndNotRepeated(t *testing.T) {
	for phase, want := range map[string][2]string{
		phaseAccepted: {"refused", "nothing was executed"}, phaseStarted: {"unknown", "outcome is not known"},
	} {
		b := newBench(t)
		job, executions := b.counting()
		began := time.Now().UTC().Add(-time.Hour)
		if err := b.state.Set(jobID, phase, job.ExpiresAt, began); err != nil {
			t.Fatal(err)
		}
		b.restart()
		if err := b.agent.recover(time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		result := b.waiting(jobID)
		if result.Status != want[0] || !strings.Contains(result.Detail, want[1]) || !result.StartedAt.Equal(began) {
			t.Fatalf("%s: got %+v", phase, result)
		}
		if result.EndedAt.Sub(began) > b.cfg.maxTimeout() {
			t.Fatalf("the window is too wide: %s", result.EndedAt.Sub(began))
		}
		b.offer(job)
		if err := b.turn(); err != nil || executions() != 0 {
			t.Fatalf("%v, %d executions", err, executions())
		}
	}
}

func TestACrashAfterTheResultWasStoredKeepsTheResult(t *testing.T) {
	b := newBench(t)
	job, _ := b.counting()
	first := b.handle(job)
	if err := b.state.Set(jobID, phaseStarted, job.ExpiresAt, now); err != nil { // the last step is missing
		t.Fatal(err)
	}
	b.restart()
	if err := b.agent.recover(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if again := b.waiting(jobID); again.Status != "completed" || again.PID != first.PID || b.phase() != phaseFinished {
		t.Fatalf("got %+v", again)
	}
}

func TestARefusedResultIsSetAsideAndDoesNotBlock(t *testing.T) {
	b := newBench(t)
	job, _ := b.counting()
	b.offer(job)
	b.server.statuses["/result"] = []int{422}
	if err := b.turn(); err != nil {
		t.Fatal(err)
	}
	if err := b.turn(); err != nil || b.server.count("/result") != 1 {
		t.Fatalf("%v, %d deliveries", err, b.server.count("/result"))
	}
	if names := b.agent.outbox.Rejected(); len(names) != 1 || names[0] != jobID {
		t.Fatalf("got %v", names)
	}
}

func TestOldAndDamagedResultsDoNotBlock(t *testing.T) {
	b := newBench(t)
	if err := b.agent.outbox.Put(jobID, Result{Status: "completed"}, time.Now().Add(-keepResults-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.agent.outbox.dir, "x.json"), []byte("{oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.turn(); err != nil || b.server.count("/result") != 0 || len(b.agent.outbox.Rejected()) != 2 {
		t.Fatalf("%v, %d deliveries, %v", err, b.server.count("/result"), b.agent.outbox.Rejected())
	}
}

func TestOnlyOneAgentUsesAStateFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "state.json.lock")
	first, err := lock(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock(name); err == nil {
		t.Fatal("two agents hold the lock")
	}
	_ = first.Close()
	again, err := lock(name)
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Close()
}

func TestStateOfVersionOneIsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"`+jobID+`":"2026-03-01T12:10:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := OpenState(path)
	if err != nil || !state.Seen(jobID) || state.Instance == "" {
		t.Fatalf("%v, %+v", err, state)
	}
	again, err := OpenState(path)
	if err != nil || again.Instance != state.Instance || !again.Seen(jobID) {
		t.Fatalf("%v, %+v", err, again)
	}
}

func TestBackoffGrowsAndHasALimit(t *testing.T) {
	for failures, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 4: 8 * time.Second, 60: time.Minute} {
		for range 50 {
			if got := backoff(time.Second, time.Minute, failures); got < want*4/5 || got > want*6/5+1 {
				t.Fatalf("%d failures: %s", failures, got)
			}
		}
	}
}
