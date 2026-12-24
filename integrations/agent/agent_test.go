package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	jobID  = "00000000-0000-4000-8000-000000000001"
	marker = "ptp-0123456789ab"
)

var now = time.Now().UTC()

type bench struct {
	t       *testing.T
	dir     string
	cfg     *Config
	host    Host
	private ed25519.PrivateKey
	state   *State
	agent   *Agent
	server  *fakeServer
}

// newBench installs one harmless echo test and a scope that contains the fictitious host "lab-01".
func newBench(t *testing.T) *bench {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	b := &bench{t: t, dir: dir, private: private}
	b.host = Host{Name: "lab-01.lab.example", IPs: []net.IP{net.ParseIP("10.10.20.7")}, Platform: LocalPlatform()}
	b.cfg = &Config{
		AgentID: "agent-1", TestsDir: dir, Scope: Scope{Hostnames: []string{"lab-*"}, CIDRs: []string{"10.10.20.0/24"}},
		MaxTimeoutSeconds: 5, MaxOutputBytes: 1000, publicKey: public, allowed: map[string]string{},
	}
	b.cfg.StateFile = filepath.Join(dir, "state.json")
	b.server = newFakeServer(t)
	b.cfg.ServerURL = b.server.URL
	b.restart()
	return b
}

// restart opens the files again, as a new process would.
func (b *bench) restart() {
	b.t.Helper()
	client, err := NewClient(b.cfg)
	if err != nil {
		b.t.Fatal(err)
	}
	client.pause = time.Millisecond
	if b.state, err = OpenState(b.cfg.StateFile); err != nil {
		b.t.Fatal(err)
	}
	outbox, err := OpenOutbox(b.cfg.StateFile)
	if err != nil {
		b.t.Fatal(err)
	}
	b.agent = &Agent{cfg: b.cfg, client: client, state: b.state, outbox: outbox, logger: slog.New(slog.DiscardHandler)}
}

func (b *bench) install(change func(*Definition)) string {
	b.t.Helper()
	definition := Definition{
		ID: "echo-test", Name: "Echo", Technique: "T1059.004", Platform: LocalPlatform(), Kind: "discovery",
		Command: []string{"/bin/echo", "hello", "{marker}"}, Cleanup: []string{}, TimeoutSeconds: 5,
	}
	if change != nil {
		change(&definition)
	}
	data, _ := json.Marshal(definition)
	if err := os.WriteFile(filepath.Join(b.dir, "echo-test.json"), data, 0o600); err != nil {
		b.t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	b.cfg.allowed[digest] = "echo-test"
	return digest
}

func (b *bench) job(digest string) Job {
	return Job{
		Version: 1, JobID: jobID, AgentID: "agent-1", RunID: "run", TestID: "echo-test", DefinitionSHA256: digest,
		Marker: marker, Mode: "execute", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(10 * time.Minute),
		Authorization: &Authorization{
			ID: "auth-1", IssuedBy: "admin", Targets: []string{"lab-01"}, Techniques: []string{"T1059"},
			NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
		},
	}
}

func (b *bench) sign(payload []byte) Envelope {
	return Envelope{
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(b.private, payload)),
	}
}

func (b *bench) handle(job Job) Result {
	b.t.Helper()
	payload, _ := json.Marshal(job)
	if err := b.agent.handle(context.Background(), b.sign(payload), b.host); err != nil {
		b.t.Fatal(err)
	}
	return b.waiting(job.JobID)
}

// waiting reads the result that would be sent to the server.
func (b *bench) waiting(id string) Result {
	b.t.Helper()
	data, err := os.ReadFile(b.agent.outbox.name(id))
	if err != nil {
		b.t.Fatal(err)
	}
	item := parcel{}
	if err := json.Unmarshal(data, &item); err != nil {
		b.t.Fatal(err)
	}
	return item.Result
}

func TestDryRunIsTheDefault(t *testing.T) {
	b := newBench(t)
	result := b.handle(b.job(b.install(nil)))
	if result.Status != "dry_run" || result.PID != 0 || !strings.Contains(result.Detail, "/bin/echo hello "+marker) {
		t.Fatalf("expected a dry run, got %+v", result)
	}
}

func TestExecutesOnlyWithTheLocalSwitch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/echo")
	}
	b := newBench(t)
	b.cfg.Execute = true
	result := b.handle(b.job(b.install(nil)))
	if result.Status != "completed" || strings.TrimSpace(result.Output) != "hello "+marker || result.PID == 0 {
		t.Fatalf("unexpected result %+v", result)
	}
}

func TestDryRunJobNeverExecutes(t *testing.T) {
	b := newBench(t)
	b.cfg.Execute = true
	job := b.job(b.install(nil))
	job.Mode, job.Authorization = "dry_run", nil
	if result := b.handle(job); result.Status != "dry_run" || result.PID != 0 {
		t.Fatalf("got %+v", result)
	}
}

func TestRefusals(t *testing.T) {
	cases := map[string]struct {
		reason string
		change func(*bench, *Job)
	}{
		"other agent":           {"wrong_agent", func(_ *bench, j *Job) { j.AgentID = "agent-2" }},
		"unknown version":       {"malformed", func(_ *bench, j *Job) { j.Version = 2 }},
		"unknown mode":          {"malformed", func(_ *bench, j *Job) { j.Mode = "force" }},
		"expired":               {"expired", func(_ *bench, j *Job) { j.ExpiresAt = now }},
		"lifetime too long":     {"expired", func(_ *bench, j *Job) { j.ExpiresAt = now.Add(48 * time.Hour) }},
		"future":                {"not_yet_valid", func(_ *bench, j *Job) { j.IssuedAt = now.Add(10 * time.Minute) }},
		"marker injection":      {"malformed", func(_ *bench, j *Job) { j.Marker = "ptp-0123456789ab; id" }},
		"digest not listed":     {"not_allowed", func(_ *bench, j *Job) { j.DefinitionSHA256 = strings.Repeat("a", 64) }},
		"id and digest differ":  {"not_allowed", func(_ *bench, j *Job) { j.TestID = "other-test" }},
		"path as test id":       {"not_allowed", func(_ *bench, j *Job) { j.TestID = "../../etc/passwd" }},
		"host out of scope":     {"out_of_scope", func(b *bench, _ *Job) { b.host.Name = "prod-01" }},
		"address out of scope":  {"out_of_scope", func(b *bench, _ *Job) { b.host.IPs = []net.IP{net.ParseIP("192.168.1.1")} }},
		"no authorisation":      {"not_authorized", func(_ *bench, j *Job) { j.Authorization = nil }},
		"authorisation expired": {"authorization_expired", func(_ *bench, j *Job) { j.Authorization.ExpiresAt = now }},
		"authorisation early":   {"authorization_expired", func(_ *bench, j *Job) { j.Authorization.NotBefore = now.Add(time.Second) }},
		"other target":          {"target_not_authorized", func(_ *bench, j *Job) { j.Authorization.Targets = []string{"lab-02"} }},
		"empty target":          {"target_not_authorized", func(_ *bench, j *Job) { j.Authorization.Targets = []string{""} }},
		"other technique":       {"technique_not_authorized", func(_ *bench, j *Job) { j.Authorization.Techniques = []string{"T1033", "T1059.00"} }},
		"root":                  {"runs_as_root", func(b *bench, _ *Job) { b.host.IsRoot = true }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.cfg.Execute = true
			job := b.job(b.install(nil))
			c.change(b, &job)
			result := b.handle(job)
			if result.Status != "refused" || result.Reason != c.reason || result.PID != 0 {
				t.Fatalf("expected refusal %s, got %+v", c.reason, result)
			}
		})
	}
}

func TestRefusesUnsignedForeignAndChangedJobs(t *testing.T) {
	b := newBench(t)
	b.cfg.Execute = true
	payload, _ := json.Marshal(b.job(b.install(nil)))
	good := b.sign(payload)
	_, foreignKey, _ := ed25519.GenerateKey(nil)
	changed := []byte(strings.Replace(string(payload), "execute", "dry_run", 1))
	for name, envelope := range map[string]Envelope{
		"no signature":    {Payload: good.Payload},
		"foreign key":     {Payload: good.Payload, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(foreignKey, payload))},
		"changed payload": {Payload: base64.StdEncoding.EncodeToString(changed), Signature: good.Signature},
	} {
		plan := Check(envelope, b.cfg, b.host, b.state, now)
		if plan.JobID != "" || plan.Execute || plan.Result.Reason != "bad_signature" {
			t.Fatalf("%s: got %+v", name, plan)
		}
	}
}

// Even a correctly signed payload cannot carry a command.
func TestSignedCommandIsRejected(t *testing.T) {
	b := newBench(t)
	b.cfg.Execute = true
	payload, _ := json.Marshal(b.job(b.install(nil)))
	for _, extra := range []string{`"command":["/bin/sh","-c","id"],`, `"cleanup":["/bin/sh"],`, `"args":["x"],`} {
		smuggled := []byte("{" + extra + string(payload[1:]))
		plan := Check(b.sign(smuggled), b.cfg, b.host, b.state, now)
		if plan.Execute || plan.Result.Status != "refused" || plan.Result.Reason != "malformed" {
			t.Fatalf("%s: got %+v", extra, plan)
		}
	}
}

func TestAJobIsNeverHandledTwice(t *testing.T) {
	b := newBench(t)
	job := b.job(b.install(nil))
	if first := b.handle(job); first.Status != "dry_run" {
		t.Fatalf("got %+v", first)
	}
	for range 2 { // in the same process and after a restart
		if again := b.handle(job); again.Status != "dry_run" {
			t.Fatalf("the repeated job replaced the result: %+v", again)
		}
		payload, _ := json.Marshal(job)
		if plan := Check(b.sign(payload), b.cfg, b.host, b.state, now); plan.Execute || plan.Result.Reason != "replayed" {
			t.Fatalf("got %+v", plan)
		}
		b.restart()
	}
	if n := b.server.count("/ack"); n != 1 {
		t.Fatalf("%d acknowledgements", n)
	}
}

func TestDefinitionIsCheckedAgainstItsDigest(t *testing.T) {
	b := newBench(t)
	job := b.job(b.install(nil))
	path := filepath.Join(b.dir, "echo-test.json")
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), "hello", "other", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if result := b.handle(job); result.Reason != "digest_mismatch" {
		t.Fatalf("got %+v", result)
	}
}

func TestDefinitionRules(t *testing.T) {
	cases := map[string]struct {
		reason string
		change func(*Definition)
	}{
		"not a discovery test": {"invalid_definition", func(d *Definition) { d.Kind = "impact" }},
		"relative program":     {"invalid_definition", func(d *Definition) { d.Command = []string{"echo"} }},
		"no program":           {"invalid_definition", func(d *Definition) { d.Command = nil }},
		"placeholder program":  {"invalid_definition", func(d *Definition) { d.Command = []string{"/bin/{marker}"} }},
		"unknown placeholder":  {"invalid_definition", func(d *Definition) { d.Command = []string{"/bin/echo", "{host}"} }},
		"relative cleanup":     {"invalid_definition", func(d *Definition) { d.Cleanup = []string{"rm"} }},
		"other platform":       {"wrong_platform", func(d *Definition) { d.Platform = "plan9" }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			if result := b.handle(b.job(b.install(c.change))); result.Reason != c.reason {
				t.Fatalf("expected %s, got %+v", c.reason, result)
			}
		})
	}
}

func TestTimeoutStopsTheWholeProcessGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sleep")
	}
	started := time.Now()
	result := runOnce([]string{"/bin/sleep", "30"}, marker, 200*time.Millisecond, 100)
	if result.Status != "timeout" || time.Since(started) > 5*time.Second {
		t.Fatalf("got %+v after %s", result, time.Since(started))
	}
}

func TestOutputIsCappedAndEnvironmentIsMinimal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /usr/bin/env")
	}
	t.Setenv("SECRET_TOKEN", "do-not-leak")
	result := runOnce([]string{"/usr/bin/env"}, marker, 5*time.Second, 10_000)
	if strings.Contains(result.Output, "do-not-leak") || !strings.Contains(result.Output, "PTP_MARKER="+marker) {
		t.Fatalf("environment: %s", result.Output)
	}
	capped := runOnce([]string{"/bin/echo", strings.Repeat("a", 500)}, marker, 5*time.Second, 100)
	if len(capped.Output) != 100 || !capped.Truncated {
		t.Fatalf("got %d bytes", len(capped.Output))
	}
}

func TestExitCodeAndMissingProgram(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/false")
	}
	if r := runOnce([]string{"/bin/false"}, marker, time.Second, 10); r.Status != "failed" || r.ExitCode == nil || *r.ExitCode != 1 {
		t.Fatalf("got %+v", r)
	}
	if r := runOnce([]string{"/no/such/program"}, marker, time.Second, 10); r.Status != "failed" || r.Detail == "" {
		t.Fatalf("got %+v", r)
	}
}

func writeConfig(t *testing.T, change func(map[string]any)) string {
	t.Helper()
	dir := t.TempDir()
	public, _, _ := ed25519.GenerateKey(nil)
	config := map[string]any{
		"server_url": "https://ptp.lab.example", "agent_id": "a", "token_file": "token", "tests_dir": "tests",
		"allowlist_file": "allow.json", "state_file": "state.json",
		"server_public_key": base64.StdEncoding.EncodeToString(public),
		"scope":             map[string]any{"hostnames": []string{"lab-*"}},
	}
	if change != nil {
		change(config)
	}
	data, _ := json.Marshal(config)
	for name, content := range map[string][]byte{"agent.json": data, "token": []byte("secret\n"), "allow.json": []byte(`{"tests":[]}`)} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "agent.json")
}

func TestConfigDefaultsAreSafe(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Execute || cfg.AllowRoot || cfg.MaxTimeoutSeconds != 60 || cfg.token != "secret" {
		t.Fatalf("got %+v", cfg)
	}
}

func TestConfigRefusals(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"plain http":     func(c map[string]any) { c["server_url"] = "http://10.0.0.1" },
		"other scheme":   func(c map[string]any) { c["server_url"] = "ftp://x" },
		"no scope":       func(c map[string]any) { c["scope"] = map[string]any{} },
		"wildcard scope": func(c map[string]any) { c["scope"] = map[string]any{"hostnames": []string{"*"}} },
		"bad network": func(c map[string]any) {
			c["scope"] = map[string]any{"hostnames": []string{"a"}, "cidrs": []string{"x"}}
		},
		"bad key":         func(c map[string]any) { c["server_public_key"] = "AAAA" },
		"development key": func(c map[string]any) { c["server_public_key"] = developmentKey },
		"unknown key":     func(c map[string]any) { c["exceute"] = true },
	} {
		if _, err := LoadConfig(writeConfig(t, change)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if runtime.GOOS != "windows" {
		path := writeConfig(t, nil)
		if err := os.Chmod(filepath.Join(filepath.Dir(path), "allow.json"), 0o666); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "writable") {
			t.Errorf("a world-writable allow-list was accepted: %v", err)
		}
	}
}

func TestDamagedStateStopsTheAgent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenState(path); err == nil {
		t.Fatal("a damaged state file was accepted")
	}
}

func TestShippedDefinitionsAreValid(t *testing.T) {
	files, _ := filepath.Glob("tests/*.json")
	if len(files) < 8 {
		t.Fatalf("only %d definitions found", len(files))
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		definition := &Definition{}
		if err := strictDecode(data, definition); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := definition.check(strings.TrimSuffix(filepath.Base(name), ".json")); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
