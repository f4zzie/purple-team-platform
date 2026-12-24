package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// How far a job got. Each step is on the disk before the next one begins.
const (
	phaseAccepted = "accepted" // checked and recorded; nothing has been executed
	phaseStarted  = "started"  // the test may have been executed
	phaseFinished = "finished" // the result is in the outbox or was delivered
)

// JobRecord is what the agent remembers about a job.
type JobRecord struct {
	Expires time.Time `json:"expires"`
	Phase   string    `json:"phase"`
	At      time.Time `json:"at"` // when this phase began
}

// State remembers handled jobs until they expire, across restarts. Instance tells two copies of an agent
// apart that use the same token: the server lets only one of them execute a job.
type State struct {
	path     string
	Instance string               `json:"instance"`
	Jobs     map[string]JobRecord `json:"jobs"`
}

// OpenState reads the file. A damaged file stops the agent instead of forgetting what was run.
func OpenState(path string) (*State, error) {
	state := &State{path: path, Jobs: map[string]JobRecord{}}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := state.decode(data); err != nil {
			return nil, errors.New("the state file is damaged; check it and remove it by hand: " + path)
		}
	}
	if state.Instance == "" {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return nil, err
		}
		state.Instance = hex.EncodeToString(id)
		return state, state.save()
	}
	return state, nil
}

func (s *State) decode(data []byte) error {
	var old map[string]time.Time // version 1.0: job id and expiry, written when the job was accepted
	if json.Unmarshal(data, &old) == nil {
		for id, expires := range old {
			s.Jobs[id] = JobRecord{Expires: expires, Phase: phaseFinished}
		}
		return nil
	}
	if err := strictDecode(data, s); err != nil {
		return err
	}
	if s.Instance == "" || s.Jobs == nil {
		return errors.New("incomplete")
	}
	return nil
}

// Seen reports whether the job was handled before.
func (s *State) Seen(id string) bool {
	_, ok := s.Jobs[id]
	return ok
}

// Set records how far a job got and drops finished ones that expired more than a day ago.
func (s *State) Set(id, phase string, expires, now time.Time) error {
	for old, record := range s.Jobs {
		if record.Phase == phaseFinished && time.Since(record.Expires) > 24*time.Hour {
			delete(s.Jobs, old)
		}
	}
	s.Jobs[id] = JobRecord{Expires: expires, Phase: phase, At: now}
	return s.save()
}

func (s *State) save() error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeDurably(s.path, data)
}

// writeDurably replaces a file so that after a crash either the old or the new content is there.
func writeDurably(name string, data []byte) error {
	temporary := name + ".tmp"
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closing := file.Close(); err == nil {
		err = closing
	}
	if err == nil {
		err = os.Rename(temporary, name)
	}
	if err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(name)); err == nil {
		_ = dir.Sync() // not supported everywhere; the file itself is safe
		_ = dir.Close()
	}
	return nil
}
