package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"time"
)

// State remembers handled jobs until they expire, across restarts.
type State struct {
	path string
	jobs map[string]time.Time
}

// OpenState reads the file. A damaged file stops the agent instead of forgetting what was run.
func OpenState(path string) (*State, error) {
	state := &State{path: path, jobs: map[string]time.Time{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &state.jobs); err != nil {
		return nil, errors.New("the state file is damaged; check it and remove it by hand: " + path)
	}
	return state, nil
}

// Seen reports whether the job was handled before.
func (s *State) Seen(id string) bool {
	_, ok := s.jobs[id]
	return ok
}

// Add records a job and drops entries that expired more than a day ago.
func (s *State) Add(id string, expires time.Time) error {
	for old, when := range s.jobs {
		if time.Since(when) > 24*time.Hour {
			delete(s.jobs, old)
		}
	}
	s.jobs[id] = expires
	data, err := json.Marshal(s.jobs)
	if err != nil {
		return err
	}
	temporary := s.path + ".tmp"
	if err := os.WriteFile(temporary, data, 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, s.path)
}
