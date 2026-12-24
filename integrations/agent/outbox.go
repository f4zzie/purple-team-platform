package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// keepResults matches the time for which the server accepts a late result.
const keepResults = 7 * 24 * time.Hour

// Outbox keeps results on the disk until the server has confirmed them.
type Outbox struct{ dir string }

type parcel struct {
	JobID     string    `json:"job_id"`
	CreatedAt time.Time `json:"created_at"`
	Result    Result    `json:"result"`
}

// OpenOutbox creates the directory beside the state file.
func OpenOutbox(stateFile string) (*Outbox, error) {
	dir := stateFile + ".outbox"
	return &Outbox{dir: dir}, os.MkdirAll(dir, 0o700)
}

func (o *Outbox) name(jobID string) string { return filepath.Join(o.dir, jobID+".json") }

// Has reports whether a result of this job is waiting, or was refused by the server.
func (o *Outbox) Has(jobID string) bool {
	for _, name := range []string{o.name(jobID), o.name(jobID) + ".rejected"} {
		if _, err := os.Stat(name); err == nil {
			return true
		}
	}
	return false
}

// Put stores a result. The first one of a job counts.
func (o *Outbox) Put(jobID string, result Result, now time.Time) error {
	if o.Has(jobID) {
		return nil
	}
	data, err := json.Marshal(parcel{JobID: jobID, CreatedAt: now, Result: result})
	if err != nil {
		return err
	}
	return writeDurably(o.name(jobID), data)
}

// Flush delivers what is waiting, oldest first. It returns an error when something is still waiting.
func (o *Outbox) Flush(ctx context.Context, client *Client, logger *slog.Logger) error {
	names, err := filepath.Glob(filepath.Join(o.dir, "*.json"))
	if err != nil {
		return err
	}
	var waiting []parcel
	for _, name := range names {
		data, err := os.ReadFile(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		item := parcel{}
		if err == nil {
			err = json.Unmarshal(data, &item)
		}
		if err != nil || item.JobID+".json" != filepath.Base(name) {
			logger.Error("a stored result cannot be read; it is set aside", "file", name, "error", err)
			_ = os.Rename(name, name+".rejected")
			continue
		}
		waiting = append(waiting, item)
	}
	sort.Slice(waiting, func(i, j int) bool { return waiting[i].CreatedAt.Before(waiting[j].CreatedAt) })
	for _, item := range waiting {
		if time.Since(item.CreatedAt) > keepResults {
			logger.Error("a result was never accepted and is too old now", "job", item.JobID)
			_ = os.Rename(o.name(item.JobID), o.name(item.JobID)+".rejected")
			continue
		}
		err := client.retry(ctx, func() error { return client.Report(ctx, item.JobID, item.Result) })
		switch {
		case err == nil:
			logger.Info("result delivered", "job", item.JobID, "status", item.Result.Status)
			if err := os.Remove(o.name(item.JobID)); err != nil {
				return err // sending it again is harmless: the server recognises an equal result
			}
		case transient(err):
			return err
		default:
			logger.Error("the server refuses this result; it is set aside", "job", item.JobID, "error", err)
			if err := os.Rename(o.name(item.JobID), o.name(item.JobID)+".rejected"); err != nil {
				return err
			}
		}
	}
	return nil
}

// Rejected lists the results the server did not want.
func (o *Outbox) Rejected() []string {
	names, _ := filepath.Glob(filepath.Join(o.dir, "*.rejected"))
	for i, name := range names {
		names[i] = strings.TrimSuffix(filepath.Base(name), ".json.rejected")
	}
	return names
}
