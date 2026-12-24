package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"strings"
	"time"
)

const maxResponse = 1 << 20

// Client talks to the endpoints an agent may use.
type Client struct {
	base  string
	token string
	http  *http.Client
	pause time.Duration // before the second attempt; doubled for each further one
}

const attempts = 4

// statusError is an answer of the server that is not a success.
type statusError struct {
	code int
	text string
}

func (e *statusError) Error() string { return e.text }

// transient reports whether the same request may succeed later. Without an answer nobody knows, so: yes.
// A refused token counts as well, because the owner of the host can replace it; the result must not be lost.
func transient(err error) bool {
	var status *statusError
	if !errors.As(err, &status) {
		return true
	}
	switch status.code {
	case http.StatusUnauthorized, http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return true
	}
	return status.code >= 500
}

// backoff doubles from first to most and varies by a fifth, so that many agents do not return at once.
func backoff(first, most time.Duration, failures int) time.Duration {
	wait := first
	for i := 1; i < failures && wait < most; i++ {
		wait *= 2
	}
	wait = min(wait, most)
	return wait - wait/5 + rand.N(2*wait/5+1)
}

// retry repeats a request that failed for a passing reason. Every request of the agent can be repeated safely.
func (c *Client) retry(ctx context.Context, request func() error) error {
	for failures := 1; ; failures++ {
		err := request()
		if err == nil || !transient(err) || failures == attempts {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(backoff(c.pause, 30*time.Second, failures)):
		}
	}
}

// NewClient refuses redirects: the token must reach the configured server only.
func NewClient(cfg *Config) (*Client, error) {
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Proxy: nil}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", cfg.CAFile)
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &Client{
		base:  strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent",
		token: cfg.token,
		pause: time.Second,
		http: &http.Client{
			Timeout:       30 * time.Second,
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") },
		},
	}, nil
}

func (c *Client) post(ctx context.Context, path string, body, into any) (int, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, maxResponse))
	if err != nil {
		return response.StatusCode, err
	}
	if response.StatusCode >= 300 {
		return response.StatusCode, &statusError{response.StatusCode, fmt.Sprintf("server answered %s: %.200s", response.Status, answer)}
	}
	if into != nil && response.StatusCode == http.StatusOK {
		return response.StatusCode, json.Unmarshal(answer, into)
	}
	return response.StatusCode, nil
}

// Poll returns nil when there is no work.
func (c *Client) Poll(ctx context.Context, hello any) (*Envelope, error) {
	envelope := &Envelope{}
	status, err := c.post(ctx, "/poll", hello, envelope)
	if err != nil || status == http.StatusNoContent {
		return nil, err
	}
	return envelope, nil
}

// Acknowledge asks for the right to handle a job. Without it nothing is executed: it proves that the server knows
// who has the job, that the job is still wanted, and that no other copy of this agent took it.
func (c *Client) Acknowledge(ctx context.Context, jobID, instance string) error {
	_, err := c.post(ctx, "/jobs/"+jobID+"/ack", map[string]any{"instance": instance}, nil)
	return err
}

// Report delivers the outcome of a job. The time is that of this delivery: the server measures the clock with it.
func (c *Client) Report(ctx context.Context, jobID string, result Result) error {
	result.AgentTime = time.Now().UTC()
	_, err := c.post(ctx, "/jobs/"+jobID+"/result", result, nil)
	return err
}
