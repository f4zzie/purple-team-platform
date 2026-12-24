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
	"net/http"
	"os"
	"strings"
	"time"
)

const maxResponse = 1 << 20

// Client talks to the two endpoints an agent may use.
type Client struct {
	base  string
	token string
	http  *http.Client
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
		return response.StatusCode, fmt.Errorf("server answered %s: %.200s", response.Status, answer)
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

// Report delivers the outcome of a job.
func (c *Client) Report(ctx context.Context, jobID string, result Result) error {
	_, err := c.post(ctx, "/jobs/"+jobID+"/result", result, nil)
	return err
}
