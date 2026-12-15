package routing

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultBrokerRetryWindow is the default total time window for retrying
	// transient access-broker failures (e.g. during a rolling restart).
	DefaultBrokerRetryWindow = 20 * time.Second
	brokerRetryBaseDelay     = 250 * time.Millisecond
	brokerRetryMaxDelay      = 2 * time.Second
)

// BrokerRetryWindowFromEnv reads GATEWAY_BROKER_RETRY_WINDOW_MS (milliseconds),
// falling back to DefaultBrokerRetryWindow (20s) when unset or invalid.
func BrokerRetryWindowFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("GATEWAY_BROKER_RETRY_WINDOW_MS"))
	if raw == "" {
		return DefaultBrokerRetryWindow
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms < 0 {
		return DefaultBrokerRetryWindow
	}
	return time.Duration(ms) * time.Millisecond
}

type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnCloseBody) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

func isRetryableBrokerStatus(status int) bool {
	return status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

func isRetryableBrokerError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ENOENT) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "eof") ||
		strings.Contains(lower, "no such file or directory")
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// PostBrokerWithRetry sends a JSON POST request to the access broker, retrying
// transient dial/connection errors and HTTP 502/503/504 responses with exponential
// backoff (250ms -> 2s cap) up to retryWindow (using BrokerRetryWindowFromEnv()
// when retryWindow < 0). The request body bytes are replayed cleanly on every retry.
// If perAttemptTimeout > 0, each individual attempt is bounded by that timeout while
// the overall retry loop respects ctx.
func PostBrokerWithRetry(
	ctx context.Context,
	client *http.Client,
	url string,
	data []byte,
	bearer string,
	headers map[string]string,
	retryWindow time.Duration,
	perAttemptTimeout time.Duration,
) (*http.Response, error) {
	if retryWindow < 0 {
		retryWindow = BrokerRetryWindowFromEnv()
	}
	deadline := time.Now().Add(retryWindow)
	delay := brokerRetryBaseDelay

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		attemptCtx := ctx
		var cancel context.CancelFunc
		if perAttemptTimeout > 0 {
			attemptCtx, cancel = context.WithTimeout(ctx, perAttemptTimeout)
		}

		req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, url, bytes.NewReader(data))
		if err != nil {
			if cancel != nil {
				cancel()
			}
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err == nil {
			if !isRetryableBrokerStatus(resp.StatusCode) {
				if cancel != nil {
					resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: cancel}
				}
				return resp, nil
			}
			remaining := time.Until(deadline)
			if remaining <= 0 {
				if cancel != nil {
					resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: cancel}
				}
				return resp, nil
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if cancel != nil {
				cancel()
			}
		} else {
			if cancel != nil {
				cancel()
			}
			if ctx.Err() != nil || !isRetryableBrokerError(err) {
				return nil, err
			}
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, err
			}
		}

		wait := delay
		if remaining := time.Until(deadline); remaining < wait {
			wait = remaining
		}
		if sleepErr := sleepWithContext(ctx, wait); sleepErr != nil {
			if err != nil {
				return nil, err
			}
			return nil, sleepErr
		}

		delay *= 2
		if delay > brokerRetryMaxDelay {
			delay = brokerRetryMaxDelay
		}
	}
}
