package probe

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func testLookupClient(client *http.Client) lookupClient {
	return func(context.Context) (*http.Client, func()) { return client, func() {} }
}

type lookupTransport func(*http.Request) (*http.Response, error)

func (f lookupTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestIPAutomaticSilentProvider(t *testing.T) {
	calls := 0
	var firstDeadline time.Time
	client := &http.Client{Transport: lookupTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		deadline, ok := r.Context().Deadline()
		if !ok || r.URL.Scheme != "https" {
			t.Fatalf("unsafe or unbounded request: %s", r.URL)
		}
		if calls == 1 {
			firstDeadline = deadline
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		if !deadline.After(firstDeadline) {
			t.Fatal("no fallback time reserved")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"success":true,"ip":"192.0.2.1","country_code":"GB"}`))}, nil
	})}
	info, err := ipTest(context.Background(), testLookupClient(client), ipLookupChain("auto"), 600*time.Millisecond, 450*time.Millisecond)
	if err != nil || info.IP != "192.0.2.1" || calls != 2 {
		t.Fatalf("%+v %v calls=%d", info, err, calls)
	}
}

func TestIPBoundedFailuresAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		provider string
		cancel   bool
		want     int
	}{{"auto", false, 2}, {"ip2location", false, 1}, {"auto", true, 1}} {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		client := &http.Client{Transport: lookupTransport(func(*http.Request) (*http.Response, error) {
			calls++
			if tc.cancel {
				cancel()
			}
			return nil, errors.New("offline")
		})}
		_, err := ipTest(ctx, testLookupClient(client), ipLookupChain(tc.provider), time.Second, time.Second)
		cancel()
		if err == nil || calls != tc.want || (tc.cancel && !errors.Is(err, context.Canceled)) {
			t.Fatalf("%+v calls=%d err=%v", tc, calls, err)
		}
	}
}

func TestIPRejectsErrorStatusWithValidBody(t *testing.T) {
	client := &http.Client{Transport: lookupTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 429, Body: io.NopCloser(strings.NewReader(`{"ip":"192.0.2.2","country":"US"}`))}, nil
	})}
	_, err := ipTest(context.Background(), testLookupClient(client), ipLookupChain("ipinfo"), time.Second, time.Second)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected HTTP 429, got %v", err)
	}
}
