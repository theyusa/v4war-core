package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
)

// CheckStrategy returns an elapsed time in milliseconds or a diagnostic.
// A redirect is not proof that the selected site was reached.
func CheckStrategy(ctx context.Context, i Box, tag, target string) string {
	out, ok := i.Outbound().Outbound(tag)
	if !ok {
		return "CONFIG"
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "URL"
	}
	// The outbound resolver wraps platform errors, including NXDOMAIN, in non-net errors.
	if router := service.FromContext[adapter.DNSRouter](i.Context()); router != nil && net.ParseIP(u.Hostname()) == nil {
		if addresses, e := router.Lookup(ctx, u.Hostname(), adapter.DNSQueryOptions{}); e != nil || len(addresses) == 0 {
			return "DNS"
		}
	}
	client, closeClient := outboundHTTPClient(ctx, i, tag, out)
	defer closeClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return checkHTTP(ctx, client, target)
}

func checkHTTP(ctx context.Context, client *http.Client, target string) string {
	var stage atomic.Value
	stage.Store("TCP")
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { stage.Store("TLS") },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				stage.Store("HTTP")
			}
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, target, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Hostname() == "" {
		return "URL"
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		var dns *net.DNSError
		if errors.As(err, &dns) {
			return "DNS"
		}
		if ctx.Err() != nil {
			return fmt.Sprint(stage.Load(), " timeout")
		}
		return stage.Load().(string)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	elapsed := time.Since(start).Milliseconds()
	// Keep the same reachability contract for every user-selected URL.
	// Verify a bounded prefix when the response advertises a non-empty body.
	if resp.ContentLength > 0 {
		if _, err := io.CopyN(io.Discard, resp.Body, min(resp.ContentLength, 512)); err != nil {
			return "HTTP content"
		}
	}
	return fmt.Sprint(elapsed)
}
