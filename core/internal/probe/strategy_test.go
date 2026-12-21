package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestStrategyStatus(t *testing.T) {
	for _, status := range []int{200, 204, 403, 451, 503} {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		answer := checkHTTP(context.Background(), s.Client(), s.URL)
		s.Close()
		_, err := strconv.Atoi(answer)
		if (err == nil) != (status < 300) {
			t.Fatalf("%d: %s", status, answer)
		}
	}
}

func TestStrategyArbitraryContent(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/truncated" {
			w.Header().Set("Content-Length", "100")
		}
		w.Write([]byte("generic response"))
	}))
	defer s.Close()
	for _, path := range []string{"/", "/api/check", "/other"} {
		if _, err := strconv.Atoi(checkHTTP(context.Background(), s.Client(), s.URL+path)); err != nil {
			t.Fatal(path, err)
		}
	}
	if got := checkHTTP(context.Background(), s.Client(), s.URL+"/truncated"); got != "HTTP content" {
		t.Fatal(got)
	}
}
