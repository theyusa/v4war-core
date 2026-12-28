package servicecheck

import (
	"bufio"
	"net/http"
	"strings"
	"testing"
)

func TestEarlyHintsBeforeFinalResponse(t *testing.T) {
	input := "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	response, err := readFinalResponse(bufio.NewReader(strings.NewReader(input)), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("got HTTP %d", response.StatusCode)
	}
}
