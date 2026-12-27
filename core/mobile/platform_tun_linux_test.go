package mobile

import (
	"errors"
	"fmt"
	"os"
	"testing"

	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
)

func TestPlatformTunClosesDuplicateOnConstructorFailure(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", reader.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	_, err = newPlatformTun(int(reader.Fd()), tun.Options{})
	if !errors.Is(err, unix.ENOTTY) {
		t.Fatalf("opening pipe as TUN: %v", err)
	}
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	var open int
	for _, file := range files {
		if target, _ := os.Readlink("/proc/self/fd/" + file.Name()); target == link {
			open++
		}
	}
	if open != 2 {
		t.Fatalf("%d file descriptors for the pipe, want the original two", open)
	}
}
