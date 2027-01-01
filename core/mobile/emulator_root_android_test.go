package mobile

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAndroidEmulatorRootModes(t *testing.T) {
	prop, _ := exec.Command("getprop", "ro.kernel.qemu").Output()
	if os.Getuid() != 0 || strings.TrimSpace(string(prop)) != "1" || os.Getenv("V4WAR_ISOLATED_AVD") != "1" {
		t.Skip("requires a disposable rooted AVD")
	}
	t.Log(RootProbe())
	t.Run("portLock", func(t *testing.T) {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		go func() {
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				_, _ = io.WriteString(c, "ok")
				c.Close()
			}
		}()
		port := l.Addr().(*net.TCPAddr).Port
		check := func(uid string, want bool) {
			t.Helper()
			b, err := exec.Command("su", uid, "nc", "-w", "1", "-W", "1", "127.0.0.1", fmt.Sprint(port)).Output()
			if (err == nil && string(b) == "ok") != want {
				t.Fatalf("uid %s want allowed=%t got %q %v", uid, want, b, err)
			}
		}
		check("2000", true)
		defer RootSetPortLock("")
		if e = RootSetPortLock(fmt.Sprintf(`{"tcp_ports":[%d],"allow_uids":[{"start":0,"end":0}]}`, port)); e != nil {
			t.Fatal(e)
		}
		check("0", true)
		check("2000", false)
		if e = RootSetPortLock(""); e != nil {
			t.Fatal(e)
		}
		check("2000", true)
	})
	for _, port := range []int{0, 19011} {
		t.Run(fmt.Sprint("port", port), func(t *testing.T) {
			defer func() {
				if e := RootCleanup(); e != nil {
					t.Error(e)
				}
			}()
			cfg := fmt.Sprintf(`{"name":"vtun9","inet4_address":["172.30.0.1/30"],"inet6_address":["fd12:3456::1/126"],"ipv6":true,"capture_uids":[{"start":2000,"end":2000}],"self_uids":[{"start":10088,"end":10088}],"kill_switch":true,"tproxy_port":%d}`, port)
			r, err := NewRootTun(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Stop(false)
			if err = r.Update(cfg); err != nil {
				t.Fatal(err)
			}
			for _, ip := range []string{"192.0.2.10", "2001:db8::10"} {
				v, e := exec.Command("ip", "route", "get", ip, "uid", "2000").CombinedOutput()
				t.Log(string(v))
				if e != nil || !bytes.Contains(v, []byte("3022")) {
					t.Error("capture", e)
				}
			}
			if port != 0 {
				fd, e := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
				if e != nil {
					t.Fatal(e)
				}
				defer unix.Close(fd)
				if e = RootControlTransparentSocket(int32(fd), "127.0.0.1", int32(port)); e != nil {
					t.Fatal(e)
				}
				cmd := exec.Command("su", "2000", "nc", "-u", "-w", "1", "-W", "1", "192.0.2.10", "18080")
				cmd.Stdin = strings.NewReader("test-udp")
				cmd.Stderr = os.Stderr
				if e = cmd.Start(); e != nil {
					t.Fatal(e)
				}
				defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
				if n, _ := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 2000); n < 1 {
					t.Fatal("TPROXY missing UDP")
				}
				data := make([]byte, 128)
				n, _, e := unix.Recvfrom(fd, data, unix.MSG_DONTWAIT)
				if e != nil || string(data[:n]) != "test-udp" {
					t.Fatal("bad UDP", e)
				}
				t.Log("received UDP through TPROXY")
			}
			if port == 0 {
				cmd := exec.Command("su", "2000", "ping", "-c", "1", "-W", "1", "192.0.2.10")
				if e := cmd.Start(); e != nil {
					t.Fatal(e)
				}
				defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
				fd := int(r.Fd())
				buf := make([]byte, 4096)
				end := time.Now().Add(2 * time.Second)
				for {
					if time.Now().After(end) {
						t.Fatal("no ICMP on TUN")
					}
					if n, _ := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 100); n > 0 {
						n, _ = unix.Read(fd, buf)
						if n >= 20 && buf[9] == 1 && bytes.Equal(buf[16:20], []byte{192, 0, 2, 10}) {
							t.Log("received ICMP on TUN")
							break
						}
					}
				}
			}
			if err = r.Stop(true); err != nil {
				t.Fatal(err)
			}
			v, e := exec.Command("ip", "route", "get", "192.0.2.10", "uid", "2000").CombinedOutput()
			t.Log("held", string(v))
			if e == nil || !bytes.Contains(v, []byte("No route to host")) {
				t.Error("kill switch not blocking")
			}
			if err = RootCleanup(); err != nil {
				t.Fatal(err)
			}
			v, e = exec.Command("ip", "route", "get", "192.0.2.10", "uid", "2000").CombinedOutput()
			if e != nil || bytes.Contains(v, []byte("3022")) {
				t.Error("cleanup", string(v))
			}
		})
	}
}
