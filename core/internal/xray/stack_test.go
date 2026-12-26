package xray

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

func TestRecycleRecoversMissingEagerInstance(t *testing.T) {
	s := &Stack{config: `{"outbounds":[{"protocol":"freedom","settings":{}}]}`}
	t.Cleanup(s.Close)
	s.Recycle(0)
	if len(s.Instances()) != 1 {
		t.Fatal("configured eager stack must recover after losing its instance")
	}
	s.Close()
	s.Recycle(0)
	if len(s.Instances()) != 0 {
		t.Fatal("closed stack must not restart")
	}
}

func TestRecycleDoesNotStartUnconfiguredStack(t *testing.T) {
	s := new(Stack)
	t.Cleanup(s.Close)
	s.Recycle(0)
	if len(s.Instances()) != 0 {
		t.Fatal("unconfigured stack must remain empty")
	}
}

func TestRecycleCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate, full := &Gate{stopped: make(chan struct{})}, &Gate{stopped: make(chan struct{})}
		s := &Stack{fullGates: []*Gate{gate, full}, config: `{"outbounds":[{"protocol":"freedom","settings":{}}]}`}
		starts := 0
		s.prepare = func(*core.Instance) error { starts++; return nil }
		defer s.Close()
		s.Recycle(time.Second)
		for range 8 {
			go s.Recycle(time.Second)
		}
		synctest.Wait()

		check := func(want int) {
			t.Helper()
			if starts != want {
				t.Fatalf("starts = %d, want %d", starts, want)
			}
			for _, g := range []*Gate{gate, full} {
				if g.Instance() != nil {
					t.Fatal("cold gate started")
				}
			}
		}
		check(1)
		time.Sleep(time.Second)
		synctest.Wait()
		check(2)
		s.Recycle(time.Second)
		go s.Close()
		go s.Recycle(time.Second)
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		check(2)
	})
}

func TestConditionalRecycleCooldown(t *testing.T) {
	for _, manual := range []bool{false, true} {
		name := "automatic"
		if manual {
			name = "manual precedence"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := new(Stack)
				defer s.Close()
				s.Recycle(time.Second)
				initial := s.recycledAt
				var allowed atomic.Bool
				allowed.Store(true)
				s.RecycleIf(time.Second, func() bool { return allowed.Load() })
				if manual {
					s.Recycle(time.Second)
					s.RecycleIf(time.Second, func() bool { return allowed.Load() })
				}
				allowed.Store(false)
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if changed := !s.recycledAt.Equal(initial); changed != manual {
					t.Fatalf("recycled=%v, want %v", changed, manual)
				}
			})
		})
	}
}
