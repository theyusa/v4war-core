package mobile

import (
	"V4WarLiteCore/internal/probe"
	"context"
	"sync"
	"time"
)

// StrategyProbe owns only its temporary outbound. Cancelling it never stops other tests.
type StrategyProbe struct {
	ctx       context.Context
	cancel    context.CancelFunc
	box       *boxHandle
	closeBox  func()
	closeOnce sync.Once
}

func OpenStrategyProbe(platform PlatformInterface, config string) (*StrategyProbe, error) {
	r := &TestRequest{CoreConfig: config}
	r.AddOutboundTag("candidate")
	env, err := prepareTestEnv(nil, false, platform, r)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &StrategyProbe{ctx: ctx, cancel: cancel, box: env.Box, closeBox: func() { env.Close() }}, nil
}

func (p *StrategyProbe) Check(target string, ms int32) string {
	if p == nil || p.ctx == nil {
		return "TIMEOUT"
	}
	if ms < 1 || ms > 30000 {
		return "TIMEOUT"
	}
	ctx, cancel := context.WithTimeout(p.ctx, time.Duration(ms)*time.Millisecond)
	defer cancel()
	return probe.CheckStrategy(ctx, p.box, "candidate", target)
}

func (p *StrategyProbe) Cancel() {
	if p == nil || p.cancel == nil {
		return
	}
	p.cancel()
}

func (p *StrategyProbe) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		if p.cancel != nil {
			p.cancel()
		}
		if p.closeBox != nil {
			p.closeBox()
		}
	})
}
