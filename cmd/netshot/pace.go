package main

// One shared pace for every connection NetShot opens to the targets, used by the "discret" and
// "furtif" scan profiles (stealth.go). Same behaviour as core/pace.py (netshot).
//
// Each connection reserves the next free slot; two slots are separated by a random gap drawn in
// [Min, Max], whatever goroutine asks (ports, pages, folders, files, WAF probe, banners, TLS
// handshakes, UDP probes, IPv6 parity, certificate pivot). The scan's context cuts every wait short.
// Off (no wait at all) when no range is set, so the standalone tools of the interface are not slowed.

import (
	"context"
	"sync"
	"time"
)

type pacer struct {
	mu    sync.Mutex
	delay StealthDelay
	on    bool
	next  time.Time
	count int
}

var pace = &pacer{}

// configure sets the range of the random gap; a zero range turns the pace off.
func (p *pacer) configure(d StealthDelay) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.delay, p.on, p.next, p.count = d, d.Max > 0, time.Time{}, 0
}

func (p *pacer) active() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.on
}

// reserve books this connection's slot and the next one; it returns the time to wait.
func (p *pacer) reserve() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.on {
		return 0
	}
	now := time.Now()
	start := p.next
	if start.Before(now) {
		start = now
	}
	p.next = start.Add(p.delay.pick())
	p.count++
	return start.Sub(now)
}

// wait blocks until this connection's slot, or until ctx ends.
func (p *pacer) wait(ctx context.Context) error {
	d := p.reserve()
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-time.After(d):
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}
