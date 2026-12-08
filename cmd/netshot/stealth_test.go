package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestStealth(t *testing.T) {
	d, err := parseStealthDelay("2-5")
	if err != nil || d.Min != 2*time.Second || d.Max != 5*time.Second {
		t.Fatalf("%v %v", d, err)
	}
	fixed, _ := parseStealthDelay("4")
	if fixed.Min != fixed.Max || fixed.Min != 4*time.Second {
		t.Errorf("single value: %v", fixed)
	}
	for _, bad := range []string{"5-2", "a-b", "-1"} {
		if _, err := parseStealthDelay(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for i := 0; i < 50; i++ {
		if p := fixed.pick(); p != 4*time.Second {
			t.Fatal("fixed delay")
		}
	}
	r := StealthDelay{time.Second, 2 * time.Second}
	for i := 0; i < 50; i++ {
		if p := r.pick(); p < time.Second || p >= 2*time.Second {
			t.Fatalf("pick %s", p)
		}
	}
	opt := Options{Concurrency: 10, Dirs: []string{"x"}, Files: []FileRule{{}}, WAFProbe: true, UDP: true, TLS: true,
		IPv6Parity: true, UAs: []UA{{Name: "nmap", Value: "Nmap"}}, StealthDelay: r, Enrich: true, Cloud: true}
	var logs []string
	applyStealth(&opt, func(f string, a ...any) { logs = append(logs, f) })
	if opt.Concurrency != 1 || opt.Dirs != nil || opt.Files != nil || opt.WAFProbe || opt.UDP || opt.TLS || opt.IPv6Parity ||
		opt.Delay != 2*time.Second || len(opt.UAs) != 1 || opt.UAs[0].Value != browserUAs[0].Value || opt.UAs[0].Name != "default" {
		t.Errorf("%+v", opt)
	}
	if !opt.Enrich || !opt.Cloud {
		t.Error("passive lookups must stay on")
	}
	if len(logs) != 1 {
		t.Errorf("logs %v", logs)
	}
}

func TestDNSServerValue(t *testing.T) {
	for in, want := range map[string]string{"": "", "Système (résolveurs de la machine)": "", "1.1.1.1": "1.1.1.1",
		"2606:4700:4700::1111 (Cloudflare IPv6)": "2606:4700:4700::1111", " 10.0.0.1:5353 ": "10.0.0.1:5353"} {
		if got := dnsServerValue(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestBannerSMTPNotFTP(t *testing.T) {
	for banner, want := range map[string]string{
		"220-garfish.o2switch.net ESMTP Exim 4.100.1 #2": "Exim",
		"220 mail.exemple.fr ESMTP ready":                "SMTP",
		"220 This is mooftpserv v1.0. Good day":          "FTP",
	} {
		if name, _, _ := parseBanner(banner); name != want {
			t.Errorf("%q -> %q, want %q", banner, name, want)
		}
	}
}

// The discreet profile keeps the active tests, one at a time, shuffled, with its own default pause.
func TestDiscreetProfile(t *testing.T) {
	d, err := parseProfileDelay("", "discret")
	if err != nil || d != defaultDiscreetDelay {
		t.Fatalf("pause discrète par défaut : %v %v", d, err)
	}
	if d, _ := parseProfileDelay("", "furtif"); d != defaultStealthDelay {
		t.Fatalf("pause furtive par défaut : %v", d)
	}
	opt := Options{Concurrency: 8, Dirs: []string{"a", "b", "c"}, Files: fileRules(nil), WAFProbe: true, TLS: true, UDP: true}
	n := len(opt.Files)
	applyDiscreet(&opt, t.Logf)
	if opt.Concurrency != 1 || len(opt.Dirs) != 3 || len(opt.Files) != n || !opt.WAFProbe || !opt.TLS || !opt.UDP {
		t.Fatalf("profil discret : %+v", opt)
	}
	if len(opt.UAs) != 1 || opt.StealthDelay != defaultDiscreetDelay {
		t.Fatalf("UA ou pause : %v %v", opt.UAs, opt.StealthDelay)
	}
}

// The pace spaces the connections by the range, whatever goroutine asks, and stops with the context.
func TestPacer(t *testing.T) {
	p := &pacer{}
	if p.reserve() != 0 {
		t.Fatal("pace éteint : aucune attente")
	}
	p.configure(StealthDelay{50 * time.Millisecond, 50 * time.Millisecond})
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = p.wait(context.Background()) }()
	}
	wg.Wait()
	if el := time.Since(start); el < 140*time.Millisecond || p.count != 4 {
		t.Fatalf("4 connexions en %v (%d)", el, p.count)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.configure(StealthDelay{time.Hour, time.Hour})
	_ = p.wait(ctx) // first slot: now
	cancel()
	if err := p.wait(ctx); err == nil {
		t.Fatal("l'arrêt doit couper l'attente")
	}
}
