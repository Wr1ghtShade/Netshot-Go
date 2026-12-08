package main

// Scan profiles (-profile), same behaviour as core/stealth.py (netshot):
//   - standard: the options as set;
//   - discret: every test kept, active ones included (folders, sensitive files, WAF probe, banners,
//     TLS analysis, UDP, IPv6 parity, certificate pivot), but slowed down to stay under the rate
//     thresholds of an IDS / WAF / SOC: one check at a time, a random gap before every connection to
//     a target (-stealth-delay, 2-5 s by default, pace.go), hosts, ports, folders and files in random
//     order, one browser User-Agent (Chrome on Windows);
//   - furtif (-profile furtif or -stealth): described below.
//
// Stealth mode: the slowest, quietest scan NetShot can run, to stay under the
// thresholds of an IDS / WAF / SOC during an authorised test of their detection.
//   - one check at a time, a random pause before every TCP connection (-stealth-delay, 3-8 s by
//     default) and at least the longest pause between two page loads;
//   - hosts and ports tested in random order (no sequential sweep of a host);
//   - one ordinary browser User-Agent (Chrome on Windows) instead of the headless browser's own,
//     which says "HeadlessChrome"; no bot User-Agent;
//   - every request that is not a plain visit is dropped: folders, sensitive files, WAF probe, UDP,
//     TLS analysis (dozens of handshakes per service), IPv6 parity, certificate pivot.
// The lookups that never reach the target (enrichment, reputation, cloud footprint, crt.sh, RDAP)
// stay on.

import (
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"time"
)

// StealthDelay is the range of the random pause before each TCP connection.
type StealthDelay struct{ Min, Max time.Duration }

var (
	defaultStealthDelay  = StealthDelay{3 * time.Second, 8 * time.Second}
	defaultDiscreetDelay = StealthDelay{2 * time.Second, 5 * time.Second}
)

// profileNames: the scan profiles and their labels in the interface.
var profileNames = [][2]string{
	{"standard", "Standard"},
	{"discret", "Discret (tests actifs ralentis)"},
	{"furtif", "Furtif (sans tests actifs)"},
}

// extraPerService: requests made on each web service besides the screenshot (robots.txt,
// sitemap.xml, WAF probe), to estimate a discreet scan.
const extraPerService = 3

// parseProfileDelay reads the pause of a profile; empty: the profile's default.
func parseProfileDelay(s, profile string) (StealthDelay, error) {
	if strings.TrimSpace(s) == "" && profile == "discret" {
		return defaultDiscreetDelay, nil
	}
	return parseStealthDelay(s)
}

// applyDiscreet keeps every test, one at a time and paced, and says what changed.
func applyDiscreet(opt *Options, logf func(string, ...any)) {
	if opt.StealthDelay.Max == 0 {
		opt.StealthDelay = defaultDiscreetDelay
	}
	opt.Concurrency = 1
	opt.UAs = []UA{{Name: "default", Value: browserUAs[0].Value}}
	// wordlists in random order: a sequential walk through a known list is a signature
	if opt.Dirs != nil {
		d := append([]string(nil), opt.Dirs...)
		rand.Shuffle(len(d), func(i, j int) { d[i], d[j] = d[j], d[i] })
		opt.Dirs = d
	}
	if opt.Files != nil {
		f := append([]FileRule(nil), opt.Files...)
		rand.Shuffle(len(f), func(i, j int) { f[i], f[j] = f[j], f[i] })
		opt.Files = f
	}
	var kept []string
	for _, k := range []struct {
		on    bool
		label string
	}{{opt.Dirs != nil, "dossiers"}, {opt.Files != nil, "fichiers sensibles"}, {opt.WAFProbe, "sonde WAF"},
		{opt.UDP, "UDP"}, {opt.TLS, "analyse TLS"}, {opt.IPv6Parity, "parité IPv6"}} {
		if k.on {
			kept = append(kept, k.label)
		}
	}
	list := strings.Join(kept, ", ")
	if list == "" {
		list = "aucun coché"
	}
	logf("[discret] 1 vérification à la fois, pause aléatoire de %s à %s avant chaque connexion (ports, pages, sondes, TLS, UDP), ordre aléatoire, User-Agent Chrome Windows ; tests actifs conservés : %s",
		fmtSeconds(opt.StealthDelay.Min), fmtSeconds(opt.StealthDelay.Max), list)
	per := len(opt.Dirs) + len(opt.Files) + extraPerService
	msg := fmt.Sprintf("[discret] environ %d requête(s) par service web, soit ~%s par service", per,
		fmtDuration(time.Duration(per)*(opt.StealthDelay.Min+opt.StealthDelay.Max)/2))
	if opt.TLS {
		msg += " ; l'analyse TLS ouvre plusieurs dizaines de connexions par service https"
	}
	logf("%s", msg)
}

// parseStealthDelay reads "3-8" or "5" (seconds).
func parseStealthDelay(s string) (StealthDelay, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return defaultStealthDelay, nil
	}
	lo, hi, found := strings.Cut(s, "-")
	if !found {
		hi = lo
	}
	a, err1 := strconv.ParseFloat(strings.TrimSpace(lo), 64)
	b, err2 := strconv.ParseFloat(strings.TrimSpace(hi), 64)
	if err1 != nil || err2 != nil || a < 0 || b < a {
		return StealthDelay{}, fmt.Errorf("délai furtif invalide %q (exemple : 3-8)", s)
	}
	return StealthDelay{time.Duration(a * float64(time.Second)), time.Duration(b * float64(time.Second))}, nil
}

func (d StealthDelay) pick() time.Duration {
	if d.Max <= d.Min {
		return d.Min
	}
	return d.Min + time.Duration(rand.Int63n(int64(d.Max-d.Min)))
}

// applyStealth turns the options into their quiet version and says what changed.
func applyStealth(opt *Options, logf func(string, ...any)) {
	if opt.StealthDelay.Max == 0 {
		opt.StealthDelay = defaultStealthDelay
	}
	var off []string
	if opt.Concurrency > 1 {
		opt.Concurrency = 1
	}
	if opt.Delay < opt.StealthDelay.Max {
		opt.Delay = opt.StealthDelay.Max
	}
	if opt.Dirs != nil {
		opt.Dirs, off = nil, append(off, "dossiers")
	}
	if opt.Files != nil {
		opt.Files, off = nil, append(off, "fichiers sensibles")
	}
	if opt.WAFProbe {
		opt.WAFProbe, off = false, append(off, "sonde WAF")
	}
	if opt.UDP {
		opt.UDP, off = false, append(off, "UDP")
	}
	if opt.TLS {
		opt.TLS, off = false, append(off, "analyse TLS")
	}
	if opt.IPv6Parity {
		opt.IPv6Parity, off = false, append(off, "parité IPv6")
	}
	opt.UAs = []UA{{Name: "default", Value: browserUAs[0].Value}}
	msg := fmt.Sprintf("[furtif] 1 vérification à la fois, pause aléatoire de %s à %s avant chaque connexion, ordre aléatoire, User-Agent Chrome Windows",
		fmtSeconds(opt.StealthDelay.Min), fmtSeconds(opt.StealthDelay.Max))
	if len(off) > 0 {
		msg += " ; désactivés : " + strings.Join(off, ", ")
	}
	logf("%s", msg)
}

func fmtSeconds(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', -1, 64) + " s"
}

// fmtDuration: "45 s", "12 min", "3 h 20 min".
func fmtDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	return fmt.Sprintf("%d h %02d min", int(d.Hours()), int(d.Minutes())%60)
}

// stealthEstimate: rough duration of the TCP checks alone.
func stealthEstimate(checks int, d StealthDelay) time.Duration {
	return time.Duration(checks) * (d.Min + d.Max) / 2
}
