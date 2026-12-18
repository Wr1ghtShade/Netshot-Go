package main

import (
	"strings"
	"testing"
)

func TestMMH3(t *testing.T) {
	// Same values as the mmh3 Python package (and the Python version of netshot)
	for in, want := range map[string]int32{"foo": -156908512, "hello": 613153351, "": 0, "abcde": -392455434} {
		if got := mmh3([]byte(in)); got != want {
			t.Errorf("mmh3(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestDetectTech(t *testing.T) {
	hs := []Header{{"Server", "Apache/2.4.59 (Ubuntu) OpenSSL/1.1.1f"}, {"X-Powered-By", "PHP/8.1.2"}, {"Set-Cookie", "PHPSESSID=x; path=/"}}
	got := map[string]string{}
	for _, tc := range detectTech(hs, `<script src="/js/jquery-3.6.0.min.js"></script>`, "Home") {
		got[tc.Name] = tc.Version
	}
	for name, ver := range map[string]string{"Apache httpd": "2.4.59", "OpenSSL": "1.1.1f", "PHP": "8.1.2", "jQuery": "3.6.0"} {
		if got[name] != ver {
			t.Errorf("%s: got %q, want %q (all: %v)", name, got[name], ver, got)
		}
	}
	for _, tc := range detectTech([]Header{{"Server", "Apache-Coyote/1.1"}}, "", "") {
		if tc.Name == "Apache httpd" {
			t.Error("Apache-Coyote taken for Apache httpd")
		}
	}
}

func TestPagesAndPorts(t *testing.T) {
	if !isIndexPage(`<html><head><title>Index of /backup</title></head>`) || isIndexPage(`<title>Accueil</title>`) {
		t.Error("isIndexPage")
	}
	tags := pageTags("Directory listing for /", "", "http://x/", 200, nil, nil)
	if len(tags) == 0 || tags[0] != "index-of" {
		t.Errorf("tags = %v", tags)
	}
	ports, err := parsePorts("web,services,8443")
	if err != nil || len(ports) < 110 {
		t.Errorf("presets: %d ports, %v", len(ports), err)
	}
	if n := len(fileRules(nil)); n != 71 {
		t.Errorf("files.txt: %d rules compiled, want 71 (a signature RE2 cannot read?)", n)
	}
	if n := len(dirWords(nil)); n != 95 {
		t.Errorf("dirs.txt: %d folders, want 95", n)
	}
}

func TestExclusionsAndSecrets(t *testing.T) {
	x := newExclusions([]string{"10.9.9.0/24", "*.partner.com", "db.local"})
	for host, out := range map[string]bool{"10.9.9.9": true, "10.9.8.1": false, "a.partner.com": true, "partner.com": true, "db.local": true, "web.local": false} {
		if (x.reason(host) != "") != out {
			t.Errorf("%s excluded = %v, want %v", host, !out, out)
		}
	}
	fake := "AKIA" + "IOSFODNN7EXAMPLE" // AWS documentation example, split so no scanner takes it for a key
	js := analyzeJS([]jsSource{{"app.js", `const k = "` + fake + `"; fetch("/api/v1/users"); var client_secret = "s3cr3tValue_9876543210"; u="http://intranet.corp:8080/x"`}})
	if js == nil || len(js.Secrets) != 2 || len(js.Endpoints) != 1 || len(js.InternalURLs) != 1 {
		t.Fatalf("js = %+v", js)
	}
	for _, s := range js.Secrets {
		if strings.Contains(s.Value, "IOSFODNN") || strings.Contains(s.Value, "Value_98") {
			t.Errorf("secret not masked: %s", s.Value)
		}
	}
	if name, ver, _ := parseBanner("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"); name != "OpenSSH" || ver != "8.2p1" {
		t.Errorf("banner: %s %s", name, ver)
	}
}

// The NVD version ranges are checked locally: each version gets its own CVE list.
func TestCPEAffects(t *testing.T) {
	p := "apache:http_server"
	r := nvdMatch{Vulnerable: true, Criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", VersionStartIncluding: "2.4.0", VersionEndExcluding: "2.4.59"}
	for v, want := range map[string]bool{"2.4.25": true, "2.4.58": true, "2.4.59": false, "2.4.72": false, "2.2.34": false} {
		if got := cpeAffects(r, p, v); got != want {
			t.Errorf("plage %s : %v", v, got)
		}
	}
	e := nvdMatch{Vulnerable: true, Criteria: "cpe:2.3:a:apache:http_server:2.4.25:*:*:*:*:*:*:*"}
	if !cpeAffects(e, p, "2.4.25") || cpeAffects(e, p, "2.4.250") || cpeAffects(e, p, "2.4.26") {
		t.Error("version exacte")
	}
	if !cpeAffects(nvdMatch{Vulnerable: true, Criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"}, p, "9") {
		t.Error("toutes versions")
	}
	r.Vulnerable = false
	if cpeAffects(r, p, "2.4.25") || cpeAffects(nvdMatch{Vulnerable: true, Criteria: "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"}, p, "1") {
		t.Error("non vulnérable ou autre produit")
	}
	if versionCmp("2.4.9", "2.4.25") >= 0 || versionCmp("8.5.13", "8.4.27") <= 0 {
		t.Error("comparaison de versions")
	}
}

// WordPress with its generator hidden: version from the core files, plugins and theme from the paths.
func TestWordPressDetails(t *testing.T) {
	page := `<link rel=stylesheet href="https://x.fr/wp-includes/css/dist/block-library/style.min.css?ver=6.7.1">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
<link href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.9.8">
<script src="/wp-content/plugins/akismet/x.js?ver=6.7.1"></script>
<link href="/wp-content/themes/astra/style.min.css?ver=4.8.3">`
	got := map[string]Tech{}
	for _, x := range detectTech(nil, page, "") {
		got[x.Name] = x
	}
	if got["WordPress"].Version != "6.7.1" {
		t.Errorf("WordPress : %+v", got["WordPress"])
	}
	if x := got["Extension WordPress contact-form-7"]; x.Version != "5.9.8" || x.CPEs[0] != "wp-plugin:contact-form-7" {
		t.Errorf("contact-form-7 : %+v", x)
	}
	if x := got["Extension WordPress akismet"]; x.Version != "" { // its ?ver= is the WordPress one
		t.Errorf("akismet : %+v", x)
	}
	if x := got["Thème WordPress astra"]; x.Version != "4.8.3" {
		t.Errorf("astra : %+v", x)
	}
}
