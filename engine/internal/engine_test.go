package internal_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sitescope/internal/audit"
	"sitescope/internal/config"
	"sitescope/internal/events"
	"sitescope/internal/model"
	"sitescope/internal/portcheck"
	"sitescope/internal/reporter"
	"sitescope/internal/scraper"
	"sitescope/internal/secretscan"
)

func TestRobotsTxtParsingAndEnforcement(t *testing.T) {
	body := `
User-agent: *
Disallow: /private/
Allow: /private/public-info
Crawl-delay: 1
Sitemap: https://example.test/sitemap.xml
`
	policy := scraper.ParseRobotsTxt(body, "SiteScope-DefensiveAuditor/1.0")
	if !policy.Found {
		t.Fatal("expected policy Found=true")
	}
	if policy.CrawlDelayMs != 1000 {
		t.Fatalf("expected 1000ms crawl delay, got %d", policy.CrawlDelayMs)
	}
	if policy.IsAllowed("/private/secret") {
		t.Fatal("expected /private/secret to be disallowed")
	}
	if !policy.IsAllowed("/private/public-info") {
		t.Fatal("expected /private/public-info to be allowed by longest match")
	}
	if !policy.IsAllowed("/about") {
		t.Fatal("expected /about to be allowed")
	}
	if len(policy.Sitemaps) != 1 {
		t.Fatalf("expected 1 sitemap, got %d", len(policy.Sitemaps))
	}
}

func TestEndToEndPoliteScrapeAuditAndReport(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /gizli\n"))
	})
	mux.HandleFunc("/.well-known/security.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Contact: mailto:security@example.test\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "geolocation=()")
		w.Header().Add("Set-Cookie", "session_id=SUPER_SECRET_VALUE_123; HttpOnly; SameSite=Strict")
		_, _ = w.Write([]byte(`<!doctype html>
<html lang="tr"><head>
<title>Test Ana Sayfa</title>
<meta name="description" content="Hackathon savunma testi">
</head><body>
<h1>SiteScope Demo</h1>
<p>Kurallara uyan veri kazıma testi.</p>
<a href="/hakkinda">Hakkında</a>
<a href="/gizli">Gizli Sayfa</a>
<a href="https://example.org/docs">Dış Link</a>
</body></html>`))
	})
	mux.HandleFunc("/hakkinda", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>Hakkında</title></head><body><h2>Bilgi</h2><p>İkinci sayfa içeriği.</p></body></html>`))
	})
	mux.HandleFunc("/gizli", func(w http.ResponseWriter, r *http.Request) {
		t.Error("scraper visited a robots.txt disallowed path /gizli!")
		w.WriteHeader(http.StatusForbidden)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := config.Default()
	cfg.Scraper.MaxPages = 5
	cfg.Scraper.RequestDelayMs = 300
	cfg.Audit.CheckDNS = false // avoid DNS lookup in isolated test
	cfg = cfg.Normalize()

	report := &model.ScanReport{
		Meta: model.ReportMeta{
			AppName:    cfg.AppName,
			Version:    cfg.Version,
			TargetURL:  srv.URL,
			TargetHost: "127.0.0.1",
			ModulesRun: []string{"scraper", "audit"},
		},
	}
	req := model.ScanRequest{TargetURL: srv.URL, Config: cfg}
	emit := events.NewEmitter(io.Discard, true)

	if err := (&scraper.Module{}).Run(context.Background(), req, report, emit); err != nil {
		t.Fatalf("scraper failed: %v", err)
	}
	if report.Scrape.PagesVisited != 2 {
		t.Fatalf("expected 2 pages visited (/ and /hakkinda), got %d", report.Scrape.PagesVisited)
	}
	if report.Scrape.PagesSkippedRobots != 1 {
		t.Fatalf("expected 1 page skipped by robots.txt, got %d", report.Scrape.PagesSkippedRobots)
	}

	if err := (&audit.Module{}).Run(context.Background(), req, report, emit); err != nil {
		t.Fatalf("audit failed: %v", err)
	}
	if !report.Audit.SecurityTxtFound {
		t.Fatal("expected security.txt to be detected")
	}
	if report.Audit.SecurityScore < 70 {
		t.Fatalf("expected high security score for well-configured test server, got %d", report.Audit.SecurityScore)
	}

	tmpDir := t.TempDir()
	jsonPath, textPath, err := reporter.Save(tmpDir, cfg.Output, report)
	if err != nil {
		t.Fatalf("reporter.Save failed: %v", err)
	}
	rawJSON, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read JSON failed: %v", err)
	}
	if strings.Contains(string(rawJSON), "SUPER_SECRET_VALUE_123") {
		t.Fatal("cookie value must NEVER be saved in report!")
	}
	rawTXT, err := os.ReadFile(textPath)
	if err != nil {
		t.Fatalf("read TXT failed: %v", err)
	}
	if !strings.Contains(string(rawTXT), "SiteScope Demo") {
		t.Fatal("expected scraped heading inside text report")
	}
}

func TestLocalSecretScanMasksFindings(t *testing.T) {
	tmpDir := t.TempDir()
	sampleFile := filepath.Join(tmpDir, "app.env")
	// Synthetic non-real placeholder matching pattern format for unit testing only
	fakeToken := "api_key = \"demo_fake_test_key_998877665544332211\"\n"
	if err := os.WriteFile(sampleFile, []byte(fakeToken), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.LocalSecretScan.Enabled = true

	report := &model.ScanReport{}
	req := model.ScanRequest{LocalScanPath: tmpDir, Config: cfg}
	emit := events.NewEmitter(io.Discard, true)

	if err := (&secretscan.Module{}).Run(context.Background(), req, report, emit); err != nil {
		t.Fatalf("secretscan failed: %v", err)
	}
	if report.LocalSecretScan == nil || report.LocalSecretScan.FindingsCount != 1 {
		t.Fatalf("expected 1 finding, got %+v", report.LocalSecretScan)
	}
	sample := report.LocalSecretScan.Findings[0].MaskedSample
	if strings.Contains(sample, "99887766554433") {
		t.Fatalf("secret finding was NOT masked properly: %s", sample)
	}
}

func TestPortCheckValidationAndXMLParsing(t *testing.T) {
	// Reject CIDR ranges and flag injection
	for _, bad := range []string{"192.168.1.0/24", "-sS", "example.com;calc", "10.0.0.1 10.0.0.2"} {
		if err := portcheck.ValidateSingleHost(bad); err == nil {
			t.Fatalf("expected ValidateSingleHost to reject %q", bad)
		}
	}
	for _, good := range []string{"127.0.0.1", "localhost", "example.com"} {
		if err := portcheck.ValidateSingleHost(good); err != nil {
			t.Fatalf("expected ValidateSingleHost to accept %q: %v", good, err)
		}
	}

	clean, err := portcheck.SanitizePortList("443, 80, 443, 22")
	if err != nil || clean != "22,80,443" {
		t.Fatalf("unexpected sanitized ports: %q, err=%v", clean, err)
	}
	if _, err := portcheck.SanitizePortList("1-65535"); err == nil {
		t.Fatal("expected range syntax to be rejected")
	}

	sampleXML := `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http"/></port>
      <port protocol="tcp" portid="3306"><state state="open" reason="syn-ack"/><service name="mysql"/></port>
      <port protocol="tcp" portid="8080"><state state="closed" reason="conn-refused"/><service name="http-proxy"/></port>
    </ports>
  </host>
</nmaprun>`

	res, err := portcheck.ParseNmapXML([]byte(sampleXML))
	if err != nil {
		t.Fatalf("ParseNmapXML failed: %v", err)
	}
	if res.OpenPortsCount != 2 {
		t.Fatalf("expected 2 open ports, got %d", res.OpenPortsCount)
	}
	if res.ResolvedIP != "127.0.0.1" {
		t.Fatalf("expected resolved IP 127.0.0.1, got %s", res.ResolvedIP)
	}
	if res.OpenPorts[1].Port != 3306 || res.OpenPorts[1].RiskLevel != "Yüksek" {
		t.Fatalf("expected port 3306 classified as Yüksek risk, got %+v", res.OpenPorts[1])
	}
	if len(res.Recommendations) == 0 {
		t.Fatal("expected defensive recommendations for exposed ports")
	}
}
