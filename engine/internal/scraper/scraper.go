package scraper

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"sitescope/internal/config"
	"sitescope/internal/events"
	"sitescope/internal/model"
	"sitescope/internal/sysmon"
)

// Module implements polite, robots.txt-compliant public web content scraping.
type Module struct {
	Monitor *sysmon.Monitor
}

func (m *Module) Name() string { return "scraper" }

func (m *Module) Description() string {
	return "robots.txt ve hız sınırlarına uyan herkese açık web içerik ve meta veri toplayıcısı"
}

func BuildHTTPClient(cfg config.ScraperConfig) (*http.Client, error) {
	tr := &http.Transport{
		MaxIdleConns:        4,
		IdleConnTimeout:     20 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if strings.TrimSpace(cfg.ProxyURL) != "" {
		pu, err := url.Parse(strings.TrimSpace(cfg.ProxyURL))
		if err != nil {
			return nil, fmt.Errorf("geçersiz proxy URL: %w", err)
		}
		tr.Proxy = http.ProxyURL(pu)
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Timeout:   time.Duration(cfg.TimeoutSeconds) * time.Second,
		Transport: tr,
	}, nil
}

func (m *Module) Run(ctx context.Context, req model.ScanRequest, report *model.ScanReport, emit *events.Emitter) error {
	if !req.Config.Scraper.Enabled || strings.TrimSpace(req.TargetURL) == "" {
		return nil
	}

	startURL, err := url.Parse(req.TargetURL)
	if err != nil || (startURL.Scheme != "http" && startURL.Scheme != "https") || startURL.Host == "" {
		return fmt.Errorf("geçersiz hedef URL: %s", req.TargetURL)
	}

	client, err := BuildHTTPClient(req.Config.Scraper)
	if err != nil {
		return err
	}

	res := &model.ScrapeResult{}
	report.Scrape = res

	var robots RobotsPolicy
	if req.Config.Scraper.RespectRobotsTxt {
		robotsURL := fmt.Sprintf("%s://%s/robots.txt", startURL.Scheme, startURL.Host)
		emit.Log("scraper", "info", "robots.txt kontrol ediliyor: "+robotsURL)
		robots = fetchRobots(ctx, client, robotsURL, req.Config.Scraper.UserAgent)
		res.RobotsTxtFound = robots.Found
		res.RobotsCrawlDelayMs = robots.CrawlDelayMs
		res.DisallowedRules = robots.DisallowCount()
		res.SitemapURLs = robots.Sitemaps
		if robots.Found {
			emit.Log("scraper", "ok", fmt.Sprintf("robots.txt okundu (%d Disallow kuralı, %dms bekleme)", res.DisallowedRules, res.RobotsCrawlDelayMs))
		} else {
			emit.Log("scraper", "info", "robots.txt bulunamadı; standart kibar hız sınırı uygulanacak.")
		}
	}

	delayMs := req.Config.Scraper.RequestDelayMs
	if robots.CrawlDelayMs > delayMs {
		delayMs = robots.CrawlDelayMs
		if delayMs > 10000 {
			delayMs = 10000
		}
	}

	queue := []string{startURL.String()}
	visited := make(map[string]struct{})
	maxPages := req.Config.Scraper.MaxPages

	for len(queue) > 0 && len(res.Pages) < maxPages {
		select {
		case <-ctx.Done():
			emit.Log("scraper", "warn", "Kazıma kullanıcı tarafından durduruldu.")
			return ctx.Err()
		default:
		}

		currentRaw := queue[0]
		queue = queue[1:]

		if _, seen := visited[currentRaw]; seen {
			continue
		}
		visited[currentRaw] = struct{}{}

		u, err := url.Parse(currentRaw)
		if err != nil {
			continue
		}

		if req.Config.Scraper.RespectRobotsTxt && !robots.IsAllowed(u.RequestURI()) {
			res.PagesSkippedRobots++
			emit.Log("scraper", "warn", "robots.txt kuralı gereği atlandı: "+currentRaw)
			continue
		}

		// Protect local PC resources before each fetch
		if m.Monitor != nil {
			snap := m.Monitor.CheckAndThrottle(ctx, emit)
			emit.Emit(events.Event{
				Type:   "telemetry",
				Module: "sysmon",
				Level:  "info",
				Data:   snap,
			})
		}

		if len(res.Pages) > 0 {
			timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}

		emit.Log("scraper", "info", fmt.Sprintf("Sayfa alınıyor (%d/%d): %s", len(res.Pages)+1, maxPages, currentRaw))
		page, err := fetchPage(ctx, client, currentRaw, req.Config.Scraper)
		if err != nil {
			emit.Log("scraper", "warn", fmt.Sprintf("Sayfa alınamadı (%s): %v", currentRaw, err))
			report.Warnings = append(report.Warnings, fmt.Sprintf("Kazıma hatası (%s): %v", currentRaw, err))
			continue
		}

		res.Pages = append(res.Pages, page)
		res.PagesVisited = len(res.Pages)

		pct := 15 + (len(res.Pages)*45)/maxPages
		emit.Progress("scraper", pct, fmt.Sprintf("İşlendi: %s (HTTP %d, %d kelime)", page.URL, page.StatusCode, page.WordCount))

		// Enqueue discovered same-host links for bounded BFS crawl
		for _, link := range page.InternalLinks {
			if _, ok := visited[link]; !ok && len(queue)+len(res.Pages) < maxPages*4 {
				if looksLikeHTML(link) {
					queue = append(queue, link)
				}
			}
		}
	}

	emit.Log("scraper", "ok", fmt.Sprintf("Web veri kazıma tamamlandı: %d sayfa işlendi.", res.PagesVisited))
	return nil
}

func fetchRobots(ctx context.Context, client *http.Client, robotsURL, ua string) RobotsPolicy {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, robotsURL, nil)
	if err != nil {
		return RobotsPolicy{Found: false}
	}
	httpReq.Header.Set("User-Agent", ua)

	resp, err := client.Do(httpReq)
	if err != nil {
		return RobotsPolicy{Found: false}
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return RobotsPolicy{Found: false}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return RobotsPolicy{Found: false}
	}
	return ParseRobotsTxt(string(body), ua)
}

func fetchPage(ctx context.Context, client *http.Client, target string, cfg config.ScraperConfig) (model.PageData, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return model.PageData{}, err
	}
	httpReq.Header.Set("User-Agent", cfg.UserAgent)
	httpReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		return model.PageData{}, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxBodyBytes))
	if err != nil {
		return model.PageData{}, err
	}
	elapsed := time.Since(start).Milliseconds()

	ct := resp.Header.Get("Content-Type")
	var page model.PageData
	if strings.Contains(strings.ToLower(ct), "html") || strings.Contains(strings.ToLower(ct), "xml") || ct == "" {
		page = ParseHTML(string(bodyBytes), resp.Request.URL)
	}
	page.URL = resp.Request.URL.String()
	page.StatusCode = resp.StatusCode
	page.ContentType = ct
	page.ResponseTimeMs = elapsed
	page.ByteSize = len(bodyBytes)
	return page, nil
}

func looksLikeHTML(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	skipExts := []string{
		".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
		".css", ".js", ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3", ".woff", ".woff2", ".ttf",
	}
	for _, ext := range skipExts {
		if strings.HasSuffix(p, ext) {
			return false
		}
	}
	return true
}
