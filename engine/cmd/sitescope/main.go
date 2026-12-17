package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"sitescope/internal/audit"
	"sitescope/internal/config"
	"sitescope/internal/events"
	"sitescope/internal/model"
	"sitescope/internal/portcheck"
	"sitescope/internal/reporter"
	"sitescope/internal/scraper"
	"sitescope/internal/secretscan"
	"sitescope/internal/sysmon"
)

func main() {
	var (
		cfgPath       = flag.String("config", "config.json", "Yapılandırma dosyası yolu")
		baseDir       = flag.String("base-dir", ".", "Proje ana klasörü (belgeler çıktı kökü)")
		targetURL     = flag.String("url", "", "Analiz edilecek hedef web sitesi URL'si")
		localPath     = flag.String("local", "", "Yerel kaynak kod sızıntı tarama klasörü")
		enableScrape  = flag.Bool("scrape", true, "Kurallara uyan web veri kazımayı çalıştır")
		enableAudit   = flag.Bool("audit", true, "Pasif DNS/TLS/güvenlik başlığı denetimini çalıştır")
		enablePorts   = flag.Bool("portcheck", false, "Yalnızca izinli hedef için Nmap standart TCP (-sT) açık port görünürlüğü")
		portsArg      = flag.String("ports", "", "Nmap kontrol edilecek virgüllü TCP port listesi (en fazla 50 port)")
		nmapPathArg   = flag.String("nmap-path", "", "Nmap yürütülebilir dosya yolu (boşsa otomatik bulunur)")
		enableSecret  = flag.Bool("secretscan", false, "Yerel klasörde maskelenmiş sızıntı taramasını çalıştır")
		maxPages      = flag.Int("max-pages", 0, "Kazınacak maksimum sayfa sayısı (0=config)")
		delayMs       = flag.Int("delay", 0, "İstekler arası minimum bekleme ms (0=config)")
		proxyURL      = flag.String("proxy", "", "Standart HTTP proxy adresi (isteğe bağlı)")
		maxCPU        = flag.Float64("max-cpu", 0, "Donanım koruma CPU eşiği % (0=config)")
		maxRAM        = flag.Float64("max-ram", 0, "Donanım koruma RAM eşiği % (0=config)")
		jsonStream    = flag.Bool("json-stream", false, "Canlı olayları NDJSON formatında stdout'a yaz")
		telemetryOnce = flag.Bool("telemetry-once", false, "Yalnızca anlık CPU/RAM/sıcaklık telemetrisini JSON olarak yaz ve çık")
	)
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Yapılandırma okunamadı: %v\n", err)
		os.Exit(1)
	}

	if *telemetryOnce {
		mon := sysmon.NewMonitor(cfg.ResourceGuard)
		snap := mon.Snapshot()
		b, _ := json.Marshal(snap)
		fmt.Println(string(b))
		return
	}

	// Apply explicit CLI overrides cleanly while respecting safe bounds
	cfg.Scraper.Enabled = *enableScrape
	cfg.Audit.Enabled = *enableAudit
	cfg.PortCheck.Enabled = *enablePorts
	if strings.TrimSpace(*portsArg) != "" {
		cfg.PortCheck.Ports = strings.TrimSpace(*portsArg)
	}
	if strings.TrimSpace(*nmapPathArg) != "" {
		cfg.PortCheck.NmapPath = strings.TrimSpace(*nmapPathArg)
	}
	cfg.LocalSecretScan.Enabled = *enableSecret
	if *maxPages > 0 {
		cfg.Scraper.MaxPages = *maxPages
	}
	if *delayMs > 0 {
		cfg.Scraper.RequestDelayMs = *delayMs
	}
	if strings.TrimSpace(*proxyURL) != "" {
		cfg.Scraper.ProxyURL = strings.TrimSpace(*proxyURL)
	}
	if *maxCPU > 0 {
		cfg.ResourceGuard.MaxCPUPercent = *maxCPU
	}
	if *maxRAM > 0 {
		cfg.ResourceGuard.MaxRAMPercent = *maxRAM
	}
	cfg = cfg.Normalize()

	emit := events.NewEmitter(os.Stdout, *jsonStream)
	normalizedURL := normalizeURL(*targetURL)

	if normalizedURL == "" && (!cfg.LocalSecretScan.Enabled || strings.TrimSpace(*localPath) == "") {
		emit.Emit(events.Event{
			Type:    "error",
			Module:  "engine",
			Level:   "error",
			Message: "En az bir geçerli -url veya -secretscan ile -local klasör yolu verilmelidir.",
		})
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	monitor := sysmon.NewMonitor(cfg.ResourceGuard)
	startTime := time.Now()

	targetHost := ""
	if normalizedURL != "" {
		if u, err := url.Parse(normalizedURL); err == nil {
			targetHost = u.Hostname()
		}
	}

	report := &model.ScanReport{
		Meta: model.ReportMeta{
			AppName:       cfg.AppName,
			Version:       cfg.Version,
			TargetURL:     normalizedURL,
			TargetHost:    targetHost,
			LocalScanPath: strings.TrimSpace(*localPath),
			StartedAt:     startTime.Format(time.RFC3339),
			PolicyNote:    "Savunma odaklı pasif denetim ve robots.txt kurallarına uyan kibar veri toplama.",
		},
		SystemTelemetry: monitor.Snapshot(),
	}

	emit.Emit(events.Event{
		Type:    "telemetry",
		Module:  "sysmon",
		Level:   "info",
		Message: "Sistem telemetrisi alındı",
		Data:    report.SystemTelemetry,
	})
	emit.Progress("engine", 5, "Modüler tarama motoru başlatıldı")

	// Modular pipeline: easily add, reorder, or replace defensive modules implementing model.Module.
	modules := []model.Module{
		&scraper.Module{Monitor: monitor},
		&audit.Module{},
		&portcheck.Module{Monitor: monitor},
		&secretscan.Module{},
	}

	req := model.ScanRequest{
		TargetURL:     normalizedURL,
		LocalScanPath: strings.TrimSpace(*localPath),
		Config:        cfg,
	}

	for _, mod := range modules {
		if ctx.Err() != nil {
			break
		}
		if shouldSkipModule(mod.Name(), req) {
			continue
		}
		report.Meta.ModulesRun = append(report.Meta.ModulesRun, mod.Name())
		emit.Log("engine", "info", fmt.Sprintf("Modül çalıştırılıyor: %s (%s)", mod.Name(), mod.Description()))
		if err := mod.Run(ctx, req, report, emit); err != nil {
			if ctx.Err() != nil {
				emit.Log(mod.Name(), "warn", "İşlem kullanıcı tarafından iptal edildi.")
				break
			}
			emit.Log(mod.Name(), "error", "Modül hatası: "+err.Error())
			report.Warnings = append(report.Warnings, fmt.Sprintf("[%s] %v", mod.Name(), err))
		}
	}

	endTime := time.Now()
	report.Meta.CompletedAt = endTime.Format(time.RFC3339)
	report.Meta.DurationMs = endTime.Sub(startTime).Milliseconds()
	report.SystemTelemetry = monitor.Snapshot()

	absBase, _ := filepath.Abs(*baseDir)
	jsonPath, textPath, err := reporter.Save(absBase, cfg.Output, report)
	if err != nil {
		emit.Emit(events.Event{
			Type:    "error",
			Module:  "reporter",
			Level:   "error",
			Message: "Rapor kaydedilemedi: " + err.Error(),
		})
		os.Exit(1)
	}

	emit.Log("reporter", "ok", "JSON raporu kaydedildi: "+jsonPath)
	emit.Log("reporter", "ok", "Metin raporu kaydedildi: "+textPath)
	emit.Progress("engine", 100, "Tüm modüller ve raporlama tamamlandı")
	emit.Emit(events.Event{
		Type:    "report_ready",
		Module:  "reporter",
		Level:   "ok",
		Message: "Rapor hazır",
		Data:    report,
	})
}

func shouldSkipModule(name string, req model.ScanRequest) bool {
	switch name {
	case "scraper":
		return !req.Config.Scraper.Enabled || req.TargetURL == ""
	case "audit":
		return !req.Config.Audit.Enabled || req.TargetURL == ""
	case "portcheck":
		return !req.Config.PortCheck.Enabled || req.TargetURL == ""
	case "secretscan":
		return !req.Config.LocalSecretScan.Enabled || req.LocalScanPath == ""
	default:
		return false
	}
}

func normalizeURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(strings.ToLower(s), "http://") && !strings.HasPrefix(strings.ToLower(s), "https://") {
		s = "https://" + s
	}
	return s
}
