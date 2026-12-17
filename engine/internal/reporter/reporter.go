package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"sitescope/internal/config"
	"sitescope/internal/model"
)

var reUnsafeFileChars = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Save writes both the structured JSON report and the human-readable Turkish TXT report.
func Save(baseDir string, cfg config.OutputConfig, report *model.ScanReport) (jsonPath string, textPath string, err error) {
	jsonDir := resolveDir(baseDir, cfg.JSONDir)
	textDir := resolveDir(baseDir, cfg.TextDir)

	if err := os.MkdirAll(jsonDir, 0755); err != nil {
		return "", "", fmt.Errorf("JSON klasörü oluşturulamadı: %w", err)
	}
	if err := os.MkdirAll(textDir, 0755); err != nil {
		return "", "", fmt.Errorf("metin belgesi klasörü oluşturulamadı: %w", err)
	}

	label := report.Meta.TargetHost
	if label == "" && report.Meta.LocalScanPath != "" {
		label = "yerel_" + filepath.Base(report.Meta.LocalScanPath)
	}
	if label == "" {
		label = "rapor"
	}
	safeLabel := strings.Trim(reUnsafeFileChars.ReplaceAllString(label, "_"), "._-")
	if safeLabel == "" {
		safeLabel = "rapor"
	}

	stamp := time.Now().Format("2006-01-02_15-04-05")
	fileBase := fmt.Sprintf("%s_%s", safeLabel, stamp)

	jsonPath = filepath.Join(jsonDir, fileBase+".json")
	textPath = filepath.Join(textDir, fileBase+".txt")

	report.OutputFiles = model.OutputFilePaths{
		JSONPath: jsonPath,
		TextPath: textPath,
	}

	jsonBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", "", fmt.Errorf("JSON serileştirme hatası: %w", err)
	}
	if err := os.WriteFile(jsonPath, jsonBytes, 0644); err != nil {
		return "", "", fmt.Errorf("JSON dosyası yazılamadı: %w", err)
	}

	txtContent := FormatTextReport(report)
	if err := os.WriteFile(textPath, []byte(txtContent), 0644); err != nil {
		return jsonPath, "", fmt.Errorf("metin raporu yazılamadı: %w", err)
	}

	return jsonPath, textPath, nil
}

func resolveDir(baseDir, dir string) string {
	if filepath.IsAbs(dir) || baseDir == "" {
		return dir
	}
	return filepath.Join(baseDir, dir)
}

// FormatTextReport renders a clear, detailed Turkish report explaining every finding.
func FormatTextReport(r *model.ScanReport) string {
	var b strings.Builder
	sep := strings.Repeat("=", 76)
	sub := strings.Repeat("-", 76)

	b.WriteString(sep + "\n")
	b.WriteString(fmt.Sprintf("  %s v%s — MODÜLER WEB KAZIMA & PASİF GÜVENLİK DURUMU RAPORU\n", r.Meta.AppName, r.Meta.Version))
	b.WriteString(sep + "\n\n")

	b.WriteString("[1] GENEL BİLGİLER\n")
	b.WriteString(sub + "\n")
	if r.Meta.TargetURL != "" {
		b.WriteString(fmt.Sprintf("Hedef URL          : %s\n", r.Meta.TargetURL))
		b.WriteString(fmt.Sprintf("Hedef Alan Adı     : %s\n", r.Meta.TargetHost))
	}
	if r.Meta.LocalScanPath != "" {
		b.WriteString(fmt.Sprintf("Yerel Tarama Yolu  : %s\n", r.Meta.LocalScanPath))
	}
	b.WriteString(fmt.Sprintf("Başlangıç Zamanı   : %s\n", r.Meta.StartedAt))
	b.WriteString(fmt.Sprintf("Bitiş Zamanı       : %s\n", r.Meta.CompletedAt))
	b.WriteString(fmt.Sprintf("Toplam Süre        : %d ms\n", r.Meta.DurationMs))
	b.WriteString(fmt.Sprintf("Çalışan Modüller   : %s\n", strings.Join(r.Meta.ModulesRun, ", ")))
	b.WriteString(fmt.Sprintf("Kapsam Notu        : %s\n\n", r.Meta.PolicyNote))

	b.WriteString("[2] DONANIM VE KAYNAK KORUMA TELEMETRİSİ\n")
	b.WriteString(sub + "\n")
	b.WriteString(fmt.Sprintf("CPU Kullanımı      : %.1f%%\n", r.SystemTelemetry.CPUPercent))
	b.WriteString(fmt.Sprintf("RAM Kullanımı      : %.1f%% (%d MB / %d MB)\n",
		r.SystemTelemetry.RAMUsedPercent, r.SystemTelemetry.RAMUsedMB, r.SystemTelemetry.RAMTotalMB))
	b.WriteString(fmt.Sprintf("Sıcaklık Durumu    : %s\n", r.SystemTelemetry.TempStatus))
	b.WriteString(fmt.Sprintf("Çekirdek Limiti    : %d (GOMAXPROCS)\n", r.SystemTelemetry.MaxProcsApplied))
	b.WriteString(fmt.Sprintf("Koruma Tetiklenme  : %d kez\n\n", r.SystemTelemetry.GuardTriggered))

	if r.Scrape != nil {
		b.WriteString("[3] WEB VERİ KAZIMA RAPORU (KURALLARA UYGUN)\n")
		b.WriteString(sub + "\n")
		b.WriteString(fmt.Sprintf("robots.txt Durumu  : %s (%d Disallow kuralı, %d ms crawl-delay)\n",
			boolTR(r.Scrape.RobotsTxtFound, "Bulundu", "Bulunamadı"),
			r.Scrape.DisallowedRules, r.Scrape.RobotsCrawlDelayMs))
		b.WriteString(fmt.Sprintf("Ziyaret Edilen     : %d sayfa\n", r.Scrape.PagesVisited))
		b.WriteString(fmt.Sprintf("robots.txt Atlanan : %d sayfa\n", r.Scrape.PagesSkippedRobots))
		if len(r.Scrape.SitemapURLs) > 0 {
			b.WriteString("Sitemap Bağlantıları:\n")
			for _, sm := range r.Scrape.SitemapURLs {
				b.WriteString("  - " + sm + "\n")
			}
		}
		b.WriteString("\n")
		for idx, p := range r.Scrape.Pages {
			b.WriteString(fmt.Sprintf("  Sayfa #%d: %s\n", idx+1, p.URL))
			b.WriteString(fmt.Sprintf("    HTTP Durum / Süre : %d | %d ms | %d bayt\n", p.StatusCode, p.ResponseTimeMs, p.ByteSize))
			b.WriteString(fmt.Sprintf("    Başlık (Title)    : %s\n", fallbackStr(p.Title, "(Başlık yok)")))
			if p.Description != "" {
				b.WriteString(fmt.Sprintf("    Açıklama (Meta)   : %s\n", p.Description))
			}
			b.WriteString(fmt.Sprintf("    Kelime / Görsel   : %d kelime | %d görsel | %d JSON-LD\n", p.WordCount, p.ImageCount, p.JSONLDCount))
			b.WriteString(fmt.Sprintf("    Bağlantılar       : %d dahili, %d harici\n", len(p.InternalLinks), len(p.ExternalLinks)))
			if len(p.Headings) > 0 {
				b.WriteString("    Öne Çıkan Başlıklar:\n")
				limit := len(p.Headings)
				if limit > 6 {
					limit = 6
				}
				for _, h := range p.Headings[:limit] {
					b.WriteString(fmt.Sprintf("      [%s] %s\n", h.Level, h.Text))
				}
			}
			if p.TextPreview != "" {
				b.WriteString(fmt.Sprintf("    Metin Özeti       : %s\n", p.TextPreview))
			}
			b.WriteString("\n")
		}
	}

	if r.Audit != nil {
		b.WriteString("[4] PASİF GÜVENLİK DURUMU DENETİMİ\n")
		b.WriteString(sub + "\n")
		b.WriteString(fmt.Sprintf("Genel Güvenlik Puanı : %d / 100 (Not: %s)\n", r.Audit.SecurityScore, fallbackStr(r.Audit.Grade, "-")))
		b.WriteString(fmt.Sprintf("security.txt         : %s\n\n", boolTR(r.Audit.SecurityTxtFound, "Mevcut ("+r.Audit.SecurityTxtURL+")", "Bulunamadı")))

		if r.Audit.DNS != nil {
			d := r.Audit.DNS
			b.WriteString("  [4.1] Pasif DNS Kayıtları\n")
			b.WriteString(fmt.Sprintf("    IPv4 Adresleri   : %s\n", joinOrNone(d.IPv4)))
			b.WriteString(fmt.Sprintf("    IPv6 Adresleri   : %s\n", joinOrNone(d.IPv6)))
			b.WriteString(fmt.Sprintf("    CNAME            : %s\n", fallbackStr(d.CNAME, "Yok")))
			b.WriteString(fmt.Sprintf("    Name Servers     : %s\n", joinOrNone(d.NameServers)))
			b.WriteString(fmt.Sprintf("    MX Kayıtları     : %s\n", joinOrNone(d.MXRecords)))
			b.WriteString(fmt.Sprintf("    Reverse PTR      : %s\n", joinOrNone(d.ReverseHostPTR)))
			b.WriteString(fmt.Sprintf("    SPF / DMARC      : SPF=%s | DMARC=%s\n\n",
				boolTR(d.HasSPF, "Var", "Yok"), boolTR(d.HasDMARC, "Var", "Yok")))
		}

		if r.Audit.TLS != nil {
			t := r.Audit.TLS
			b.WriteString("  [4.2] SSL/TLS Sertifika Bilgisi\n")
			if !t.Enabled {
				b.WriteString(fmt.Sprintf("    Durum            : Etkin Değil (%s)\n\n", t.Note))
			} else {
				b.WriteString(fmt.Sprintf("    TLS Sürümü       : %s (%s)\n", t.Version, t.CipherSuite))
				b.WriteString(fmt.Sprintf("    Sertifika Sahibi : %s\n", t.SubjectCN))
				b.WriteString(fmt.Sprintf("    Sertifika Veren  : %s\n", t.Issuer))
				b.WriteString(fmt.Sprintf("    Geçerlilik       : %s -> %s (%d gün kaldı)\n", t.NotBefore, t.NotAfter, t.DaysRemaining))
				b.WriteString(fmt.Sprintf("    Zincir Doğrulama : %s\n\n", boolTR(t.VerifiedChain, "Doğrulandı", "Doğrulanamadı")))
			}
		}

		if r.Audit.Headers != nil {
			h := r.Audit.Headers
			b.WriteString("  [4.3] HTTP Güvenlik Başlıkları\n")
			b.WriteString(fmt.Sprintf("    Son URL          : %s (HTTP %d, HTTPS=%s)\n", h.FinalURL, h.StatusCode, boolTR(h.UsesHTTPS, "Evet", "Hayır")))
			if h.ServerBanner != "" {
				b.WriteString(fmt.Sprintf("    Server Başlığı   : %s\n", h.ServerBanner))
			}
			if h.PoweredByBanner != "" {
				b.WriteString(fmt.Sprintf("    X-Powered-By     : %s\n", h.PoweredByBanner))
			}
			for _, chk := range h.Checks {
				statusLabel := strings.ToUpper(chk.Status)
				b.WriteString(fmt.Sprintf("    - %-28s [%-7s] %s\n", chk.Header, statusLabel, fallbackStr(chk.ValuePreview, "Eksik")))
			}
			if len(h.CookieFlags) > 0 {
				b.WriteString("    Çerez Güvenlik Bayrakları (yalnızca bayrak analizi):\n")
				for _, ck := range h.CookieFlags {
					b.WriteString(fmt.Sprintf("      * %s -> Secure=%v, HttpOnly=%v, SameSite=%s\n",
						ck.CookieName, ck.Secure, ck.HttpOnly, ck.SameSite))
				}
			}
			b.WriteString("\n")
		}

		if len(r.Audit.Recommendations) > 0 {
			b.WriteString("  [4.4] Savunma İyileştirme Önerileri\n")
			for i, rec := range r.Audit.Recommendations {
				b.WriteString(fmt.Sprintf("    %d. %s\n", i+1, rec))
			}
			b.WriteString("\n")
		}
	}

	if r.PortCheck != nil {
		pc := r.PortCheck
		b.WriteString("[5] AÇIK PORT GÖRÜNÜRLÜĞÜ RAPORU (NMAP - SAVUNMA ANALİZİ)\n")
		b.WriteString(sub + "\n")
		b.WriteString(fmt.Sprintf("Araç / Yöntem      : %s\n", fallbackStr(pc.Tool, "Nmap")))
		b.WriteString(fmt.Sprintf("Hedef / Çözülen IP : %s (%s)\n", pc.Host, fallbackStr(pc.ResolvedIP, "-")))
		b.WriteString(fmt.Sprintf("Kontrol Edilenler  : %s\n", pc.PortsChecked))
		b.WriteString(fmt.Sprintf("Açık Port Sayısı   : %d (%d ms)\n", pc.OpenPortsCount, pc.DurationMs))
		b.WriteString(fmt.Sprintf("Kapsam Notu        : %s\n\n", pc.ScopeNotice))
		if len(pc.OpenPorts) == 0 {
			b.WriteString("  Kontrol edilen standart portlar arasında açık port tespit edilmedi.\n\n")
		} else {
			for _, op := range pc.OpenPorts {
				b.WriteString(fmt.Sprintf("  - Port %-5d/%-3s [%-4s] Servis: %-14s | Risk: %-6s\n",
					op.Port, op.Protocol, op.State, op.Service, op.RiskLevel))
				b.WriteString(fmt.Sprintf("      Savunma Notu : %s\n", op.DefenseNote))
			}
			b.WriteString("\n")
		}
		if len(pc.Recommendations) > 0 {
			b.WriteString("  Port Güvenliği İyileştirme Önerileri:\n")
			for i, rec := range pc.Recommendations {
				b.WriteString(fmt.Sprintf("    %d. %s\n", i+1, rec))
			}
			b.WriteString("\n")
		}
	}

	if r.LocalSecretScan != nil {
		ls := r.LocalSecretScan
		b.WriteString("[6] YEREL KAYNAK KOD SIZINTI ÖNLEME RAPORU (MASKELENMİŞ)\n")
		b.WriteString(sub + "\n")
		b.WriteString(fmt.Sprintf("Taranan Klasör     : %s\n", ls.RootPath))
		b.WriteString(fmt.Sprintf("Taranan / Atlanan  : %d dosya tarandı, %d dosya atlandı\n", ls.FilesScanned, ls.FilesSkipped))
		b.WriteString(fmt.Sprintf("Potansiyel Bulgu   : %d\n\n", ls.FindingsCount))
		for i, f := range ls.Findings {
			b.WriteString(fmt.Sprintf("  %d) [%s] %s — %s:%d\n", i+1, f.Severity, f.RuleName, f.File, f.Line))
			b.WriteString(fmt.Sprintf("     Maskeli Örnek : %s\n", f.MaskedSample))
			b.WriteString(fmt.Sprintf("     Öneri         : %s\n", f.Advice))
		}
		b.WriteString("\n")
	}

	if len(r.Warnings) > 0 {
		b.WriteString("[7] UYARILAR\n")
		b.WriteString(sub + "\n")
		for _, w := range r.Warnings {
			b.WriteString("  - " + w + "\n")
		}
		b.WriteString("\n")
	}

	b.WriteString(sep + "\n")
	b.WriteString("JSON Rapor Dosyası : " + r.OutputFiles.JSONPath + "\n")
	b.WriteString("Metin Rapor Dosyası: " + r.OutputFiles.TextPath + "\n")
	b.WriteString(sep + "\n")
	return b.String()
}

func boolTR(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}

func fallbackStr(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "Yok"
	}
	return strings.Join(items, ", ")
}
