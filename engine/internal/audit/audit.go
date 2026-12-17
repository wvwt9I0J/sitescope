package audit

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"sitescope/internal/events"
	"sitescope/internal/model"
	"sitescope/internal/scraper"
)

// Module runs passive defensive posture checks (DNS, TLS certificate, HTTP security headers, security.txt).
type Module struct{}

func (m *Module) Name() string { return "audit" }

func (m *Module) Description() string {
	return "Pasif DNS, SSL/TLS sertifika, HTTP güvenlik başlığı ve security.txt savunma denetimi"
}

func (m *Module) Run(ctx context.Context, req model.ScanRequest, report *model.ScanReport, emit *events.Emitter) error {
	if !req.Config.Audit.Enabled || strings.TrimSpace(req.TargetURL) == "" {
		return nil
	}

	u, err := url.Parse(req.TargetURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("geçersiz hedef URL: %s", req.TargetURL)
	}

	host := u.Hostname()
	res := &model.AuditResult{}
	report.Audit = res

	if req.Config.Audit.CheckDNS {
		emit.Log("audit", "info", "Pasif DNS kayıtları sorgulanıyor: "+host)
		res.DNS = inspectDNS(ctx, host)
		emit.Progress("audit", 68, "DNS kayıt analizi tamamlandı")
	}

	if req.Config.Audit.CheckTLS {
		emit.Log("audit", "info", "SSL/TLS sertifika durumu kontrol ediliyor...")
		res.TLS = inspectTLS(u)
		emit.Progress("audit", 76, "SSL/TLS sertifika denetimi tamamlandı")
	}

	client, err := scraper.BuildHTTPClient(req.Config.Scraper)
	if err != nil {
		return err
	}

	if req.Config.Audit.CheckHeaders {
		emit.Log("audit", "info", "HTTP güvenlik başlıkları ve çerez bayrakları inceleniyor...")
		hdrAudit, score, recs, err := inspectHeaders(ctx, client, req.TargetURL, req.Config.Scraper.UserAgent)
		if err != nil {
			emit.Log("audit", "warn", "HTTP başlık denetimi başarısız: "+err.Error())
			report.Warnings = append(report.Warnings, "HTTP başlık denetimi hatası: "+err.Error())
		} else {
			res.Headers = hdrAudit
			res.SecurityScore = score
			res.Grade = scoreToGrade(score)
			res.Recommendations = append(res.Recommendations, recs...)
		}
		emit.Progress("audit", 84, "HTTP güvenlik başlık puanı hesaplandı")
	}

	if req.Config.Audit.CheckSecurityTxt {
		secURL := fmt.Sprintf("%s://%s/.well-known/security.txt", u.Scheme, u.Host)
		if checkSecurityTxt(ctx, client, secURL, req.Config.Scraper.UserAgent) {
			res.SecurityTxtFound = true
			res.SecurityTxtURL = secURL
			emit.Log("audit", "ok", "security.txt dosyası mevcut: "+secURL)
		} else {
			res.Recommendations = append(res.Recommendations, "Sorumlu zafiyet bildirimi için /.well-known/security.txt dosyası yayınlamanız önerilir.")
		}
	}

	// Add passive DNS/TLS defensive recommendations
	if res.DNS != nil && net.ParseIP(host) == nil && host != "localhost" {
		if !res.DNS.HasSPF {
			res.Recommendations = append(res.Recommendations, "E-posta sahteciliğini önlemek için DNS TXT kayıtlarında SPF (v=spf1) tanımlanması önerilir.")
		}
		if !res.DNS.HasDMARC {
			res.Recommendations = append(res.Recommendations, "E-posta güvenliği için _dmarc."+host+" TXT kaydı eklenmesi önerilir.")
		}
	}
	if res.TLS != nil && res.TLS.Enabled {
		if res.TLS.IsExpired {
			res.Recommendations = append(res.Recommendations, "SSL/TLS sertifikasının süresi dolmuş! Acilen yenilenmelidir.")
		} else if res.TLS.DaysRemaining >= 0 && res.TLS.DaysRemaining < 30 {
			res.Recommendations = append(res.Recommendations, fmt.Sprintf("SSL/TLS sertifikasının süresine %d gün kalmış; otomatik yenileme kontrol edilmelidir.", res.TLS.DaysRemaining))
		}
		if !res.TLS.VerifiedChain {
			res.Recommendations = append(res.Recommendations, "TLS sertifika zinciri güvenilir kök otorite tarafından doğrulanamadı (yerel/self-signed değilse zinciri kontrol edin).")
		}
	}

	emit.Log("audit", "ok", fmt.Sprintf("Pasif güvenlik denetimi tamamlandı (Puan: %d/100, Not: %s)", res.SecurityScore, res.Grade))
	return nil
}

func inspectDNS(ctx context.Context, host string) *model.DNSInfo {
	info := &model.DNSInfo{Host: host}
	r := net.DefaultResolver

	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if ips, err := r.LookupIPAddr(lookupCtx, host); err == nil {
		for _, ip := range ips {
			if ip.IP.To4() != nil {
				info.IPv4 = append(info.IPv4, ip.IP.String())
			} else {
				info.IPv6 = append(info.IPv6, ip.IP.String())
			}
		}
	}

	if len(info.IPv4) > 0 {
		if ptrs, err := r.LookupAddr(lookupCtx, info.IPv4[0]); err == nil {
			info.ReverseHostPTR = ptrs
		}
	}

	if net.ParseIP(host) != nil {
		return info
	}

	if cname, err := r.LookupCNAME(lookupCtx, host); err == nil && cname != "" && strings.TrimSuffix(cname, ".") != host {
		info.CNAME = strings.TrimSuffix(cname, ".")
	}
	if nss, err := r.LookupNS(lookupCtx, host); err == nil {
		for _, ns := range nss {
			info.NameServers = append(info.NameServers, strings.TrimSuffix(ns.Host, "."))
		}
	}
	if mxs, err := r.LookupMX(lookupCtx, host); err == nil {
		for _, mx := range mxs {
			info.MXRecords = append(info.MXRecords, fmt.Sprintf("%s (pref %d)", strings.TrimSuffix(mx.Host, "."), mx.Pref))
		}
	}
	if txts, err := r.LookupTXT(lookupCtx, host); err == nil {
		for _, t := range txts {
			if len(info.TXTRecords) < 15 {
				info.TXTRecords = append(info.TXTRecords, t)
			}
			if strings.Contains(strings.ToLower(t), "v=spf1") {
				info.HasSPF = true
			}
		}
	}
	if dmarcTxts, err := r.LookupTXT(lookupCtx, "_dmarc."+host); err == nil {
		for _, t := range dmarcTxts {
			if strings.Contains(strings.ToLower(t), "v=dmarc1") {
				info.HasDMARC = true
			}
		}
	}
	return info
}

func inspectTLS(u *url.URL) *model.TLSInfo {
	if u.Scheme != "https" {
		return &model.TLSInfo{
			Enabled: false,
			Note:    "Hedef URL HTTPS yerine düz HTTP kullanıyor.",
		}
	}

	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "443")
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	verified := true
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName: u.Hostname(),
		MinVersion: tls.VersionTLS10,
	})
	if err != nil {
		// Retry passive cert inspection without chain verification only to report why verification failed.
		verified = false
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName:         u.Hostname(),
			InsecureSkipVerify: true, // Passive cert inspection only
		})
		if err != nil {
			return &model.TLSInfo{
				Enabled: false,
				Note:    "TLS bağlantısı kurulamadı: " + err.Error(),
			}
		}
	}
	defer conn.Close()

	state := conn.ConnectionState()
	info := &model.TLSInfo{
		Enabled:       true,
		Version:       tlsVersionName(state.Version),
		CipherSuite:   tls.CipherSuiteName(state.CipherSuite),
		VerifiedChain: verified,
	}

	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		info.SubjectCN = cert.Subject.CommonName
		info.Issuer = cert.Issuer.CommonName
		if info.Issuer == "" && len(cert.Issuer.Organization) > 0 {
			info.Issuer = cert.Issuer.Organization[0]
		}
		if len(cert.DNSNames) > 10 {
			info.DNSNames = cert.DNSNames[:10]
		} else {
			info.DNSNames = cert.DNSNames
		}
		info.NotBefore = cert.NotBefore.Format(time.RFC3339)
		info.NotAfter = cert.NotAfter.Format(time.RFC3339)
		days := int(time.Until(cert.NotAfter).Hours() / 24)
		info.DaysRemaining = days
		info.IsExpired = time.Now().After(cert.NotAfter)
	}
	return info
}

func inspectHeaders(ctx context.Context, client *http.Client, targetURL, ua string) (*model.HeaderAudit, int, []string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, nil, err
	}
	httpReq.Header.Set("User-Agent", ua)

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, 0, nil, err
	}
	defer resp.Body.Close()

	usesHTTPS := resp.Request.URL.Scheme == "https"
	ha := &model.HeaderAudit{
		FinalURL:        resp.Request.URL.String(),
		StatusCode:      resp.StatusCode,
		UsesHTTPS:       usesHTTPS,
		ServerBanner:    resp.Header.Get("Server"),
		PoweredByBanner: resp.Header.Get("X-Powered-By"),
	}

	score := 0
	var recs []string

	if usesHTTPS {
		score += 5
	} else {
		recs = append(recs, "Trafiği şifrelemek için tüm sayfaları HTTPS üzerinden sunun.")
	}

	checks := []struct {
		name   string
		weight int
		rec    string
		valid  func(string) bool
	}{
		{
			name:   "Strict-Transport-Security",
			weight: 20,
			rec:    "HTTPS zorunluluğu için Strict-Transport-Security (HSTS) başlığı ekleyin.",
			valid:  func(v string) bool { return strings.Contains(strings.ToLower(v), "max-age=") },
		},
		{
			name:   "Content-Security-Policy",
			weight: 25,
			rec:    "XSS ve içerik enjeksiyonu risklerini azaltmak için Content-Security-Policy (CSP) tanımlayın.",
			valid:  func(v string) bool { return strings.TrimSpace(v) != "" },
		},
		{
			name:   "X-Content-Type-Options",
			weight: 15,
			rec:    "MIME sniffing koruması için 'X-Content-Type-Options: nosniff' başlığı ekleyin.",
			valid:  func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "nosniff") },
		},
		{
			name:   "X-Frame-Options",
			weight: 15,
			rec:    "Clickjacking koruması için X-Frame-Options (DENY/SAMEORIGIN) veya CSP frame-ancestors kullanın.",
			valid: func(v string) bool {
				up := strings.ToUpper(strings.TrimSpace(v))
				return up == "DENY" || up == "SAMEORIGIN"
			},
		},
		{
			name:   "Referrer-Policy",
			weight: 10,
			rec:    "Yönlendiren URL bilgisini sınırlandırmak için Referrer-Policy başlığı ekleyin.",
			valid:  func(v string) bool { return strings.TrimSpace(v) != "" },
		},
		{
			name:   "Permissions-Policy",
			weight: 10,
			rec:    "Tarayıcı API izinlerini kısıtlamak için Permissions-Policy başlığı tanımlayın.",
			valid:  func(v string) bool { return strings.TrimSpace(v) != "" },
		},
	}

	cspVal := resp.Header.Get("Content-Security-Policy")
	for _, c := range checks {
		val := resp.Header.Get(c.name)
		// Allow CSP frame-ancestors as modern equivalent for X-Frame-Options
		if c.name == "X-Frame-Options" && val == "" && strings.Contains(strings.ToLower(cspVal), "frame-ancestors") {
			ha.Checks = append(ha.Checks, model.HeaderCheck{
				Header:       c.name,
				Present:      true,
				ValuePreview: "(CSP frame-ancestors ile sağlanmış)",
				Weight:       c.weight,
				Status:       "pass",
			})
			score += c.weight
			continue
		}

		if val == "" {
			ha.Checks = append(ha.Checks, model.HeaderCheck{
				Header:         c.name,
				Present:        false,
				Weight:         c.weight,
				Status:         "missing",
				Recommendation: c.rec,
			})
			recs = append(recs, c.rec)
			continue
		}

		preview := val
		if len(preview) > 120 {
			preview = preview[:120] + "..."
		}
		if c.valid(val) {
			ha.Checks = append(ha.Checks, model.HeaderCheck{
				Header:       c.name,
				Present:      true,
				ValuePreview: preview,
				Weight:       c.weight,
				Status:       "pass",
			})
			score += c.weight
		} else {
			ha.Checks = append(ha.Checks, model.HeaderCheck{
				Header:         c.name,
				Present:        true,
				ValuePreview:   preview,
				Weight:         c.weight,
				Status:         "warn",
				Recommendation: c.rec,
			})
			score += c.weight / 2
			recs = append(recs, c.name+" başlığı mevcut ancak yapılandırması iyileştirilebilir.")
		}
	}

	if ha.PoweredByBanner != "" {
		recs = append(recs, "Sunucu teknoloji bilgisini gizlemek için X-Powered-By başlığını kaldırmanız önerilir.")
	}

	// Inspect Set-Cookie flags ONLY (never store cookie values)
	for _, rawCookie := range resp.Header.Values("Set-Cookie") {
		parts := strings.Split(rawCookie, ";")
		if len(parts) == 0 {
			continue
		}
		namePart := strings.TrimSpace(parts[0])
		if eq := strings.Index(namePart, "="); eq > 0 {
			namePart = namePart[:eq]
		}
		cf := model.CookieFlagAudit{
			CookieName: namePart,
			SameSite:   "Belirtilmemiş",
		}
		for _, attr := range parts[1:] {
			a := strings.TrimSpace(attr)
			al := strings.ToLower(a)
			if al == "secure" {
				cf.Secure = true
			} else if al == "httponly" {
				cf.HttpOnly = true
			} else if strings.HasPrefix(al, "samesite=") {
				cf.SameSite = a[len("samesite="):]
			}
		}
		ha.CookieFlags = append(ha.CookieFlags, cf)
	}

	if score > 100 {
		score = 100
	}
	return ha, score, recs, nil
}

func checkSecurityTxt(ctx context.Context, client *http.Client, secURL, ua string) bool {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, secURL, nil)
	if err != nil {
		return false
	}
	httpReq.Header.Set("User-Agent", ua)
	resp, err := client.Do(httpReq)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1 (Eski)"
	case tls.VersionTLS10:
		return "TLS 1.0 (Eski)"
	default:
		return fmt.Sprintf("Bilinmeyen (0x%x)", v)
	}
}

func scoreToGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}
