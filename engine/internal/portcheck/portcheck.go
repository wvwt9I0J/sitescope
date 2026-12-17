package portcheck

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"sitescope/internal/events"
	"sitescope/internal/model"
	"sitescope/internal/sysmon"
)

const (
	maxAllowedPorts = 50
	defaultPorts    = "21,22,25,53,80,110,143,443,465,587,993,995,1433,3306,3389,5432,6379,8000,8080,8443"
)

var reValidHostname = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$`)

// Module runs a strictly bounded, standard TCP connect (-sT) Nmap check for defensive port visibility.
type Module struct {
	Monitor *sysmon.Monitor
}

func (m *Module) Name() string { return "portcheck" }

func (m *Module) Description() string {
	return "Yalnızca izinli tek hedef için standart TCP (-sT) Nmap açık port görünürlüğü ve savunma analizi"
}

// FindNmapBinary locates nmap from config, PATH, or default Windows install directories.
func FindNmapBinary(configured string) (string, error) {
	candidates := []string{}
	if strings.TrimSpace(configured) != "" {
		candidates = append(candidates, strings.TrimSpace(configured))
	}
	if p, err := exec.LookPath("nmap"); err == nil {
		candidates = append(candidates, p)
	}
	candidates = append(candidates,
		`C:\Program Files (x86)\Nmap\nmap.exe`,
		`C:\Program Files\Nmap\nmap.exe`,
	)

	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("Nmap yürütülebilir dosyası bulunamadı (PATH veya Program Files içinde yok)")
}

// ValidateSingleHost ensures only a single hostname or IP is scanned (blocks CIDR/ranges/flags).
func ValidateSingleHost(host string) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return fmt.Errorf("hedef alan adı boş")
	}
	if strings.HasPrefix(h, "-") {
		return fmt.Errorf("geçersiz hedef formatı")
	}
	if strings.ContainsAny(h, " \t\r\n/*,;|&$`'\"<>") {
		return fmt.Errorf("yalnızca tek bir alan adı veya IP adresi desteklenir (alt ağ/aralık desteklenmez)")
	}
	if ip := net.ParseIP(h); ip != nil {
		return nil
	}
	if !reValidHostname.MatchString(h) {
		return fmt.Errorf("geçersiz alan adı karakterleri: %s", h)
	}
	return nil
}

// SanitizePortList parses a bounded comma-separated list of TCP port numbers (max 50 ports).
func SanitizePortList(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = defaultPorts
	}
	parts := strings.Split(s, ",")
	seen := make(map[int]struct{})
	var nums []int
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		if tok == "" {
			continue
		}
		n, err := strconv.Atoi(tok)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("geçersiz port numarası: %q (yalnızca virgülle ayrılmış 1-65535 arası portlar)", tok)
		}
		if _, dup := seen[n]; !dup {
			seen[n] = struct{}{}
			nums = append(nums, n)
			if len(nums) > maxAllowedPorts {
				return "", fmt.Errorf("en fazla %d port kontrol edilebilir (sistem ve hedef güvenliği için sınırlıdır)", maxAllowedPorts)
			}
		}
	}
	if len(nums) == 0 {
		return defaultPorts, nil
	}
	sort.Ints(nums)
	out := make([]string, len(nums))
	for i, n := range nums {
		out[i] = strconv.Itoa(n)
	}
	return strings.Join(out, ","), nil
}

func (m *Module) Run(ctx context.Context, req model.ScanRequest, report *model.ScanReport, emit *events.Emitter) error {
	if !req.Config.PortCheck.Enabled || strings.TrimSpace(req.TargetURL) == "" {
		return nil
	}

	u, err := url.Parse(req.TargetURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("geçersiz hedef URL: %s", req.TargetURL)
	}
	host := u.Hostname()
	if err := ValidateSingleHost(host); err != nil {
		return err
	}

	nmapBin, err := FindNmapBinary(req.Config.PortCheck.NmapPath)
	if err != nil {
		return err
	}

	safePorts, err := SanitizePortList(req.Config.PortCheck.Ports)
	if err != nil {
		return err
	}

	if m.Monitor != nil {
		snap := m.Monitor.CheckAndThrottle(ctx, emit)
		emit.Emit(events.Event{
			Type:   "telemetry",
			Module: "sysmon",
			Level:  "info",
			Data:   snap,
		})
	}

	emit.Log("portcheck", "info", fmt.Sprintf("Nmap standart TCP (-sT) port görünürlüğü başlatılıyor -> %s (portlar: %s)", host, safePorts))
	emit.Progress("portcheck", 86, "Nmap açık port görünürlüğü çalışıyor...")

	timeout := time.Duration(req.Config.PortCheck.TimeoutSeconds) * time.Second
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Strictly non-intrusive standard TCP connect scan; no evasion, no NSE exploit scripts, no flooding.
	args := []string{
		"-sT",
		"-Pn",
		"--open",
		"-T3",
		"--max-retries", "1",
		"--host-timeout", "25s",
		"-p", safePorts,
		"-oX", "-",
		host,
	}

	start := time.Now()
	cmd := exec.CommandContext(runCtx, nmapBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if runCtx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("Nmap zaman aşımına uğradı (%ds)", req.Config.PortCheck.TimeoutSeconds)
		}
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return fmt.Errorf("Nmap çalıştırma hatası: %v (%s)", err, errMsg)
		}
		return fmt.Errorf("Nmap çalıştırma hatası: %w", err)
	}
	elapsed := time.Since(start).Milliseconds()

	parsed, err := ParseNmapXML(stdout.Bytes())
	if err != nil {
		return fmt.Errorf("Nmap XML çıktısı ayrıştırılamadı: %w", err)
	}

	parsed.Tool = "Nmap (TCP Connect -sT)"
	parsed.NmapPath = nmapBin
	parsed.Host = host
	parsed.PortsChecked = safePorts
	parsed.DurationMs = elapsed
	parsed.ScopeNotice = "Standart TCP (-sT) savunma port görünürlüğü; yalnızca izinli hedeflerde kullanılmalıdır."
	report.PortCheck = parsed

	emit.Progress("portcheck", 90, fmt.Sprintf("Nmap tamamlandı: %d açık port bulundu", parsed.OpenPortsCount))
	emit.Log("portcheck", "ok", fmt.Sprintf("Nmap açık port kontrolü bitti (%d ms): %d açık port tespit edildi.", elapsed, parsed.OpenPortsCount))
	return nil
}

// XML structs for Nmap -oX output
type nmapRunXML struct {
	Hosts []nmapHostXML `xml:"host"`
}

type nmapHostXML struct {
	Addresses []nmapAddressXML `xml:"address"`
	Ports     nmapPortsXML     `xml:"ports"`
}

type nmapAddressXML struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapPortsXML struct {
	PortList []nmapPortXML `xml:"port"`
}

type nmapPortXML struct {
	Protocol string         `xml:"protocol,attr"`
	PortID   int            `xml:"portid,attr"`
	State    nmapStateXML   `xml:"state"`
	Service  nmapServiceXML `xml:"service"`
}

type nmapStateXML struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type nmapServiceXML struct {
	Name string `xml:"name,attr"`
}

// ParseNmapXML parses Nmap XML output and enriches open ports with defensive guidance.
func ParseNmapXML(data []byte) (*model.PortCheckResult, error) {
	var parsed nmapRunXML
	if err := xml.Unmarshal(data, &parsed); err != nil {
		return nil, err
	}

	res := &model.PortCheckResult{}
	recSeen := make(map[string]struct{})

	for _, h := range parsed.Hosts {
		for _, addr := range h.Addresses {
			if addr.AddrType == "ipv4" || (res.ResolvedIP == "" && addr.Addr != "") {
				res.ResolvedIP = addr.Addr
			}
		}
		for _, p := range h.Ports.PortList {
			if !strings.EqualFold(p.State.State, "open") {
				continue
			}
			svc := p.Service.Name
			if svc == "" {
				svc = "bilinmiyor"
			}
			risk, note, rec := classifyPortDefense(p.PortID, svc)
			res.OpenPorts = append(res.OpenPorts, model.OpenPort{
				Port:        p.PortID,
				Protocol:    p.Protocol,
				State:       p.State.State,
				Service:     svc,
				Reason:      p.State.Reason,
				RiskLevel:   risk,
				DefenseNote: note,
			})
			if rec != "" {
				if _, exists := recSeen[rec]; !exists {
					recSeen[rec] = struct{}{}
					res.Recommendations = append(res.Recommendations, rec)
				}
			}
		}
	}

	res.OpenPortsCount = len(res.OpenPorts)
	return res, nil
}

func classifyPortDefense(port int, service string) (risk string, note string, recommendation string) {
	switch port {
	case 443:
		return "Düşük", "Standart şifreli web (HTTPS) portu.", ""
	case 80:
		return "Düşük", "Standart HTTP portu (HTTPS'e otomatik yönlendirme önerilir).", "Port 80 (HTTP) trafiğinin kalıcı olarak 443 (HTTPS) portuna yönlendirildiğinden emin olun."
	case 8000, 8080, 8443:
		return "Orta", "Alternatif web/uygulama portu; üretimde ters vekil (reverse proxy) arkasında tutulmalıdır.", fmt.Sprintf("Port %d (%s) doğrudan dışarıya açık; yalnızca gerekiyorsa yayınlayın veya reverse proxy arkasına alın.", port, service)
	case 22:
		return "Yüksek", "SSH uzak yönetim portu; yalnızca VPN veya izinli IP listesiyle sınırlandırılmalıdır.", "Port 22 (SSH) dış erişime açık; anahtar tabanlı doğrulama kullanın ve güvenlik duvarından IP kısıtlaması uygulayın."
	case 3389:
		return "Yüksek", "RDP uzak masaüstü portu; internete doğrudan açılmamalıdır.", "Port 3389 (RDP) dışarıya açık; VPN arkasına alınması ve NLA/MFA etkinleştirilmesi kritik önemdedir."
	case 21:
		return "Yüksek", "FTP şifresiz dosya aktarım portu; modern sistemlerde SFTP/FTPS tercih edilmelidir.", "Port 21 (FTP) şifresiz protokol kullanır; mümkünse kapatıp SFTP'ye geçin."
	case 1433, 3306, 5432, 6379:
		return "Yüksek", "Veritabanı/önbellek servis portu; internetten doğrudan erişime kapalı tutulmalıdır.", fmt.Sprintf("Port %d (%s) veritabanı/önbellek portudur; güvenlik duvarından dış ağ erişimini kapatıp yalnızca iç ağa izin verin.", port, service)
	case 25, 465, 587, 110, 143, 993, 995, 53:
		return "Orta", "Altyapı/e-posta veya DNS servis portu; yalnızca yetkili sunucularda açık olmalıdır.", ""
	default:
		return "Orta", "Açık TCP servisi; en az yetki ilkesi gereği gerçekten gerekli olup olmadığını doğrulayın.", fmt.Sprintf("Port %d (%s) açık durumda; gereksizse güvenlik duvarından kapatılması önerilir.", port, service)
	}
}
