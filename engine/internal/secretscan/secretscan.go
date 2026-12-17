package secretscan

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"sitescope/internal/events"
	"sitescope/internal/model"
)

type rule struct {
	Name     string
	Severity string
	Pattern  *regexp.Regexp
	Advice   string
}

var rules = []rule{
	{
		Name:     "AWS Access Key Kalıbı",
		Severity: "Yüksek",
		Pattern:  regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
		Advice:   "Anahtarı ortam değişkenine (.env / Secret Manager) taşıyın ve gerekiyorsa iptal edip yenileyin.",
	},
	{
		Name:     "GitHub Kişisel Erişim Tokenı",
		Severity: "Yüksek",
		Pattern:  regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b`),
		Advice:   "Token'ı kaynak koddan kaldırın ve GitHub ayarlarından yenileyin.",
	},
	{
		Name:     "Özel Anahtar (PEM Private Key) Başlığı",
		Severity: "Kritik",
		Pattern:  regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`),
		Advice:   "Özel anahtar dosyalarını asla repoya veya proje kaynak koduna eklemeyin (.gitignore kullanın).",
	},
	{
		Name:     "Veritabanı Bağlantı Dizisinde Gömülü Parola",
		Severity: "Yüksek",
		Pattern:  regexp.MustCompile(`(?i)\b(postgres|postgresql|mysql|mongodb|redis)://[^:\s/]+:[^@\s]{4,}@`),
		Advice:   "Bağlantı bilgisini şifreli gizli depo veya ortam değişkeninden okuyun.",
	},
	{
		Name:     "Sabit Kodlanmış API Anahtarı / Gizli Değer Ataması",
		Severity: "Orta",
		Pattern:  regexp.MustCompile(`(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*["'][A-Za-z0-9_\-\.]{16,}["']`),
		Advice:   "Sabit kodlanmış gizli değer yerine ortam değişkeni veya yapılandırma kasası kullanın.",
	},
}

// Module scans ONLY a user-selected local source directory for accidental hardcoded secrets.
// Matched values are ALWAYS redacted/masked before reporting.
type Module struct{}

func (m *Module) Name() string { return "secretscan" }

func (m *Module) Description() string {
	return "Yalnızca yerel kaynak kod klasöründe yanlışlıkla unutulan gizli anahtar kalıplarını maskeleyerek tespit eder"
}

func (m *Module) Run(ctx context.Context, req model.ScanRequest, report *model.ScanReport, emit *events.Emitter) error {
	root := strings.TrimSpace(req.LocalScanPath)
	if !req.Config.LocalSecretScan.Enabled || root == "" {
		return nil
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("geçersiz yerel klasör yolu: %w", err)
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("yerel tarama yolu geçerli bir klasör değil: %s", absRoot)
	}

	skipSet := make(map[string]struct{})
	for _, d := range req.Config.LocalSecretScan.SkipDirs {
		skipSet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
	}

	res := &model.LocalScanResult{RootPath: absRoot}
	report.LocalSecretScan = res

	emit.Log("secretscan", "info", "Yerel kod sızıntı taraması başlatıldı: "+absRoot)

	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			res.FilesSkipped++
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if d.IsDir() {
			if _, skip := skipSet[strings.ToLower(d.Name())]; skip {
				return filepath.SkipDir
			}
			return nil
		}

		fi, err := d.Info()
		if err != nil || fi.Size() == 0 || fi.Size() > req.Config.LocalSecretScan.MaxFileBytes {
			res.FilesSkipped++
			return nil
		}
		if !isTextCandidate(path) {
			res.FilesSkipped++
			return nil
		}

		findings, scanned := scanFile(absRoot, path)
		if !scanned {
			res.FilesSkipped++
			return nil
		}
		res.FilesScanned++
		if len(findings) > 0 {
			res.Findings = append(res.Findings, findings...)
			res.FindingsCount = len(res.Findings)
		}
		return nil
	})
	if err != nil {
		return err
	}

	emit.Progress("secretscan", 92, fmt.Sprintf("Yerel tarama bitti: %d dosya tarandı, %d potansiyel bulgu", res.FilesScanned, res.FindingsCount))
	emit.Log("secretscan", "ok", fmt.Sprintf("Yerel kod sızıntı taraması tamamlandı (%d dosya, %d maskelenmiş bulgu).", res.FilesScanned, res.FindingsCount))
	return nil
}

func scanFile(root, fullPath string) ([]model.SecretFinding, bool) {
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, false
	}
	// Skip binary files containing null bytes
	if bytes.IndexByte(raw[:minInt(len(raw), 512)], 0) >= 0 {
		return nil, false
	}

	relPath, err := filepath.Rel(root, fullPath)
	if err != nil {
		relPath = fullPath
	}

	var out []model.SecretFinding
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 512*1024)

	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()
		for _, r := range rules {
			if loc := r.Pattern.FindString(line); loc != "" {
				out = append(out, model.SecretFinding{
					File:         relPath,
					Line:         lineNo,
					RuleName:     r.Name,
					Severity:     r.Severity,
					MaskedSample: maskMatch(loc),
					Advice:       r.Advice,
				})
				if len(out) >= 50 {
					return out, true
				}
			}
		}
	}
	return out, true
}

// maskMatch strictly masks any detected secret so raw credentials are never stored.
func maskMatch(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "PRIVATE KEY") {
		return "-----BEGIN [MASKELENDİ] PRIVATE KEY-----"
	}
	r := []rune(s)
	if len(r) <= 8 {
		return "[MASKELENDİ]"
	}
	return string(r[:4]) + strings.Repeat("*", 8) + string(r[len(r)-2:])
}

func isTextCandidate(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	base := strings.ToLower(filepath.Base(path))
	if strings.HasPrefix(base, ".env") {
		return true
	}
	allowed := map[string]bool{
		".go": true, ".py": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true,
		".json": true, ".yaml": true, ".yml": true, ".toml": true, ".ini": true, ".cfg": true,
		".env": true, ".txt": true, ".md": true, ".html": true, ".xml": true, ".sql": true,
		".sh": true, ".ps1": true, ".bat": true, ".java": true, ".cs": true, ".cpp": true,
		".c": true, ".h": true, ".php": true, ".rb": true, ".rs": true, ".properties": true,
	}
	return allowed[ext]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
