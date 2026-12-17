package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Config holds the full modular configuration loaded from config.json.
type Config struct {
	AppName         string               `json:"app_name"`
	Version         string               `json:"version"`
	Output          OutputConfig         `json:"output"`
	Scraper         ScraperConfig       `json:"scraper"`
	Audit           AuditConfig         `json:"audit"`
	PortCheck       PortCheckConfig     `json:"port_check"`
	LocalSecretScan LocalSecretScanCfg  `json:"local_secret_scan"`
	ResourceGuard   ResourceGuardConfig  `json:"resource_guard"`
	Plugins         PluginConfig         `json:"plugins"`
}

type OutputConfig struct {
	JSONDir string `json:"json_dir"`
	TextDir string `json:"text_dir"`
}

type ScraperConfig struct {
	Enabled          bool   `json:"enabled"`
	UserAgent        string `json:"user_agent"`
	RespectRobotsTxt bool   `json:"respect_robots_txt"`
	MaxPages         int    `json:"max_pages"`
	RequestDelayMs   int    `json:"request_delay_ms"`
	TimeoutSeconds   int    `json:"timeout_seconds"`
	MaxBodyBytes     int64  `json:"max_body_bytes"`
	MaxConcurrency   int    `json:"max_concurrency"`
	ProxyURL         string `json:"proxy_url"`
}

type AuditConfig struct {
	Enabled          bool `json:"enabled"`
	CheckDNS         bool `json:"check_dns"`
	CheckTLS         bool `json:"check_tls"`
	CheckHeaders     bool `json:"check_headers"`
	CheckSecurityTxt bool `json:"check_security_txt"`
}

type PortCheckConfig struct {
	Enabled        bool   `json:"enabled"`
	NmapPath       string `json:"nmap_path"`
	Ports          string `json:"ports"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

type LocalSecretScanCfg struct {
	Enabled      bool     `json:"enabled"`
	MaxFileBytes int64    `json:"max_file_bytes"`
	SkipDirs     []string `json:"skip_dirs"`
}

type ResourceGuardConfig struct {
	MaxCPUPercent     float64 `json:"max_cpu_percent"`
	MaxRAMPercent     float64 `json:"max_ram_percent"`
	MaxGoroutineProcs int     `json:"max_goroutine_procs"`
	ThrottlePauseMs   int     `json:"throttle_pause_ms"`
}

type PluginConfig struct {
	Directory        string `json:"directory"`
	AutoRunAfterScan bool   `json:"auto_run_after_scan"`
}

// Default returns safe, conservative defaults that protect local hardware and target politeness.
func Default() Config {
	return Config{
		AppName: "SiteScope",
		Version: "1.0.0",
		Output: OutputConfig{
			JSONDir: filepath.Join("belgeler", ".json"),
			TextDir: filepath.Join("belgeler", "metin belgesi"),
		},
		Scraper: ScraperConfig{
			Enabled:          true,
			UserAgent:        "SiteScope-DefensiveAuditor/1.0 (+respects-robots-txt)",
			RespectRobotsTxt: true,
			MaxPages:         5,
			RequestDelayMs:   600,
			TimeoutSeconds:   12,
			MaxBodyBytes:     2 * 1024 * 1024,
			MaxConcurrency:   2,
			ProxyURL:         "",
		},
		Audit: AuditConfig{
			Enabled:          true,
			CheckDNS:         true,
			CheckTLS:         true,
			CheckHeaders:     true,
			CheckSecurityTxt: true,
		},
		PortCheck: PortCheckConfig{
			Enabled:        false,
			NmapPath:       "",
			Ports:          "21,22,25,53,80,110,143,443,465,587,993,995,1433,3306,3389,5432,6379,8000,8080,8443",
			TimeoutSeconds: 35,
		},
		LocalSecretScan: LocalSecretScanCfg{
			Enabled:      false,
			MaxFileBytes: 1024 * 1024,
			SkipDirs:     []string{".git", "node_modules", "vendor", "bin", "__pycache__", ".venv", "venv", "belgeler"},
		},
		ResourceGuard: ResourceGuardConfig{
			MaxCPUPercent:     75,
			MaxRAMPercent:     85,
			MaxGoroutineProcs: 2,
			ThrottlePauseMs:   1000,
		},
		Plugins: PluginConfig{
			Directory:        "plugins",
			AutoRunAfterScan: false,
		},
	}
}

// Load reads config from path, falling back to Default() and enforcing safe bounds.
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg.Normalize(), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg.Normalize(), nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	return cfg.Normalize(), nil
}

// Normalize clamps values into safe operational ranges so hardware and targets are protected.
func (c Config) Normalize() Config {
	if c.Scraper.UserAgent == "" {
		c.Scraper.UserAgent = "SiteScope-DefensiveAuditor/1.0 (+respects-robots-txt)"
	}
	if c.Scraper.MaxPages < 1 {
		c.Scraper.MaxPages = 1
	}
	if c.Scraper.MaxPages > 50 {
		c.Scraper.MaxPages = 50
	}
	if c.Scraper.RequestDelayMs < 300 {
		c.Scraper.RequestDelayMs = 300
	}
	if c.Scraper.TimeoutSeconds < 3 {
		c.Scraper.TimeoutSeconds = 3
	}
	if c.Scraper.TimeoutSeconds > 60 {
		c.Scraper.TimeoutSeconds = 60
	}
	if c.Scraper.MaxBodyBytes <= 0 || c.Scraper.MaxBodyBytes > 10*1024*1024 {
		c.Scraper.MaxBodyBytes = 2 * 1024 * 1024
	}
	if c.Scraper.MaxConcurrency < 1 {
		c.Scraper.MaxConcurrency = 1
	}
	if c.Scraper.MaxConcurrency > 4 {
		c.Scraper.MaxConcurrency = 4
	}
	if c.ResourceGuard.MaxCPUPercent < 20 || c.ResourceGuard.MaxCPUPercent > 95 {
		c.ResourceGuard.MaxCPUPercent = 75
	}
	if c.ResourceGuard.MaxRAMPercent < 30 || c.ResourceGuard.MaxRAMPercent > 95 {
		c.ResourceGuard.MaxRAMPercent = 85
	}
	if c.ResourceGuard.MaxGoroutineProcs < 1 {
		c.ResourceGuard.MaxGoroutineProcs = 1
	}
	if c.ResourceGuard.MaxGoroutineProcs > 4 {
		c.ResourceGuard.MaxGoroutineProcs = 4
	}
	if c.ResourceGuard.ThrottlePauseMs < 200 {
		c.ResourceGuard.ThrottlePauseMs = 1000
	}
	if c.LocalSecretScan.MaxFileBytes <= 0 {
		c.LocalSecretScan.MaxFileBytes = 1024 * 1024
	}
	if c.PortCheck.Ports == "" {
		c.PortCheck.Ports = "21,22,25,53,80,110,143,443,465,587,993,995,1433,3306,3389,5432,6379,8000,8080,8443"
	}
	if c.PortCheck.TimeoutSeconds < 10 || c.PortCheck.TimeoutSeconds > 90 {
		c.PortCheck.TimeoutSeconds = 35
	}
	if c.Output.JSONDir == "" {
		c.Output.JSONDir = filepath.Join("belgeler", ".json")
	}
	if c.Output.TextDir == "" {
		c.Output.TextDir = filepath.Join("belgeler", "metin belgesi")
	}
	return c
}
