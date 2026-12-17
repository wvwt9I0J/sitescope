package model

import (
	"context"
	"sitescope/internal/config"
	"sitescope/internal/events"
)

// Module is the clean extension interface for adding or swapping defensive analysis modules.
type Module interface {
	Name() string
	Description() string
	Run(ctx context.Context, req ScanRequest, report *ScanReport, emit *events.Emitter) error
}

// ScanRequest carries target details and runtime configuration.
type ScanRequest struct {
	TargetURL     string
	LocalScanPath string
	Config        config.Config
}

// ScanReport is the top-level structured output saved as JSON and rendered as TXT.
type ScanReport struct {
	Meta            ReportMeta       `json:"meta"`
	SystemTelemetry SystemMetrics    `json:"system_telemetry"`
	Scrape          *ScrapeResult    `json:"scrape,omitempty"`
	Audit           *AuditResult     `json:"audit,omitempty"`
	PortCheck       *PortCheckResult `json:"port_check,omitempty"`
	LocalSecretScan *LocalScanResult `json:"local_secret_scan,omitempty"`
	Warnings        []string         `json:"warnings,omitempty"`
	OutputFiles     OutputFilePaths  `json:"output_files"`
}

type ReportMeta struct {
	AppName        string   `json:"app_name"`
	Version        string   `json:"version"`
	TargetURL      string   `json:"target_url,omitempty"`
	TargetHost     string   `json:"target_host,omitempty"`
	LocalScanPath  string   `json:"local_scan_path,omitempty"`
	StartedAt      string   `json:"started_at"`
	CompletedAt    string   `json:"completed_at"`
	DurationMs     int64    `json:"duration_ms"`
	ModulesRun     []string `json:"modules_run"`
	PolicyNote     string   `json:"policy_note"`
}

type OutputFilePaths struct {
	JSONPath string `json:"json_path"`
	TextPath string `json:"text_path"`
}

type SystemMetrics struct {
	CPUPercent       float64 `json:"cpu_percent"`
	RAMUsedPercent   float64 `json:"ram_used_percent"`
	RAMUsedMB        uint64  `json:"ram_used_mb"`
	RAMTotalMB       uint64  `json:"ram_total_mb"`
	TempCelsius      float64 `json:"temp_celsius"`
	TempAvailable    bool    `json:"temp_available"`
	TempStatus       string  `json:"temp_status"`
	GuardTriggered   int     `json:"guard_triggered_count"`
	MaxProcsApplied  int     `json:"max_procs_applied"`
}

// ScrapeResult contains polite web scraping data.
type ScrapeResult struct {
	RobotsTxtFound     bool       `json:"robots_txt_found"`
	RobotsCrawlDelayMs int        `json:"robots_crawl_delay_ms"`
	DisallowedRules    int        `json:"disallowed_rules_count"`
	SitemapURLs        []string   `json:"sitemap_urls,omitempty"`
	PagesVisited       int        `json:"pages_visited"`
	PagesSkippedRobots int        `json:"pages_skipped_by_robots"`
	Pages              []PageData `json:"pages"`
}

type PageData struct {
	URL            string            `json:"url"`
	StatusCode     int               `json:"status_code"`
	ContentType    string            `json:"content_type"`
	ResponseTimeMs int64             `json:"response_time_ms"`
	ByteSize       int               `json:"byte_size"`
	Title          string            `json:"title"`
	Description    string            `json:"description,omitempty"`
	CanonicalURL   string            `json:"canonical_url,omitempty"`
	Language       string            `json:"language,omitempty"`
	MetaTags       map[string]string `json:"meta_tags,omitempty"`
	Headings       []HeadingItem     `json:"headings,omitempty"`
	InternalLinks  []string          `json:"internal_links,omitempty"`
	ExternalLinks  []string          `json:"external_links,omitempty"`
	ImageCount     int               `json:"image_count"`
	ImagesSample   []ImageItem       `json:"images_sample,omitempty"`
	JSONLDCount    int               `json:"json_ld_count"`
	TextPreview    string            `json:"text_preview,omitempty"`
	WordCount      int               `json:"word_count"`
}

type HeadingItem struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

type ImageItem struct {
	Src string `json:"src"`
	Alt string `json:"alt,omitempty"`
}

// AuditResult holds purely passive defensive configuration findings.
type AuditResult struct {
	SecurityScore    int               `json:"security_score"`
	Grade            string            `json:"grade"`
	DNS              *DNSInfo          `json:"dns,omitempty"`
	TLS              *TLSInfo          `json:"tls,omitempty"`
	Headers          *HeaderAudit      `json:"headers,omitempty"`
	SecurityTxtFound bool              `json:"security_txt_found"`
	SecurityTxtURL   string            `json:"security_txt_url,omitempty"`
	Recommendations  []string          `json:"recommendations,omitempty"`
}

type DNSInfo struct {
	Host           string   `json:"host"`
	IPv4           []string `json:"ipv4,omitempty"`
	IPv6           []string `json:"ipv6,omitempty"`
	CNAME          string   `json:"cname,omitempty"`
	NameServers    []string `json:"nameservers,omitempty"`
	MXRecords      []string `json:"mx_records,omitempty"`
	TXTRecords     []string `json:"txt_records,omitempty"`
	HasSPF         bool     `json:"has_spf"`
	HasDMARC       bool     `json:"has_dmarc"`
	ReverseHostPTR []string `json:"reverse_ptr,omitempty"`
}

type TLSInfo struct {
	Enabled         bool     `json:"enabled"`
	Version         string   `json:"version,omitempty"`
	CipherSuite     string   `json:"cipher_suite,omitempty"`
	SubjectCN       string   `json:"subject_cn,omitempty"`
	Issuer          string   `json:"issuer,omitempty"`
	DNSNames        []string `json:"dns_names,omitempty"`
	NotBefore       string   `json:"not_before,omitempty"`
	NotAfter        string   `json:"not_after,omitempty"`
	DaysRemaining   int      `json:"days_remaining"`
	IsExpired       bool     `json:"is_expired"`
	VerifiedChain   bool     `json:"verified_chain"`
	Note            string   `json:"note,omitempty"`
}

type HeaderAudit struct {
	FinalURL         string            `json:"final_url"`
	StatusCode       int               `json:"status_code"`
	UsesHTTPS        bool              `json:"uses_https"`
	ServerBanner     string            `json:"server_banner,omitempty"`
	PoweredByBanner  string            `json:"powered_by_banner,omitempty"`
	Checks           []HeaderCheck     `json:"checks"`
	CookieFlags      []CookieFlagAudit `json:"cookie_flags,omitempty"`
}

type HeaderCheck struct {
	Header         string `json:"header"`
	Present        bool   `json:"present"`
	ValuePreview   string `json:"value_preview,omitempty"`
	Weight         int    `json:"weight"`
	Status         string `json:"status"` // pass | warn | missing
	Recommendation string `json:"recommendation,omitempty"`
}

type CookieFlagAudit struct {
	CookieName string `json:"cookie_name"`
	Secure     bool   `json:"secure"`
	HttpOnly   bool   `json:"http_only"`
	SameSite   string `json:"same_site"`
}

// PortCheckResult holds defensive open-port visibility results from standard TCP Nmap inspection.
type PortCheckResult struct {
	Tool            string     `json:"tool"`
	NmapPath        string     `json:"nmap_path,omitempty"`
	Host            string     `json:"host"`
	ResolvedIP      string     `json:"resolved_ip,omitempty"`
	PortsChecked    string     `json:"ports_checked"`
	OpenPortsCount  int        `json:"open_ports_count"`
	OpenPorts       []OpenPort `json:"open_ports,omitempty"`
	Recommendations []string   `json:"recommendations,omitempty"`
	DurationMs      int64      `json:"duration_ms"`
	ScopeNotice     string     `json:"scope_notice"`
}

type OpenPort struct {
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	State       string `json:"state"`
	Service     string `json:"service"`
	Reason      string `json:"reason,omitempty"`
	RiskLevel   string `json:"risk_level"` // Düşük | Orta | Yüksek
	DefenseNote string `json:"defense_note"`
}

// LocalScanResult stores redacted findings from scanning a user's own local source folder.
type LocalScanResult struct {
	RootPath      string          `json:"root_path"`
	FilesScanned  int             `json:"files_scanned"`
	FilesSkipped  int             `json:"files_skipped"`
	FindingsCount int             `json:"findings_count"`
	Findings      []SecretFinding `json:"findings,omitempty"`
}

type SecretFinding struct {
	File         string `json:"file"`
	Line         int    `json:"line"`
	RuleName     string `json:"rule_name"`
	Severity     string `json:"severity"`
	MaskedSample string `json:"masked_sample"`
	Advice       string `json:"advice"`
}
