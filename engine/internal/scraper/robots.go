package scraper

import (
	"bufio"
	"strconv"
	"strings"
)

type robotRule struct {
	allow bool
	path  string
}

// RobotsPolicy represents parsed robots.txt directives for our user-agent.
type RobotsPolicy struct {
	Found        bool
	CrawlDelayMs int
	Rules        []robotRule
	Sitemaps     []string
}

// ParseRobotsTxt parses robots.txt matching "*" or our user-agent token.
func ParseRobotsTxt(body string, userAgent string) RobotsPolicy {
	policy := RobotsPolicy{Found: true}
	uaLower := strings.ToLower(userAgent)

	var starRules []robotRule
	var specificRules []robotRule
	var starDelayMs int
	var specificDelayMs int

	activeGroup := "" // "", "star", "specific", "other"
	sawDirectiveInGroup := false

	scanner := bufio.NewScanner(strings.NewReader(body))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			activeGroup = ""
			sawDirectiveInGroup = false
			continue
		}

		colon := strings.Index(line, ":")
		if colon < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := strings.TrimSpace(line[colon+1:])

		switch key {
		case "user-agent":
			if sawDirectiveInGroup {
				activeGroup = ""
				sawDirectiveInGroup = false
			}
			vLower := strings.ToLower(val)
			if vLower == "*" {
				if activeGroup != "specific" {
					activeGroup = "star"
				}
			} else if vLower != "" && strings.Contains(uaLower, vLower) {
				activeGroup = "specific"
			} else if activeGroup == "" {
				activeGroup = "other"
			}
		case "disallow":
			sawDirectiveInGroup = true
			if val == "" {
				continue
			}
			rule := robotRule{allow: false, path: val}
			if activeGroup == "specific" {
				specificRules = append(specificRules, rule)
			} else if activeGroup == "star" {
				starRules = append(starRules, rule)
			}
		case "allow":
			sawDirectiveInGroup = true
			if val == "" {
				continue
			}
			rule := robotRule{allow: true, path: val}
			if activeGroup == "specific" {
				specificRules = append(specificRules, rule)
			} else if activeGroup == "star" {
				starRules = append(starRules, rule)
			}
		case "crawl-delay":
			sawDirectiveInGroup = true
			if sec, err := strconv.ParseFloat(val, 64); err == nil && sec > 0 {
				ms := int(sec * 1000)
				if activeGroup == "specific" {
					specificDelayMs = ms
				} else if activeGroup == "star" {
					starDelayMs = ms
				}
			}
		case "sitemap":
			if val != "" {
				policy.Sitemaps = append(policy.Sitemaps, val)
			}
		}
	}

	if len(specificRules) > 0 || specificDelayMs > 0 {
		policy.Rules = specificRules
		policy.CrawlDelayMs = specificDelayMs
	} else {
		policy.Rules = starRules
		policy.CrawlDelayMs = starDelayMs
	}
	return policy
}

// DisallowCount returns the number of active Disallow rules.
func (p RobotsPolicy) DisallowCount() int {
	n := 0
	for _, r := range p.Rules {
		if !r.allow {
			n++
		}
	}
	return n
}

// IsAllowed checks if the given URL path is permitted using longest-match precedence.
func (p RobotsPolicy) IsAllowed(reqPath string) bool {
	if !p.Found || len(p.Rules) == 0 {
		return true
	}
	if reqPath == "" {
		reqPath = "/"
	}
	bestLen := -1
	allowed := true
	for _, r := range p.Rules {
		if strings.HasPrefix(reqPath, r.path) {
			if len(r.path) > bestLen || (len(r.path) == bestLen && r.allow) {
				bestLen = len(r.path)
				allowed = r.allow
			}
		}
	}
	return allowed
}
