package scraper

import (
	"html"
	"net/url"
	"regexp"
	"strings"

	"sitescope/internal/model"
)

var (
	reComment   = regexp.MustCompile(`(?s)<!--.*?-->`)
	reScript    = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	reStyle     = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	reNoScript  = regexp.MustCompile(`(?is)<noscript\b[^>]*>.*?</noscript>`)
	reJSONLD    = regexp.MustCompile(`(?is)<script\b[^>]*type=["']application/ld\+json["'][^>]*>.*?</script>`)
	reHTMLTag   = regexp.MustCompile(`(?is)<html\b([^>]*)>`)
	reTitle     = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	reMetaTag   = regexp.MustCompile(`(?is)<meta\b([^>]+)>`)
	reLinkTag   = regexp.MustCompile(`(?is)<link\b([^>]+)>`)
	reHeading   = regexp.MustCompile(`(?is)<(h[1-3])\b[^>]*>(.*?)</h[1-3]>`)
	reAnchor    = regexp.MustCompile(`(?is)<a\b([^>]+)>`)
	reImage     = regexp.MustCompile(`(?is)<img\b([^>]+)>`)
	reAttr      = regexp.MustCompile(`(?is)([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	reAnyTag    = regexp.MustCompile(`(?s)<[^>]+>`)
	reMultiWS   = regexp.MustCompile(`\s+`)
)

func parseAttrs(raw string) map[string]string {
	attrs := make(map[string]string)
	matches := reAttr.FindAllStringSubmatch(raw, -1)
	for _, m := range matches {
		key := strings.ToLower(strings.TrimSpace(m[1]))
		val := m[2]
		if val == "" {
			val = m[3]
		}
		if val == "" {
			val = m[4]
		}
		attrs[key] = html.UnescapeString(strings.TrimSpace(val))
	}
	return attrs
}

func cleanText(raw string) string {
	s := reAnyTag.ReplaceAllString(raw, " ")
	s = html.UnescapeString(s)
	s = reMultiWS.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// ParseHTML extracts structured public metadata, headings, links, images, and text preview.
func ParseHTML(rawHTML string, baseURL *url.URL) model.PageData {
	page := model.PageData{
		MetaTags: make(map[string]string),
	}

	page.JSONLDCount = len(reJSONLD.FindAllStringIndex(rawHTML, -1))

	if m := reHTMLTag.FindStringSubmatch(rawHTML); len(m) > 1 {
		attrs := parseAttrs(m[1])
		if lang, ok := attrs["lang"]; ok {
			page.Language = lang
		}
	}

	if m := reTitle.FindStringSubmatch(rawHTML); len(m) > 1 {
		page.Title = cleanText(m[1])
	}

	for _, m := range reMetaTag.FindAllStringSubmatch(rawHTML, -1) {
		attrs := parseAttrs(m[1])
		content := attrs["content"]
		if content == "" {
			continue
		}
		name := strings.ToLower(attrs["name"])
		if name == "" {
			name = strings.ToLower(attrs["property"])
		}
		if name == "" {
			continue
		}
		if len(page.MetaTags) < 30 {
			page.MetaTags[name] = truncate(content, 240)
		}
		if name == "description" && page.Description == "" {
			page.Description = truncate(content, 320)
		}
	}

	for _, m := range reLinkTag.FindAllStringSubmatch(rawHTML, -1) {
		attrs := parseAttrs(m[1])
		if strings.EqualFold(attrs["rel"], "canonical") && attrs["href"] != "" {
			if resolved := resolveLink(baseURL, attrs["href"]); resolved != "" {
				page.CanonicalURL = resolved
			}
		}
	}

	for _, m := range reHeading.FindAllStringSubmatch(rawHTML, 40) {
		txt := cleanText(m[2])
		if txt != "" {
			page.Headings = append(page.Headings, model.HeadingItem{
				Level: strings.ToUpper(m[1]),
				Text:  truncate(txt, 160),
			})
		}
	}

	intSeen := make(map[string]struct{})
	extSeen := make(map[string]struct{})
	for _, m := range reAnchor.FindAllStringSubmatch(rawHTML, -1) {
		attrs := parseAttrs(m[1])
		href := strings.TrimSpace(attrs["href"])
		if href == "" || strings.HasPrefix(href, "#") ||
			strings.HasPrefix(strings.ToLower(href), "javascript:") ||
			strings.HasPrefix(strings.ToLower(href), "mailto:") ||
			strings.HasPrefix(strings.ToLower(href), "tel:") {
			continue
		}
		resolved := resolveLink(baseURL, href)
		if resolved == "" {
			continue
		}
		u, err := url.Parse(resolved)
		if err != nil {
			continue
		}
		u.Fragment = ""
		cleanLink := u.String()
		if strings.EqualFold(u.Host, baseURL.Host) {
			if _, ok := intSeen[cleanLink]; !ok && len(page.InternalLinks) < 120 {
				intSeen[cleanLink] = struct{}{}
				page.InternalLinks = append(page.InternalLinks, cleanLink)
			}
		} else {
			if _, ok := extSeen[cleanLink]; !ok && len(page.ExternalLinks) < 80 {
				extSeen[cleanLink] = struct{}{}
				page.ExternalLinks = append(page.ExternalLinks, cleanLink)
			}
		}
	}

	imgMatches := reImage.FindAllStringSubmatch(rawHTML, -1)
	page.ImageCount = len(imgMatches)
	for _, m := range imgMatches {
		if len(page.ImagesSample) >= 20 {
			break
		}
		attrs := parseAttrs(m[1])
		src := resolveLink(baseURL, attrs["src"])
		if src == "" {
			continue
		}
		page.ImagesSample = append(page.ImagesSample, model.ImageItem{
			Src: src,
			Alt: truncate(attrs["alt"], 120),
		})
	}

	// Extract clean visible text preview and word count
	stripped := reComment.ReplaceAllString(rawHTML, " ")
	stripped = reScript.ReplaceAllString(stripped, " ")
	stripped = reStyle.ReplaceAllString(stripped, " ")
	stripped = reNoScript.ReplaceAllString(stripped, " ")
	visible := cleanText(stripped)
	if visible != "" {
		page.WordCount = len(strings.Fields(visible))
		page.TextPreview = truncate(visible, 500)
	}

	return page
}

func resolveLink(base *url.URL, rawHref string) string {
	if rawHref == "" || base == nil {
		return ""
	}
	ref, err := url.Parse(strings.TrimSpace(rawHref))
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(ref)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return ""
	}
	return abs.String()
}

func truncate(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "..."
}
