package config

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// BrandConfig lets an installation present webmail under its own identity.
// Every field is optional; the defaults are Postlane's own.
type BrandConfig struct {
	Name string
	// Named reports that the operator chose a name of their own.
	Named       bool
	LoginNotice string
	// Accent is the fill colour of primary buttons and the active marker;
	// AccentForeground is the text colour that stays readable on it.
	Accent           string
	AccentForeground string
	// DarkAccent and DarkAccentForeground replace them under a dark colour
	// scheme: the accent lightened until it stands out on the dark surface.
	DarkAccent           string
	DarkAccentForeground string
	Logo                 *BrandAsset
	Favicon              *BrandAsset
}

// BrandAsset is an operator-supplied image, read once at startup.
type BrandAsset struct {
	Data        []byte
	ContentType string
}

const (
	defaultBrandName   = "Postlane"
	defaultBrandAccent = "#18181b"
	maxBrandNameRunes  = 60
	maxLoginNotice     = 500
	maxLogoBytes       = 256 * 1024
	maxFaviconBytes    = 128 * 1024
	// minAccentOnWhite keeps the accent visible as a border or marker on the
	// white page; text readability is guaranteed separately by the derived
	// foreground.
	minAccentOnWhite = 3.0
	// darkSurface and darkText are the webmail's dark-scheme card and text
	// colours (app.css); minAccentOnDark is what the dark accent must reach
	// against the surface.
	darkSurface     = "#171a20"
	darkText        = "#e8eaef"
	minAccentOnDark = 4.5
	// neutralChroma is the largest channel spread still read as grey.
	neutralChroma = 24
)

var accentPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

var brandImageTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true,
	"image/x-icon": true, "image/svg+xml": true,
}

func loadBrand() (BrandConfig, error) {
	brand := BrandConfig{Name: defaultBrandName}
	if name := strings.TrimSpace(os.Getenv("POSTLANE_BRAND_NAME")); name != "" {
		if utf8.RuneCountInString(name) > maxBrandNameRunes || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return BrandConfig{}, fmt.Errorf("POSTLANE_BRAND_NAME must be 1-%d printable characters", maxBrandNameRunes)
		}
		brand.Name, brand.Named = name, name != defaultBrandName
	}
	if notice := strings.TrimSpace(os.Getenv("POSTLANE_BRAND_LOGIN_NOTICE")); notice != "" {
		if utf8.RuneCountInString(notice) > maxLoginNotice || strings.IndexFunc(notice, func(r rune) bool { return unicode.IsControl(r) && r != '\n' }) >= 0 {
			return BrandConfig{}, fmt.Errorf("POSTLANE_BRAND_LOGIN_NOTICE must be at most %d characters of plain text", maxLoginNotice)
		}
		brand.LoginNotice = notice
	}
	accent := envOrDefault("POSTLANE_BRAND_ACCENT", defaultBrandAccent)
	foreground, err := accentForeground(accent)
	if err != nil {
		return BrandConfig{}, fmt.Errorf("POSTLANE_BRAND_ACCENT: %w", err)
	}
	brand.Accent, brand.AccentForeground = strings.ToLower(accent), foreground
	brand.DarkAccent = darkAccent(brand.Accent)
	brand.DarkAccentForeground = readableOn(brand.DarkAccent)
	if brand.Logo, err = loadBrandAsset("POSTLANE_BRAND_LOGO", maxLogoBytes); err != nil {
		return BrandConfig{}, err
	}
	if brand.Favicon, err = loadBrandAsset("POSTLANE_BRAND_FAVICON", maxFaviconBytes); err != nil {
		return BrandConfig{}, err
	}
	return brand, nil
}

func loadBrandAsset(key string, limit int64) (*BrandAsset, error) {
	path := strings.TrimSpace(os.Getenv(key))
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > limit {
		return nil, fmt.Errorf("%s must be a non-empty regular file of at most %d bytes", key, limit)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	contentType, err := sniffBrandImage(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return &BrandAsset{Data: data, ContentType: contentType}, nil
}

// sniffBrandImage trusts the bytes, never the file name. SVG is accepted only
// without script, because the file is served from the webmail origin.
func sniffBrandImage(data []byte) (string, error) {
	if looksLikeSVG(data) {
		lower := bytes.ToLower(data)
		for _, forbidden := range [][]byte{[]byte("<script"), []byte("<foreignobject"), []byte("javascript:")} {
			if bytes.Contains(lower, forbidden) {
				return "", errors.New("SVG must not contain scripts, event handlers or foreignObject")
			}
		}
		if onEventAttribute.Match(lower) {
			return "", errors.New("SVG must not contain scripts, event handlers or foreignObject")
		}
		return "image/svg+xml", nil
	}
	contentType := http.DetectContentType(data)
	if !brandImageTypes[contentType] {
		return "", fmt.Errorf("unsupported image type %q (use PNG, JPEG, GIF, WebP, ICO or SVG)", contentType)
	}
	return contentType, nil
}

var onEventAttribute = regexp.MustCompile(`[\s"'/]on[a-z]+\s*=`)

// looksLikeSVG reports whether the file opens as an SVG document, allowing an
// XML prolog, doctype or comments before the root element.
func looksLikeSVG(data []byte) bool {
	head := bytes.ToLower(bytes.TrimSpace(data))
	if len(head) > 1024 {
		head = head[:1024]
	}
	if bytes.HasPrefix(head, []byte("<svg")) {
		return true
	}
	prologue := bytes.HasPrefix(head, []byte("<?xml")) || bytes.HasPrefix(head, []byte("<!--")) || bytes.HasPrefix(head, []byte("<!doctype svg"))
	return prologue && bytes.Contains(head, []byte("<svg"))
}

// accentForeground validates an accent colour and picks black or white text for
// it, whichever reads better. Every colour has one of the two at 4.5:1 or more.
func accentForeground(accent string) (string, error) {
	if !accentPattern.MatchString(accent) {
		return "", errors.New("must be a #rrggbb colour")
	}
	luminance := relativeLuminance(accent)
	if contrast(1, luminance) < minAccentOnWhite {
		return "", fmt.Errorf("too light: it needs at least %.0f:1 contrast against white", minAccentOnWhite)
	}
	return readableOn(accent), nil
}

// readableOn picks black or white text for a fill, whichever reads better.
// Every colour has one of the two at 4.5:1 or more.
func readableOn(fill string) string {
	luminance := relativeLuminance(fill)
	if contrast(1, luminance) >= contrast(luminance, 0) {
		return "#ffffff"
	}
	return "#000000"
}

// darkAccent is the accent for the dark scheme. A neutral accent (a grey or
// near-black) becomes the dark scheme's text colour, as dark interfaces invert
// it; a coloured one is mixed towards white until it reaches minAccentOnDark
// against the dark surface, keeping as much of its hue as that allows.
func darkAccent(accent string) string {
	if chroma(accent) <= neutralChroma {
		return darkText
	}
	surface := relativeLuminance(darkSurface)
	for step := 0; step <= 100; step++ {
		mixed := mixWithWhite(accent, float64(step)/100)
		if contrast(relativeLuminance(mixed), surface) >= minAccentOnDark {
			return mixed
		}
	}
	return "#ffffff"
}

// chroma is the spread between the strongest and weakest channel.
func chroma(hex string) int {
	low, high := 255, 0
	for i := 1; i < 7; i += 2 {
		v, _ := strconv.ParseUint(hex[i:i+2], 16, 8)
		low, high = min(low, int(v)), max(high, int(v))
	}
	return high - low
}

func mixWithWhite(hex string, amount float64) string {
	var out strings.Builder
	out.WriteByte('#')
	for i := 1; i < 7; i += 2 {
		v, _ := strconv.ParseUint(hex[i:i+2], 16, 8)
		mixed := float64(v) + (255-float64(v))*amount
		fmt.Fprintf(&out, "%02x", int(math.Round(mixed)))
	}
	return out.String()
}

func relativeLuminance(hex string) float64 {
	channel := func(s string) float64 {
		v, _ := strconv.ParseUint(s, 16, 8)
		c := float64(v) / 255
		if c <= 0.03928 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*channel(hex[1:3]) + 0.7152*channel(hex[3:5]) + 0.0722*channel(hex[5:7])
}

// contrast is the WCAG contrast ratio of two relative luminances.
func contrast(a, b float64) float64 {
	if a < b {
		a, b = b, a
	}
	return (a + 0.05) / (b + 0.05)
}
