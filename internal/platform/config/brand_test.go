package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var pngHeader = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89")

func brandEnv(t *testing.T, values map[string]string) {
	t.Helper()
	for _, key := range []string{"NAME", "LOGIN_NOTICE", "ACCENT", "LOGO", "FAVICON"} {
		t.Setenv("POSTLANE_BRAND_"+key, values[key])
	}
}

func writeBrandFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBrandDefaults(t *testing.T) {
	brandEnv(t, nil)
	brand, err := loadBrand()
	if err != nil {
		t.Fatal(err)
	}
	if brand.Name != "Postlane" || brand.Named || brand.Accent != "#18181b" || brand.AccentForeground != "#ffffff" || brand.Logo != nil || brand.Favicon != nil {
		t.Fatalf("defaults = %+v", brand)
	}
}

func TestBrandAccentDerivesReadableForeground(t *testing.T) {
	for accent, want := range map[string]string{
		"#2563EB": "#ffffff", // dark enough for white text
		"#3b82f6": "#000000", // mid blue reads better with black text
		"#16a34a": "#000000",
	} {
		brandEnv(t, map[string]string{"ACCENT": accent})
		brand, err := loadBrand()
		if err != nil {
			t.Fatalf("%s: %v", accent, err)
		}
		if brand.AccentForeground != want || brand.Accent != strings.ToLower(accent) {
			t.Errorf("%s: accent=%s foreground=%s, want foreground %s", accent, brand.Accent, brand.AccentForeground, want)
		}
	}
}

func TestDarkAccentStandsOutOnTheDarkSurface(t *testing.T) {
	surface := relativeLuminance(darkSurface)
	for _, accent := range []string{"#18181b", "#1f5fd1", "#0b6b43", "#b3261e", "#6a2380", "#000000"} {
		dark := darkAccent(accent)
		if got := contrast(relativeLuminance(dark), surface); got < minAccentOnDark {
			t.Errorf("darkAccent(%s) = %s at %.2f:1, want at least %.1f:1", accent, dark, got, minAccentOnDark)
		}
		if got := contrast(relativeLuminance(dark), relativeLuminance(readableOn(dark))); got < 4.5 {
			t.Errorf("text on %s reaches only %.2f:1", dark, got)
		}
	}
	if inverted := darkAccent("#18181b"); inverted != darkText {
		t.Errorf("a neutral accent became %s, want the dark text colour", inverted)
	}
	if teal := darkAccent("#0d9488"); teal != "#0d9488" {
		t.Errorf("a coloured accent already light enough changed to %s", teal)
	}
}

func TestBrandRejectsInvalidSettings(t *testing.T) {
	longName := strings.Repeat("n", 61)
	for name, values := range map[string]map[string]string{
		"accent not hex":           {"ACCENT": "blue"},
		"accent short":             {"ACCENT": "#fff"},
		"accent too light":         {"ACCENT": "#ffd400"},
		"name too long":            {"NAME": longName},
		"name with control char":   {"NAME": "Acme\x07"},
		"notice too long":          {"LOGIN_NOTICE": strings.Repeat("x", 501)},
		"missing logo file":        {"LOGO": "/nonexistent/logo.png"},
		"logo not an image":        {"LOGO": writeBrandFile(t, "logo.png", []byte("just some text, not an image"))},
		"favicon is empty":         {"FAVICON": writeBrandFile(t, "f.ico", nil)},
		"favicon too large":        {"FAVICON": writeBrandFile(t, "f.png", append(append([]byte{}, pngHeader...), make([]byte, 129*1024)...))},
		"svg with script":          {"LOGO": writeBrandFile(t, "l.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))},
		"svg with event handler":   {"LOGO": writeBrandFile(t, "l.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="x()"></svg>`))},
		"svg with foreign content": {"LOGO": writeBrandFile(t, "l.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><foreignObject/></svg>`))},
	} {
		brandEnv(t, values)
		if _, err := loadBrand(); err == nil {
			t.Errorf("%s: loadBrand succeeded, want an error", name)
		}
	}
}

func TestBrandLoadsOperatorAssets(t *testing.T) {
	brandEnv(t, map[string]string{
		"NAME":         "  Acme Mail  ",
		"LOGIN_NOTICE": "Need help? Ask IT at it@acme.example.",
		"LOGO":         writeBrandFile(t, "logo.bin", pngHeader),
		"FAVICON":      writeBrandFile(t, "icon.bin", []byte("<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\"><rect width=\"1\" height=\"1\"/></svg>")),
	})
	brand, err := loadBrand()
	if err != nil {
		t.Fatal(err)
	}
	if brand.Name != "Acme Mail" || !brand.Named || brand.LoginNotice == "" {
		t.Fatalf("brand = %+v", brand)
	}
	if brand.Logo == nil || brand.Logo.ContentType != "image/png" {
		t.Fatalf("logo = %+v", brand.Logo)
	}
	if brand.Favicon == nil || brand.Favicon.ContentType != "image/svg+xml" {
		t.Fatalf("favicon = %+v", brand.Favicon)
	}
}
