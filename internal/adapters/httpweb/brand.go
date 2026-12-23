package httpweb

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Brand is how an installation presents itself. The zero value is not usable;
// the composition root fills the name and all four accent colours.
type Brand struct {
	Name string
	// Named is set when the operator chose Name; only then does outgoing mail
	// carry it.
	Named                bool
	LoginNotice          string
	Accent               string
	AccentForeground     string
	DarkAccent           string
	DarkAccentForeground string
	Logo                 *BrandAsset
	Favicon              *BrandAsset
}

type BrandAsset struct {
	Data        []byte
	ContentType string
}

// brandView is what templates see. Asset URLs carry a content hash so a changed
// stylesheet or logo is fetched again despite the assets' one-hour cache.
type brandView struct {
	Name        string
	Initial     string
	LoginNotice string
	LogoURL     string
	FaviconURL  string
	AppCSSURL   string
	ThemeCSSURL string
}

const (
	brandCSSName     = "theme.css"
	brandLogoPath    = "/assets/brand/logo"
	brandFaviconPath = "/assets/brand/favicon"
)

// brandAssets bundles the view with the bytes the brand routes serve.
type brandAssets struct {
	view     brandView
	themeCSS []byte
	logo     *BrandAsset
	favicon  *BrandAsset
}

func newBrandAssets(brand Brand, appCSS, defaultFavicon []byte) brandAssets {
	initial := "P"
	if r, _ := utf8.DecodeRuneInString(brand.Name); r != utf8.RuneError && unicode.IsLetter(r) {
		initial = strings.ToUpper(string(r))
	}
	assets := brandAssets{
		themeCSS: []byte(":root{--accent:" + brand.Accent + ";--accent-fg:" + brand.AccentForeground + "}\n" +
			"@media (prefers-color-scheme: dark){:root{--accent:" + brand.DarkAccent + ";--accent-fg:" + brand.DarkAccentForeground + "}}\n"),
		logo:    brand.Logo,
		favicon: brand.Favicon,
	}
	if assets.favicon == nil {
		assets.favicon = &BrandAsset{Data: defaultFavicon, ContentType: "image/svg+xml"}
	}
	assets.view = brandView{
		Name: brand.Name, Initial: initial, LoginNotice: brand.LoginNotice,
		AppCSSURL:   "/assets/app.css?v=" + contentVersion(appCSS),
		ThemeCSSURL: "/assets/" + brandCSSName + "?v=" + contentVersion(assets.themeCSS),
		FaviconURL:  brandFaviconPath + "?v=" + contentVersion(assets.favicon.Data),
	}
	if brand.Logo != nil {
		assets.view.LogoURL = brandLogoPath + "?v=" + contentVersion(brand.Logo.Data)
	}
	return assets
}

func contentVersion(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:6])
}

func (s *Server) handleThemeCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(s.brand.themeCSS)
}

// fontPath holds the typefaces the interface ships with. Their file names carry
// the version, so they are cached for good.
const fontPath = "/assets/fonts/"

func (s *Server) handleFont(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	data, err := webFiles.ReadFile("web/static/fonts/" + name)
	if err != nil || !strings.HasSuffix(name, ".woff2") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "font/woff2")
	_, _ = w.Write(data)
}

// brandImage serves an operator-supplied image. The file is read at startup and
// sniffed from its bytes. The CSP makes even a hostile SVG inert if someone
// navigates to it directly: no script, no network, no same-origin access.
func (s *Server) brandImage(asset *BrandAsset) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", asset.ContentType)
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(asset.Data)
	}
}
