package textutil

import (
	"io"
	"mime"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/transform"
)

// LookupCharset resolves a MIME charset label with the WHATWG table browsers
// use, so mail decodes the way the sender's client most likely rendered it
// (for example iso-8859-1 and us-ascii as windows-1252). It returns nil for an
// unknown label.
func LookupCharset(label string) encoding.Encoding {
	label = strings.ToLower(strings.TrimSpace(label))
	if label == "" {
		return nil
	}
	enc, err := htmlindex.Get(label)
	if err != nil {
		return nil
	}
	return enc
}

// HeaderDecoder returns an RFC 2047 decoder for every charset LookupCharset
// knows. An unknown charset never fails: its ASCII text is kept and other
// bytes become U+FFFD. A header that fails to decode would otherwise take the
// address beside the name down with it, and with that the sender's identity.
func HeaderDecoder() *mime.WordDecoder {
	return &mime.WordDecoder{CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		enc := LookupCharset(charset)
		if enc == nil {
			return transform.NewReader(input, asciiOnly{}), nil
		}
		return transform.NewReader(input, enc.NewDecoder()), nil
	}}
}

// DecodeHeader decodes the encoded words of an unstructured header value.
func DecodeHeader(raw string) string {
	raw = Legacy8Bit(raw)
	decoded, err := HeaderDecoder().DecodeHeader(raw)
	if err != nil {
		decoded = raw
	}
	return ValidText(strings.TrimSpace(decoded))
}

// DecodeBody converts a text body to UTF-8. An undeclared or unknown charset is
// read as UTF-8 when valid and otherwise as windows-1252, the most common
// legacy encoding of undeclared 8-bit mail, so no byte is lost to U+FFFD.
func DecodeBody(data []byte, charset string) string {
	if enc := LookupCharset(charset); enc != nil {
		if decoded, err := enc.NewDecoder().Bytes(data); err == nil {
			return ValidText(string(decoded))
		}
	}
	return ValidText(Legacy8Bit(string(data)))
}

// Legacy8Bit reads text that is not valid UTF-8 as windows-1252. Some senders
// put such bytes into headers without encoding them, where no charset is named.
func Legacy8Bit(value string) string {
	if utf8.ValidString(value) {
		return value
	}
	decoded, err := charmap.Windows1252.NewDecoder().String(value)
	if err != nil {
		return value
	}
	return decoded
}

// ValidText replaces what PostgreSQL TEXT cannot hold, invalid UTF-8 and NUL,
// with U+FFFD.
func ValidText(value string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(value, "\uFFFD"), "\x00", "\uFFFD")
}

// VisibleText drops control characters and the marks that reorder text. A file
// named "invoice<U+202E>fdp.exe" would otherwise be shown as "invoiceexe.pdf".
func VisibleText(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, ValidText(value))
}

// asciiOnly passes ASCII through and replaces every other byte with U+FFFD.
type asciiOnly struct{ transform.NopResetter }

func (asciiOnly) Transform(dst, src []byte, _ bool) (nDst, nSrc int, err error) {
	for _, b := range src {
		width := 1
		if b >= utf8.RuneSelf {
			width = utf8.RuneLen(utf8.RuneError)
		}
		if nDst+width > len(dst) {
			return nDst, nSrc, transform.ErrShortDst
		}
		if b < utf8.RuneSelf {
			dst[nDst] = b
		} else {
			utf8.EncodeRune(dst[nDst:], utf8.RuneError)
		}
		nDst += width
		nSrc++
	}
	return nDst, nSrc, nil
}
