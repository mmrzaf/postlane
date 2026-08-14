package addressing

import (
	"errors"
	"fmt"
	"strings"
)

var (
	ErrInvalidDomain    = errors.New("invalid domain")
	ErrInvalidLocalPart = errors.New("invalid local part")
	ErrInvalidUsername  = errors.New("invalid username")
)

func NormalizeDomain(input string) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(input))
	if domain == "" || len(domain) > 253 {
		return "", ErrInvalidDomain
	}

	if strings.HasSuffix(domain, ".") {
		domain = strings.TrimSuffix(domain, ".")
	}

	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return "", ErrInvalidDomain
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalidDomain
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return "", ErrInvalidDomain
		}
	}

	return domain, nil
}

func NormalizeLocalPart(input string) (string, error) {
	local := strings.ToLower(strings.TrimSpace(input))
	if local == "" || len(local) > 64 {
		return "", ErrInvalidLocalPart
	}
	if local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") {
		return "", ErrInvalidLocalPart
	}

	for _, r := range local {
		if isLocalPartRune(r) {
			continue
		}
		return "", ErrInvalidLocalPart
	}

	return local, nil
}

func ParseOwnedAddress(input, configuredDomain string) (string, string, error) {
	domain, err := NormalizeDomain(configuredDomain)
	if err != nil {
		return "", "", fmt.Errorf("configured domain: %w", err)
	}

	value := strings.TrimSpace(input)
	if value == "" {
		return "", "", ErrInvalidLocalPart
	}

	if !strings.Contains(value, "@") {
		local, err := NormalizeLocalPart(value)
		if err != nil {
			return "", "", err
		}
		return local, local + "@" + domain, nil
	}

	if strings.Count(value, "@") != 1 {
		return "", "", ErrInvalidLocalPart
	}

	parts := strings.SplitN(value, "@", 2)
	local, err := NormalizeLocalPart(parts[0])
	if err != nil {
		return "", "", err
	}

	inputDomain, err := NormalizeDomain(parts[1])
	if err != nil {
		return "", "", err
	}
	if inputDomain != domain {
		return "", "", fmt.Errorf("address domain %q does not match configured domain %q", inputDomain, domain)
	}

	return local, local + "@" + domain, nil
}

func NormalizeUsername(input string) (string, error) {
	username := strings.ToLower(strings.TrimSpace(input))
	if username == "" || len(username) > 64 {
		return "", ErrInvalidUsername
	}
	if username[0] == '.' || username[0] == '-' || username[len(username)-1] == '.' || username[len(username)-1] == '-' {
		return "", ErrInvalidUsername
	}

	for _, r := range username {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		return "", ErrInvalidUsername
	}

	return username, nil
}

func isLocalPartRune(r rune) bool {
	if r >= 'a' && r <= 'z' {
		return true
	}
	if r >= '0' && r <= '9' {
		return true
	}

	switch r {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '/', '=', '?', '^', '_', '`', '{', '|', '}', '~', '.':
		return true
	default:
		return false
	}
}

// ParseAddress parses the project's deliberately conservative ASCII mailbox
// form. It is suitable for locally hosted envelope recipients, where quoted
// local-parts and SMTPUTF8 are not supported in V1.
func ParseAddress(input string) (localPart, domain, full string, err error) {
	value := strings.TrimSpace(input)
	if value == "" || strings.Count(value, "@") != 1 {
		return "", "", "", ErrInvalidLocalPart
	}

	parts := strings.SplitN(value, "@", 2)
	localPart, err = NormalizeLocalPart(parts[0])
	if err != nil {
		return "", "", "", err
	}
	domain, err = NormalizeDomain(parts[1])
	if err != nil {
		return "", "", "", err
	}
	return localPart, domain, localPart + "@" + domain, nil
}

// SplitPlusAddress returns the base local-part and tag for conventional plus
// addressing. The boolean is false when no usable plus tag is present.
func SplitPlusAddress(localPart string) (base, tag string, ok bool) {
	idx := strings.IndexByte(localPart, '+')
	if idx <= 0 || idx == len(localPart)-1 {
		return localPart, "", false
	}
	return localPart[:idx], localPart[idx+1:], true
}

// NormalizeMailbox validates the deliberately conservative ASCII envelope
// mailbox form used for outbound delivery. Unlike locally hosted addresses,
// the local-part is preserved because remote systems are allowed to treat it
// as case-sensitive. SMTPUTF8 and quoted local-parts are intentionally outside
// V1; the domain is normalized to lower-case ASCII.
func NormalizeMailbox(input string) (string, error) {
	value := strings.TrimSpace(input)
	if value == "" || len(value) > 320 || strings.Count(value, "@") != 1 || strings.ContainsAny(value, "\r\n<>\x00") {
		return "", ErrInvalidLocalPart
	}
	parts := strings.SplitN(value, "@", 2)
	local := parts[0]
	if local == "" || len(local) > 64 || local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") {
		return "", ErrInvalidLocalPart
	}
	for _, r := range local {
		if (r >= 'A' && r <= 'Z') || isLocalPartRune(r) {
			continue
		}
		return "", ErrInvalidLocalPart
	}
	domain, err := NormalizeDomain(parts[1])
	if err != nil {
		return "", err
	}
	return local + "@" + domain, nil
}
