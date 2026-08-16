package smtpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"postlane/internal/application/transportsecurity"
)

const (
	mtaSTSPolicyMaxBytes    = 64 * 1024
	mtaSTSMaxAgeSeconds     = 31557600
	mtaSTSFetchBackoff      = 5 * time.Minute
	mtaSTSIDRefreshInterval = 5 * time.Minute
)

type mtaSTSMode string

const (
	mtaSTSModeEnforce mtaSTSMode = "enforce"
	mtaSTSModeTesting mtaSTSMode = "testing"
	mtaSTSModeNone    mtaSTSMode = "none"
)

type mtaSTSPolicy struct {
	ID        string
	Mode      mtaSTSMode
	MX        []string
	MaxAge    time.Duration
	FetchedAt time.Time
	ExpiresAt time.Time
}

func (p mtaSTSPolicy) MatchesMX(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, pattern := range p.MX {
		if matchMXPattern(pattern, host) {
			return true
		}
	}
	return false
}

type mtaSTSStore struct {
	resolver   dnsResolver
	client     *http.Client
	persistent transportsecurity.MTASTSCache
	maxEntries int
	now        func() time.Time

	mu       sync.Mutex
	cache    map[string]mtaSTSPolicy
	failures map[string]time.Time
	idChecks map[string]time.Time
}

func newMTASTSStore(resolver dnsResolver, persistent transportsecurity.MTASTSCache, timeout time.Duration, maxEntries int) *mtaSTSStore {
	transport := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := publicHostIPs(ctx, resolver, host)
			if err != nil {
				return nil, err
			}
			dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
			var last error
			for _, ip := range ips {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				last = dialErr
			}
			if last == nil {
				last = errors.New("no safe public address")
			}
			return nil, last
		},
	}
	return &mtaSTSStore{
		resolver:   resolver,
		persistent: persistent,
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxEntries: maxEntries,
		now:        time.Now,
		cache:      make(map[string]mtaSTSPolicy),
		failures:   make(map[string]time.Time),
		idChecks:   make(map[string]time.Time),
	}
}

// Policy returns a currently valid policy, if one is available. A valid cache
// entry remains authoritative for its max_age, while the DNS policy id is
// periodically rechecked so legitimate updates can be adopted early. A failed
// refresh never discards an unexpired cached policy. The policy itself is
// authenticated by HTTPS and normal Web PKI validation.
func (s *mtaSTSStore) Policy(ctx context.Context, domain string) (mtaSTSPolicy, bool, error) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if !validDNSName(domain) {
		return mtaSTSPolicy{}, false, nil
	}
	now := s.now()
	if cached, ok := s.cachedPolicy(domain, now); ok {
		return s.refreshCachedPolicy(ctx, domain, cached, now)
	}
	if s.persistent != nil {
		cached, err := s.persistent.GetMTASTSPolicy(ctx, domain, now)
		if err == nil {
			policy, valid := policyFromCache(cached, domain, now)
			if valid {
				s.storePolicyMemory(domain, policy)
				return s.refreshCachedPolicy(ctx, domain, policy, now)
			}
		} else if !errors.Is(err, transportsecurity.ErrPolicyNotFound) {
			return mtaSTSPolicy{}, false, fmt.Errorf("load persisted MTA-STS policy: %w", err)
		}
	}

	id, ok := s.lookupPolicyID(ctx, domain)
	if !ok || s.fetchBackedOff(domain, id, now) {
		return mtaSTSPolicy{}, false, nil
	}
	policy, err := s.fetchPolicy(ctx, domain, id, now)
	if err != nil {
		s.recordFetchFailure(domain, id, now)
		return mtaSTSPolicy{}, false, nil
	}
	if s.persistent != nil {
		if err := s.persistent.PutMTASTSPolicy(ctx, transportsecurity.MTASTSPolicy{
			Domain: domain, ID: policy.ID, Mode: string(policy.Mode), MX: append([]string(nil), policy.MX...),
			FetchedAt: policy.FetchedAt, ExpiresAt: policy.ExpiresAt,
		}); err != nil {
			return mtaSTSPolicy{}, false, fmt.Errorf("persist MTA-STS policy: %w", err)
		}
	}
	s.storePolicy(domain, policy)
	return policy, true, nil
}

func (s *mtaSTSStore) refreshCachedPolicy(ctx context.Context, domain string, cached mtaSTSPolicy, now time.Time) (mtaSTSPolicy, bool, error) {
	if !s.shouldCheckPolicyID(domain, now) {
		return cached, true, nil
	}
	id, ok := s.lookupPolicyID(ctx, domain)
	if !ok || id == cached.ID {
		return cached, true, nil
	}
	// A changed DNS id signals a new policy. Never discard a still-valid
	// cached policy merely because the refresh cannot be fetched: doing so
	// would turn a transient DNS/HTTPS failure into a downgrade.
	if s.fetchBackedOff(domain, id, now) {
		return cached, true, nil
	}
	policy, err := s.fetchPolicy(ctx, domain, id, now)
	if err != nil {
		s.recordFetchFailure(domain, id, now)
		return cached, true, nil
	}
	if s.persistent != nil {
		if err := s.persistent.PutMTASTSPolicy(ctx, transportsecurity.MTASTSPolicy{
			Domain: domain, ID: policy.ID, Mode: string(policy.Mode), MX: append([]string(nil), policy.MX...),
			FetchedAt: policy.FetchedAt, ExpiresAt: policy.ExpiresAt,
		}); err != nil {
			return mtaSTSPolicy{}, false, fmt.Errorf("persist refreshed MTA-STS policy: %w", err)
		}
	}
	s.storePolicy(domain, policy)
	return policy, true, nil
}

func (s *mtaSTSStore) shouldCheckPolicyID(domain string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.idChecks[domain]; ok && now.Sub(last) < mtaSTSIDRefreshInterval {
		return false
	}
	// Keep the auxiliary refresh map bounded with the policy cache.
	if _, exists := s.idChecks[domain]; !exists && len(s.idChecks) >= s.maxEntries {
		var oldestDomain string
		var oldest time.Time
		for candidate, checked := range s.idChecks {
			if oldestDomain == "" || checked.Before(oldest) {
				oldestDomain = candidate
				oldest = checked
			}
		}
		if oldestDomain != "" {
			delete(s.idChecks, oldestDomain)
		}
	}
	s.idChecks[domain] = now
	return true
}

func policyFromCache(cached transportsecurity.MTASTSPolicy, domain string, now time.Time) (mtaSTSPolicy, bool) {
	maxAge := cached.ExpiresAt.Sub(cached.FetchedAt)
	if !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(cached.Domain), "."), domain) ||
		cached.ID == "" || len(cached.ID) > 32 || !asciiAlphaNum(cached.ID) ||
		!cached.FetchedAt.Before(cached.ExpiresAt) || maxAge > time.Duration(mtaSTSMaxAgeSeconds)*time.Second || !now.Before(cached.ExpiresAt) {
		return mtaSTSPolicy{}, false
	}
	mode := mtaSTSMode(cached.Mode)
	if mode != mtaSTSModeEnforce && mode != mtaSTSModeTesting && mode != mtaSTSModeNone {
		return mtaSTSPolicy{}, false
	}
	mx := make([]string, 0, len(cached.MX))
	for _, raw := range cached.MX {
		pattern := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if !validMXPattern(pattern) {
			return mtaSTSPolicy{}, false
		}
		mx = append(mx, pattern)
	}
	if mode != mtaSTSModeNone && len(mx) == 0 {
		return mtaSTSPolicy{}, false
	}
	return mtaSTSPolicy{
		ID: cached.ID, Mode: mode, MX: mx, FetchedAt: cached.FetchedAt, ExpiresAt: cached.ExpiresAt,
		MaxAge: maxAge,
	}, true
}

func (s *mtaSTSStore) cachedPolicy(domain string, now time.Time) (mtaSTSPolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.cache[domain]
	if !ok || !now.Before(policy.ExpiresAt) {
		if ok {
			delete(s.cache, domain)
		}
		return mtaSTSPolicy{}, false
	}
	return policy, true
}

func (s *mtaSTSStore) lookupPolicyID(ctx context.Context, domain string) (string, bool) {
	records, err := s.resolver.LookupTXT(ctx, "_mta-sts."+domain)
	if err != nil {
		return "", false
	}
	var candidate string
	count := 0
	for _, record := range records {
		record = strings.TrimSpace(record)
		if !strings.HasPrefix(record, "v=STSv1;") {
			continue
		}
		count++
		candidate = record
	}
	if count != 1 {
		return "", false
	}
	id, err := parseMTASTSTXT(candidate)
	return id, err == nil
}

func (s *mtaSTSStore) fetchPolicy(ctx context.Context, domain, id string, now time.Time) (mtaSTSPolicy, error) {
	endpoint := url.URL{Scheme: "https", Host: "mta-sts." + domain, Path: "/.well-known/mta-sts.txt"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return mtaSTSPolicy{}, err
	}
	req.Header.Set("User-Agent", "Postlane-MTA-STS/1")
	req.Header.Set("Accept", "text/plain")
	resp, err := s.client.Do(req)
	if err != nil {
		return mtaSTSPolicy{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return mtaSTSPolicy{}, fmt.Errorf("MTA-STS policy HTTP status %d", resp.StatusCode)
	}
	if contentType := strings.TrimSpace(resp.Header.Get("Content-Type")); contentType != "" {
		mediaType, _, parseErr := mime.ParseMediaType(contentType)
		if parseErr != nil || !strings.EqualFold(mediaType, "text/plain") {
			return mtaSTSPolicy{}, errors.New("MTA-STS policy is not text/plain")
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, mtaSTSPolicyMaxBytes+1))
	if err != nil {
		return mtaSTSPolicy{}, err
	}
	if len(body) > mtaSTSPolicyMaxBytes {
		return mtaSTSPolicy{}, errors.New("MTA-STS policy exceeds 64 KiB")
	}
	policy, err := parseMTASTSPolicy(body)
	if err != nil {
		return mtaSTSPolicy{}, err
	}
	policy.ID = id
	policy.FetchedAt = now
	policy.ExpiresAt = now.Add(policy.MaxAge)
	return policy, nil
}

func (s *mtaSTSStore) storePolicy(domain string, policy mtaSTSPolicy) {
	s.storePolicyMemory(domain, policy)
	s.mu.Lock()
	delete(s.failures, domain+"\x00"+policy.ID)
	s.mu.Unlock()
}

func (s *mtaSTSStore) storePolicyMemory(domain string, policy mtaSTSPolicy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.cache[domain]; !exists && len(s.cache) >= s.maxEntries {
		var oldestDomain string
		var oldest time.Time
		for candidate, cached := range s.cache {
			if oldestDomain == "" || cached.ExpiresAt.Before(oldest) {
				oldestDomain = candidate
				oldest = cached.ExpiresAt
			}
		}
		if oldestDomain != "" {
			delete(s.cache, oldestDomain)
		}
	}
	s.cache[domain] = policy
}

func (s *mtaSTSStore) fetchBackedOff(domain, id string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.failures[domain+"\x00"+id]
	if ok && now.Before(until) {
		return true
	}
	if ok {
		delete(s.failures, domain+"\x00"+id)
	}
	return false
}

func (s *mtaSTSStore) recordFetchFailure(domain, id string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Keep failure state bounded by the same limit as policy state.
	if len(s.failures) >= s.maxEntries*2 {
		for key, until := range s.failures {
			if !now.Before(until) {
				delete(s.failures, key)
			}
		}
	}
	if len(s.failures) < s.maxEntries*2 {
		s.failures[domain+"\x00"+id] = now.Add(mtaSTSFetchBackoff)
	}
}

func parseMTASTSTXT(record string) (string, error) {
	parts := strings.Split(record, ";")
	if len(parts) < 2 || strings.TrimSpace(parts[0]) != "v=STSv1" {
		return "", errors.New("invalid MTA-STS TXT version")
	}
	id := ""
	for _, raw := range parts[1:] {
		field := strings.TrimSpace(raw)
		if field == "" {
			continue
		}
		key, value, ok := strings.Cut(field, "=")
		if !ok || key == "" || value == "" || strings.ContainsAny(value, " ;=\t\r\n") {
			return "", errors.New("invalid MTA-STS TXT field")
		}
		if key == "id" && id == "" {
			if len(value) > 32 || !asciiAlphaNum(value) {
				return "", errors.New("invalid MTA-STS policy id")
			}
			id = value
		}
	}
	if id == "" {
		return "", errors.New("MTA-STS TXT record lacks id")
	}
	return id, nil
}

func parseMTASTSPolicy(body []byte) (mtaSTSPolicy, error) {
	if !utf8.Valid(body) {
		return mtaSTSPolicy{}, errors.New("MTA-STS policy is not valid UTF-8")
	}
	var policy mtaSTSPolicy
	seen := make(map[string]bool)
	version := ""
	maxAgeSet := false
	for _, rawLine := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return mtaSTSPolicy{}, errors.New("malformed MTA-STS policy line")
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" || value == "" {
			return mtaSTSPolicy{}, errors.New("empty MTA-STS policy field")
		}
		if key != "mx" && seen[key] {
			continue
		}
		if key != "mx" {
			seen[key] = true
		}
		switch key {
		case "version":
			version = value
		case "mode":
			switch mtaSTSMode(value) {
			case mtaSTSModeEnforce, mtaSTSModeTesting, mtaSTSModeNone:
				policy.Mode = mtaSTSMode(value)
			default:
				return mtaSTSPolicy{}, errors.New("invalid MTA-STS mode")
			}
		case "max_age":
			if len(value) > 10 || value == "" {
				return mtaSTSPolicy{}, errors.New("invalid MTA-STS max_age")
			}
			seconds, err := strconv.ParseUint(value, 10, 32)
			if err != nil || seconds > mtaSTSMaxAgeSeconds {
				return mtaSTSPolicy{}, errors.New("invalid MTA-STS max_age")
			}
			policy.MaxAge = time.Duration(seconds) * time.Second
			maxAgeSet = true
		case "mx":
			pattern := strings.ToLower(strings.TrimSuffix(value, "."))
			if !validMXPattern(pattern) {
				return mtaSTSPolicy{}, errors.New("invalid MTA-STS MX pattern")
			}
			policy.MX = append(policy.MX, pattern)
		default:
			// RFC 8461 requires unknown extension fields to be ignored.
		}
	}
	if version != "STSv1" || policy.Mode == "" || !maxAgeSet {
		return mtaSTSPolicy{}, errors.New("MTA-STS policy lacks required fields")
	}
	if policy.Mode != mtaSTSModeNone && len(policy.MX) == 0 {
		return mtaSTSPolicy{}, errors.New("MTA-STS policy lacks MX patterns")
	}
	return policy, nil
}

func matchMXPattern(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*") // includes leading dot
		if !strings.HasSuffix(host, suffix) {
			return false
		}
		left := strings.TrimSuffix(host, suffix)
		return left != "" && !strings.Contains(left, ".")
	}
	return host == pattern
}

func validMXPattern(pattern string) bool {
	if strings.HasPrefix(pattern, "*.") {
		return validDNSName(strings.TrimPrefix(pattern, "*."))
	}
	return validDNSName(pattern)
}

func validDNSName(name string) bool {
	if name == "" || len(name) > 253 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func asciiAlphaNum(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}
