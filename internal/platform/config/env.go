package config

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// environment reads typed settings and remembers the first one that is
// invalid, so loading can go through them all and check once at the end.
type environment struct{ err error }

// fail records err unless an earlier setting already failed; a nil err is
// ignored.
func (e *environment) fail(err error) {
	if e.err == nil {
		e.err = err
	}
}

func envOrDefault(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func (e *environment) boolean(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		e.fail(fmt.Errorf("%s must be a boolean: %w", key, err))
		return false
	}
	return value
}

func (e *environment) integer(key string, fallback, min, max int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		e.fail(fmt.Errorf("%s must be an integer: %w", key, err))
		return 0
	}
	if value < min || value > max {
		e.fail(fmt.Errorf("%s must be between %d and %d", key, min, max))
		return 0
	}
	return value
}

func (e *environment) integer32(key string, fallback, min, max int32) int32 {
	return int32(e.integer64(key, int64(fallback), int64(min), int64(max)))
}

func (e *environment) integer64(key string, fallback, min, max int64) int64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		e.fail(fmt.Errorf("%s must be an integer: %w", key, err))
		return 0
	}
	if value < min || value > max {
		e.fail(fmt.Errorf("%s must be between %d and %d", key, min, max))
		return 0
	}
	return value
}

func (e *environment) unsigned(key string, fallback, min, max uint64) uint64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		e.fail(fmt.Errorf("%s must be an unsigned integer: %w", key, err))
		return 0
	}
	if value < min || value > max {
		e.fail(fmt.Errorf("%s must be between %d and %d", key, min, max))
		return 0
	}
	return value
}

func (e *environment) duration(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		e.fail(fmt.Errorf("%s must be a duration: %w", key, err))
		return 0
	}
	if value <= 0 {
		e.fail(fmt.Errorf("%s must be positive", key))
		return 0
	}
	return value
}

func envCSV(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	var out []string
	seen := map[string]struct{}{}
	for _, item := range strings.Split(raw, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func (e *environment) prefixes(key string) []netip.Prefix {
	values := envCSV(key)
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			e.fail(fmt.Errorf("%s contains invalid CIDR %q: %w", key, value, err))
			return nil
		}
		out = append(out, prefix.Masked())
	}
	return out
}

func parseLogLevel(raw string) (slog.Level, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(strings.ToUpper(strings.TrimSpace(raw)))); err != nil {
		return 0, fmt.Errorf("POSTLANE_LOG_LEVEL: %w", err)
	}
	return level, nil
}
