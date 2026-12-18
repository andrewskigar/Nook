package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	maxRelativeDays  = 36500
	maxRelativeHours = maxRelativeDays * 24
)

func parseExpiresAt(raw string, now time.Time) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, errors.New("--expires-at value cannot be empty")
	}

	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC(), nil
	}
	if ts, err := time.Parse("2006-01-02", s); err == nil {
		return ts.UTC(), nil
	}

	if len(s) >= 2 {
		unit := s[len(s)-1]
		numStr := s[:len(s)-1]
		switch unit {
		case 'd', 'D':
			if n, err := strconv.ParseInt(numStr, 10, 64); err == nil && n >= 1 && n <= maxRelativeDays {
				return now.UTC().Add(time.Duration(n) * 24 * time.Hour), nil
			}
		case 'h', 'H':
			if n, err := strconv.ParseInt(numStr, 10, 64); err == nil && n >= 1 && n <= maxRelativeHours {
				return now.UTC().Add(time.Duration(n) * time.Hour), nil
			}
		}
	}

	return time.Time{}, fmt.Errorf("invalid --expires-at value %q (expected RFC3339 timestamp, YYYY-MM-DD date, or positive duration such as 24h or 30d)", raw)
}
