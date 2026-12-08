package entry

import (
	"cmp"
	"slices"
	"strings"
)

// Filter specifies domain criteria for listing and searching Entry Metadata without accessing Secrets.
type Filter struct {
	// Status restricts results to a specific lifecycle state (defaults to StatusActive when empty and AllStatuses is false).
	Status      Status
	AllStatuses bool
	Tag         string
	Search      string
}

// FilterMetadata returns the subset of items matching f in their original order.
func FilterMetadata(items []Metadata, f Filter) []Metadata {
	wantStatus := f.Status
	if wantStatus == "" && !f.AllStatuses {
		wantStatus = StatusActive
	}
	wantTag := strings.ToLower(strings.TrimSpace(f.Tag))
	wantSearch := strings.ToLower(strings.TrimSpace(f.Search))

	out := make([]Metadata, 0, len(items))
	for _, m := range items {
		if !f.AllStatuses && m.Status != wantStatus {
			continue
		}
		normTags := NormalizeTags(m.Tags)
		if wantTag != "" && !slices.Contains(normTags, wantTag) {
			continue
		}
		if wantSearch != "" && !matchesSearch(m, normTags, wantSearch) {
			continue
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b Metadata) int {
		if c := cmp.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)); c != 0 {
			return c
		}
		if c := cmp.Compare(strings.ToLower(a.Username), strings.ToLower(b.Username)); c != 0 {
			return c
		}
		return cmp.Compare(a.ID.String(), b.ID.String())
	})
	return out
}

func matchesSearch(m Metadata, normTags []string, query string) bool {
	if strings.Contains(strings.ToLower(m.Title), query) {
		return true
	}
	if strings.Contains(strings.ToLower(m.Username), query) {
		return true
	}
	if strings.Contains(strings.ToLower(m.PrimaryURL), query) {
		return true
	}
	for _, t := range normTags {
		if strings.Contains(t, query) {
			return true
		}
	}
	return false
}
