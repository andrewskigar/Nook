package secret

import (
	_ "embed"
	"strings"
	"sync"
)

//go:embed wordlist.txt
var rawEFFWordlist string

var effWords = sync.OnceValue(func() []string {
	lines := strings.Split(strings.TrimSpace(rawEFFWordlist), "\n")
	words := make([]string, 0, len(lines))
	for _, line := range lines {
		w := strings.TrimSpace(line)
		if w != "" {
			words = append(words, w)
		}
	}
	return words
})
