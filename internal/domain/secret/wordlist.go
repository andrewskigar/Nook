package secret

import (
	_ "embed"
	"strings"
	"sync"
)

//go:embed wordlist.txt
var rawEFFWordlist string

var effWords = sync.OnceValue(func() []string {
	words := make([]string, 0, 7776)
	for line := range strings.Lines(strings.TrimSpace(rawEFFWordlist)) {
		w := strings.TrimSpace(line)
		if w != "" {
			words = append(words, w)
		}
	}
	return words
})
