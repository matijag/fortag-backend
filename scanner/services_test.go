package main

import (
	"strings"
	"testing"
)

func TestParseServicesAssignsRangeConfidenceAndFlagsAmbiguity(t *testing.T) {
	guesses := parseServices(strings.NewReader(`
http 80/tcp www
example 8080/tcp
other 8080/tcp
private 50000/udp
invalid nope/tcp
`))
	if guess := guesses["80/tcp"]; guess.Name != "http" || guess.Confidence != "high" || guess.Ambiguous {
		t.Fatalf("unexpected well-known guess: %+v", guess)
	}
	if guess := guesses["8080/tcp"]; guess.Name != "example" || guess.Confidence != "low" || !guess.Ambiguous {
		t.Fatalf("unexpected ambiguous guess: %+v", guess)
	}
	if guess := guesses["50000/udp"]; guess.Name != "private" || guess.Confidence != "low" {
		t.Fatalf("unexpected dynamic-port guess: %+v", guess)
	}
}
