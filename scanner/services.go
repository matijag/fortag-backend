package main

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
)

type serviceGuess struct {
	Name       string
	Confidence string
	Ambiguous  bool
}

var containerServices = sync.OnceValues(func() (map[string]serviceGuess, error) {
	file, err := os.Open("/etc/services")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return parseServices(file), nil
})

func parseServices(input io.Reader) map[string]serviceGuess {
	guesses := make(map[string]serviceGuess)
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		fields := strings.Fields(strings.SplitN(scanner.Text(), "#", 2)[0])
		if len(fields) < 2 {
			continue
		}
		portProtocol := strings.Split(fields[1], "/")
		if len(portProtocol) != 2 {
			continue
		}
		port, err := strconv.Atoi(portProtocol[0])
		protocol := strings.ToLower(portProtocol[1])
		if err != nil || port < 1 || port > 65535 || (protocol != "tcp" && protocol != "udp") {
			continue
		}
		key := serviceGuessKey(port, protocol)
		guess, exists := guesses[key]
		if exists && guess.Name != fields[0] {
			guess.Ambiguous = true
			guess.Confidence = "low"
			guesses[key] = guess
			continue
		}
		if !exists {
			confidence := "high"
			if port >= 1024 {
				confidence = "medium"
			}
			if port >= 49152 {
				confidence = "low"
			}
			guesses[key] = serviceGuess{Name: fields[0], Confidence: confidence}
		}
	}
	return guesses
}

func serviceGuessKey(port int, protocol string) string {
	return strconv.Itoa(port) + "/" + strings.ToLower(protocol)
}
