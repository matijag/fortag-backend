package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	nativeUDPWorkers = 64
	nativeUDPRate    = 100
	nativeUDPTimeout = 750 * time.Millisecond
)

var defaultUDPPorts = []int{53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520, 1900, 4500, 5353}

type udpProbe struct {
	target string
	mac    string
	port   int
}

type udpProbeResult struct {
	udpProbe
	state string
}

func (e *NativeEngine) ScanUDPBatch(ctx context.Context, requests []PortScanRequest, requestedPorts []int) (EngineScanResult, error) {
	if len(requests) == 0 {
		return EngineScanResult{}, e.engineError(EngineErrorValidation, "udp_scan", "", errors.New("UDP scan requires at least one target"))
	}
	ports := requestedPorts
	if len(ports) == 0 {
		ports = defaultUDPPorts
	}
	ports, err := validatedUDPPorts(ports)
	if err != nil {
		return EngineScanResult{}, e.engineError(EngineErrorValidation, "udp_scan", "batch", err)
	}
	macs := make(map[string]string, len(requests))
	for _, request := range requests {
		if err := ValidateScanTarget(request.Target); err != nil || len(net.ParseIP(request.Target).To4()) == 0 {
			if err == nil {
				err = errors.New("UDP scans require one IPv4 address")
			}
			return EngineScanResult{}, e.engineError(EngineErrorValidation, "udp_scan", request.Target, err)
		}
		if _, exists := macs[request.Target]; exists {
			return EngineScanResult{}, e.engineError(EngineErrorValidation, "udp_scan", request.Target, errors.New("duplicate UDP target"))
		}
		mac, err := normalizeNaabuMAC(request.MAC)
		if err != nil {
			return EngineScanResult{}, e.engineError(EngineErrorValidation, "udp_scan", request.Target, err)
		}
		macs[request.Target] = mac
	}

	ctx, cancel := context.WithTimeout(ctx, time.Duration(len(ports)*len(requests)/nativeUDPRate+30)*time.Second+nativeUDPTimeout)
	defer cancel()
	jobs := make(chan udpProbe)
	results := make(chan udpProbeResult, nativeUDPWorkers)
	var workers sync.WaitGroup
	for range min(nativeUDPWorkers, len(ports)*len(requests)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for probe := range jobs {
				state, probeErr := probeUDP(ctx, probe.target, probe.port, nativeUDPTimeout)
				if probeErr != nil {
					state = "filtered"
				}
				select {
				case results <- udpProbeResult{udpProbe: probe, state: state}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	feedDone := make(chan error, 1)
	go func() {
		defer close(jobs)
		ticker := time.NewTicker(time.Second / nativeUDPRate)
		defer ticker.Stop()
		for _, port := range ports {
			for _, request := range requests {
				select {
				case <-ticker.C:
				case <-ctx.Done():
					feedDone <- ctx.Err()
					return
				}
				select {
				case jobs <- udpProbe{target: request.Target, mac: macs[request.Target], port: port}:
				case <-ctx.Done():
					feedDone <- ctx.Err()
					return
				}
			}
		}
		feedDone <- nil
	}()
	go func() {
		workers.Wait()
		close(results)
	}()

	hosts := make(map[string]*ObservedHost, len(requests))
	for _, request := range requests {
		hosts[request.Target] = &ObservedHost{
			IP: request.Target, MAC: macs[request.Target], ScannedProtocols: []string{"udp"},
		}
	}
	for result := range results {
		hosts[result.target].Ports = append(hosts[result.target].Ports, ObservedPort{
			Port: result.port, Protocol: "udp", State: result.state,
		})
	}
	if err := <-feedDone; err != nil {
		kind := EngineErrorExecution
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			kind = EngineErrorCancelled
		}
		return EngineScanResult{}, e.engineError(kind, "udp_scan", "batch", err)
	}
	result := EngineScanResult{Hosts: make([]ObservedHost, 0, len(requests))}
	for _, request := range requests {
		host := *hosts[request.Target]
		sort.Slice(host.Ports, func(i, j int) bool { return host.Ports[i].Port < host.Ports[j].Port })
		if request.Progress != nil {
			request.Progress(EngineProgress{Phase: "udp_scan", Target: request.Target})
		}
		result.Hosts = append(result.Hosts, host)
	}
	return result, nil
}

func probeUDP(ctx context.Context, target string, port int, timeout time.Duration) (string, error) {
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(target).To4(), Port: port})
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return "", err
	}
	if _, err := conn.Write([]byte{0}); err != nil {
		return classifyUDPError(err), nil
	}
	buffer := make([]byte, 512)
	_, err = conn.Read(buffer)
	if err == nil {
		return "open", nil
	}
	if errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return "", ctx.Err()
	}
	return classifyUDPError(err), nil
}

func classifyUDPError(err error) string {
	if err == nil {
		return "open"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "open_or_filtered"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "closed"
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return "filtered"
	}
	return "filtered"
}

func validatedUDPPorts(input []int) ([]int, error) {
	ports := append([]int(nil), input...)
	sort.Ints(ports)
	if len(ports) == 0 || len(ports) > 64 {
		return nil, errors.New("UDP port policy must contain 1 to 64 ports")
	}
	for index, port := range ports {
		if port < 1 || port > 65535 || (index > 0 && port == ports[index-1]) {
			return nil, fmt.Errorf("invalid or duplicate UDP port %s", strconv.Itoa(port))
		}
	}
	return ports, nil
}
