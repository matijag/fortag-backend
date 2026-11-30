package main

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestNativeUDPScanClassifiesReplyClosedAndSilence(t *testing.T) {
	responding, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer responding.Close()
	go func() {
		buffer := make([]byte, 8)
		_, peer, readErr := responding.ReadFromUDP(buffer)
		if readErr == nil {
			_, _ = responding.WriteToUDP([]byte("ok"), peer)
		}
	}()

	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	closed, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.LocalAddr().(*net.UDPAddr).Port
	closed.Close()

	engine := NewNativeEngine()
	result, err := engine.ScanUDPBatch(context.Background(), []PortScanRequest{{
		Target: "127.0.0.1", MAC: "00:11:22:33:44:55",
	}}, []int{responding.LocalAddr().(*net.UDPAddr).Port, silent.LocalAddr().(*net.UDPAddr).Port, closedPort})
	if err != nil {
		t.Fatal(err)
	}
	states := make(map[int]string)
	for _, port := range result.Hosts[0].Ports {
		states[port.Port] = port.State
	}
	if states[responding.LocalAddr().(*net.UDPAddr).Port] != "open" || states[closedPort] != "closed" || states[silent.LocalAddr().(*net.UDPAddr).Port] != "open_or_filtered" {
		t.Fatalf("UDP states = %#v", states)
	}
}

func TestNativeUDPPolicyValidationAndCancellation(t *testing.T) {
	engine := NewNativeEngine()
	request := []PortScanRequest{{Target: "127.0.0.1"}}
	if _, err := engine.ScanUDPBatch(context.Background(), request, []int{53, 53}); !isEngineError(err, EngineErrorValidation) {
		t.Fatalf("duplicate UDP port error = %#v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	_, err := engine.ScanUDPBatch(ctx, request, defaultUDPPorts)
	if !isEngineError(err, EngineErrorCancelled) || time.Since(started) > time.Second {
		t.Fatalf("cancelled UDP scan error = %#v, duration=%v", err, time.Since(started))
	}
}

func TestMergeEngineScanResultsRejectsUnknownOrMismatchedHost(t *testing.T) {
	primary := EngineScanResult{Hosts: []ObservedHost{{IP: "192.168.1.2", MAC: "00:11:22:33:44:55"}}}
	if _, err := mergeEngineScanResults(primary, EngineScanResult{Hosts: []ObservedHost{{IP: "192.168.1.3"}}}); err == nil {
		t.Fatal("unknown supplemental host was accepted")
	}
	if _, err := mergeEngineScanResults(primary, EngineScanResult{Hosts: []ObservedHost{{IP: "192.168.1.2", MAC: "00:11:22:33:44:66"}}}); err == nil {
		t.Fatal("mismatched supplemental MAC was accepted")
	}
}
