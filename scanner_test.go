package main

import (
	"bytes"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunPortScanHandlesWorkerCountAndBoundedChannels(t *testing.T) {
	const portCount = 250
	var dialCount atomic.Int64

	dial := func(_ string, address string, _ time.Duration) (net.Conn, error) {
		dialCount.Add(1)
		client, server := net.Pipe()
		server.Close()
		if _, port, err := net.SplitHostPort(address); err != nil {
			t.Errorf("split dial address %q: %v", address, err)
		} else if port == "" {
			t.Errorf("dial address %q has no port", address)
		}
		return client, nil
	}

	var output bytes.Buffer
	runPortScan("127.0.0.1", 1, portCount, 0, &output, dial)

	if got := dialCount.Load(); got != portCount {
		t.Fatalf("dial count = %d, want %d", got, portCount)
	}
	if got := strings.Count(output.String(), "OPEN"); got != portCount {
		t.Fatalf("open result count = %d, want %d\n%s", got, portCount, output.String())
	}
}

func TestRunPortScanReversedRange(t *testing.T) {
	var addresses []string
	dial := func(_ string, address string, _ time.Duration) (net.Conn, error) {
		addresses = append(addresses, address)
		client, server := net.Pipe()
		server.Close()
		return client, nil
	}

	var output bytes.Buffer
	runPortScan("127.0.0.1", 2, 1, 1, &output, dial)

	if len(addresses) != 2 {
		t.Fatalf("dial count = %d, want 2", len(addresses))
	}
	for i, wantPort := range []string{"1", "2"} {
		_, port, err := net.SplitHostPort(addresses[i])
		if err != nil {
			t.Fatalf("split dial address %q: %v", addresses[i], err)
		}
		if port != wantPort {
			t.Errorf("dial address port = %q, want %q", port, wantPort)
		}
	}
}
