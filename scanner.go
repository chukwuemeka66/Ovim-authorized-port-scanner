package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

type portDialer func(network, address string, timeout time.Duration) (net.Conn, error)

// worker picks ports from the jobs channel and tests connectivity.
func scanPortWorker(_ int, ports <-chan int, results chan<- string, targetHost string) {
	scanPortWorkerWithDialer(ports, results, targetHost, net.DialTimeout)
}

func scanPortWorkerWithDialer(ports <-chan int, results chan<- string, targetHost string, dial portDialer) {
	for port := range ports {
		address := net.JoinHostPort(targetHost, strconv.Itoa(port))
		conn, err := dial("tcp", address, time.Second)
		if err != nil {
			results <- fmt.Sprintf("[-] Port %d: CLOSED", port)
			continue
		}
		conn.Close()
		results <- fmt.Sprintf("[+] Port %d: OPEN", port)
	}
}

// RunPortScan scans an authorized target over the requested port range.
func RunPortScan(targetHost string, startPort, endPort int, workerCount int) {
	runPortScan(targetHost, startPort, endPort, workerCount, os.Stdout, net.DialTimeout)
}

func runPortScan(targetHost string, startPort, endPort int, workerCount int, output io.Writer, dial portDialer) {
	if startPort > endPort {
		startPort, endPort = endPort, startPort
	}
	if workerCount <= 0 {
		workerCount = 1
	}

	ports := make(chan int, workerCount)
	results := make(chan string, workerCount)

	var wg sync.WaitGroup

	for workerID := 1; workerID <= workerCount; workerID++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			scanPortWorker(id, ports, results, targetHost)
		}(workerID)
	}

	go func() {
		defer close(ports)
		for port := startPort; port <= endPort; port++ {
			ports <- port
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	fmt.Fprintf(output, "[*] Starting concurrent scan on host: %s (Ports %d-%d)\n", targetHost, startPort, endPort)
	for result := range results {
		fmt.Fprintln(output, result)
	}
	fmt.Fprintln(output, "[*] Port scan completed.")
}
