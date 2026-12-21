package main

// worker picks ports from the jobs channel and tests connectivity.
func scanWorker(_ int, ports <-chan int, results chan<- string, targetHost string) {
	scanPortWorker(0, ports, results, targetHost)
}

// RunAuthorizedPortScan scans an authorized target over the requested port range.
func RunAuthorizedPortScan(targetHost string, startPort, endPort int, workerCount int) {
	RunPortScan(targetHost, startPort, endPort, workerCount)
}
