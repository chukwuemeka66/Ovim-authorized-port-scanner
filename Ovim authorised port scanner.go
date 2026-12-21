package main



// RunAuthorizedPortScan scans an authorized target over the requested port range.
func RunAuthorizedPortScan(targetHost string, startPort, endPort int, workerCount int) {
	RunPortScan(targetHost, startPort, endPort, workerCount)
}
