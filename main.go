package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type SecurityEvent struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	Status    string `json:"status"`
	Source    string `json:"source,omitempty"`
	EventID   string `json:"event_id,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Details   string `json:"details,omitempty"`
}

type hecEvent struct {
	Time       int64         `json:"time"`
	Host       string        `json:"host"`
	Sourcetype string        `json:"sourcetype"`
	Event      SecurityEvent `json:"event"`
}

// sendLog transmits a JSON payload to the Splunk HEC endpoint with retry logic and token auth.
func sendLog(target, token string, client *http.Client, payload []byte) (*http.Response, error) {
	return sendLogWithRetry(target, token, client, payload, time.Sleep)
}

func sendLogWithRetry(target, token string, client *http.Client, payload []byte, sleep func(time.Duration)) (*http.Response, error) {
	if err := validateSplunkHECURL(target); err != nil {
		return nil, err
	}
	if token != "" {
		var err error
		token, err = normalizeHECToken(token)
		if err != nil {
			return nil, err
		}
	}

	var lastErr error

	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequest(http.MethodPost, target, bytes.NewBuffer(payload))
		if err != nil {
			return nil, err
		}
		// Set required headers for Splunk HEC.
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Splunk "+token)
		}

		resp, err := client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			return resp, nil
		}

		if resp != nil {
			lastErr = fmt.Errorf("unexpected response status: %s", resp.Status)
			resp.Body.Close()
		} else {
			lastErr = err
		}

		if attempt < 3 {
			delay := time.Duration(attempt*3) * time.Second
			fmt.Printf("[!] Attempt %d failed. Retrying in %s...\n", attempt, delay)
			sleep(delay)
		}
	}

	return nil, lastErr
}

// SendLogToSplunkHEC sends a security event to the Splunk HEC event endpoint.
func SendLogToSplunkHEC(splunkURL, hecToken, eventType, status string) (*http.Response, error) {
	now := time.Now().UTC()
	return sendSecurityEventToSplunkHEC(splunkURL, hecToken, SecurityEvent{
		Timestamp: now.Format(time.RFC3339),
		EventType: eventType,
		Status:    status,
	})
}

func sendSecurityEventToSplunkHEC(splunkURL, hecToken string, event SecurityEvent) (*http.Response, error) {
	payload, err := json.Marshal(hecEvent{
		Time:       time.Now().Unix(),
		Host:       "local-scanner-node",
		Sourcetype: "ovimscannerjson",
		Event:      event,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal HEC payload: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	return sendLog(splunkURL, hecToken, client, payload)
}

func normalizeHECToken(token string) (string, error) {
	token = strings.TrimSpace(token)
	lowerToken := strings.ToLower(token)
	if token == "" {
		return "", fmt.Errorf("Splunk HEC token is required")
	}
	if strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return "", fmt.Errorf("Splunk HEC token must not contain whitespace")
	}
	if strings.HasPrefix(lowerToken, "your_splunk") ||
		strings.Contains(lowerToken, "placeholder") ||
		strings.HasPrefix(lowerToken, "your-") ||
		strings.Contains(lowerToken, "replace-with-your") {
		return "", fmt.Errorf("Splunk HEC token must not be a placeholder")
	}
	return token, nil
}

func validateSplunkHECURL(rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil || !parsed.IsAbs() || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return fmt.Errorf("invalid Splunk HEC URL")
	}
	if _, err := url.ParseRequestURI(rawURL); err != nil {
		return fmt.Errorf("invalid Splunk HEC URL")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return nil
	case "http":
		host := parsed.Hostname()
		if strings.EqualFold(host, "localhost") {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("Splunk HEC URL must use HTTPS (HTTP is allowed only for loopback tests)")
}

type portScanConfig struct {
	target      string
	startPort   int
	endPort     int
	workerCount int
}

func portScanConfigFromEnv() (portScanConfig, bool, error) {
	return portScanConfigFromEnvLookup(os.Getenv)
}

func portScanConfigFromEnvLookup(getenv func(string) string) (portScanConfig, bool, error) {
	target := getenv("PORT_SCAN_TARGET")
	if target == "" {
		return portScanConfig{}, false, nil
	}
	ip := net.ParseIP(target)
	if ip == nil || !ip.IsLoopback() {
		return portScanConfig{}, true, fmt.Errorf("PORT_SCAN_TARGET must be a loopback IP address")
	}

	parseInt := func(name string) (int, error) {
		value, err := strconv.Atoi(getenv(name))
		if err != nil {
			return 0, fmt.Errorf("%s must be an integer: %w", name, err)
		}
		return value, nil
	}

	startPort, err := parseInt("START_PORT")
	if err != nil {
		return portScanConfig{}, true, err
	}
	endPort, err := parseInt("END_PORT")
	if err != nil {
		return portScanConfig{}, true, err
	}
	workerCount, err := parseInt("WORKER_COUNT")
	if err != nil {
		return portScanConfig{}, true, err
	}
	if startPort < 1 || startPort > 65535 || endPort > 65535 || startPort > endPort {
		return portScanConfig{}, true, fmt.Errorf("START_PORT and END_PORT must define an inclusive range from 1 to 65535")
	}
	if workerCount < 1 {
		return portScanConfig{}, true, fmt.Errorf("WORKER_COUNT must be greater than zero")
	}

	return portScanConfig{
		target:      target,
		startPort:   startPort,
		endPort:     endPort,
		workerCount: workerCount,
	}, true, nil
}

type appConfig struct {
	target           string
	hecToken         string
	xbowFindings     bool
	xbowAssetID      string
	nodeZeroFindings bool
	nodeZeroToSplunk bool
	trackingServer   bool
	carveImage       string
	carveOutput      string
	carveELFMaxBytes int64
	carveSelected    bool
	scanConfig       portScanConfig
	scanSelected     bool
}

func loadConfig(args []string, getenv func(string) string) (appConfig, error) {
	if getenv == nil {
		return appConfig{}, fmt.Errorf("environment lookup is required")
	}

	flags := flag.NewFlagSet("authorized-port-scanner", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	target := flags.String("target", envOrDefaultFrom(getenv, "SPLUNK_HEC_URL", "https://localhost:8088/services/collector"), "Splunk HEC event endpoint")
	hecToken := flags.String("token", getenv("SPLUNK_HEC_TOKEN"), "Splunk HEC Authorization Token")
	xbowFindings := flags.Bool("xbow-findings", false, "Fetch and log XBOW findings (requires XBOW_API_KEY and XBOW_ASSET_ID)")
	xbowAssetID := flags.String("xbow-asset-id", getenv("XBOW_ASSET_ID"), "XBOW asset ID (defaults to XBOW_ASSET_ID)")
	nodeZeroFindings := flags.Bool("nodezero-findings", false, "Fetch and log NodeZero attack paths (requires H3_API_KEY)")
	nodeZeroToSplunk := flags.Bool("nodezero-to-splunk", false, "Fetch NodeZero attack-path metadata and send it to Splunk HEC")
	trackingServer := flags.Bool("tracking-server", false, "Start a loopback-only tracking endpoint at 127.0.0.1:8080/track")
	carveImage := flags.String("carve-image", "", "Scan a regular image file for recoverable files")
	carveOutput := flags.String("carve-output", "", "Output directory for recovered files (must differ from image directory)")
	carveELFMaxBytes := flags.Int64("carve-elf-max-bytes", defaultMaxELFSize, "Maximum bytes to carve per ELF file")
	if err := flags.Parse(args); err != nil {
		return appConfig{}, err
	}

	config := appConfig{
		target:           *target,
		hecToken:         *hecToken,
		xbowFindings:     *xbowFindings,
		xbowAssetID:      *xbowAssetID,
		nodeZeroFindings: *nodeZeroFindings,
		nodeZeroToSplunk: *nodeZeroToSplunk,
		trackingServer:   *trackingServer,
		carveImage:       *carveImage,
		carveOutput:      *carveOutput,
		carveELFMaxBytes: *carveELFMaxBytes,
		carveSelected:    *carveImage != "" || *carveOutput != "",
	}
	if config.carveSelected && (config.carveImage == "" || config.carveOutput == "") {
		return appConfig{}, fmt.Errorf("-carve-image and -carve-output must be provided together")
	}

	scanConfig, scanSelected, err := portScanConfigFromEnvLookup(getenv)
	if err != nil {
		return appConfig{}, fmt.Errorf("invalid port scan configuration: %w", err)
	}
	config.scanConfig = scanConfig
	config.scanSelected = scanSelected

	selectedModes := 0
	for _, selected := range []bool{
		config.xbowFindings,
		config.nodeZeroFindings,
		config.nodeZeroToSplunk,
		config.trackingServer,
		config.carveSelected,
		config.scanSelected,
	} {
		if selected {
			selectedModes++
		}
	}
	if selectedModes > 1 {
		return appConfig{}, fmt.Errorf("choose only one security findings integration per run")
	}

	if config.nodeZeroToSplunk || config.carveSelected {
		if err := validateHECConfig(getenv("SPLUNK_HEC_URL"), getenv("SPLUNK_HEC_TOKEN")); err != nil {
			return appConfig{}, err
		}
	}
	usesDefaultHEC := !config.xbowFindings && !config.nodeZeroFindings &&
		!config.nodeZeroToSplunk && !config.trackingServer && !config.carveSelected && !config.scanSelected
	if usesDefaultHEC {
		if err := validateSplunkHECURL(config.target); err != nil {
			return appConfig{}, err
		}
		config.hecToken, err = normalizeHECToken(config.hecToken)
		if err != nil {
			return appConfig{}, fmt.Errorf("SPLUNK_HEC_TOKEN: %w", err)
		}
	}
	return config, nil
}

func envOrDefaultFrom(getenv func(string) string, name, fallback string) string {
	if value := getenv(name); value != "" {
		return value
	}
	return fallback
}

func validateHECConfig(rawURL, token string) error {
	if err := validateSplunkHECURL(rawURL); err != nil {
		return fmt.Errorf("SPLUNK_HEC_URL: %w", err)
	}
	if _, err := normalizeHECToken(token); err != nil {
		return fmt.Errorf("SPLUNK_HEC_TOKEN: %w", err)
	}
	return nil
}

func forwardSecurityEventToDestinations(splunkURL, hecToken string, event SecurityEvent) (*http.Response, error) {
	resp, splunkErr := sendSecurityEventToSplunkHEC(splunkURL, hecToken, event)
	xdrErr := forwardEventsToConfiguredXDR([]SecurityEvent{event})

	if splunkErr != nil {
		splunkErr = fmt.Errorf("Splunk HEC: %w", splunkErr)
	}
	if xdrErr != nil {
		xdrErr = fmt.Errorf("XDR: %w", xdrErr)
	}
	if err := errors.Join(splunkErr, xdrErr); err != nil {
		if resp != nil {
			if closeErr := resp.Body.Close(); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("close Splunk HEC response: %w", closeErr))
			}
		}
		return nil, err
	}
	return resp, nil
}

func shipNodeZeroAttackPathsToDestinations(paths []DetailedAttackPath) error {
	splunkErr := ShipAttackPathsToSplunk(paths)
	xdrErr := forwardEventsToConfiguredXDR(detailedNodeZeroAttackPathSecurityEvents(paths))

	if splunkErr != nil {
		splunkErr = fmt.Errorf("Splunk HEC: %w", splunkErr)
	}
	if xdrErr != nil {
		xdrErr = fmt.Errorf("XDR: %w", xdrErr)
	}
	return errors.Join(splunkErr, xdrErr)
}

func xbowFindingSecurityEvents(findings []Finding) []SecurityEvent {
	events := make([]SecurityEvent, 0, len(findings))
	for _, finding := range findings {
		events = append(events, SecurityEvent{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			EventType: "XBOW_FINDING",
			Status:    "DETECTED",
			Source:    "XBOW",
			EventID:   finding.ID,
			Severity:  finding.Severity,
			Details: fmt.Sprintf("name=%q cve=%q cwe=%q description=%q",
				finding.Name, finding.CVE, finding.CWE, finding.Description),
		})
	}
	return events
}

func shipXBOWFindingsToDestinations(findings []Finding, logPath string) error {
	splunkURL := strings.TrimSpace(os.Getenv("SPLUNK_HEC_URL"))
	splunkToken := strings.TrimSpace(os.Getenv("SPLUNK_HEC_TOKEN"))

	var splunkErr error
	switch {
	case splunkURL == "" && splunkToken == "":
	case splunkURL == "" || splunkToken == "":
		splunkErr = fmt.Errorf("SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN must both be set")
	default:
		splunkErr = ShipLogFileToSplunk(logPath, splunkURL, splunkToken)
	}
	if splunkErr != nil {
		splunkErr = fmt.Errorf("Splunk HEC: %w", splunkErr)
	}

	xdrErr := forwardEventsToConfiguredXDR(xbowFindingSecurityEvents(findings))
	if xdrErr != nil {
		xdrErr = fmt.Errorf("XDR: %w", xdrErr)
	}
	return errors.Join(splunkErr, xdrErr)
}

func main() {
	config, err := loadConfig(os.Args[1:], os.Getenv)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		log.Fatalf("[-] Invalid configuration: %v", err)
	}

	if config.scanSelected {
		RunAuthorizedPortScan(config.scanConfig.target, config.scanConfig.startPort, config.scanConfig.endPort, config.scanConfig.workerCount)
		return
	}
	if config.xbowFindings {
		client := NewXBOWClient(os.Getenv("XBOW_API_KEY"))
		findings, err := client.FetchAndLogFindings(config.xbowAssetID)
		if err != nil {
			log.Fatalf("[-] Failed to fetch XBOW findings: %v", err)
		}
		if err := shipXBOWFindingsToDestinations(findings, client.LogPath); err != nil {
			log.Fatalf("[-] Failed to ship XBOW findings: %v", err)
		}
		log.Printf("[+] Logged %d XBOW findings for asset %s", len(findings), config.xbowAssetID)
		return
	}
	if config.nodeZeroFindings {
		log.Println("Initializing NodeZero security telemetry collector...")
		client := NewNodeZeroClient()
		paths, err := client.FetchAndLogAttackPaths()
		if err != nil {
			log.Fatalf("Failed to fetch and log NodeZero attack paths: %v", err)
		}
		if err := forwardEventsToConfiguredXDR(nodeZeroAttackPathSecurityEvents(paths)); err != nil {
			log.Fatalf("Failed to forward NodeZero attack paths to XDR: %v", err)
		}
		log.Printf("Successfully processed and logged %d attack paths.", len(paths))
		return
	}
	if config.nodeZeroToSplunk {
		log.Println("Fetching NodeZero attack-path metadata...")
		client := NewNodeZeroClient()
		paths, err := client.FetchDetailedAttackPaths()
		if err != nil {
			log.Fatalf("[-] Failed to fetch NodeZero attack paths: %v", err)
		}
		if err := shipNodeZeroAttackPathsToDestinations(paths); err != nil {
			log.Fatalf("[-] Failed to ship NodeZero attack paths: %v", err)
		}
		log.Printf("[+] Processed %d NodeZero attack paths through configured destinations", len(paths))
		return
	}
	if config.trackingServer {
		log.Println("Starting tracking endpoint at http://127.0.0.1:8080/track")
		if err := http.ListenAndServe("127.0.0.1:8080", newTrackingHandler()); err != nil {
			log.Fatalf("[-] Tracking server failed: %v", err)
		}
		return
	}
	if config.carveSelected {
		events, carveErr := RunCarver(CarveConfig{
			ImageFilePath: config.carveImage,
			OutputFolder:  config.carveOutput,
			MaxELFSize:    config.carveELFMaxBytes,
		})
		shipErr := ShipRecoveryEventsToSplunk(events)
		if carveErr != nil {
			if shipErr != nil {
				log.Printf("[-] Failed to ship partial recovery metadata: %v", shipErr)
			}
			log.Fatalf("[-] File carving failed: %v", carveErr)
		}
		if shipErr != nil {
			log.Fatalf("[-] Failed to ship recovery events to Splunk: %v", shipErr)
		}
		if len(events) == 0 {
			log.Println("[+] No recoverable files found")
			return
		}
		log.Printf("[+] Recovered %d files and shipped recovery metadata", len(events))
		return
	}

	fmt.Printf("[*] Initializing log transmission to target: %s\n", config.target)

	// 2. Send the security event directly to Splunk HEC with retry and backoff.
	event := SecurityEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		EventType: "SECURITY_SCAN_EVENT",
		Status:    "SUCCESS",
	}
	resp, err := forwardSecurityEventToDestinations(config.target, config.hecToken, event)
	if err != nil {
		log.Fatalf("[-] Failed to forward security event: %v", err)
	}
	defer resp.Body.Close()

	fmt.Printf("[+] Successfully sent log to Splunk. Response Status: %s\n", resp.Status)
}
