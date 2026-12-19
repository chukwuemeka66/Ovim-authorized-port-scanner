package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSendLogSuccess(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", r.Header.Get("Content-Type"))
		}
		if got := r.Header.Get("Authorization"); got != "Splunk test-token" {
			t.Errorf("Authorization = %q, want %q", got, "Splunk test-token")
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"received"}`))
	}))
	defer ts.Close()

	resp, err := sendLog(ts.URL, "test-token", ts.Client(), []byte(`{"status":"test"}`))
	if err != nil {
		t.Fatalf("sendLog() error = %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

func TestSendLogWithoutToken(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization = %q, want no authorization header", got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	resp, err := sendLog(ts.URL, "", ts.Client(), []byte(`{"status":"test"}`))
	if err != nil {
		t.Fatalf("sendLog() error = %v", err)
	}
	resp.Body.Close()
}

func TestHECTokenValidation(t *testing.T) {
	tests := []struct {
		name    string
		token   string
		want    string
		wantErr bool
	}{
		{name: "missing", wantErr: true},
		{name: "whitespace", token: " \t\r\n", wantErr: true},
		{name: "embedded whitespace", token: "token value", wantErr: true},
		{name: "placeholder", token: "YOUR_SPLUNK_HEC_TOKEN", wantErr: true},
		{name: "trimmed real token", token: " token-value \n", want: "token-value"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeHECToken(tt.token)
			if (err != nil) != tt.wantErr {
				t.Fatalf("normalizeHECToken() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("normalizeHECToken() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestValidateSplunkHECURL(t *testing.T) {
	tests := []struct {
		name    string
		rawURL  string
		wantErr bool
	}{
		{name: "https endpoint", rawURL: "https://splunk.example.test/services/collector"},
		{name: "loopback http endpoint", rawURL: "http://127.0.0.1:8088/services/collector"},
		{name: "ipv6 loopback http endpoint", rawURL: "http://[::1]:8088/services/collector"},
		{name: "empty", rawURL: "", wantErr: true},
		{name: "relative path", rawURL: "/services/collector", wantErr: true},
		{name: "unsupported scheme", rawURL: "ftp://splunk.example.test/collector", wantErr: true},
		{name: "remote http", rawURL: "http://splunk.example.test/collector", wantErr: true},
		{name: "embedded credentials", rawURL: "https://user:pass@splunk.example.test/collector", wantErr: true},
		{name: "query string", rawURL: "https://splunk.example.test/collector?token=value", wantErr: true},
		{name: "fragment", rawURL: "https://splunk.example.test/collector#fragment", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateSplunkHECURL(tt.rawURL)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateSplunkHECURL() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestLoadConfigValidatesDefaultHECConfiguration(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
	}{
		{name: "missing token"},
		{name: "whitespace token", env: map[string]string{"SPLUNK_HEC_TOKEN": " \t "}},
		{name: "placeholder token", env: map[string]string{"SPLUNK_HEC_TOKEN": "YOUR_SPLUNK_HEC_TOKEN"}},
		{name: "invalid URL", env: map[string]string{
			"SPLUNK_HEC_URL":   "ftp://splunk.example.test/collector",
			"SPLUNK_HEC_TOKEN": "valid-token",
		}},
		{name: "remote HTTP URL", env: map[string]string{
			"SPLUNK_HEC_URL":   "http://splunk.example.test/collector",
			"SPLUNK_HEC_TOKEN": "valid-token",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadConfig(nil, func(name string) string {
				return tt.env[name]
			})
			if err == nil {
				t.Fatal("loadConfig() error = nil, want configuration error")
			}
		})
	}

	t.Run("target flag is validated", func(t *testing.T) {
		_, err := loadConfig(
			[]string{"-target", "ftp://splunk.example.test/collector", "-token", "valid-token"},
			func(string) string { return "" },
		)
		if err == nil {
			t.Fatal("loadConfig() error = nil, want invalid -target error")
		}
	})

	t.Run("scan mode does not require Splunk credentials", func(t *testing.T) {
		env := map[string]string{
			"PORT_SCAN_TARGET": "127.0.0.1",
			"START_PORT":       "1",
			"END_PORT":         "2",
			"WORKER_COUNT":     "1",
		}
		config, err := loadConfig(nil, func(name string) string { return env[name] })
		if err != nil {
			t.Fatalf("loadConfig() error = %v", err)
		}
		if !config.scanSelected || config.scanConfig.target != "127.0.0.1" {
			t.Errorf("loaded scan configuration = %+v, want loopback scan mode", config)
		}
	})
}

func TestLoadConfigModeAndFlagValidation(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		env     map[string]string
		wantErr bool
	}{
		{
			name:    "two integration flags are rejected",
			args:    []string{"-xbow-findings", "-nodezero-findings"},
			wantErr: true,
		},
		{
			name:    "runtime modes are mutually exclusive",
			args:    []string{"-tracking-server"},
			env:     map[string]string{"PORT_SCAN_TARGET": "127.0.0.1", "START_PORT": "1", "END_PORT": "2", "WORKER_COUNT": "1"},
			wantErr: true,
		},
		{name: "image requires output", args: []string{"-carve-image", "image.raw"}, wantErr: true},
		{name: "output requires image", args: []string{"-carve-output", "recovered"}, wantErr: true},
		{
			name: "valid carve config",
			args: []string{"-carve-image", "image.raw", "-carve-output", "recovered"},
			env: map[string]string{
				"SPLUNK_HEC_URL":   "https://splunk.example.test/services/collector",
				"SPLUNK_HEC_TOKEN": "valid-token",
			},
		},
		{
			name:    "NodeZero Splunk mode requires valid HEC configuration",
			args:    []string{"-nodezero-to-splunk"},
			env:     map[string]string{"SPLUNK_HEC_URL": "https://splunk.example.test/services/collector"},
			wantErr: true,
		},
		{
			name:    "non-loopback scan target is rejected",
			env:     map[string]string{"PORT_SCAN_TARGET": "192.0.2.1", "START_PORT": "1", "END_PORT": "2", "WORKER_COUNT": "1"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config, err := loadConfig(tt.args, func(name string) string { return tt.env[name] })
			if (err != nil) != tt.wantErr {
				t.Fatalf("loadConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && tt.name == "valid carve config" {
				if !config.carveSelected || config.carveImage != "image.raw" || config.carveOutput != "recovered" {
					t.Errorf("loaded carve config = %+v, unexpected", config)
				}
			}
		})
	}
}

func TestLoadConfigAcceptsLoopbackHTTPAndRejectsRemoteHTTP(t *testing.T) {
	for _, test := range []struct {
		name    string
		target  string
		wantErr bool
	}{
		{name: "loopback HTTP accepted", target: "http://127.0.0.1:8088/services/collector"},
		{name: "remote HTTP rejected", target: "http://splunk.example.test:8088/services/collector", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := loadConfig([]string{"-target", test.target, "-token", "valid-token"}, func(string) string { return "" })
			if (err != nil) != test.wantErr {
				t.Fatalf("loadConfig() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestSendLogToSplunkHEC(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Splunk test-token" {
			t.Errorf("Authorization = %q, want %q", got, "Splunk test-token")
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", got)
		}

		var payload struct {
			Time       int64  `json:"time"`
			Host       string `json:"host"`
			Sourcetype string `json:"sourcetype"`
			Event      struct {
				Timestamp string `json:"timestamp"`
				EventType string `json:"event_type"`
				Status    string `json:"status"`
			} `json:"event"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("failed to decode HEC payload: %v", err)
		}
		if payload.Time == 0 || payload.Host != "local-scanner-node" || payload.Sourcetype != "ovimscannerjson" {
			t.Errorf("HEC metadata = %+v, want timestamp, local-scanner-node, ovimscannerjson", payload)
		}
		if payload.Event.EventType != "SECURITY_SCAN_EVENT" || payload.Event.Status != "SUCCESS" {
			t.Errorf("event = %+v, want SECURITY_SCAN_EVENT/SUCCESS", payload.Event)
		}
		if _, err := time.Parse(time.RFC3339, payload.Event.Timestamp); err != nil {
			t.Errorf("event timestamp %q is not RFC3339: %v", payload.Event.Timestamp, err)
		}

		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	resp, err := SendLogToSplunkHEC(ts.URL, "test-token", "SECURITY_SCAN_EVENT", "SUCCESS")
	if err != nil {
		t.Fatalf("SendLogToSplunkHEC() error = %v", err)
	}
	resp.Body.Close()
}

func TestSecurityEventJSON(t *testing.T) {
	before := time.Now().UTC().Add(-time.Second)
	event := SecurityEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		EventType: "SECURITY_SCAN_EVENT",
		Status:    "SUCCESS",
	}
	after := time.Now().UTC().Add(time.Second)

	payload, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("failed to marshal SecurityEvent: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("failed to decode marshaled event: %v", err)
	}

	for _, field := range []string{"timestamp", "event_type", "status"} {
		if _, ok := decoded[field]; !ok {
			t.Errorf("missing JSON field %q", field)
		}
	}

	if got := decoded["event_type"]; got != "SECURITY_SCAN_EVENT" {
		t.Errorf("event_type = %v, want SECURITY_SCAN_EVENT", got)
	}
	if got := decoded["status"]; got != "SUCCESS" {
		t.Errorf("status = %v, want SUCCESS", got)
	}

	parsedTimestamp, err := time.Parse(time.RFC3339, event.Timestamp)
	if err != nil {
		t.Fatalf("timestamp is not RFC3339: %v", err)
	}
	if parsedTimestamp.Before(before) || parsedTimestamp.After(after) {
		t.Errorf("timestamp %v is outside the test interval", parsedTimestamp)
	}
}

func TestPortScanConfigFromEnv(t *testing.T) {
	t.Run("disabled without target", func(t *testing.T) {
		t.Setenv("PORT_SCAN_TARGET", "")

		_, selected, err := portScanConfigFromEnv()
		if err != nil {
			t.Fatalf("portScanConfigFromEnv() error = %v", err)
		}
		if selected {
			t.Fatal("port scan selected without PORT_SCAN_TARGET")
		}
	})

	t.Run("valid loopback configuration", func(t *testing.T) {
		t.Setenv("PORT_SCAN_TARGET", "127.0.0.1")
		t.Setenv("START_PORT", "1")
		t.Setenv("END_PORT", "1024")
		t.Setenv("WORKER_COUNT", "100")

		got, selected, err := portScanConfigFromEnv()
		if err != nil {
			t.Fatalf("portScanConfigFromEnv() error = %v", err)
		}
		if !selected {
			t.Fatal("port scan not selected")
		}
		want := portScanConfig{target: "127.0.0.1", startPort: 1, endPort: 1024, workerCount: 100}
		if got != want {
			t.Errorf("portScanConfigFromEnv() = %+v, want %+v", got, want)
		}
	})

	tests := []struct {
		name        string
		target      string
		startPort   string
		endPort     string
		workerCount string
	}{
		{name: "non-loopback target", target: "192.0.2.1", startPort: "1", endPort: "10", workerCount: "1"},
		{name: "invalid port range", target: "127.0.0.1", startPort: "0", endPort: "10", workerCount: "1"},
		{name: "start port above maximum", target: "127.0.0.1", startPort: "65536", endPort: "65536", workerCount: "1"},
		{name: "invalid worker count", target: "127.0.0.1", startPort: "1", endPort: "10", workerCount: "0"},
		{name: "missing start port", target: "127.0.0.1", endPort: "10", workerCount: "1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PORT_SCAN_TARGET", tt.target)
			t.Setenv("START_PORT", tt.startPort)
			t.Setenv("END_PORT", tt.endPort)
			t.Setenv("WORKER_COUNT", tt.workerCount)

			_, selected, err := portScanConfigFromEnv()
			if err == nil {
				t.Fatal("portScanConfigFromEnv() error = nil, want error")
			}
			if !selected {
				t.Fatal("port scan should remain selected for invalid configuration")
			}
		})
	}
}

func TestForwardSecurityEventToDestinations(t *testing.T) {
	var splunkEvent SecurityEvent
	splunkServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Splunk splunk-test-token" {
			t.Errorf("Splunk Authorization = %q, want configured HEC token", got)
		}
		var payload hecEvent
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode Splunk payload: %v", err)
		}
		splunkEvent = payload.Event
		w.WriteHeader(http.StatusOK)
	}))
	defer splunkServer.Close()

	var xdrEvent SecurityEvent
	xdrServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer xdr-test-key" {
			t.Errorf("XDR Authorization = %q, want bearer token", got)
		}
		if err := json.NewDecoder(r.Body).Decode(&xdrEvent); err != nil {
			t.Errorf("decode XDR event: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer xdrServer.Close()

	t.Setenv("XDR_ENDPOINT_URL", xdrServer.URL)
	t.Setenv("XDR_API_KEY", "xdr-test-key")
	event := SecurityEvent{
		Timestamp: "2026-11-14T12:00:00Z",
		EventType: "SECURITY_SCAN_EVENT",
		Status:    "SUCCESS",
	}

	resp, err := forwardSecurityEventToDestinations(splunkServer.URL, "splunk-test-token", event)
	if err != nil {
		t.Fatalf("forwardSecurityEventToDestinations() error = %v", err)
	}
	defer resp.Body.Close()

	if splunkEvent != event {
		t.Errorf("Splunk event = %+v, want %+v", splunkEvent, event)
	}
	if xdrEvent != event {
		t.Errorf("XDR event = %+v, want %+v", xdrEvent, event)
	}
}

func TestSendLogUsesThreeSecondBackoffAndAtMostThreeAttempts(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	var delays []time.Duration
	resp, err := sendLogWithRetry(server.URL, "", server.Client(), []byte(`{}`), func(delay time.Duration) {
		delays = append(delays, delay)
	})
	if err != nil {
		t.Fatalf("sendLogWithRetry() error = %v", err)
	}
	defer resp.Body.Close()

	if attempts != 3 {
		t.Errorf("request attempts = %d, want 3", attempts)
	}
	wantDelays := []time.Duration{3 * time.Second, 6 * time.Second}
	if len(delays) != len(wantDelays) {
		t.Fatalf("retry delays = %v, want %v", delays, wantDelays)
	}
	for i := range wantDelays {
		if delays[i] != wantDelays[i] {
			t.Errorf("retry delay %d = %v, want %v", i+1, delays[i], wantDelays[i])
		}
	}
}

func TestMainSubprocessModes(t *testing.T) {
	binary := buildMainBinary(t)

	t.Run("port scan stays on loopback and finds local listener", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen on loopback: %v", err)
		}
		defer listener.Close()
		port := listener.Addr().(*net.TCPAddr).Port

		output, err := runMainBinary(binary, t.TempDir(), map[string]string{
			"PORT_SCAN_TARGET": "127.0.0.1",
			"START_PORT":       strconv.Itoa(port),
			"END_PORT":         strconv.Itoa(port),
			"WORKER_COUNT":     "1",
		})
		if err != nil {
			t.Fatalf("loopback scan failed: %v\n%s", err, output)
		}
		if !strings.Contains(string(output), fmt.Sprintf("Port %d: OPEN", port)) {
			t.Errorf("scan output %q does not report loopback listener on port %d as open", output, port)
		}
	})

	t.Run("mutually exclusive integrations fail", func(t *testing.T) {
		_, err := runMainBinary(binary, t.TempDir(), nil, "-xbow-findings", "-nodezero-findings")
		assertSubprocessFails(t, err)
	})

	t.Run("incomplete carve flags fail", func(t *testing.T) {
		for _, args := range [][]string{
			{"-carve-image", "image.raw"},
			{"-carve-output", "recovered"},
		} {
			_, err := runMainBinary(binary, t.TempDir(), nil, args...)
			assertSubprocessFails(t, err)
		}
	})

	t.Run("missing and placeholder HEC tokens are rejected", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("unexpected HEC request without a valid token: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		for _, token := range []string{"", " \t ", "YOUR_SPLUNK_HEC_TOKEN"} {
			environment := map[string]string{"SPLUNK_HEC_URL": server.URL}
			if token != "" {
				environment["SPLUNK_HEC_TOKEN"] = token
			}
			output, err := runMainBinary(binary, t.TempDir(), environment)
			assertSubprocessFails(t, err)
			if !strings.Contains(string(output), "SPLUNK_HEC_TOKEN") {
				t.Errorf("error output %q does not identify invalid HEC token", output)
			}
		}
	})

	t.Run("configured HEC token and event are sent", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Authorization"); got != "Splunk valid-test-token" {
				t.Errorf("Authorization = %q, want configured token", got)
			}
			if got := r.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q, want application/json", got)
			}
			var payload hecEvent
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode HEC payload: %v", err)
			}
			if payload.Host != "local-scanner-node" || payload.Sourcetype != "ovimscannerjson" ||
				payload.Event.EventType != "SECURITY_SCAN_EVENT" || payload.Event.Status != "SUCCESS" {
				t.Errorf("HEC event = %+v, unexpected envelope", payload)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		output, err := runMainBinary(binary, t.TempDir(), map[string]string{
			"SPLUNK_HEC_URL":   server.URL,
			"SPLUNK_HEC_TOKEN": "valid-test-token",
		})
		if err != nil {
			t.Fatalf("default HEC command failed: %v\n%s", err, output)
		}
	})

	t.Run("XBOW environment configuration reaches mock API", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/api/v1/assets/test-asset/findings" {
				t.Errorf("request = %s %s, unexpected XBOW endpoint", r.Method, r.URL.Path)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer xbow-test-key" {
				t.Errorf("Authorization = %q, want configured XBOW key", got)
			}
			_, _ = w.Write([]byte(`[{"id":"finding-1","severity":"High","name":"Mock finding"}]`))
		}))
		defer server.Close()

		var splunkEvent map[string]json.RawMessage
		splunkServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/services/collector" {
				t.Errorf("Splunk path = %q, want /services/collector", r.URL.Path)
			}
			var payload SplunkHECPayload
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode XBOW Splunk payload: %v", err)
			}
			if err := json.Unmarshal(payload.Event, &splunkEvent); err != nil {
				t.Errorf("decode XBOW Splunk event: %v", err)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer splunkServer.Close()

		var xdrEvent SecurityEvent
		xdrServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Authorization"); got != "Bearer xdr-test-key" {
				t.Errorf("XDR Authorization = %q, want bearer token", got)
			}
			if err := json.NewDecoder(r.Body).Decode(&xdrEvent); err != nil {
				t.Errorf("decode XBOW XDR event: %v", err)
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer xdrServer.Close()

		workDir := t.TempDir()
		output, err := runMainBinary(binary, workDir, map[string]string{
			"XBOW_API_URL":     server.URL + "/api/v1",
			"XBOW_API_KEY":     "xbow-test-key",
			"XBOW_ASSET_ID":    "test-asset",
			"SPLUNK_HEC_URL":   splunkServer.URL,
			"SPLUNK_HEC_TOKEN": "splunk-test-token",
			"XDR_ENDPOINT_URL": xdrServer.URL,
			"XDR_API_KEY":      "xdr-test-key",
		}, "-xbow-findings")
		if err != nil {
			t.Fatalf("XBOW command failed: %v\n%s", err, output)
		}
		logData, err := os.ReadFile(filepath.Join(workDir, "security_events.log"))
		if err != nil {
			t.Fatalf("read XBOW JSONL output: %v", err)
		}
		if !strings.Contains(string(logData), `"event_id":"finding-1"`) {
			t.Errorf("XBOW output does not contain mocked finding: %s", logData)
		}
		if string(splunkEvent["event_id"]) != `"finding-1"` {
			t.Errorf("Splunk XBOW event = %s, want finding-1", splunkEvent["event_id"])
		}
		if xdrEvent.EventType != "XBOW_FINDING" || xdrEvent.EventID != "finding-1" {
			t.Errorf("XDR XBOW event = %+v, want finding-1", xdrEvent)
		}
	})

	t.Run("NodeZero environment configuration reaches mock API", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/auth":
				var request AuthRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Errorf("decode NodeZero auth request: %v", err)
				}
				if request.Key != "nodezero-test-key" {
					t.Errorf("NodeZero key = %q, want configured key", request.Key)
				}
				_, _ = w.Write([]byte(`{"token":"mock-nodezero-token"}`))
			case "/graphql":
				if got := r.Header.Get("Authorization"); got != "Bearer mock-nodezero-token" {
					t.Errorf("Authorization = %q, want mock NodeZero token", got)
				}
				_, _ = w.Write([]byte(`{"data":{"attackPaths":[{"id":"path-1","severity":"High","attackPathTitle":"Mock path","ipAddress":"192.0.2.10","hostName":"example.test"}]}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		workDir := t.TempDir()
		output, err := runMainBinary(binary, workDir, map[string]string{
			"H3_API_KEY":     "nodezero-test-key",
			"H3_AUTH_URL":    server.URL + "/auth",
			"H3_GRAPHQL_URL": server.URL + "/graphql",
		}, "-nodezero-findings")
		if err != nil {
			t.Fatalf("NodeZero command failed: %v\n%s", err, output)
		}
		logData, err := os.ReadFile(filepath.Join(workDir, "security_events.log"))
		if err != nil {
			t.Fatalf("read NodeZero JSONL output: %v", err)
		}
		if !strings.Contains(string(logData), `"event_id":"path-1"`) {
			t.Errorf("NodeZero output does not contain mocked attack path: %s", logData)
		}
	})

	t.Run("carve mode ships recovery metadata to Splunk", func(t *testing.T) {
		var received RecoveryEvent
		splunkServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/services/collector" {
				t.Errorf("Splunk path = %q, want /services/collector", r.URL.Path)
			}
			if got := r.Header.Get("Authorization"); got != "Splunk carve-test-token" {
				t.Errorf("Splunk Authorization = %q, want configured HEC token", got)
			}
			var payload SplunkHECPayload
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode Splunk recovery payload: %v", err)
			}
			if err := json.Unmarshal(payload.Event, &received); err != nil {
				t.Errorf("decode recovery event: %v", err)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer splunkServer.Close()

		imageDir := t.TempDir()
		imagePath := filepath.Join(imageDir, "image.raw")
		imageData := append([]byte("prefix"), []byte{0x7F, 0x45, 0x4C, 0x46}...)
		imageData = append(imageData, []byte("recovery-data-that-is-capped")...)
		if err := os.WriteFile(imagePath, imageData, 0600); err != nil {
			t.Fatalf("write image fixture: %v", err)
		}
		outputDir := filepath.Join(t.TempDir(), "recovered")

		output, err := runMainBinary(binary, t.TempDir(), map[string]string{
			"SPLUNK_HEC_URL":   splunkServer.URL,
			"SPLUNK_HEC_TOKEN": "carve-test-token",
		}, "-carve-image", imagePath, "-carve-output", outputDir, "-carve-elf-max-bytes", "8")
		if err != nil {
			t.Fatalf("carve command failed: %v\n%s", err, output)
		}
		if received.FileType != "elf" || received.FileSizeBytes != 8 || received.OffsetStart != 6 {
			t.Errorf("recovery event = %+v, want 8-byte ELF at offset 6", received)
		}
		carvedFiles, err := filepath.Glob(filepath.Join(outputDir, "recovered_elf_*.elf"))
		if err != nil {
			t.Fatalf("find carved output: %v", err)
		}
		if len(carvedFiles) != 1 {
			t.Fatalf("carved files = %v, want one recovered ELF", carvedFiles)
		}
		carvedData, err := os.ReadFile(carvedFiles[0])
		if err != nil {
			t.Fatalf("read carved output: %v", err)
		}
		if len(carvedData) != 8 {
			t.Errorf("carved file size = %d, want 8", len(carvedData))
		}
	})

	t.Run("detailed NodeZero mode ships to Splunk and XDR", func(t *testing.T) {
		nodeZeroServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/auth":
				_, _ = w.Write([]byte(`{"token":"mock-nodezero-token"}`))
			case "/graphql":
				if got := r.Header.Get("Authorization"); got != "Bearer mock-nodezero-token" {
					t.Errorf("NodeZero Authorization = %q, want bearer token", got)
				}
				_, _ = w.Write([]byte(`{"data":{"attackPaths":[{"id":"detailed-path","severity":"High","attackPathTitle":"Mock detailed path","ipAddress":"192.0.2.20","hostName":"example.test","timestamp":"2026-12-08T12:00:00Z"}]}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer nodeZeroServer.Close()

		var receivedSplunkPath DetailedAttackPath
		splunkServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var payload struct {
				Event DetailedAttackPath `json:"event"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode NodeZero Splunk payload: %v", err)
			}
			receivedSplunkPath = payload.Event
			w.WriteHeader(http.StatusOK)
		}))
		defer splunkServer.Close()

		var receivedXDR SecurityEvent
		xdrServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Authorization"); got != "Bearer xdr-test-key" {
				t.Errorf("XDR Authorization = %q, want bearer token", got)
			}
			if err := json.NewDecoder(r.Body).Decode(&receivedXDR); err != nil {
				t.Errorf("decode NodeZero XDR event: %v", err)
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer xdrServer.Close()

		output, err := runMainBinary(binary, t.TempDir(), map[string]string{
			"H3_API_KEY":       "nodezero-test-key",
			"H3_AUTH_URL":      nodeZeroServer.URL + "/auth",
			"H3_GRAPHQL_URL":   nodeZeroServer.URL + "/graphql",
			"SPLUNK_HEC_URL":   splunkServer.URL,
			"SPLUNK_HEC_TOKEN": "splunk-test-token",
			"XDR_ENDPOINT_URL": xdrServer.URL,
			"XDR_API_KEY":      "xdr-test-key",
		}, "-nodezero-to-splunk")
		if err != nil {
			t.Fatalf("detailed NodeZero command failed: %v\n%s", err, output)
		}
		if receivedSplunkPath.ID != "detailed-path" ||
			receivedSplunkPath.Timestamp != "2026-12-08T12:00:00Z" {
			t.Errorf("Splunk attack path = %+v, unexpected response data", receivedSplunkPath)
		}
		if receivedXDR.EventType != "NODEZERO_ATTACK_PATH" ||
			receivedXDR.EventID != "detailed-path" ||
			receivedXDR.Timestamp != "2026-12-08T12:00:00Z" {
			t.Errorf("XDR event = %+v, unexpected NodeZero event", receivedXDR)
		}
	})
}

func buildMainBinary(t *testing.T) string {
	t.Helper()

	workDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get package working directory: %v", err)
	}
	binary := filepath.Join(t.TempDir(), "authorized-port-scanner.exe")
	cmd := exec.Command("go", "build", "-o", binary, ".")
	cmd.Dir = workDir
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build CLI binary: %v\n%s", err, output)
	}
	return binary
}

func runMainBinary(binary, workDir string, overrides map[string]string, args ...string) ([]byte, error) {
	cmd := exec.Command(binary, args...)
	cmd.Dir = workDir
	cmd.Env = mainTestEnvironment(overrides)
	return cmd.CombinedOutput()
}

func mainTestEnvironment(overrides map[string]string) []string {
	cleared := map[string]struct{}{
		"PORT_SCAN_TARGET": {}, "START_PORT": {}, "END_PORT": {}, "WORKER_COUNT": {},
		"SPLUNK_HEC_URL": {}, "SPLUNK_HEC_TOKEN": {},
		"XBOW_API_URL": {}, "XBOW_API_KEY": {}, "XBOW_ASSET_ID": {},
		"H3_API_KEY": {}, "H3_AUTH_URL": {}, "H3_GRAPHQL_URL": {},
		"XDR_ENDPOINT_URL": {}, "XDR_API_KEY": {},
	}
	for key := range overrides {
		cleared[strings.ToUpper(key)] = struct{}{}
	}

	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if _, ok := cleared[strings.ToUpper(key)]; !ok {
			env = append(env, entry)
		}
	}
	for key, value := range overrides {
		env = append(env, key+"="+value)
	}
	return env
}

func assertSubprocessFails(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("command succeeded, want non-zero exit status")
	}
	if _, ok := err.(*exec.ExitError); !ok {
		t.Fatalf("command error = %v, want process exit error", err)
	}
}
