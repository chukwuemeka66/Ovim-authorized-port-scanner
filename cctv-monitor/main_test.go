package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func unsetCameraEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"CAM_IP", "CAM_MJPEG_URL", "CAM_RTSP_URL", "WEB_ADDR",
		"APPLIED_COMPUTE_API_KEY", "APPLIED_COMPUTE_BASE_URL", "APPLIED_COMPUTE_MODEL", "APPLIED_COMPUTE_THRESHOLD",
		"SPLUNK_HEC_URL", "SPLUNK_HEC_TOKEN", "SPLUNK_INDEX", "SPLUNK_SOURCE", "SPLUNK_SOURCETYPE", "SPLUNK_INSECURE_SKIP_VERIFY",
	} {
		prev, existed := os.LookupEnv(k)
		_ = os.Unsetenv(k)
		if existed {
			t.Cleanup(func() {
				_ = os.Setenv(k, prev)
			})
		}
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	unsetCameraEnv(t)

	cfg := loadConfig()

	if cfg.IP != "127.0.0.1" {
		t.Fatalf("expected default IP 127.0.0.1, got %q", cfg.IP)
	}
	if cfg.MJPEGURL != "http://127.0.0.1:9080/mjpeg" {
		t.Fatalf("expected default MJPEGURL http://127.0.0.1:9080/mjpeg, got %q", cfg.MJPEGURL)
	}
	if cfg.RTSPURL != "rtsp://127.0.0.1:554/stream1" {
		t.Fatalf("expected default RTSPURL rtsp://127.0.0.1:554/stream1, got %q", cfg.RTSPURL)
	}
	if cfg.Listen != ":8080" {
		t.Fatalf("expected default Listen :8080, got %q", cfg.Listen)
	}
	if cfg.AppliedComputeThreshold != 0.75 {
		t.Fatalf("expected default Applied Compute threshold 0.75, got %v", cfg.AppliedComputeThreshold)
	}
	if cfg.SplunkSource != "cctv-monitor" || cfg.SplunkSourcetype != "_json" {
		t.Fatalf("unexpected Splunk defaults: source=%q sourcetype=%q", cfg.SplunkSource, cfg.SplunkSourcetype)
	}
}

func TestLoadConfigOverrides(t *testing.T) {
	t.Setenv("CAM_IP", "192.168.1.50")
	t.Setenv("CAM_MJPEG_URL", "http://192.168.1.50:9080/mjpeg")
	t.Setenv("CAM_RTSP_URL", "rtsp://192.168.1.50:554/stream1")
	t.Setenv("WEB_ADDR", ":9090")

	cfg := loadConfig()

	if cfg.IP != "192.168.1.50" {
		t.Fatalf("expected IP 192.168.1.50, got %q", cfg.IP)
	}
	if cfg.MJPEGURL != "http://192.168.1.50:9080/mjpeg" {
		t.Fatalf("unexpected MJPEGURL %q", cfg.MJPEGURL)
	}
	if cfg.RTSPURL != "rtsp://192.168.1.50:554/stream1" {
		t.Fatalf("unexpected RTSPURL %q", cfg.RTSPURL)
	}
	if cfg.Listen != ":9090" {
		t.Fatalf("expected Listen :9090, got %q", cfg.Listen)
	}
}

func TestValidateConfigAcceptsValidValues(t *testing.T) {
	cfg := CameraConfig{
		IP:       "192.168.1.50",
		MJPEGURL: "http://192.168.1.50:9080/mjpeg",
		RTSPURL:  "rtsp://192.168.1.50:554/stream1",
		Listen:   ":8080",
	}

	if err := validateConfig(cfg); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
}

func TestValidateConfigRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name string
		cfg  CameraConfig
	}{
		{
			name: "mjpeg scheme",
			cfg:  CameraConfig{MJPEGURL: "ftp://camera/mjpeg", RTSPURL: "rtsp://camera/stream", Listen: ":8080"},
		},
		{
			name: "rtsp scheme",
			cfg:  CameraConfig{MJPEGURL: "http://camera/mjpeg", RTSPURL: "http://camera/stream", Listen: ":8080"},
		},
		{
			name: "listen address",
			cfg:  CameraConfig{MJPEGURL: "http://camera/mjpeg", RTSPURL: "rtsp://camera/stream", Listen: "8080"},
		},
		{
			name: "listen port",
			cfg:  CameraConfig{MJPEGURL: "http://camera/mjpeg", RTSPURL: "rtsp://camera/stream", Listen: ":70000"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateConfig(tt.cfg); err == nil {
				t.Fatal("expected invalid config error")
			}
		})
	}
}

func TestLoadConfigAppliedComputeOverrides(t *testing.T) {
	t.Setenv("APPLIED_COMPUTE_API_KEY", "test-token")
	t.Setenv("APPLIED_COMPUTE_BASE_URL", "https://inference.example/v1")
	t.Setenv("APPLIED_COMPUTE_MODEL", "vision-model")
	t.Setenv("APPLIED_COMPUTE_THRESHOLD", "0.82")

	cfg := loadConfig()

	if cfg.AppliedComputeAPIKey != "test-token" || cfg.AppliedComputeBaseURL != "https://inference.example/v1" ||
		cfg.AppliedComputeModel != "vision-model" || cfg.AppliedComputeThreshold != 0.82 {
		t.Fatalf("unexpected Applied Compute configuration: %+v", cfg)
	}
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("expected valid Applied Compute configuration, got %v", err)
	}
}

func TestValidateConfigRejectsIncompleteAppliedComputeConfig(t *testing.T) {
	cfg := CameraConfig{
		MJPEGURL:              "http://camera/mjpeg",
		RTSPURL:               "rtsp://camera/stream",
		Listen:                ":8080",
		AppliedComputeAPIKey:  "test-token",
		AppliedComputeBaseURL: "https://inference.example/v1",
	}
	if err := validateConfig(cfg); err == nil {
		t.Fatal("expected incomplete Applied Compute configuration error")
	}
}

func TestValidateConfigRejectsAppliedComputeURLCredentials(t *testing.T) {
	cfg := CameraConfig{
		MJPEGURL:              "http://camera/mjpeg",
		RTSPURL:               "rtsp://camera/stream",
		Listen:                ":8080",
		AppliedComputeAPIKey:  "test-token",
		AppliedComputeBaseURL: "https://user:password@inference.example/v1",
		AppliedComputeModel:   "vision-model",
	}
	if err := validateConfig(cfg); err == nil {
		t.Fatal("expected embedded Applied Compute URL credentials to be rejected")
	}
}

func TestLoadConfigSplunkOverrides(t *testing.T) {
	t.Setenv("SPLUNK_HEC_URL", "https://splunk.example:8088/services/collector/event")
	t.Setenv("SPLUNK_HEC_TOKEN", "test-hec-token")
	t.Setenv("SPLUNK_INDEX", "cctv_security")
	t.Setenv("SPLUNK_SOURCE", "camera-monitor")
	t.Setenv("SPLUNK_SOURCETYPE", "cctv_json")
	t.Setenv("SPLUNK_INSECURE_SKIP_VERIFY", "true")

	cfg := loadConfig()

	if cfg.SplunkHECURL != "https://splunk.example:8088/services/collector/event" ||
		cfg.SplunkHECToken != "test-hec-token" || cfg.SplunkIndex != "cctv_security" ||
		cfg.SplunkSource != "camera-monitor" || cfg.SplunkSourcetype != "cctv_json" ||
		cfg.SplunkInsecureSkipVerify != "true" {
		t.Fatalf("unexpected Splunk configuration: %+v", cfg)
	}
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("expected valid Splunk configuration, got %v", err)
	}
}

func TestValidateConfigRejectsInvalidSplunkConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  CameraConfig
	}{
		{
			name: "missing token",
			cfg: CameraConfig{
				MJPEGURL: "http://camera/mjpeg", RTSPURL: "rtsp://camera/stream", Listen: ":8080",
				SplunkHECURL: "https://splunk.example:8088/services/collector",
			},
		},
		{
			name: "invalid URL",
			cfg: CameraConfig{
				MJPEGURL: "http://camera/mjpeg", RTSPURL: "rtsp://camera/stream", Listen: ":8080",
				SplunkHECURL: "ftp://splunk.example/services/collector", SplunkHECToken: "token",
			},
		},
		{
			name: "URL credentials",
			cfg: CameraConfig{
				MJPEGURL: "http://camera/mjpeg", RTSPURL: "rtsp://camera/stream", Listen: ":8080",
				SplunkHECURL: "https://user:password@splunk.example:8088/services/collector", SplunkHECToken: "token",
			},
		},
		{
			name: "invalid TLS flag",
			cfg: CameraConfig{
				MJPEGURL: "http://camera/mjpeg", RTSPURL: "rtsp://camera/stream", Listen: ":8080",
				SplunkHECURL: "https://splunk.example:8088/services/collector", SplunkHECToken: "token",
				SplunkSource: "cctv-monitor", SplunkSourcetype: "_json", SplunkInsecureSkipVerify: "sometimes",
			},
		},
		{
			name: "non-canonical TLS flag",
			cfg: CameraConfig{
				MJPEGURL: "http://camera/mjpeg", RTSPURL: "rtsp://camera/stream", Listen: ":8080",
				SplunkHECURL: "https://splunk.example:8088/services/collector", SplunkHECToken: "token",
				SplunkSource: "cctv-monitor", SplunkSourcetype: "_json", SplunkInsecureSkipVerify: "1",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateConfig(tt.cfg); err == nil {
				t.Fatal("expected invalid Splunk configuration error")
			}
		})
	}
}

func TestShipToSplunkHECSendsEnvelopeAndEvent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Splunk test-hec-token" {
			t.Errorf("unexpected authorization header %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("unexpected content type %q", got)
		}
		var envelope splunkHECEnvelope
		if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
			t.Errorf("decode HEC request: %v", err)
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if envelope.Time != 1797110100 || envelope.Host != "cctv-monitor" ||
			envelope.Source != "cctv-monitor" || envelope.Sourcetype != "_json" ||
			envelope.Index != "cctv_security" {
			t.Errorf("unexpected HEC envelope: %+v", envelope)
		}
		if envelope.Event.EventType != "ai_analysis_result" ||
			envelope.Event.CameraIP != "192.168.1.50" ||
			envelope.Event.MJPEGURL != "http://camera/mjpeg" ||
			envelope.Event.IsIntrusion == nil || !*envelope.Event.IsIntrusion ||
			envelope.Event.Confidence == nil || *envelope.Event.Confidence != 0.91 ||
			envelope.Event.AlertSnapshot != "alerts/ai_intrusion_20261212T211500Z.jpg" {
			t.Errorf("unexpected HEC event: %+v", envelope.Event)
		}
		_, _ = w.Write([]byte(`{"code":0,"text":"Success"}`))
	}))
	defer server.Close()

	intrusion := true
	confidence := 0.91
	err := shipToSplunkHEC(context.Background(), CameraConfig{
		SplunkHECURL:     server.URL,
		SplunkHECToken:   "test-hec-token",
		SplunkIndex:      "cctv_security",
		SplunkSource:     "cctv-monitor",
		SplunkSourcetype: "_json",
	}, splunkEvent{
		EventType:     "ai_analysis_result",
		CameraIP:      "192.168.1.50",
		MJPEGURL:      "http://camera/mjpeg",
		Timestamp:     "2026-12-12T21:15:00Z",
		AlertSnapshot: "alerts/ai_intrusion_20261212T211500Z.jpg",
		IsIntrusion:   &intrusion,
		Confidence:    &confidence,
	})
	if err != nil {
		t.Fatalf("shipToSplunkHEC returned error: %v", err)
	}
}

func TestShipToSplunkHECRejectsHECErrorResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":4,"text":"Invalid token"}`))
	}))
	defer server.Close()

	err := shipToSplunkHEC(context.Background(), CameraConfig{
		SplunkHECURL: server.URL, SplunkHECToken: "test-hec-token",
	}, splunkEvent{Timestamp: "2026-12-12T21:15:00Z"})
	if err == nil {
		t.Fatal("expected HEC rejection error")
	}
}

func TestShipToSplunkHECSkipsVerificationWhenConfigured(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":0,"text":"Success"}`))
	}))
	defer server.Close()

	err := shipToSplunkHEC(context.Background(), CameraConfig{
		SplunkHECURL:             server.URL,
		SplunkHECToken:           "test-hec-token",
		SplunkInsecureSkipVerify: "true",
	}, splunkEvent{Timestamp: "2026-12-12T21:15:00Z"})
	if err != nil {
		t.Fatalf("shipToSplunkHEC with TLS verification disabled returned error: %v", err)
	}
}

func TestAnalyzeWithAppliedComputeSendsOpenAICompatibleRequest(t *testing.T) {
	var requestPath string
	var authorization string
	var model string
	var content []struct {
		Type     string `json:"type"`
		Text     string `json:"text"`
		ImageURL struct {
			URL string `json:"url"`
		} `json:"image_url"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		authorization = r.Header.Get("Authorization")
		var payload struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		model = payload.Model
		if len(payload.Messages) != 2 {
			t.Errorf("expected 2 messages, got %d", len(payload.Messages))
		} else if err := json.Unmarshal(payload.Messages[1].Content, &content); err != nil {
			t.Errorf("decode user content: %v", err)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"is_intrusion\":true,\"confidence\":0.91,\"summary\":\"Person near entrance\"}"}}]}`))
	}))
	defer server.Close()

	frame := []byte{0xff, 0xd8, 0x01, 0xff, 0xd9}
	result, err := analyzeWithAppliedCompute(context.Background(), CameraConfig{
		AppliedComputeAPIKey:  "test-token",
		AppliedComputeBaseURL: server.URL + "/v1",
		AppliedComputeModel:   "vision-model",
	}, aiEventMetadata{
		CameraIP:  "192.168.1.50",
		MJPEGURL:  "http://camera/mjpeg",
		Timestamp: "2026-12-12T21:15:00Z",
		Trigger:   "motion detection",
	}, frame)
	if err != nil {
		t.Fatalf("analyzeWithAppliedCompute returned error: %v", err)
	}
	if requestPath != "/v1/chat/completions" {
		t.Fatalf("expected OpenAI-compatible endpoint path, got %q", requestPath)
	}
	if authorization != "Bearer test-token" {
		t.Fatalf("unexpected authorization header %q", authorization)
	}
	if model != "vision-model" {
		t.Fatalf("expected model vision-model, got %q", model)
	}
	if !result.IsIntrusion || result.Confidence == nil || *result.Confidence != 0.91 || result.Summary != "Person near entrance" {
		t.Fatalf("unexpected analysis result: %+v", result)
	}
	if len(content) != 2 || content[0].Type != "text" || !bytes.Contains([]byte(content[0].Text), []byte(`"cam_ip":"192.168.1.50"`)) {
		t.Fatalf("expected camera metadata in user content, got %+v", content)
	}
	if content[1].Type != "image_url" || content[1].ImageURL.URL != "data:image/jpeg;base64,"+base64.StdEncoding.EncodeToString(frame) {
		t.Fatalf("expected JPEG data URL in user content, got %+v", content[1])
	}
}

func TestRedactURLCredentials(t *testing.T) {
	got := redactURLCredentials("rtsp://camera-user:camera-password@camera.local:554/stream")
	if got != "rtsp://camera.local:554/stream" {
		t.Fatalf("expected URL credentials to be removed, got %q", got)
	}
}

func TestAnalyzeWithAppliedComputeRejectsOutOfRangeConfidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"is_intrusion\":true,\"confidence\":1.2,\"summary\":\"invalid\"}"}}]}`))
	}))
	defer server.Close()

	_, err := analyzeWithAppliedCompute(context.Background(), CameraConfig{
		AppliedComputeAPIKey:  "test-token",
		AppliedComputeBaseURL: server.URL,
		AppliedComputeModel:   "vision-model",
	}, aiEventMetadata{}, []byte("frame"))
	if err == nil {
		t.Fatal("expected out-of-range confidence error")
	}
}

func TestLoadEnvFileMissingReturnsNil(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), ".env")
	if err := loadEnvFile(missingPath); err != nil {
		t.Fatalf("expected nil error for missing .env, got %v", err)
	}
}

func TestLoadEnvFileParsesAndRespectsExistingEnv(t *testing.T) {
	t.Setenv("CAM_IP", "10.0.0.5")

	envContent := "# Comment line\r\n" +
		"\r\n" +
		"CAM_IP=10.0.0.99\r\n" +
		"WEB_ADDR=\":8888\"\n" +
		"CAM_MJPEG_URL='http://10.0.0.99:9080/mjpeg'\n"

	envPath := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(envPath, []byte(envContent), 0o600); err != nil {
		t.Fatalf("failed to write temp .env: %v", err)
	}

	t.Setenv("WEB_ADDR", "")
	_ = os.Unsetenv("WEB_ADDR")
	t.Setenv("CAM_MJPEG_URL", "")
	_ = os.Unsetenv("CAM_MJPEG_URL")

	if err := loadEnvFile(envPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got := os.Getenv("CAM_IP"); got != "10.0.0.5" {
		t.Fatalf("expected existing env CAM_IP=10.0.0.5 to win, got %q", got)
	}
	if got := os.Getenv("WEB_ADDR"); got != ":8888" {
		t.Fatalf("expected WEB_ADDR=:8888, got %q", got)
	}
	if got := os.Getenv("CAM_MJPEG_URL"); got != "http://10.0.0.99:9080/mjpeg" {
		t.Fatalf("expected CAM_MJPEG_URL=http://10.0.0.99:9080/mjpeg, got %q", got)
	}
}

func TestHandleSnapshotNoFrame(t *testing.T) {
	monitor := &Monitor{}
	req := httptest.NewRequest(http.MethodGet, "/snapshot.jpg", nil)
	recorder := httptest.NewRecorder()

	monitor.handleSnapshot(recorder, req)

	if recorder.Code != http.StatusNoContent {
		t.Fatalf("expected status %d, got %d", http.StatusNoContent, recorder.Code)
	}
	if recorder.Body.Len() != 0 {
		t.Fatalf("expected empty response body, got %d bytes", recorder.Body.Len())
	}
}

func TestHandleSnapshotReturnsCopyOfLatestFrame(t *testing.T) {
	monitor := &Monitor{}
	frame := []byte{0xff, 0xd8, 0x01, 0xff, 0xd9}
	monitor.latestJPEG = append([]byte(nil), frame...)

	req := httptest.NewRequest(http.MethodGet, "/snapshot.jpg", nil)
	recorder := httptest.NewRecorder()
	monitor.handleSnapshot(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "image/jpeg" {
		t.Fatalf("expected Content-Type image/jpeg, got %q", got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control no-store, got %q", got)
	}
	if !bytes.Equal(recorder.Body.Bytes(), frame) {
		t.Fatalf("unexpected snapshot body: %v", recorder.Body.Bytes())
	}
}

func TestHandleStatusBeforeFirstAlert(t *testing.T) {
	monitor := &Monitor{cfg: CameraConfig{IP: "192.168.1.50"}}
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	recorder := httptest.NewRecorder()

	monitor.handleStatus(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("expected Content-Type application/json, got %q", got)
	}
	body := recorder.Body.String()
	if !bytes.Contains(recorder.Body.Bytes(), []byte(`"last_alert_time":"Never"`)) {
		t.Fatalf("expected Never for last alert before first alert, got %s", body)
	}
}
