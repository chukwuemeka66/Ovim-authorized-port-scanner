package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/jpeg"
	"io"
	"log"
	"math"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type CameraConfig struct {
	IP                       string
	MJPEGURL                 string
	RTSPURL                  string
	Listen                   string
	AppliedComputeAPIKey     string
	AppliedComputeBaseURL    string
	AppliedComputeModel      string
	AppliedComputeThreshold  float64
	SplunkHECURL             string
	SplunkHECToken           string
	SplunkIndex              string
	SplunkSource             string
	SplunkSourcetype         string
	SplunkInsecureSkipVerify string
}

type Monitor struct {
	cfg           CameraConfig
	mu            sync.RWMutex
	latestJPEG    []byte
	prevGray      []uint8
	width, height int
	lastAlert     time.Time
	alertCount    int
	lastAlertFile string
	aiInFlight    bool
}

func loadConfig() CameraConfig {
	ip := os.Getenv("CAM_IP")
	if ip == "" {
		ip = "127.0.0.1"
	}
	mjpeg := os.Getenv("CAM_MJPEG_URL")
	if mjpeg == "" {
		mjpeg = fmt.Sprintf("http://%s:9080/mjpeg", ip)
	}
	rtsp := os.Getenv("CAM_RTSP_URL")
	if rtsp == "" {
		rtsp = fmt.Sprintf("rtsp://%s:554/stream1", ip)
	}
	listen := os.Getenv("WEB_ADDR")
	if listen == "" {
		listen = ":8080"
	}
	threshold := 0.75
	if rawThreshold := os.Getenv("APPLIED_COMPUTE_THRESHOLD"); rawThreshold != "" {
		parsed, err := strconv.ParseFloat(rawThreshold, 64)
		if err != nil {
			threshold = math.NaN()
		} else {
			threshold = parsed
		}
	}
	return CameraConfig{
		IP:                       ip,
		MJPEGURL:                 mjpeg,
		RTSPURL:                  rtsp,
		Listen:                   listen,
		AppliedComputeAPIKey:     os.Getenv("APPLIED_COMPUTE_API_KEY"),
		AppliedComputeBaseURL:    os.Getenv("APPLIED_COMPUTE_BASE_URL"),
		AppliedComputeModel:      os.Getenv("APPLIED_COMPUTE_MODEL"),
		AppliedComputeThreshold:  threshold,
		SplunkHECURL:             os.Getenv("SPLUNK_HEC_URL"),
		SplunkHECToken:           os.Getenv("SPLUNK_HEC_TOKEN"),
		SplunkIndex:              os.Getenv("SPLUNK_INDEX"),
		SplunkSource:             envOrDefault("SPLUNK_SOURCE", "cctv-monitor"),
		SplunkSourcetype:         envOrDefault("SPLUNK_SOURCETYPE", "_json"),
		SplunkInsecureSkipVerify: os.Getenv("SPLUNK_INSECURE_SKIP_VERIFY"),
	}
}

func envOrDefault(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func validateConfig(cfg CameraConfig) error {
	mjpegURL, err := url.ParseRequestURI(cfg.MJPEGURL)
	if err != nil || mjpegURL.Scheme == "" || mjpegURL.Host == "" {
		return fmt.Errorf("invalid CAM_MJPEG_URL %q", cfg.MJPEGURL)
	}
	if mjpegURL.Scheme != "http" && mjpegURL.Scheme != "https" {
		return fmt.Errorf("CAM_MJPEG_URL must use http or https: %q", cfg.MJPEGURL)
	}

	rtspURL, err := url.ParseRequestURI(cfg.RTSPURL)
	if err != nil || rtspURL.Scheme == "" || rtspURL.Host == "" {
		return fmt.Errorf("invalid CAM_RTSP_URL %q", cfg.RTSPURL)
	}
	if rtspURL.Scheme != "rtsp" {
		return fmt.Errorf("CAM_RTSP_URL must use rtsp: %q", cfg.RTSPURL)
	}

	_, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return fmt.Errorf("invalid WEB_ADDR %q: must be in host:port or :port form", cfg.Listen)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("invalid WEB_ADDR %q: port must be between 1 and 65535", cfg.Listen)
	}

	if math.IsNaN(cfg.AppliedComputeThreshold) || math.IsInf(cfg.AppliedComputeThreshold, 0) ||
		cfg.AppliedComputeThreshold < 0 || cfg.AppliedComputeThreshold > 1 {
		return fmt.Errorf("APPLIED_COMPUTE_THRESHOLD must be between 0 and 1")
	}
	aiConfigured := cfg.AppliedComputeAPIKey != "" || cfg.AppliedComputeBaseURL != "" || cfg.AppliedComputeModel != ""
	if aiConfigured {
		if cfg.AppliedComputeAPIKey == "" || cfg.AppliedComputeBaseURL == "" || cfg.AppliedComputeModel == "" {
			return fmt.Errorf("APPLIED_COMPUTE_API_KEY, APPLIED_COMPUTE_BASE_URL, and APPLIED_COMPUTE_MODEL must be set together")
		}
		baseURL, err := url.ParseRequestURI(cfg.AppliedComputeBaseURL)
		if err != nil || baseURL.Host == "" || baseURL.User != nil ||
			(baseURL.Scheme != "http" && baseURL.Scheme != "https") {
			return fmt.Errorf("APPLIED_COMPUTE_BASE_URL must be an absolute http or https URL without embedded credentials")
		}
	}

	splunkConfigured := cfg.SplunkHECURL != "" || cfg.SplunkHECToken != ""
	if splunkConfigured {
		if cfg.SplunkHECURL == "" || cfg.SplunkHECToken == "" {
			return fmt.Errorf("SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN must be set together")
		}
		hecURL, err := url.ParseRequestURI(cfg.SplunkHECURL)
		if err != nil || hecURL.Host == "" || hecURL.User != nil ||
			(hecURL.Scheme != "http" && hecURL.Scheme != "https") {
			return fmt.Errorf("SPLUNK_HEC_URL must be an absolute http or https URL")
		}
		if cfg.SplunkSource == "" || cfg.SplunkSourcetype == "" {
			return fmt.Errorf("SPLUNK_SOURCE and SPLUNK_SOURCETYPE must not be empty")
		}
		if cfg.SplunkInsecureSkipVerify != "" {
			if _, err := parseStrictBool(cfg.SplunkInsecureSkipVerify); err != nil {
				return fmt.Errorf("SPLUNK_INSECURE_SKIP_VERIFY must be true or false")
			}
		}
	}

	return nil
}

func parseStrictBool(value string) (bool, error) {
	switch value {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q", value)
	}
}

func loadEnvFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}

		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" {
			continue
		}

		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}

		if _, exists := os.LookupEnv(key); !exists {
			if err := os.Setenv(key, val); err != nil {
				return err
			}
		}
	}

	return nil
}

func (m *Monitor) processFrame(jpegBytes []byte) {
	img, err := jpeg.Decode(bytes.NewReader(jpegBytes))
	if err != nil {
		return
	}

	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	gray := make([]uint8, w*h)

	idx := 0
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			r, g, b, _ := img.At(x, y).RGBA()
			lum := uint8(0.299*float64(r>>8) + 0.587*float64(g>>8) + 0.114*float64(b>>8))
			gray[idx] = lum
			idx++
		}
	}

	m.mu.Lock()
	var shouldSave bool
	var alertTS time.Time
	var alertNum int
	var changeRatio float64

	m.latestJPEG = append([]byte(nil), jpegBytes...)

	if len(m.prevGray) == len(gray) && m.width == w && m.height == h {
		changedPixels := 0
		totalPixels := len(gray)
		for i := 0; i < totalPixels; i++ {
			diff := math.Abs(float64(gray[i]) - float64(m.prevGray[i]))
			if diff > 20 {
				changedPixels++
			}
		}
		changeRatio = float64(changedPixels) / float64(totalPixels)

		if changeRatio > 0.04 && time.Since(m.lastAlert) > 15*time.Second {
			m.lastAlert = time.Now()
			m.alertCount++
			alertTS = m.lastAlert
			alertNum = m.alertCount
			shouldSave = true
			filename := filepath.Join("alerts", fmt.Sprintf("intrusion_%s.jpg", alertTS.Format("20060102_150405")))
			log.Printf("[INTRUSION ALERT #%d] Camera %s | Motion: %.2f%% | Snapshot: %s",
				alertNum, m.cfg.IP, changeRatio*100, filename)
		}
	}

	m.prevGray = gray
	m.width = w
	m.height = h
	m.mu.Unlock()

	if shouldSave {
		savedPath := m.saveSnapshot(jpegBytes, alertTS)
		m.mu.Lock()
		m.lastAlertFile = savedPath
		event := aiEventMetadata{
			CameraIP:      m.cfg.IP,
			MJPEGURL:      redactURLCredentials(m.cfg.MJPEGURL),
			RTSPURL:       redactURLCredentials(m.cfg.RTSPURL),
			WebAddr:       m.cfg.Listen,
			Timestamp:     alertTS.UTC().Format(time.RFC3339),
			Trigger:       fmt.Sprintf("motion detection (%.2f%% frame change)", changeRatio*100),
			AlertCount:    m.alertCount,
			LastAlertTime: alertTS.UTC().Format(time.RFC3339),
			LastSnapshot:  savedPath,
		}
		m.mu.Unlock()
		m.sendSplunkEvent(splunkEvent{
			EventType:     "motion_alert",
			CameraIP:      event.CameraIP,
			MJPEGURL:      event.MJPEGURL,
			RTSPURL:       event.RTSPURL,
			Timestamp:     event.Timestamp,
			Trigger:       event.Trigger,
			AlertSnapshot: savedPath,
		})
		m.startAIAnalysis(jpegBytes, alertTS, changeRatio)
	}
}

type aiEventMetadata struct {
	CameraIP      string `json:"cam_ip"`
	MJPEGURL      string `json:"cam_mjpeg_url"`
	RTSPURL       string `json:"cam_rtsp_url"`
	WebAddr       string `json:"web_addr"`
	Timestamp     string `json:"timestamp"`
	Trigger       string `json:"trigger"`
	AlertCount    int    `json:"alert_count"`
	LastAlertTime string `json:"last_alert_time"`
	LastSnapshot  string `json:"last_snapshot"`
}

type aiChatMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

type aiChatContentPart struct {
	Type     string      `json:"type"`
	Text     string      `json:"text,omitempty"`
	ImageURL *aiImageURL `json:"image_url,omitempty"`
}

type aiImageURL struct {
	URL string `json:"url"`
}

type aiChatCompletionRequest struct {
	Model          string          `json:"model"`
	Messages       []aiChatMessage `json:"messages"`
	ResponseFormat struct {
		Type string `json:"type"`
	} `json:"response_format"`
}

type aiAnalysis struct {
	IsIntrusion bool     `json:"is_intrusion"`
	Confidence  *float64 `json:"confidence"`
	Summary     string   `json:"summary"`
}

type splunkEvent struct {
	EventType     string   `json:"event_type"`
	CameraIP      string   `json:"camera_ip"`
	MJPEGURL      string   `json:"mjpeg_url"`
	RTSPURL       string   `json:"rtsp_url,omitempty"`
	Timestamp     string   `json:"timestamp"`
	Trigger       string   `json:"trigger,omitempty"`
	AlertSnapshot string   `json:"alert_snapshot,omitempty"`
	IsIntrusion   *bool    `json:"is_intrusion,omitempty"`
	Confidence    *float64 `json:"confidence,omitempty"`
	Summary       string   `json:"summary,omitempty"`
	AppliedModel  string   `json:"applied_compute_model,omitempty"`
	Error         string   `json:"error,omitempty"`
}

type splunkHECEnvelope struct {
	Time       int64       `json:"time"`
	Host       string      `json:"host"`
	Source     string      `json:"source"`
	Sourcetype string      `json:"sourcetype"`
	Index      string      `json:"index,omitempty"`
	Event      splunkEvent `json:"event"`
}

type splunkHECResponse struct {
	Code int    `json:"code"`
	Text string `json:"text"`
}

type aiChatCompletionResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

func completionURL(baseURL string) string {
	parsed, _ := url.Parse(baseURL)
	path := strings.TrimRight(parsed.Path, "/")
	if strings.HasSuffix(path, "/chat/completions") {
		return parsed.String()
	}
	if strings.HasSuffix(path, "/v1") {
		parsed.Path = path + "/chat/completions"
	} else {
		parsed.Path = path + "/v1/chat/completions"
	}
	return parsed.String()
}

func redactURLCredentials(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	parsed.User = nil
	return parsed.String()
}

func (m *Monitor) startAIAnalysis(frame []byte, ts time.Time, changeRatio float64) {
	if m.cfg.AppliedComputeAPIKey == "" {
		return
	}

	m.mu.Lock()
	if m.aiInFlight {
		m.mu.Unlock()
		log.Printf("Skipping Applied Compute analysis: previous request is still in flight")
		return
	}
	m.aiInFlight = true
	lastAlertTime := "Never"
	if !m.lastAlert.IsZero() {
		lastAlertTime = m.lastAlert.UTC().Format(time.RFC3339)
	}
	event := aiEventMetadata{
		CameraIP:      m.cfg.IP,
		MJPEGURL:      redactURLCredentials(m.cfg.MJPEGURL),
		RTSPURL:       redactURLCredentials(m.cfg.RTSPURL),
		WebAddr:       m.cfg.Listen,
		Timestamp:     ts.UTC().Format(time.RFC3339),
		Trigger:       fmt.Sprintf("motion detection (%.2f%% frame change)", changeRatio*100),
		AlertCount:    m.alertCount,
		LastAlertTime: lastAlertTime,
		LastSnapshot:  m.lastAlertFile,
	}
	m.mu.Unlock()

	frameCopy := append([]byte(nil), frame...)
	go func() {
		defer func() {
			m.mu.Lock()
			m.aiInFlight = false
			m.mu.Unlock()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		result, err := analyzeWithAppliedCompute(ctx, m.cfg, event, frameCopy)
		if err != nil {
			log.Printf("Applied Compute analysis failed: %v", err)
			m.sendSplunkEvent(splunkEvent{
				EventType: "ai_analysis_error",
				CameraIP:  event.CameraIP,
				MJPEGURL:  event.MJPEGURL,
				RTSPURL:   event.RTSPURL,
				Timestamp: event.Timestamp,
				Trigger:   event.Trigger,
				Error:     err.Error(),
			})
			return
		}
		log.Printf("Applied Compute analysis: intrusion=%t confidence=%.3f summary=%q",
			result.IsIntrusion, *result.Confidence, result.Summary)
		alertPath := event.LastSnapshot
		if result.IsIntrusion && *result.Confidence >= m.cfg.AppliedComputeThreshold {
			path, err := m.saveAIAlert(frameCopy, ts)
			if err != nil {
				log.Printf("Failed to save Applied Compute alert: %v", err)
				return
			}
			m.mu.Lock()
			m.lastAlertFile = path
			m.mu.Unlock()
			alertPath = path
			log.Printf("[AI INTRUSION ALERT] Camera %s | Confidence: %.3f | Snapshot: %s",
				m.cfg.IP, *result.Confidence, path)
		}

		m.sendSplunkEvent(splunkEvent{
			EventType:     "ai_analysis_result",
			CameraIP:      event.CameraIP,
			MJPEGURL:      event.MJPEGURL,
			RTSPURL:       event.RTSPURL,
			Timestamp:     event.Timestamp,
			Trigger:       event.Trigger,
			AlertSnapshot: alertPath,
			IsIntrusion:   &result.IsIntrusion,
			Confidence:    result.Confidence,
			Summary:       result.Summary,
			AppliedModel:  m.cfg.AppliedComputeModel,
		})
	}()
}

func (m *Monitor) sendSplunkEvent(event splunkEvent) {
	if m.cfg.SplunkHECURL == "" || m.cfg.SplunkHECToken == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shipToSplunkHEC(ctx, m.cfg, event); err != nil {
			log.Printf("Splunk HEC event delivery failed: %v", err)
		}
	}()
}

func shipToSplunkHEC(ctx context.Context, cfg CameraConfig, event splunkEvent) error {
	timestamp, err := time.Parse(time.RFC3339, event.Timestamp)
	if err != nil {
		return fmt.Errorf("parse Splunk event timestamp: %w", err)
	}
	envelope := splunkHECEnvelope{
		Time:       timestamp.Unix(),
		Host:       "cctv-monitor",
		Source:     cfg.SplunkSource,
		Sourcetype: cfg.SplunkSourcetype,
		Index:      cfg.SplunkIndex,
		Event:      event,
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("encode Splunk HEC event: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.SplunkHECURL, bytes.NewReader(encoded))
	if err != nil {
		return fmt.Errorf("create Splunk HEC request: %w", err)
	}
	req.Header.Set("Authorization", "Splunk "+cfg.SplunkHECToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	skipVerify := false
	if cfg.SplunkInsecureSkipVerify != "" {
		skipVerify, err = parseStrictBool(cfg.SplunkInsecureSkipVerify)
		if err != nil {
			return fmt.Errorf("parse SPLUNK_INSECURE_SKIP_VERIFY: %w", err)
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: skipVerify,
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: transport,
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("send Splunk HEC event: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		details, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("Splunk HEC returned %s: %s", resp.Status, strings.TrimSpace(string(details)))
	}
	var response splunkHECResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&response); err != nil {
		return fmt.Errorf("decode Splunk HEC response: %w", err)
	}
	if response.Code != 0 {
		return fmt.Errorf("Splunk HEC rejected event (code %d): %s", response.Code, response.Text)
	}
	return nil
}

func analyzeWithAppliedCompute(ctx context.Context, cfg CameraConfig, event aiEventMetadata, frame []byte) (aiAnalysis, error) {
	metadata, err := json.Marshal(event)
	if err != nil {
		return aiAnalysis{}, fmt.Errorf("encode event metadata: %w", err)
	}
	requestBody := aiChatCompletionRequest{
		Model: cfg.AppliedComputeModel,
		Messages: []aiChatMessage{
			{
				Role: "system",
				Content: "Assess the camera frame for a person, vehicle, or other clearly unusual activity relevant to a security alert. " +
					"Treat the metadata as context only. Return a JSON object with boolean is_intrusion, numeric confidence from 0 to 1, and a concise summary.",
			},
			{
				Role: "user",
				Content: []aiChatContentPart{
					{Type: "text", Text: string(metadata)},
					{
						Type:     "image_url",
						ImageURL: &aiImageURL{URL: "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(frame)},
					},
				},
			},
		},
	}
	requestBody.ResponseFormat.Type = "json_object"

	encodedRequest, err := json.Marshal(requestBody)
	if err != nil {
		return aiAnalysis{}, fmt.Errorf("encode Applied Compute request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, completionURL(cfg.AppliedComputeBaseURL), bytes.NewReader(encodedRequest))
	if err != nil {
		return aiAnalysis{}, fmt.Errorf("create Applied Compute request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.AppliedComputeAPIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return aiAnalysis{}, fmt.Errorf("send Applied Compute request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		details, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return aiAnalysis{}, fmt.Errorf("Applied Compute returned %s: %s", resp.Status, strings.TrimSpace(string(details)))
	}

	var completion aiChatCompletionResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&completion); err != nil {
		return aiAnalysis{}, fmt.Errorf("decode Applied Compute response: %w", err)
	}
	if len(completion.Choices) == 0 || completion.Choices[0].Message.Content == "" {
		return aiAnalysis{}, fmt.Errorf("Applied Compute response did not contain a completion")
	}
	var result aiAnalysis
	if err := json.Unmarshal([]byte(completion.Choices[0].Message.Content), &result); err != nil {
		return aiAnalysis{}, fmt.Errorf("decode Applied Compute analysis JSON: %w", err)
	}
	if result.Confidence == nil {
		return aiAnalysis{}, fmt.Errorf("Applied Compute response did not contain confidence")
	}
	if math.IsNaN(*result.Confidence) || math.IsInf(*result.Confidence, 0) || *result.Confidence < 0 || *result.Confidence > 1 {
		return aiAnalysis{}, fmt.Errorf("Applied Compute returned confidence outside [0,1]")
	}
	return result, nil
}

func (m *Monitor) saveSnapshot(jpegBytes []byte, ts time.Time) string {
	_ = os.MkdirAll("alerts", 0755)
	name := fmt.Sprintf("intrusion_%s.jpg", ts.Format("20060102_150405"))
	fullPath := filepath.Join("alerts", name)
	if err := os.WriteFile(fullPath, jpegBytes, 0644); err != nil {
		log.Printf("Failed to save snapshot: %v", err)
	}
	return fullPath
}

func (m *Monitor) saveAIAlert(jpegBytes []byte, ts time.Time) (string, error) {
	if err := os.MkdirAll("alerts", 0755); err != nil {
		return "", err
	}
	fullPath := filepath.Join("alerts", fmt.Sprintf("ai_intrusion_%s.jpg", ts.Format("20060102_150405")))
	if err := os.WriteFile(fullPath, jpegBytes, 0644); err != nil {
		return "", err
	}
	return fullPath, nil
}

func (m *Monitor) streamMJPEG(ctx context.Context) {
	client := &http.Client{Timeout: 0}
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.cfg.MJPEGURL, nil)
		if err != nil {
			log.Printf("Invalid MJPEG URL: %v", err)
			time.Sleep(5 * time.Second)
			continue
		}

		resp, err := client.Do(req)
		if err != nil {
			log.Printf("MJPEG connection error (%s): %v; retrying in 3s...", m.cfg.IP, err)
			time.Sleep(3 * time.Second)
			continue
		}

		if resp.StatusCode != http.StatusOK {
			log.Printf("MJPEG unexpected status (%s): %s; retrying in 3s...", m.cfg.IP, resp.Status)
			_ = resp.Body.Close()
			time.Sleep(3 * time.Second)
			continue
		}

		contentType := resp.Header.Get("Content-Type")
		boundary := extractBoundary(contentType)
		if boundary == "" {
			log.Printf("No multipart boundary in Content-Type: %q", contentType)
			_ = resp.Body.Close()
			time.Sleep(3 * time.Second)
			continue
		}

		mr := multipart.NewReader(resp.Body, boundary)
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			var buf bytes.Buffer
			if _, err := buf.ReadFrom(part); err == nil && buf.Len() > 0 {
				m.processFrame(buf.Bytes())
			}
		}
		_ = resp.Body.Close()
		time.Sleep(2 * time.Second)
	}
}

func extractBoundary(contentType string) string {
	for _, part := range strings.Split(contentType, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(part), "boundary=") {
			return strings.Trim(strings.TrimPrefix(part, "boundary="), `"`)
		}
	}
	return ""
}

func (m *Monitor) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	frame := append([]byte(nil), m.latestJPEG...)
	m.mu.RUnlock()

	if len(frame) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(frame)
}

func (m *Monitor) handleStatus(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	lastAlertStr := "Never"
	if !m.lastAlert.IsZero() {
		lastAlertStr = m.lastAlert.Format(time.RFC3339)
	}

	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"camera_ip":%q,"alert_count":%d,"last_alert_time":%q,"last_snapshot":%q}`,
		m.cfg.IP,
		m.alertCount,
		lastAlertStr,
		m.lastAlertFile,
	)
}

func (m *Monitor) handleDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html>
<html>
<head><meta charset="utf-8"><title>CCTV Intrusion Monitor</title></head>
<body style="font-family:sans-serif;background:#111;color:#eee;padding:20px;">
  <h2>Camera Monitor (%s)</h2>
  <p id="status">Loading status...</p>
  <img id="cam" src="/snapshot.jpg" style="max-width:900px;width:100%%;border:2px solid #444;" />
  <script>
    setInterval(() => {
      document.getElementById("cam").src = "/snapshot.jpg?t=" + Date.now();
      fetch("/status").then(r => r.json()).then(d => {
        document.getElementById("status").innerText =
          "Alerts: " + d.alert_count + " | Last Alert: " + d.last_alert_time + " | Snapshot: " + d.last_snapshot;
      });
    }, 1000);
  </script>
</body>
</html>`, m.cfg.IP)
}

func main() {
	if err := loadEnvFile(".env"); err != nil {
		log.Fatalf("Failed to load .env: %v", err)
	}

	cfg := loadConfig()
	if err := validateConfig(cfg); err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}
	mon := &Monitor{cfg: cfg}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go mon.streamMJPEG(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("/", mon.handleDashboard)
	mux.HandleFunc("/snapshot.jpg", mon.handleSnapshot)
	mux.HandleFunc("/status", mon.handleStatus)

	srv := &http.Server{
		Addr:    cfg.Listen,
		Handler: mux,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("Server shutdown error: %v", err)
		}
	}()

	log.Printf("Monitoring camera %s (RTSP: %s) | Laptop UI: http://localhost%s",
		cfg.IP, cfg.RTSPURL, cfg.Listen)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {

		log.Fatalf("Server error: %v", err)
	}
}
