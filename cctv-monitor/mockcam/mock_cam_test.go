package main

import (
	"bytes"
	"image/jpeg"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMockCamMJPEGEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(mjpegHandler))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/mjpeg")
	if err != nil {
		t.Fatalf("GET /mjpeg failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200 OK, got %d", resp.StatusCode)
	}

	mediaType, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("parse Content-Type: %v", err)
	}
	if mediaType != "multipart/x-mixed-replace" {
		t.Fatalf("expected multipart/x-mixed-replace, got %q", mediaType)
	}

	reader := multipart.NewReader(resp.Body, params["boundary"])
	part, err := reader.NextPart()
	if err != nil {
		t.Fatalf("read first MJPEG frame: %v", err)
	}
	defer part.Close()

	if got := part.Header.Get("Content-Type"); got != "image/jpeg" {
		t.Fatalf("expected image/jpeg frame, got %q", got)
	}

	frame, err := io.ReadAll(part)
	if err != nil {
		t.Fatalf("read JPEG frame: %v", err)
	}
	if _, err := jpeg.Decode(bytes.NewReader(frame)); err != nil {
		t.Fatalf("decode JPEG frame: %v", err)
	}
}
