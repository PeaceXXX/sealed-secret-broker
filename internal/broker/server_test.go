package broker

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPFlow(t *testing.T) {
	key, _ := GenerateMasterKey()
	b, _ := New(key)
	srv := httptest.NewServer((&Server{B: b}).Handler())
	defer srv.Close()

	create := map[string]any{
		"id": "api-key", "plaintext": "sk-live-123",
		"policy": map[string]any{
			"tenant": "acme", "allowed_measurements": []string{meas},
			"min_tcb_version": 7, "max_evidence_age_seconds": 120,
		},
	}
	body, _ := json.Marshal(create)
	resp, err := http.Post(srv.URL+"/v1/secrets", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %v %v", resp.StatusCode, err)
	}
	resp.Body.Close()

	ev, _ := json.Marshal(Evidence{Tenant: "acme", Workload: "api", Measurement: meas,
		TCBVersion: 9, Nonce: "http-n1", IssuedAt: time.Now()})
	resp, err = http.Post(srv.URL+"/v1/secrets/api-key/release", "application/json", bytes.NewReader(ev))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("release: %v %v", resp.StatusCode, err)
	}
	var rel Release
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rel.Plaintext != "sk-live-123" {
		t.Fatalf("got %q", rel.Plaintext)
	}

	resp, err = http.Get(srv.URL + "/v1/audit")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("audit: %v %v", resp.StatusCode, err)
	}
	resp.Body.Close()
}
