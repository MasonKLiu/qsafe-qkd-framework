package security

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"qsafe/pkg/kms"
	"qsafe/pkg/qkd004"
	"qsafe/pkg/qkd014"
)

func newFuzzServer(tb testing.TB) (*qkd014.Server, func()) {
	tb.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("SEC-FUZZ-01"))
	ksid, _, _ := link.OpenConnect(ctx, "SAE-A", "SAE-B", qkd004.QoS{KeyChunkSizeBytes: 32})
	kme := kms.NewKME(kms.DefaultPoolConfig("KME-FUZZ", "KME-PEER", "SAE-A", "SAE-B"), link, ksid, nil)
	kme.Start(ctx)
	return qkd014.NewServer(kme, nil), func() {
		kme.Stop()
		cancel()
	}
}

// SEC-FUZZ-01 (Deterministic Corpus): verifies all known adversarial ETSI 014 payloads
// return clean HTTP 400 Bad Request without panicking or allocating unbounded memory.
func TestQKD014MalformedPayloadCorpus(t *testing.T) {
	srv, cleanup := newFuzzServer(t)
	defer cleanup()

	cases := []struct {
		name     string
		path     string
		body     string
		wantCode int
	}{
		{"negative_number", "/api/v1/keys/SAE-B/enc_keys", `{"number":-5,"size":256}`, http.StatusBadRequest},
		{"huge_number_oom", "/api/v1/keys/SAE-B/enc_keys", `{"number":999999999,"size":256}`, http.StatusBadRequest},
		{"negative_size", "/api/v1/keys/SAE-B/enc_keys", `{"number":1,"size":-128}`, http.StatusBadRequest},
		{"unaligned_size", "/api/v1/keys/SAE-B/enc_keys", `{"number":1,"size":133}`, http.StatusBadRequest},
		{"broken_json", "/api/v1/keys/SAE-B/enc_keys", `{"number":1,`, http.StatusBadRequest},
		{"empty_dec_keys", "/api/v1/keys/SAE-A/dec_keys", `{"key_IDs":[]}`, http.StatusBadRequest},
		{"overlong_sae_id", "/api/v1/keys/" + strings.Repeat("A", 300) + "/enc_keys", `{"number":1,"size":256}`, http.StatusBadRequest},
	}

	for _, tc := range cases {
		req, err := http.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatalf("build req %s: %v", tc.name, err)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := newStatusRecorder()
		srv.ServeHTTP(rec, req)
		if rec.code != tc.wantCode {
			t.Fatalf("SEC-FUZZ-01 [%s]: got HTTP %d, want %d (body=%s)", tc.name, rec.code, tc.wantCode, rec.body.String())
		}
	}
}

// SEC-FUZZ-01 (Go Native Fuzzing Engine): run via:
//   go test -fuzz=FuzzQKD014Handlers -fuzztime=60s ./tests/security/...
func FuzzQKD014Handlers(f *testing.F) {
	srv, cleanup := newFuzzServer(f)
	defer cleanup()

	f.Add("SAE-SLAVE", "enc_keys", []byte(`{"number":1,"size":256}`))
	f.Add("SAE-SLAVE", "enc_keys", []byte(`{"number":999999999,"size":-1}`))
	f.Add("SAE-MASTER", "dec_keys", []byte(`{"key_IDs":[{"key_ID":"non-existent"}]}`))
	f.Add(strings.Repeat("X", 200), "enc_keys", []byte(`{invalid`))
	f.Add("SAE-\xff\xfe", "dec_keys", []byte(`{"key_IDs":[]}`))

	f.Fuzz(func(t *testing.T, saeID string, action string, body []byte) {
		if action != "enc_keys" && action != "dec_keys" {
			action = "enc_keys"
		}
		escapedSAE := url.PathEscape(saeID)
		req, err := http.NewRequest(http.MethodPost, "/api/v1/keys/"+escapedSAE+"/"+action, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		rec := newStatusRecorder()
		// Must NEVER panic for any fuzzed input.
		srv.ServeHTTP(rec, req)
		if rec.code < 200 || rec.code >= 600 {
			t.Fatalf("invalid HTTP status code: %d", rec.code)
		}
	})
}
