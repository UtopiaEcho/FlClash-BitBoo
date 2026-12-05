package xhttp

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestBitBooBpskV2(t *testing.T) {
	var salt [32]byte
	for i := 0; i < 32; i++ {
		salt[i] = byte(i)
	}
	mat := append([]byte("hk0110hk"), salt[:]...)
	got := blake3DeriveKey32([]byte(bitbooBpskV2Context), mat)
	wantHex := "d2346f29d2b35dc3af25d6315201434771bbee7d0d56a6ecf73b36f1fdd27a2e"
	if hex.EncodeToString(got[:]) != wantHex {
		t.Fatalf("blake3DeriveKey32 mismatch: got %s, want %s", hex.EncodeToString(got[:]), wantHex)
	}

	cfg := &Config{
		Path: "/hk_login_01",
		Host: "api.xfungame.cn",
		Headers: map[string]string{
			"auth-psk": "hk0110hk",
		},
	}
	if p := cfg.NormalizedPath(); p != "/hk_login_01/" {
		t.Fatalf("NormalizedPath = %q, want /hk_login_01/", p)
	}
	h := cfg.GetRequestHeader()
	if h.Get("auth-psk") != "" {
		t.Fatalf("expected raw auth-psk header to be stripped, got %q", h.Get("auth-psk"))
	}
	sig := h.Get("x-bt-sig")
	if len(sig) != 80 {
		t.Fatalf("expected 80-char x-bt-sig, got len=%d (%q)", len(sig), sig)
	}
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(raw) != 59 {
		t.Fatalf("invalid x-bt-sig base64: err=%v len=%d", err, len(raw))
	}
}
