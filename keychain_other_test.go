//go:build !darwin || !cgo

package main

import (
	"strings"
	"testing"
)

func TestLoadCertificateFromIdentityNeedsKeychain(t *testing.T) {
	_, err := loadCertificate(certificateSource{identity: "clients-laptop"})
	if err == nil || !strings.Contains(err.Error(), "macOS Keychain") || !strings.Contains(err.Error(), "cgo") {
		t.Fatalf("err = %v", err)
	}
}
