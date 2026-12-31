//go:build !darwin || !cgo

package main

import (
	"crypto/tls"
	"errors"
)

func keychainCertificate(string) (tls.Certificate, error) {
	return tls.Certificate{}, errors.New("-identity needs the macOS Keychain and a build with cgo; use -cert and -key")
}
