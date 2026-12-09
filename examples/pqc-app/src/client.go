package main

import (
	"crypto/mlkem"
	"crypto/sha512"
	"crypto/tls"
)

func config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024},
	}
}

func kem() {
	dk, _ := mlkem.GenerateKey768()
	_ = dk
	_ = sha512.New384()
}
