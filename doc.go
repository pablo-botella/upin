// Package certkit gathers the certificate chores of a self-hosted HTTPS
// server: minting a private CA and the server certificate it signs, reusing
// both across runs, inspecting a certificate already in place, loading
// PKCS#12 files, installing the CA in the operating system trust store and,
// on Windows, picking and exporting certificates from the certificate store.
package certkit

// The docs are composed from _mkskill/ — edit the sources there, then:
//go:generate go run github.com/pablo-botella/mkskill/cmd/mkskill@latest -q build
//go:generate go run github.com/pablo-botella/mkskill/cmd/mkskill@latest -q -vbuild
