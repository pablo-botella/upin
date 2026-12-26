// Package upin, Utilities for Private Infrastructure and Names, is a private
// PKI toolkit. It gathers the certificate chores of a self-hosted HTTPS
// server: creating a private CA, issuing the server certificate it signs and
// keeping it across runs, creating and signing certificate requests, listing,
// describing and checking certificates from files, running servers and the
// system, installing the CA in the operating system trust store, editing the
// hosts file and, on Windows, listing, picking and exporting certificates
// from the certificate store. It uses the standard library only.
package upin

// The docs are composed from _mkskill/ — edit the sources there, then:
//go:generate go run github.com/pablo-botella/mkskill/cmd/mkskill@latest -q build
//go:generate go run github.com/pablo-botella/mkskill/cmd/mkskill@latest -q -vbuild
