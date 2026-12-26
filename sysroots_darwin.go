package upin

import (
	"errors"
	"fmt"
	"os/exec"
)

func listSystemRoots() (*CertList, error) {
	list := &CertList{}
	for _, keychain := range []string{
		"/System/Library/Keychains/SystemRootCertificates.keychain",
		"/Library/Keychains/System.keychain",
	} {
		out, err := exec.Command("security", "find-certificate", "-a", "-p", keychain).Output()
		if err != nil {
			return nil, fmt.Errorf("security find-certificate %s: %w", keychain, err)
		}
		found, err := parseCerts(out, "system:"+keychain)
		if errors.Is(err, errNoCertificate) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", keychain, err)
		}
		list.Entries = append(list.Entries, found.Entries...)
		list.Skipped = append(list.Skipped, found.Skipped...)
	}
	return list, nil
}
