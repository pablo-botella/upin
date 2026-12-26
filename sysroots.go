package upin

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// ListSystemRoots lists the certificate authorities the system trusts, each
// one once. It only reads:
//
//   - On Windows, the Root stores of the machine and of the current user.
//     Windows adds some public roots only when it first needs them, so the
//     list may be shorter than what it accepts.
//   - On macOS, the system keychains, through the security tool. A root
//     marked there as not trusted is listed all the same.
//   - On Linux, the files Go reads, with SSL_CERT_FILE and SSL_CERT_DIR.
//
// To know whether one certificate is trusted, ask CheckCATrusted instead.
func ListSystemRoots() (*CertList, error) {
	list, err := listSystemRoots()
	if err != nil {
		return nil, err
	}
	list.unique()
	return list, nil
}

// listRootFiles reads the first of the files that exists, and all the
// folders, the way crypto/x509 does on Linux.
func listRootFiles(files, dirs []string) (*CertList, error) {
	list := &CertList{}
	add := func(path string, found *CertList, err error) {
		switch {
		case err != nil && !errors.Is(err, errNoCertificate):
			list.Skipped = append(list.Skipped, CertSkipped{"system:" + path, err})
		case err == nil:
			for _, e := range found.Entries {
				e.Source = "system:" + e.Source[len("file:"):]
				list.Entries = append(list.Entries, e)
			}
			for _, s := range found.Skipped {
				s.Source = "system:" + s.Source[len("file:"):]
				list.Skipped = append(list.Skipped, s)
			}
		}
	}
	read := false
	for _, path := range files {
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		read = true
		found, err := ListCertsInFile(path)
		add(path, found, err)
		break
	}
	for _, dir := range dirs {
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		read = true
		found, err := ListCertsInDir(filepath.Clean(dir))
		add(dir, found, err)
	}
	if !read {
		return nil, errors.New("no file or folder with the system roots was found")
	}
	return list, nil
}
