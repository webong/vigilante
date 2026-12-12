// Package extlib loads and binds the pinned ext_ledger C library via purego
// (github.com/webong/ext/pkg/ext-go/cengine/library) so Vigilante runs with
// CGO_ENABLED=0 across Linux, macOS, and Windows.
//
// Resolution order:
//  1. EXT_LEDGER_LIBRARY environment variable (explicit shared-library path)
//  2. Embedded shared library provided at build time (-tags ext_ledger_embedded)
//  3. Local cache or SHA-256 verified download from the pinned ext_ledger.citation.json
//
//go:generate go run ./gen
package extlib

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/webong/ext/pkg/ext-go/cengine/fetch"
	cledger "github.com/webong/ext/pkg/ext-go/cengine/ledger"
	"github.com/webong/ext/pkg/ext-go/cengine/library"
	_ "github.com/webong/vigilante/internal/extlib/embedded"
)

//go:embed ext_ledger.citation.json
var citationJSON []byte

var (
	ledgerOnce sync.Once
	ledgerLib  *cledger.Library
	ledgerErr  error
)

// OpenLedger opens and binds the pinned ext_ledger native library once per process.
func OpenLedger(ctx context.Context) (*cledger.Library, error) {
	ledgerOnce.Do(func() {
		native, err := openNativeLedger(ctx)
		if err != nil {
			ledgerErr = err
			return
		}
		ledgerLib, ledgerErr = cledger.Bind(native)
	})
	return ledgerLib, ledgerErr
}

// OpenStore opens a C ledger NativeStore ("memory" when graphFile is empty,
// "file" otherwise).
func OpenStore(ctx context.Context, graphFile string) (*cledger.NativeStore, error) {
	lib, err := OpenLedger(ctx)
	if err != nil {
		return nil, err
	}
	backend := "memory"
	if graphFile != "" {
		backend = "file"
	}
	return lib.OpenStore(ctx, backend, graphFile, cledger.Options{})
}

// OpenGraph opens a C ledger NativeStore and attaches a system recorder Graph.
func OpenGraph(ctx context.Context, graphFile string) (*cledger.Graph, error) {
	store, err := OpenStore(ctx, graphFile)
	if err != nil {
		return nil, err
	}
	g, err := cledger.NewGraph(ctx, store)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	return g, nil
}

func openNativeLedger(ctx context.Context) (*library.Library, error) {
	if explicit := strings.TrimSpace(os.Getenv("EXT_LEDGER_LIBRARY")); explicit != "" {
		return library.Open(explicit)
	}
	if lib, err := library.OpenProvided("ext_ledger", ""); err == nil {
		return lib, nil
	} else if !errors.Is(err, library.ErrNotProvided) {
		return nil, err
	}
	path, err := ensureCachedShared(ctx)
	if err != nil {
		return nil, err
	}
	return library.Open(path)
}

func ensureCachedShared(ctx context.Context) (string, error) {
	citation, err := library.ParseCitation(citationJSON)
	if err != nil {
		return "", fmt.Errorf("extlib: parse citation: %w", err)
	}
	target := runtime.GOOS + "/" + runtime.GOARCH
	selections, err := fetch.Plan(citation, []string{fetch.PureGo}, []string{target})
	if err != nil {
		return "", fmt.Errorf("extlib: plan %s: %w", target, err)
	}
	asset := selections[0].Asset
	if asset.Drivers.PureGo == nil {
		return "", fmt.Errorf("extlib: no purego shared library for %s", target)
	}
	sharedRel := asset.Drivers.PureGo.Shared
	sharedFile := path.Base(sharedRel)

	cacheRoot, err := os.UserCacheDir()
	if err != nil {
		cacheRoot = os.TempDir()
	}
	destDir := filepath.Join(cacheRoot, "ext-go", "library", citation.Library, asset.SHA256)
	destPath := filepath.Join(destDir, sharedFile)
	if st, err := os.Stat(destPath); err == nil && st.Size() > 0 {
		return destPath, nil
	}

	archiveBytes, err := fetchVerifiedArchive(ctx, asset)
	if err != nil {
		return "", err
	}
	sharedBytes, err := extractFileFromTarGz(archiveBytes, asset.Root, sharedRel)
	if err != nil {
		return "", fmt.Errorf("extlib: extract %s: %w", sharedRel, err)
	}

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(destDir, ".ext-ledger-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(sharedBytes); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return destPath, nil
}

func fetchVerifiedArchive(ctx context.Context, asset library.Asset) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dlCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, asset.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("extlib: download %s: %w", asset.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("extlib: download %s: status %d", asset.URL, resp.StatusCode)
	}
	const maxBytes = 64 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("extlib: archive exceeds %d bytes", maxBytes)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != asset.SHA256 {
		return nil, fmt.Errorf("extlib: sha256 mismatch for %s", asset.URL)
	}
	return data, nil
}

func extractFileFromTarGz(archive []byte, root, wantRel string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	want := path.Clean(wantRel)
	if root != "" {
		want = path.Clean(path.Join(root, wantRel))
	}

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if name == want {
			return io.ReadAll(io.LimitReader(tr, 64<<20))
		}
	}
	return nil, fmt.Errorf("file %q not found in archive", want)
}
