// Command gen fetches the pinned ext_ledger shared library for the selected
// target(s) into internal/extlib/embedded so release builds embed it with
// -tags ext_ledger_embedded and CGO_ENABLED=0.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/webong/ext/pkg/ext-go/cengine/fetch"
	"github.com/webong/ext/pkg/ext-go/cengine/library"
)

func main() {
	defaultTarget := strings.TrimSpace(os.Getenv("TARGET"))
	if defaultTarget == "" {
		goos := strings.TrimSpace(os.Getenv("GOOS"))
		goarch := strings.TrimSpace(os.Getenv("GOARCH"))
		if goos != "" && goarch != "" {
			defaultTarget = goos + "/" + goarch
		} else {
			defaultTarget = runtime.GOOS + "/" + runtime.GOARCH
		}
	}

	targetFlag := flag.String("target", defaultTarget, `Comma-separated GOOS/GOARCH targets or "all"`)
	outDir := flag.String("out", "embedded", "Output package directory relative to internal/extlib")
	citationPath := flag.String("citation", "ext_ledger.citation.json", "Path to ext_ledger.citation.json")
	flag.Parse()

	citation, err := library.ReadCitation(*citationPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetch-ledger: read citation: %v\n", err)
		os.Exit(1)
	}

	var targets []string
	if strings.EqualFold(strings.TrimSpace(*targetFlag), "all") {
		seen := map[string]bool{}
		for _, a := range citation.Assets {
			for _, t := range a.Targets {
				if !seen[t] {
					seen[t] = true
					targets = append(targets, t)
				}
			}
		}
	} else {
		for _, t := range strings.Split(*targetFlag, ",") {
			t = strings.TrimSpace(t)
			if t != "" {
				targets = append(targets, t)
			}
		}
	}

	dir, err := filepath.Abs(*outDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetch-ledger: %v\n", err)
		os.Exit(1)
	}
	if err := fetch.Fetch(context.Background(), fetch.Options{
		Citation: citation,
		Drivers:  []string{fetch.PureGo},
		Targets:  targets,
		Dir:      dir,
		Package:  "embedded",
	}); err != nil {
		fmt.Fprintf(os.Stderr, "fetch-ledger: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("embedded ext_ledger %s for %s into %s\n", citation.Version, strings.Join(targets, ", "), dir)
}
