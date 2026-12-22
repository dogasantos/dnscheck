// Command dnscheck reads a list of DNS resolvers and prints the ones that
// answer correctly. By default it prints one clean resolver per line, so it
// drops into a recon pipeline in place of the raw list.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	dnscheck "github.com/dogasantos/dnscheck/pkg/runner"
)

type options struct {
	listFile string
	probes   int
	minOK    float64
	gap      time.Duration
	workers  int
	timeout  time.Duration
	domain   string
	noNX     bool
	jsonOut  bool
	showAll  bool
	verbose  bool
}

func parseOptions() *options {
	o := &options{}
	flag.StringVar(&o.listFile, "l", "", "file with resolvers to check, one per line (default stdin)")
	flag.IntVar(&o.probes, "r", 10, "probes sent to each resolver")
	flag.Float64Var(&o.minOK, "min-success", 0.8, "share of probes a resolver must answer correctly (0-1)")
	flag.DurationVar(&o.gap, "gap", 150*time.Millisecond, "pause between probes to the same resolver")
	flag.IntVar(&o.workers, "w", 40, "concurrent workers")
	flag.DurationVar(&o.timeout, "timeout", 2*time.Second, "per-query timeout")
	flag.StringVar(&o.domain, "domain", "localtest.me", "wildcard domain whose labels resolve to 127.0.0.1")
	flag.BoolVar(&o.noNX, "no-nxdomain", false, "skip the NXDOMAIN hijack probe")
	flag.BoolVar(&o.jsonOut, "json", false, "print one JSON result per resolver")
	flag.BoolVar(&o.showAll, "all", false, "print all results, including failures")
	flag.BoolVar(&o.verbose, "v", false, "log progress to stderr")
	flag.Parse()
	return o
}

func readTargets(path string) ([]string, error) {
	in := os.Stdin
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		in = f
	}
	seen := map[string]bool{}
	var targets []string
	scanner := bufio.NewScanner(in)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		targets = append(targets, line)
	}
	return targets, scanner.Err()
}

func main() {
	o := parseOptions()

	targets, err := readTargets(o.listFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading targets: %v\n", err)
		os.Exit(1)
	}

	checker := dnscheck.New()
	checker.Probes = o.probes
	checker.MinSuccess = o.minOK
	checker.Gap = o.gap
	checker.Timeout = o.timeout
	checker.Domain = o.domain
	checker.CheckNX = !o.noNX

	if o.verbose {
		fmt.Fprintf(os.Stderr, "[+] dnscheck: %d resolvers, %d workers, %d probes each\n",
			len(targets), o.workers, o.probes)
	}

	targetsChan := make(chan string)
	results := make(chan dnscheck.Result)

	var workers sync.WaitGroup
	for i := 0; i < o.workers; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for target := range targetsChan {
				results <- checker.Check(target)
			}
		}()
	}

	go func() {
		for _, t := range targets {
			targetsChan <- t
		}
		close(targetsChan)
		workers.Wait()
		close(results)
	}()

	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	encoder := json.NewEncoder(out)

	var clean, total int
	for r := range results {
		total++
		if r.OK {
			clean++
		}
		if o.verbose && !r.OK {
			fmt.Fprintf(os.Stderr, "[!] %s: %s (%s)\n", r.Resolver, r.Verdict, r.Detail)
		}
		if o.jsonOut {
			if r.OK || o.showAll {
				_ = encoder.Encode(r)
			}
		} else if r.OK || o.showAll {
			fmt.Fprintln(out, r.Resolver)
		}
	}

	if o.verbose {
		fmt.Fprintf(os.Stderr, "[+] done: %d/%d resolvers clean\n", clean, total)
	}
}
