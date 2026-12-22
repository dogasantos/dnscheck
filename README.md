# dnscheck

Vet a list of DNS resolvers and keep the ones that answer correctly. Feed it thousands of resolver IPs, get back the subset that is reachable and honest, ready for the next tool in a recon pipeline.

[![ci](https://github.com/dogasantos/dnscheck/actions/workflows/ci.yml/badge.svg)](https://github.com/dogasantos/dnscheck/actions/workflows/ci.yml)

## What it tests

Public resolver lists are full of entries that time out, return junk or inject their own answers. dnscheck sends each resolver names whose correct answer is known and drops the ones that get it wrong.

- **Poisoning.** Every label under `localtest.me` resolves to `127.0.0.1`. A resolver that returns a different address, or no address, is lying.
- **NXDOMAIN hijacking.** A name that does not exist must come back as NXDOMAIN. A resolver that answers with an address instead is redirecting traffic, usually to an ad or search page.

Each probe uses a fresh random label, so a cached answer cannot hide a resolver that only lies on the first query. A resolver has to pass every probe to be printed.

## Install

```bash
go install github.com/dogasantos/dnscheck/cmd/dnscheck@latest
```

Or build from source:

```bash
git clone https://github.com/dogasantos/dnscheck.git
cd dnscheck
go build ./cmd/dnscheck
```

## Usage

```
dnscheck [options]

  -l FILE        file with resolvers, one per line (default stdin)
  -r N           fixed-answer probes each resolver must pass (default 10)
  -w N           concurrent workers (default 40)
  -timeout D     per-query timeout (default 3s)
  -domain NAME   wildcard domain whose labels resolve to 127.0.0.1 (default localtest.me)
  -no-nxdomain   skip the NXDOMAIN hijack probe
  -json          print one JSON result per resolver
  -all           print all results, including failures
  -v             log progress to stderr
```

The default output is one clean resolver per line, so dnscheck replaces a raw resolver list in place:

```bash
dnscheck -l resolvers.txt > clean.txt
cat resolvers.txt | dnscheck -w 100 | tee trusted.txt
```

Use `-json` to see why each resolver passed or failed:

```bash
$ printf '8.8.8.8\n192.0.2.1\n' | dnscheck -all -json
{"resolver":"8.8.8.8","ok":true,"verdict":"clean","probes":10,"latency_ms":120}
{"resolver":"192.0.2.1","ok":false,"verdict":"unreachable","detail":"i/o timeout","probes":0,"latency_ms":9000}
```

The verdict is one of `clean`, `poisoned`, `nxdomain` or `unreachable`.

## How it works

Resolvers are checked in parallel by a pool of workers. Each worker runs the probe sequence against one resolver at a time over UDP, retrying a few times through transient transport failures before giving up. The checker is a plain Go package under `pkg/runner` with the query function injected, so the detection logic is unit-tested without touching the network.

## Credits

DNS messages use [miekg/dns](https://github.com/miekg/dns). The fixed-answer check relies on the `localtest.me` wildcard domain by [Scott Forsyth](https://readme.localtest.me/). The idea of validating resolver lists by known-answer queries comes from [dnsvalidator](https://github.com/vortexau/dnsvalidator). Licensed under the GNU GPL (see `LICENSE`).
