# dnscheck

Vet a list of DNS resolvers and keep the ones that answer correctly. Feed it thousands of resolver IPs, get back the subset that is reachable and honest, ready for the next tool in a recon pipeline.

[![ci](https://github.com/dogasantos/dnscheck/actions/workflows/ci.yml/badge.svg)](https://github.com/dogasantos/dnscheck/actions/workflows/ci.yml)

## What it tests

Public resolver lists are full of entries that time out, return junk or inject their own answers. dnscheck sends each resolver names whose correct answer is known and drops the ones that get it wrong.

- **Poisoning.** Every label under `localtest.me` resolves to `127.0.0.1`. One wrong address rejects the resolver on the spot.
- **NXDOMAIN hijacking.** A name that does not exist must come back as NXDOMAIN. A resolver that answers with an address instead is redirecting traffic, usually to an ad or search page.
- **Reliability.** Public resolvers rate-limit and drop packets, so a single missed reply says little. A resolver passes when it answers at least 80% of its probes correctly (`-min-success`), and its success rate is reported.

Each probe uses a fresh random label, so a cached answer cannot hide a resolver that only lies on the first query, and every reply is a real recursive lookup. That makes the reported latency an honest measure of how fast the resolver resolves, rather than how fast it reads its cache.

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
  -r N           probes sent to each resolver (default 10)
  -min-success F share of probes that must be answered correctly, 0-1 (default 0.8)
  -gap D         pause between probes to the same resolver (default 150ms)
  -w N           concurrent workers (default 40)
  -timeout D     per-query timeout (default 2s)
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
{"resolver":"8.8.8.8","ok":true,"verdict":"clean","probes":10,"answered":10,"success_rate":1,"latency_ms":21,"latency_min_ms":12,"latency_max_ms":48,"latency_mean_ms":24}
{"resolver":"192.0.2.1","ok":false,"verdict":"unreachable","detail":"read udp 192.0.2.1:53: i/o timeout","probes":10,"answered":0,"success_rate":0,"latency_ms":0,"latency_min_ms":0,"latency_max_ms":0,"latency_mean_ms":0}
```

`latency_ms` is the median over the probes answered correctly. The verdict is one of:

| Verdict | Meaning |
|---|---|
| `clean` | answered enough probes, never with a wrong address |
| `poisoned` | returned a wrong address for a name with a fixed answer |
| `nxdomain` | returned an address for a name that does not exist |
| `filtered` | returned no address for a name that exists (for example, a DNS rebinding filter) |
| `refused` | will not recurse for us (`REFUSED`, `SERVFAIL`, ...) |
| `unstable` | answered correctly, but fewer probes than `-min-success` requires |
| `unreachable` | no reply to the first probe |

## How it works

Resolvers are checked in parallel by a pool of workers. Each worker runs the probe sequence against one resolver at a time over a single UDP socket, so a check costs one local port and one NAT mapping instead of one per query; replies that arrive late for an earlier probe are matched by ID and skipped. Probes are paced by `-gap`, and a missed probe is retried once before it counts as a miss. The checker is a plain Go package under `pkg/runner` with the query function injected, so the detection logic is unit-tested without touching the network.

## Credits

DNS messages use [miekg/dns](https://github.com/miekg/dns). The fixed-answer check relies on the `localtest.me` wildcard domain by [Scott Forsyth](https://readme.localtest.me/). The idea of validating resolver lists by known-answer queries comes from [dnsvalidator](https://github.com/vortexau/dnsvalidator). Licensed under the GNU GPL (see `LICENSE`).
