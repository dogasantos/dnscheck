// Package dnscheck vets DNS resolvers. It asks a resolver to look up names with
// a known answer and reports the ones that answer correctly every time, so a
// large resolver list can be filtered down to the ones worth trusting.
//
// Two lies are caught. A resolver is "poisoned" when it returns the wrong
// address for a name whose answer is fixed (any label under localtest.me
// resolves to 127.0.0.1). A resolver is an "NXDOMAIN hijacker" when it returns
// an address for a name that does not exist instead of the NXDOMAIN reply a
// correct resolver sends. Each probe uses a fresh random label so a cache
// cannot hide a resolver that only lies on the first query.
package dnscheck

import (
	"fmt"
	"math/rand"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Verdict is why a resolver passed or failed.
type Verdict string

const (
	Clean       Verdict = "clean"       // answered every probe correctly
	Poisoned    Verdict = "poisoned"    // wrong address for a fixed-answer name
	Hijacked    Verdict = "nxdomain"    // answered a name that should not exist
	Unreachable Verdict = "unreachable" // no usable reply after retries
)

// Result is the outcome for one resolver.
type Result struct {
	Resolver  string        `json:"resolver"`
	OK        bool          `json:"ok"`
	Verdict   Verdict       `json:"verdict"`
	Detail    string        `json:"detail,omitempty"`
	Probes    int           `json:"probes"`
	Latency   time.Duration `json:"-"`
	LatencyMS int64         `json:"latency_ms"`
}

// reply is the part of a DNS answer the checks care about.
type reply struct {
	rcode int      // dns.RcodeSuccess, dns.RcodeNameError, ...
	addrs []string // A records, as text
	err   error    // transport or protocol failure
}

// queryFunc sends one A query for name to resolver and returns the reply. It is
// a field on Checker so tests can drive the logic without touching the network.
type queryFunc func(resolver, name string) reply

// Checker holds the settings shared across every resolver check.
type Checker struct {
	Domain   string        // wildcard domain whose labels resolve to Expected
	Expected string        // address every label under Domain must return
	Probes   int           // correct answers required to call a resolver clean
	Retries  int           // transport retries per probe before giving up
	Timeout  time.Duration // per-query timeout
	CheckNX  bool          // also test for NXDOMAIN hijacking
	query    queryFunc
}

// New returns a Checker with sensible defaults.
func New() *Checker {
	c := &Checker{
		Domain:   "localtest.me",
		Expected: "127.0.0.1",
		Probes:   10,
		Retries:  3,
		Timeout:  3 * time.Second,
		CheckNX:  true,
	}
	c.query = c.liveQuery
	return c
}

// withPort returns resolver with ":53" appended when it carries no port.
func withPort(resolver string) string {
	if _, _, err := net.SplitHostPort(resolver); err == nil {
		return resolver
	}
	return net.JoinHostPort(resolver, "53")
}

// liveQuery runs a real DNS query over UDP.
func (c *Checker) liveQuery(resolver, name string) reply {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.RecursionDesired = true

	client := &dns.Client{Timeout: c.Timeout}
	resp, _, err := client.Exchange(m, withPort(resolver))
	if err != nil {
		return reply{err: err}
	}
	out := reply{rcode: resp.Rcode}
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			out.addrs = append(out.addrs, a.A.String())
		}
	}
	return out
}

const labelAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

func randomLabel() string {
	b := make([]byte, 12)
	for i := range b {
		b[i] = labelAlphabet[rand.Intn(len(labelAlphabet))]
	}
	return string(b)
}

// ask retries a probe through transient transport failures. The returned reply
// has err set only when every attempt failed to get a response.
func (c *Checker) ask(resolver, name string) reply {
	var r reply
	for attempt := 0; attempt <= c.Retries; attempt++ {
		r = c.query(resolver, name)
		if r.err == nil {
			return r
		}
		time.Sleep(50 * time.Millisecond)
	}
	return r
}

// Check vets one resolver and returns its Result.
func (c *Checker) Check(resolver string) Result {
	res := Result{Resolver: resolver}
	start := time.Now()

	for i := 0; i < c.Probes; i++ {
		name := randomLabel() + "." + c.Domain
		r := c.ask(resolver, name)
		res.Probes = i

		if r.err != nil {
			res.Verdict = Unreachable
			res.Detail = r.err.Error()
			res.Latency = time.Since(start)
			res.LatencyMS = res.Latency.Milliseconds()
			return res
		}
		if len(r.addrs) == 0 || r.addrs[0] != c.Expected {
			res.Verdict = Poisoned
			res.Detail = fmt.Sprintf("%s returned %s", name, strings.Join(r.addrs, ","))
			res.Latency = time.Since(start)
			res.LatencyMS = res.Latency.Milliseconds()
			return res
		}
	}
	res.Probes = c.Probes

	if c.CheckNX {
		name := randomLabel() + "." + randomLabel() + ".invalid-" + randomLabel() + ".com"
		r := c.ask(resolver, name)
		if r.err == nil && r.rcode == dns.RcodeSuccess && len(r.addrs) > 0 {
			res.Verdict = Hijacked
			res.Detail = fmt.Sprintf("%s returned %s", name, strings.Join(r.addrs, ","))
			res.Latency = time.Since(start)
			res.LatencyMS = res.Latency.Milliseconds()
			return res
		}
	}

	res.OK = true
	res.Verdict = Clean
	res.Latency = time.Since(start)
	res.LatencyMS = res.Latency.Milliseconds()
	return res
}
