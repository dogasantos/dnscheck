// Package dnscheck vets DNS resolvers. It sends each resolver a series of
// probes for names with a known answer and keeps the ones that answer
// correctly and reliably, so a large resolver list can be filtered down to the
// ones worth using.
//
// A probe is a fresh random label under a wildcard domain (any label under
// localtest.me resolves to 127.0.0.1), so a cache cannot hide a resolver that
// lies, and every answer is a real recursive lookup whose time is a fair
// latency sample. Probes are paced so a resolver's rate limit is not mistaken
// for an outage.
//
// One wrong address is enough to reject a resolver as poisoned. Missed probes
// are judged by rate: a resolver passes when it answers at least MinSuccess of
// its probes. A resolver also fails when it returns an address for a name that
// does not exist instead of NXDOMAIN.
package dnscheck

import (
	"fmt"
	"math/rand"
	"net"
	"sort"
	"time"

	"github.com/miekg/dns"
)

// Verdict is why a resolver passed or failed.
type Verdict string

const (
	Clean       Verdict = "clean"       // answered enough probes, never wrongly
	Poisoned    Verdict = "poisoned"    // wrong address for a fixed-answer name
	Hijacked    Verdict = "nxdomain"    // answered a name that should not exist
	Filtered    Verdict = "filtered"    // empty or NXDOMAIN answer for a name that exists
	Refused     Verdict = "refused"     // refuses recursion (REFUSED, SERVFAIL, ...)
	Unstable    Verdict = "unstable"    // answered correctly, but too few probes
	Unreachable Verdict = "unreachable" // no reply to the first probe
)

// Result is the outcome for one resolver. Latency figures come from the probes
// that were answered correctly; each one is an uncached recursive lookup.
type Result struct {
	Resolver      string        `json:"resolver"`
	OK            bool          `json:"ok"`
	Verdict       Verdict       `json:"verdict"`
	Detail        string        `json:"detail,omitempty"`
	Probes        int           `json:"probes"`
	Answered      int           `json:"answered"`
	SuccessRate   float64       `json:"success_rate"`
	Latency       time.Duration `json:"-"`
	LatencyMS     int64         `json:"latency_ms"`
	LatencyMinMS  int64         `json:"latency_min_ms"`
	LatencyMaxMS  int64         `json:"latency_max_ms"`
	LatencyMeanMS int64         `json:"latency_mean_ms"`
}

// reply is the part of a DNS answer the checks care about.
type reply struct {
	rcode int           // dns.RcodeSuccess, dns.RcodeNameError, ...
	addrs []string      // A records, as text
	err   error         // transport or protocol failure
	rtt   time.Duration // round trip of the attempt that got this reply
}

// queryFunc sends one A query for name to resolver and returns the reply. It is
// a field on Checker so tests can drive the logic without touching the network.
type queryFunc func(resolver, name string) reply

// Checker holds the settings shared across every resolver check.
type Checker struct {
	Domain     string        // wildcard domain whose labels resolve to Expected
	Expected   string        // address every label under Domain must return
	Probes     int           // probes sent to each resolver
	MinSuccess float64       // share of probes that must be answered correctly
	Retries    int           // transport retries per probe before counting a miss
	Gap        time.Duration // pause between probes to the same resolver
	Timeout    time.Duration // per-query timeout
	CheckNX    bool          // also test for NXDOMAIN hijacking
	query      queryFunc     // test hook; nil means real queries over UDP
}

// New returns a Checker with sensible defaults.
func New() *Checker {
	c := &Checker{
		Domain:     "localtest.me",
		Expected:   "127.0.0.1",
		Probes:     10,
		MinSuccess: 0.8,
		Retries:    1,
		Gap:        150 * time.Millisecond,
		Timeout:    2 * time.Second,
		CheckNX:    true,
	}
	return c
}

// withPort returns resolver with ":53" appended when it carries no port.
func withPort(resolver string) string {
	if _, _, err := net.SplitHostPort(resolver); err == nil {
		return resolver
	}
	return net.JoinHostPort(resolver, "53")
}

// session returns the query function for one resolver check. Real checks
// reuse a single UDP socket for every probe to the resolver, so a check costs
// one NAT mapping and one local port instead of one per query. The returned
// close function releases the socket.
func (c *Checker) session(resolver string) (queryFunc, func()) {
	if c.query != nil {
		return c.query, func() {}
	}
	conn, err := net.DialTimeout("udp", withPort(resolver), c.Timeout)
	if err != nil {
		return func(string, string) reply { return reply{err: err} }, func() {}
	}
	co := &dns.Conn{Conn: conn}
	return func(_, name string) reply { return c.exchange(co, name) }, func() { co.Close() }
}

// exchange sends one A query on co and waits for the reply with the same ID.
// A reply that arrives late for an earlier, timed-out probe shares the socket,
// so it is read and skipped.
func (c *Checker) exchange(co *dns.Conn, name string) reply {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.RecursionDesired = true

	start := time.Now()
	deadline := start.Add(c.Timeout)
	_ = co.SetWriteDeadline(deadline)
	if err := co.WriteMsg(m); err != nil {
		return reply{err: err}
	}
	_ = co.SetReadDeadline(deadline)
	for {
		resp, err := co.ReadMsg()
		if err != nil {
			return reply{err: err}
		}
		if resp.Id != m.Id {
			continue
		}
		out := reply{rcode: resp.Rcode, rtt: time.Since(start)}
		for _, rr := range resp.Answer {
			if a, ok := rr.(*dns.A); ok {
				out.addrs = append(out.addrs, a.A.String())
			}
		}
		return out
	}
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
func (c *Checker) ask(q queryFunc, resolver, name string) reply {
	var r reply
	for attempt := 0; attempt <= c.Retries; attempt++ {
		if attempt > 0 {
			time.Sleep(c.Gap + 100*time.Millisecond)
		}
		r = q(resolver, name)
		if r.err == nil {
			return r
		}
	}
	return r
}

func hasAddr(addrs []string, want string) bool {
	for _, a := range addrs {
		if a == want {
			return true
		}
	}
	return false
}

// Check vets one resolver and returns its Result.
func (c *Checker) Check(resolver string) Result {
	res := Result{Resolver: resolver, Probes: c.Probes}
	q, closeSession := c.session(resolver)
	defer closeSession()
	var rtts []time.Duration
	missed, filtered, refused := 0, 0, 0
	var lastRcode int

	for i := 0; i < c.Probes; i++ {
		if i > 0 && c.Gap > 0 {
			time.Sleep(c.Gap)
		}
		name := randomLabel() + "." + c.Domain
		r := c.ask(q, resolver, name)

		switch {
		case r.err != nil:
			if i == 0 {
				return c.finish(res, Unreachable, r.err.Error(), rtts)
			}
			missed++
		case r.rcode == dns.RcodeSuccess && len(r.addrs) > 0:
			if !hasAddr(r.addrs, c.Expected) {
				return c.finish(res, Poisoned,
					fmt.Sprintf("%s returned %v", name, r.addrs), rtts)
			}
			rtts = append(rtts, r.rtt)
		case r.rcode == dns.RcodeSuccess || r.rcode == dns.RcodeNameError:
			filtered++
		default:
			refused++
			lastRcode = r.rcode
		}
		if i == 0 && len(rtts) == 0 {
			if refused > 0 {
				return c.finish(res, Refused, dns.RcodeToString[lastRcode], rtts)
			}
			if filtered > 0 {
				return c.finish(res, Filtered, "no address for "+name, rtts)
			}
		}
	}

	res.Answered = len(rtts)
	res.SuccessRate = float64(len(rtts)) / float64(c.Probes)
	if res.SuccessRate < c.MinSuccess {
		detail := fmt.Sprintf("%d/%d answered (missed %d, filtered %d, refused %d)",
			len(rtts), c.Probes, missed, filtered, refused)
		return c.finish(res, Unstable, detail, rtts)
	}

	if c.CheckNX {
		name := randomLabel() + "." + randomLabel() + ".invalid-" + randomLabel() + ".com"
		r := c.ask(q, resolver, name)
		if r.err == nil && r.rcode == dns.RcodeSuccess && len(r.addrs) > 0 {
			return c.finish(res, Hijacked, fmt.Sprintf("%s returned %v", name, r.addrs), rtts)
		}
	}

	res.OK = true
	return c.finish(res, Clean, "", rtts)
}

// finish stamps the verdict and the latency figures onto res.
func (c *Checker) finish(res Result, v Verdict, detail string, rtts []time.Duration) Result {
	res.Verdict = v
	res.Detail = detail
	res.Answered = len(rtts)
	if c.Probes > 0 {
		res.SuccessRate = float64(len(rtts)) / float64(c.Probes)
	}
	if len(rtts) == 0 {
		return res
	}
	sorted := append([]time.Duration(nil), rtts...)
	sort.Slice(sorted, func(a, b int) bool { return sorted[a] < sorted[b] })
	var sum time.Duration
	for _, d := range sorted {
		sum += d
	}
	res.Latency = sorted[len(sorted)/2]
	res.LatencyMS = res.Latency.Milliseconds()
	res.LatencyMinMS = sorted[0].Milliseconds()
	res.LatencyMaxMS = sorted[len(sorted)-1].Milliseconds()
	res.LatencyMeanMS = (sum / time.Duration(len(sorted))).Milliseconds()
	return res
}
