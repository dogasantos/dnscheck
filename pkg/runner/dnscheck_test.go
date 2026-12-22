package dnscheck

import (
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// newTest returns a Checker whose queries are served by fn, so the logic runs
// without touching the network. Probes and retries are small for speed.
func newTest(fn queryFunc) *Checker {
	c := New()
	c.Probes = 3
	c.Retries = 1
	c.query = fn
	return c
}

func good() reply { return reply{rcode: dns.RcodeSuccess, addrs: []string{"127.0.0.1"}} }

func TestCleanResolver(t *testing.T) {
	c := newTest(func(resolver, name string) reply {
		if strings.HasSuffix(strings.TrimSuffix(name, "."), ".com") {
			return reply{rcode: dns.RcodeNameError} // NXDOMAIN for the hijack probe
		}
		return good()
	})
	r := c.Check("9.9.9.9")
	if !r.OK || r.Verdict != Clean {
		t.Fatalf("want clean, got %s (%s)", r.Verdict, r.Detail)
	}
	if r.Probes != c.Probes {
		t.Fatalf("want %d probes, got %d", c.Probes, r.Probes)
	}
}

func TestPoisonedResolver(t *testing.T) {
	calls := 0
	c := newTest(func(resolver, name string) reply {
		calls++
		if calls == 2 {
			return reply{rcode: dns.RcodeSuccess, addrs: []string{"10.0.0.9"}}
		}
		return good()
	})
	r := c.Check("1.2.3.4")
	if r.OK || r.Verdict != Poisoned {
		t.Fatalf("want poisoned, got %s", r.Verdict)
	}
	if !strings.Contains(r.Detail, "10.0.0.9") {
		t.Fatalf("detail missing the bad address: %q", r.Detail)
	}
}

func TestEmptyAnswerIsPoisoned(t *testing.T) {
	c := newTest(func(resolver, name string) reply {
		return reply{rcode: dns.RcodeSuccess} // no A records
	})
	if r := c.Check("1.2.3.4"); r.Verdict != Poisoned {
		t.Fatalf("want poisoned on empty answer, got %s", r.Verdict)
	}
}

func TestUnreachableResolver(t *testing.T) {
	c := newTest(func(resolver, name string) reply {
		return reply{err: errors.New("i/o timeout")}
	})
	r := c.Check("192.0.2.1")
	if r.OK || r.Verdict != Unreachable {
		t.Fatalf("want unreachable, got %s", r.Verdict)
	}
}

func TestNXDOMAINHijack(t *testing.T) {
	c := newTest(func(resolver, name string) reply {
		if strings.Contains(name, ".com") {
			return reply{rcode: dns.RcodeSuccess, addrs: []string{"203.0.113.5"}} // ad page
		}
		return good()
	})
	r := c.Check("5.6.7.8")
	if r.OK || r.Verdict != Hijacked {
		t.Fatalf("want nxdomain hijack, got %s", r.Verdict)
	}
}

func TestNXCheckCanBeDisabled(t *testing.T) {
	c := newTest(func(resolver, name string) reply {
		if strings.Contains(name, ".com") {
			return reply{rcode: dns.RcodeSuccess, addrs: []string{"203.0.113.5"}}
		}
		return good()
	})
	c.CheckNX = false
	if r := c.Check("5.6.7.8"); !r.OK {
		t.Fatalf("want clean when NX check is off, got %s", r.Verdict)
	}
}

func TestRetryRecoversFromTransientFailure(t *testing.T) {
	calls := 0
	c := newTest(func(resolver, name string) reply {
		calls++
		if calls == 1 {
			return reply{err: errors.New("temporary")}
		}
		if strings.Contains(name, ".com") {
			return reply{rcode: dns.RcodeNameError}
		}
		return good()
	})
	if r := c.Check("9.9.9.9"); !r.OK {
		t.Fatalf("retry should recover, got %s (%s)", r.Verdict, r.Detail)
	}
}

func TestWithPort(t *testing.T) {
	cases := map[string]string{
		"8.8.8.8":              "8.8.8.8:53",
		"8.8.8.8:5353":         "8.8.8.8:5353",
		"2001:4860:4860::8888": "[2001:4860:4860::8888]:53",
	}
	for in, want := range cases {
		if got := withPort(in); got != want {
			t.Errorf("withPort(%q) = %q, want %q", in, got, want)
		}
	}
}
