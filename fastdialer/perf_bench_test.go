package fastdialer_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/fastdialer/fastdialer"
)

// benchDNS answers A queries for the names in up with 127.0.0.1, NOERROR
// without records for AAAA, and NXDOMAIN for any other name.
type benchDNS struct {
	addr    string
	up      func(name string) bool
	queries atomic.Int64
}

func startBenchDNS(b *testing.B, up func(string) bool) *benchDNS {
	b.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	s := &benchDNS{addr: pc.LocalAddr().String(), up: up}
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		s.queries.Add(1)
		msg := new(dns.Msg)
		msg.SetReply(r)
		q := r.Question[0]
		name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		switch {
		case !s.up(name):
			msg.Rcode = dns.RcodeNameError
		case q.Qtype == dns.TypeA:
			msg.Answer = append(msg.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)})
		}
		_ = w.WriteMsg(msg)
	})}
	go func() { _ = server.ActivateAndServe() }()
	<-ready
	b.Cleanup(func() { _ = server.Shutdown() })
	return s
}

func newBenchDialer(b *testing.B, resolver string) *fastdialer.Dialer {
	b.Helper()
	options := fastdialer.DefaultOptions
	options.BaseResolvers = []string{resolver}
	options.ResolversFile = false
	options.HostsFile = false
	options.EnableFallback = false
	options.WithDialerHistory = true
	d, err := fastdialer.NewDialer(options)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(d.Close)
	return d
}

// closeNow closes conn with a reset, so the benchmark doesn't run out of
// local ports held in TIME_WAIT.
func closeNow(conn net.Conn) {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		conn = tlsConn.NetConn()
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
}

func benchListener(b *testing.B) string {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

// BenchmarkDial measures a dial to a host already resolved and dialed.
func BenchmarkDial(b *testing.B) {
	dnsServer := startBenchDNS(b, func(string) bool { return true })
	d := newBenchDialer(b, dnsServer.addr)
	addr := net.JoinHostPort("bench.test", benchListener(b))
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn, err := d.Dial(ctx, "tcp", addr)
		if err != nil {
			b.Fatal(err)
		}
		closeNow(conn)
	}
}

// BenchmarkDialTLS measures a TLS 1.2 dial to a server dialed before.
func BenchmarkDialTLS(b *testing.B) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	b.Cleanup(srv.Close)
	d := newBenchDialer(b, "127.0.0.1:53")
	addr := strings.TrimPrefix(srv.URL, "https://")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn, err := d.DialTLS(ctx, "tcp", addr)
		if err != nil {
			b.Fatal(err)
		}
		closeNow(conn)
	}
}

// BenchmarkLookupPasses resolves 5,000 hosts, a fifth of which don't exist,
// three times over, as a scan running three templates does, and reports the
// DNS queries it sent.
func BenchmarkLookupPasses(b *testing.B) {
	const hosts, passes = 5000, 3
	up := func(name string) bool {
		var n int
		_, _ = fmt.Sscanf(name, "h%d.test", &n)
		return n%5 != 0
	}
	for i := 0; i < b.N; i++ {
		dnsServer := startBenchDNS(b, up)
		d := newBenchDialer(b, dnsServer.addr)
		start := time.Now()
		for pass := 0; pass < passes; pass++ {
			for h := 0; h < hosts; h++ {
				_, _ = d.GetDNSData(fmt.Sprintf("h%d.test", h))
			}
		}
		b.ReportMetric(float64(dnsServer.queries.Load()), "queries")
		b.ReportMetric(float64(time.Since(start).Milliseconds()), "ms")
	}
}

// limitedDNS answers every name with 127.0.0.1, at most qps queries a second;
// it drops the queries beyond, as a rate-limited resolver does. qps 0 means
// no limit.
func startLimitedDNS(b *testing.B, qps int64) (addr string, queries, dropped *atomic.Int64) {
	b.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	queries, dropped = &atomic.Int64{}, &atomic.Int64{}
	var window, inWindow atomic.Int64
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		queries.Add(1)
		if qps > 0 {
			now := time.Now().UnixNano() / int64(100*time.Millisecond)
			if window.Swap(now) != now {
				inWindow.Store(0)
			}
			if inWindow.Add(1) > qps/10 {
				dropped.Add(1)
				return
			}
		}
		msg := new(dns.Msg)
		msg.SetReply(r)
		if q := r.Question[0]; q.Qtype == dns.TypeA {
			msg.Answer = append(msg.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)})
		}
		_ = w.WriteMsg(msg)
	})}
	go func() { _ = server.ActivateAndServe() }()
	<-ready
	b.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String(), queries, dropped
}

// BenchmarkRateLimitedResolver resolves distinct names with 200 workers for
// five seconds through a resolver capped at 1,000 queries a second, alone and
// next to a healthy one, and reports lookups a second and the share that
// failed.
func BenchmarkRateLimitedResolver(b *testing.B) {
	for _, setup := range []string{"limited", "limited+healthy"} {
		b.Run(setup, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				limited, limitedQueries, _ := startLimitedDNS(b, 1000)
				resolvers := []string{limited}
				if setup == "limited+healthy" {
					healthy, _, _ := startLimitedDNS(b, 0)
					resolvers = append(resolvers, healthy)
				}
				options := fastdialer.DefaultOptions
				options.BaseResolvers = resolvers
				options.ResolversFile = false
				options.HostsFile = false
				options.EnableFallback = false
				d, err := fastdialer.NewDialer(options)
				if err != nil {
					b.Fatal(err)
				}
				var next, ok, failed atomic.Int64
				deadline := time.Now().Add(5 * time.Second)
				done := make(chan struct{})
				for w := 0; w < 200; w++ {
					go func() {
						defer func() { done <- struct{}{} }()
						for time.Now().Before(deadline) {
							if _, err := d.GetDNSData(fmt.Sprintf("n%d.test", next.Add(1))); err != nil {
								failed.Add(1)
							} else {
								ok.Add(1)
							}
						}
					}()
				}
				for w := 0; w < 200; w++ {
					<-done
				}
				d.Close()
				total := ok.Load() + failed.Load()
				b.ReportMetric(float64(total)/5, "lookups/s")
				b.ReportMetric(100*float64(failed.Load())/float64(max(total, 1)), "%failed")
				b.ReportMetric(float64(limitedQueries.Load())/5, "limited-qps")
			}
		})
	}
}
