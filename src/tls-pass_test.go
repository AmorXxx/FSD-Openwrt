package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"gopkg.in/yaml.v3"
)

func TestPassWindowIsolationQuotaAndExpiry(t *testing.T) {
	cfg := &runtimeConfig{}
	p := passWindows{}
	now := time.Now()
	policy := passConfig{WindowMS: 1000, MaxConnections: 1, BlockSNI: []string{"blocked.example.test"}}
	if !p.trigger(cfg, "192.0.2.1", "one.example.test", policy, now) {
		t.Fatal("trigger")
	}
	if p.trigger(cfg, "192.0.2.1", "one.example.test", policy, now.Add(100*time.Millisecond)) {
		t.Fatal("extended window")
	}
	for _, tc := range []struct{ ip, host, want string }{{"192.0.2.2", "one.example.test", "local"}, {"192.0.2.1", "other.example.test", "local"}, {"192.0.2.1", "blocked.example.test", "block"}, {"192.0.2.1", "", "local"}} {
		got, _ := p.admit(cfg, tc.ip, tc.host, now)
		if got != tc.want {
			t.Fatal(tc, got)
		}
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, _ := p.admit(cfg, "192.0.2.1", "one.example.test", now.Add(999*time.Millisecond))
			if got == "relay" {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal("quota race", wins.Load())
	}
	if got, _ := p.admit(cfg, "192.0.2.1", "blocked.example.test", now.Add(999*time.Millisecond)); got != "block" {
		t.Fatal("block must survive quota exhaustion")
	}
	if got, _ := p.admit(cfg, "192.0.2.1", "blocked.example.test", now.Add(time.Second)); got != "local" {
		t.Fatal("expiry")
	}
	if !p.trigger(cfg, "192.0.2.1", "one.example.test", policy, now.Add(2*time.Second)) {
		t.Fatal("cooldown did not expire")
	}
	if p.active(&runtimeConfig{}, "192.0.2.1", now) {
		t.Fatal("config switch kept stale window")
	}
}
func TestPassConfigAndEditor(t *testing.T) {
	raw := []byte("version: 1\nh2_sites:\n- domain: one.example.test\n  tls_passthrough:\n    enabled: true\n    window_ms: 1\n    trigger_paths: ['/api/*/token']\n    block_sni: ['blocked.example.test']\n  h2_routes: []\n")
	cfg, e := decodeConfig(raw)
	if e != nil {
		t.Fatal(e)
	}
	if e = cfg.validate(); e != nil {
		t.Fatal(e)
	}
	snap := snapshotForEditor(cfg)
	if snap.Sites[0].Passthrough.WindowMS != 1 {
		t.Fatal("snapshot")
	}
	list := []editorSiteUpdate{{Domain: cfg.Sites[0].Domain, Passthrough: snap.Sites[0].Passthrough, Routes: []editorRouteUpdate{}}}
	sites, e := (editorUpdate{Sites: &list}).updatedSites(cfg.Sites)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := yaml.Marshal(sites)
	if !strings.Contains(string(b), "window_ms: 1") {
		t.Fatal("save lost policy")
	}
	for _, bad := range []passConfig{{Enabled: true}, {WindowMS: -1}, {WindowMS: 60001}, {MaxConnections: 17}, {TriggerPaths: []string{"*"}}, {TriggerPaths: []string{"/a?x=1"}}, {BlockSNI: []string{"https://example.test"}}} {
		if bad.validate() == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

// Split a ClientHello across TLS records and TCP writes, ensuring the sniffer
// replays exactly what the TLS origin needs instead of reconstructing messages.
type fragmentedHelloConn struct {
	net.Conn
	first bool
}

func (c *fragmentedHelloConn) Write(b []byte) (int, error) {
	if !c.first && len(b) > 9 && b[0] == 22 {
		c.first = true
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if n+5 == len(b) {
			for _, chunk := range [][]byte{b[5:8], b[8:]} {
				h := append([]byte{}, b[:5]...)
				binary.BigEndian.PutUint16(h[3:5], uint16(len(chunk)))
				record := append(h, chunk...)
				for _, v := range record {
					if _, e := c.Conn.Write([]byte{v}); e != nil {
						return 0, e
					}
				}
			}
			return len(b), nil
		}
	}
	return c.Conn.Write(b)
}
func testClientIdentity(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(12), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}
func TestPassEndToEndMTLSAndSNIBlock(t *testing.T) {
	for _, proto := range []string{"http/1.1", "h2"} {
		t.Run(proto, func(t *testing.T) {
			clientIdentity, clientRoots := testClientIdentity(t)
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.TLS.PeerCertificates) != 1 {
					t.Error("client identity missing")
				}
				io.WriteString(w, "origin:"+r.URL.RequestURI())
			}))
			upstream.EnableHTTP2 = true
			upstream.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots}
			upstream.StartTLS()
			defer upstream.Close()
			site := testSite(t, "one.example.test")
			site.Routes = []customRoute{{Path: "/local", JSON: `{"local":true}`}, {Path: "*", ResponseMode: "close"}}
			site.Passthrough = &passConfig{Enabled: true, WindowMS: 1000, TriggerPaths: []string{"/api/*/token", "/local"}, BlockSNI: []string{"blocked.example.test"}, MaxLifetimeMS: 5000}
			app := testApp(t, config{Version: 1, Sites: []siteConfig{site}})
			listener, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			base := &http.Server{Handler: http.HandlerFunc(app.publicSite), ConnContext: requestConnectionContext, TLSConfig: &tls.Config{GetCertificate: app.getCertificate}, ReadHeaderTimeout: time.Second}
			base.TLSConfig.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				return siteTLSConfig(base.TLSConfig, app.current.Load(), h, nil), nil
			}
			var dials atomic.Int32
			go app.serveBusinessWithDial(base, listener, func(ctx context.Context, host string) (net.Conn, error) {
				if host != "one.example.test" {
					t.Error("wrong origin", host)
				}
				dials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
			})
			dial := func(host string, fragment bool) (*tls.Conn, error) {
				raw, e := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
				if e != nil {
					return nil, e
				}
				raw.SetDeadline(time.Now().Add(4 * time.Second))
				if fragment {
					raw = &fragmentedHelloConn{Conn: raw}
				}
				c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: host, NextProtos: []string{proto}, Certificates: []tls.Certificate{clientIdentity}})
				e = c.Handshake()
				if e != nil {
					raw.Close()
				}
				return c, e
			}
			// Explicit local route wins over a trigger path.
			conn, e := dial("one.example.test", false)
			if e != nil {
				t.Fatal(e)
			}
			if proto == "h2" {
				tr := &http2.Transport{}
				cc, e := tr.NewClientConn(conn)
				if e != nil {
					t.Fatal(e)
				}
				req, _ := http.NewRequest("GET", "https://one.example.test/local", nil)
				res, e := cc.RoundTrip(req)
				if e != nil {
					t.Fatal(e)
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				req, _ = http.NewRequest("GET", "https://one.example.test/api/a/token?x=1", nil)
				res, e = cc.RoundTrip(req)
				if e == nil {
					res.Body.Close()
					t.Fatal("trigger returned HTTP response")
				}
				cc.Close()
			} else {
				io.WriteString(conn, "GET /local HTTP/1.1\r\nHost: one.example.test\r\nConnection: close\r\n\r\n")
				b, _ := io.ReadAll(conn)
				conn.Close()
				if !strings.Contains(string(b), "local") {
					t.Fatal("local route")
				}
				conn, e = dial("one.example.test", false)
				if e != nil {
					t.Fatal(e)
				}
				io.WriteString(conn, "GET /api/a/token?x=1 HTTP/1.1\r\nHost: one.example.test\r\n\r\n")
				b, _ = io.ReadAll(conn)
				if len(b) != 0 {
					t.Fatal("trigger sent response")
				}
			}
			conn.Close()
			if !app.pass.active(app.current.Load(), "127.0.0.1", time.Now()) {
				t.Fatal("window not opened")
			}
			blocked, e := dial("blocked.example.test", false)
			if e == nil {
				blocked.Close()
				t.Fatal("blocked SNI handshake succeeded")
			}
			relayed, e := dial("one.example.test", true)
			if e != nil {
				t.Fatal("relay handshake", e)
			}
			defer relayed.Close()
			// Window expiry must not interrupt an already admitted connection.
			time.Sleep(1100 * time.Millisecond)
			var body []byte
			if proto == "h2" {
				cc, e := (&http2.Transport{}).NewClientConn(relayed)
				if e != nil {
					t.Fatal(e)
				}
				req, _ := http.NewRequest("GET", "https://one.example.test/api/a/token?x=1", nil)
				res, e := cc.RoundTrip(req)
				if e != nil {
					t.Fatal(e)
				}
				body, _ = io.ReadAll(res.Body)
				res.Body.Close()
				cc.Close()
			} else {
				io.WriteString(relayed, "GET /api/a/token?x=1 HTTP/1.1\r\nHost: one.example.test\r\nConnection: close\r\n\r\n")
				body, _ = io.ReadAll(relayed)
			}
			if !strings.Contains(string(body), "origin:/api/a/token?x=1") || dials.Load() != 1 {
				t.Fatalf("relay result %s dials=%d", body, dials.Load())
			}
		})
	}
}

func TestPassTriggerSendsHTTP2GoAway(t *testing.T) {
	for _, id := range []uint32{1, 5} {
		t.Run(fmt.Sprint(id), func(t *testing.T) {
			site := testSite(t, "one.example.test")
			site.Passthrough = &passConfig{Enabled: true, TriggerPaths: []string{"/token"}}
			site.Routes = []customRoute{{Path: "/local", JSON: `{"ok":true}`}, {Path: "/close", ResponseMode: "close"}}
			app := testApp(t, config{Version: 1, Sites: []siteConfig{site}})
			listener, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			base := &http.Server{Handler: http.HandlerFunc(app.publicSite), TLSConfig: &tls.Config{GetCertificate: app.getCertificate}, ReadHeaderTimeout: time.Second}
			go app.serveBusiness(base, listener)
			dial := func() *tls.Conn {
				c, e := tls.Dial("tcp", listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: site.Domain, NextProtos: []string{"h2"}})
				if e != nil {
					t.Fatal(e)
				}
				c.SetDeadline(time.Now().Add(3 * time.Second))
				return c
			}
			// A separate connection must survive, including its ordinary close-mode reset.
			other := dial()
			defer other.Close()
			cc, e := (&http2.Transport{}).NewClientConn(other)
			if e != nil {
				t.Fatal(e)
			}
			defer cc.Close()
			req, _ := http.NewRequest("GET", "https://one.example.test/close", nil)
			_, e = cc.RoundTrip(req)
			var streamErr http2.StreamError
			if !errors.As(e, &streamErr) || streamErr.Code != http2.ErrCodeInternal {
				t.Fatalf("normal close changed: %v", e)
			}
			c := dial()
			defer c.Close()
			io.WriteString(c, http2.ClientPreface)
			f := http2.NewFramer(c, c)
			if e = f.WriteSettings(); e != nil {
				t.Fatal(e)
			}
			var headers bytes.Buffer
			enc := hpack.NewEncoder(&headers)
			for _, field := range []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"}, {Name: ":authority", Value: site.Domain}, {Name: ":path", Value: "/token"}} {
				if e = enc.WriteField(field); e != nil {
					t.Fatal(e)
				}
			}
			if e = f.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndStream: true, EndHeaders: true, BlockFragment: headers.Bytes()}); e != nil {
				t.Fatal(e)
			}
			reset, goaway := false, false
			for !reset || !goaway {
				frame, e := f.ReadFrame()
				if e != nil {
					t.Fatalf("RST=%v GOAWAY=%v: %v", reset, goaway, e)
				}
				switch frame := frame.(type) {
				case *http2.RSTStreamFrame:
					if reset || goaway || frame.StreamID != id || frame.ErrCode != http2.ErrCodeRefusedStream {
						t.Fatalf("wrong RST/order: %+v", frame)
					}
					reset = true
				case *http2.GoAwayFrame:
					last := uint32(0)
					if id >= 2 {
						last = id - 2
					}
					if !reset || frame.ErrCode != http2.ErrCodeNo || frame.LastStreamID != last {
						t.Fatalf("wrong GOAWAY/order: %+v", frame)
					}
					goaway = true
				case *http2.HeadersFrame, *http2.DataFrame:
					t.Fatal("trigger must not return HTTP response")
				}
			}
			if _, e = f.ReadFrame(); e == nil {
				t.Fatal("connection stayed open")
			} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
				t.Fatal("connection did not close promptly")
			}
			req, _ = http.NewRequest("GET", "https://one.example.test/local", nil)
			res, e := cc.RoundTrip(req)
			if e != nil {
				t.Fatal("other connection interrupted", e)
			}
			res.Body.Close()
		})
	}
}

func TestPassAutomaticHTTP2Retry(t *testing.T) {
	identity, roots := testClientIdentity(t)
	var originHits atomic.Int32
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		if r.ProtoMajor != 2 || len(r.TLS.VerifiedChains) == 0 {
			t.Error("expected authenticated HTTP/2 origin request")
		}
		io.WriteString(w, "origin-ok")
	}))
	origin.EnableHTTP2 = true
	origin.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	origin.StartTLS()
	defer origin.Close()
	site := testSite(t, "one.example.test")
	site.Passthrough = &passConfig{Enabled: true, WindowMS: 1000, TriggerPaths: []string{"/token"}}
	site.Routes = []customRoute{{Path: "*", ResponseMode: "close"}}
	app := testApp(t, config{Version: 1, Sites: []siteConfig{site}})
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	base := &http.Server{Handler: http.HandlerFunc(app.publicSite), TLSConfig: &tls.Config{GetCertificate: app.getCertificate}, ReadHeaderTimeout: time.Second}
	go app.serveBusinessWithDial(base, listener, func(ctx context.Context, host string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
	})
	var connections atomic.Int32
	transport := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{identity}}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		connections.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, e := client.Get("https://one.example.test/token?test=1")
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	body, e := io.ReadAll(response.Body)
	if e != nil || string(body) != "origin-ok" || connections.Load() != 2 || originHits.Load() != 1 {
		t.Fatalf("automatic retry failed: body=%q conns=%d origin=%d err=%v", body, connections.Load(), originHits.Load(), e)
	}
}
