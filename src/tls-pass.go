package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

type passConfig struct {
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	WindowMS       int      `yaml:"window_ms,omitempty" json:"window_ms"`
	MaxConnections int      `yaml:"max_connections,omitempty" json:"max_connections"`
	IdleTimeoutMS  int      `yaml:"idle_timeout_ms,omitempty" json:"idle_timeout_ms"`
	MaxLifetimeMS  int      `yaml:"max_lifetime_ms,omitempty" json:"max_lifetime_ms"`
	TriggerPaths   []string `yaml:"trigger_paths,omitempty" json:"trigger_paths"`
	BlockSNI       []string `yaml:"block_sni,omitempty" json:"block_sni"`
}

func (p passConfig) defaults() passConfig {
	if p.WindowMS == 0 {
		p.WindowMS = 1000
	}
	if p.MaxConnections == 0 {
		p.MaxConnections = 1
	}
	if p.IdleTimeoutMS == 0 {
		p.IdleTimeoutMS = 15000
	}
	if p.MaxLifetimeMS == 0 {
		p.MaxLifetimeMS = 120000
	}
	return p
}
func (p passConfig) validate() error {
	p = p.defaults()
	if p.WindowMS < 1 || p.WindowMS > 60000 || p.MaxConnections < 1 || p.MaxConnections > 16 || p.IdleTimeoutMS < 100 || p.IdleTimeoutMS > 300000 || p.MaxLifetimeMS < 1000 || p.MaxLifetimeMS > 600000 {
		return errors.New("透传参数超限：窗口 1–60000 ms，连接名额 1–16，空闲 100–300000 ms，最长连接 1000–600000 ms")
	}
	if len(p.TriggerPaths) > 32 || len(p.BlockSNI) > 32 || (p.Enabled && len(p.TriggerPaths) == 0) {
		return errors.New("透传开启时必须配置触发路径；路径和阻断 SNI 各最多 32 条")
	}
	seen := map[string]bool{}
	for _, path := range p.TriggerPaths {
		if len(path) > 512 || path == "*" || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\r\n \t") || !validRoutePattern(path) || seen[path] {
			return fmt.Errorf("无效或重复透传触发路径 %q", path)
		}
		seen[path] = true
	}
	seen = map[string]bool{}
	for _, name := range p.BlockSNI {
		n := domainName(name)
		if !validSiteDomain(n) || seen[n] {
			return fmt.Errorf("无效或重复透传阻断 SNI %q", name)
		}
		seen[n] = true
	}
	return nil
}

type passWindow struct {
	config       *runtimeConfig
	client, host string
	until        time.Time
	remaining    int
	policy       passConfig
}
type passWindows struct {
	mu      sync.Mutex
	windows map[string]*passWindow
}

func clientIP(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return ""
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}
func (p *passWindows) prune(cfg *runtimeConfig, now time.Time) {
	for k, w := range p.windows {
		if w.config != cfg || !now.Before(w.until.Add(time.Second)) {
			delete(p.windows, k)
		}
	}
}
func (p *passWindows) trigger(cfg *runtimeConfig, client, host string, policy passConfig, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(cfg, now)
	key := client + "/" + host
	if p.windows[key] != nil {
		return false
	} // Do not extend a window or replenish consumed slots.
	if len(p.windows) >= 1024 {
		return false
	}
	if p.windows == nil {
		p.windows = map[string]*passWindow{}
	}
	policy = policy.defaults()
	p.windows[key] = &passWindow{cfg, client, host, now.Add(time.Duration(policy.WindowMS) * time.Millisecond), policy.MaxConnections, policy}
	return true
}
func (p *passWindows) active(cfg *runtimeConfig, client string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(cfg, now)
	for _, w := range p.windows {
		if w.client == client && now.Before(w.until) {
			return true
		}
	}
	return false
}

// Block rules apply to all new FSD connections from this client during its window,
// even when relay slots are exhausted. Admission and quota consumption are atomic.
func (p *passWindows) admit(cfg *runtimeConfig, client, host string, now time.Time) (string, passConfig) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(cfg, now)
	for _, w := range p.windows {
		if w.client == client && now.Before(w.until) {
			for _, name := range w.policy.BlockSNI {
				if siteDomainMatches(domainName(name), host) {
					return "block", passConfig{}
				}
			}
		}
	}
	w := p.windows[client+"/"+host]
	if host != "" && w != nil && now.Before(w.until) && w.remaining > 0 {
		w.remaining--
		return "relay", w.policy
	}
	return "local", passConfig{}
}

func (app *application) triggerPass(w http.ResponseWriter, r *http.Request, cfg *runtimeConfig, site siteConfig, local customRoute, found bool) bool {
	p := site.Passthrough
	if p == nil || !p.Enabled || (found && !strings.Contains(local.Path, "*")) {
		return false
	}
	match := false
	for _, path := range p.TriggerPaths {
		if routeMatches(path, r.URL.Path) {
			match = true
			break
		}
	}
	if !match {
		return false
	}
	host := domainName(escapedDomain(r.Host))
	// Only a connection whose TLS SNI agrees with Host can trigger a relay window.
	if r.TLS == nil || domainName(r.TLS.ServerName) != host {
		return false
	}
	_, ok := r.Context().Value(passServerKey{}).(*http.Server)
	if !ok {
		return false
	}
	client := clientIP(r.RemoteAddr)
	if client == "" {
		return false
	}
	opened := app.pass.trigger(cfg, client, host, *p, time.Now())
	if opened {
		app.monitor.message(fmt.Sprintf("TLS 透传触发 · 客户端=%s · SNI=%s · 路径=%q · 窗口=%dms", client, host, r.URL.Path, p.defaults().WindowMS))
	}
	// Match the ESP refusal frames and ordering. Ordinary close-mode routes
	// still use ErrAbortHandler and retain their existing stream-only behavior.
	if r.ProtoMajor == 2 {
		http2.RefuseStreamAndClose(w)
	}
	closeRequestConnection(w, r)
	return true
}

// Parse ClientHello with Go's TLS parser, stopping before the server sends bytes.
// Capture every consumed byte for exact replay; fragmented records are supported.
type helloCapture struct {
	net.Conn
	data []byte
}

func (c *helloCapture) Read(b []byte) (int, error) {
	if len(c.data) >= 65536 {
		return 0, errors.New("ClientHello too large")
	}
	if len(b) > 65536-len(c.data) {
		b = b[:65536-len(c.data)]
	}
	n, e := c.Conn.Read(b)
	c.data = append(c.data, b[:n]...)
	return n, e
}
func (c *helloCapture) Write(b []byte) (int, error) { return len(b), nil }

type replayConn struct {
	net.Conn
	prefix []byte
}

func (c *replayConn) Read(b []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}
func sniffHello(c net.Conn) (net.Conn, string, error) {
	capture := &helloCapture{Conn: c}
	name := ""
	seen := false
	probe := tls.Server(capture, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		name = domainName(h.ServerName)
		seen = true
		return nil, errors.New("ClientHello captured")
	}})
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_ = probe.Handshake()
	_ = c.SetDeadline(time.Time{})
	if !seen {
		return nil, "", errors.New("invalid or timed out ClientHello")
	}
	return &replayConn{Conn: c, prefix: capture.data}, name, nil
}

func (app *application) relayDestination(ctx context.Context, host string) (net.Conn, error) {
	// Resolve through the original dnsmasq listener, never through FSD's mapped DNS.
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, app.dnsUpstream)
	}}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	local := map[netip.Addr]bool{}
	if addresses, e := net.InterfaceAddrs(); e == nil {
		for _, a := range addresses {
			if prefix, e := netip.ParsePrefix(a.String()); e == nil {
				local[prefix.Addr().Unmap()] = true
			}
		}
	}
	var last error
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip == app.lanAddr.Unmap() || local[ip] {
			continue
		}
		conn, e := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), "443"))
		if e == nil {
			return conn, nil
		}
		last = e
	}
	if last == nil {
		last = errors.New("upstream resolved to no permitted public address")
	}
	return nil, last
}
func relayBytes(client, upstream net.Conn, policy passConfig) (int64, int64) {
	policy = policy.defaults()
	idle := time.Duration(policy.IdleTimeoutMS) * time.Millisecond
	touch := func() { d := time.Now().Add(idle); _ = client.SetDeadline(d); _ = upstream.SetDeadline(d) }
	touch()
	timer := time.AfterFunc(time.Duration(policy.MaxLifetimeMS)*time.Millisecond, func() { client.Close(); upstream.Close() })
	defer timer.Stop()
	type result struct {
		up bool
		n  int64
	}
	done := make(chan result, 2)
	pump := func(dst, src net.Conn, up bool) {
		var total int64
		b := make([]byte, 32768)
		for {
			n, e := src.Read(b)
			if n > 0 {
				touch()
				written := 0
				for written < n {
					m, we := dst.Write(b[written:n])
					written += m
					total += int64(m)
					if we != nil || m == 0 {
						e = io.ErrUnexpectedEOF
						break
					}
				}
			}
			if e != nil {
				break
			}
		}
		client.Close()
		upstream.Close()
		done <- result{up, total}
	}
	go pump(upstream, client, true)
	go pump(client, upstream, false)
	a, b := <-done, <-done
	if a.up {
		return a.n, b.n
	}
	return b.n, a.n
}

type passServerKey struct{}
type oneListener struct {
	net.Listener
	conn  net.Conn
	taken bool
	done  chan struct{}
	once  sync.Once
}

func (l *oneListener) Accept() (net.Conn, error) {
	if !l.taken {
		l.taken = true
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }
func serveOneConnection(template *http.Server, listener net.Listener, conn net.Conn) {
	one := &oneListener{Listener: listener, conn: conn, done: make(chan struct{})}
	closed := make(chan struct{})
	var once sync.Once
	srv := &http.Server{Handler: template.Handler, TLSConfig: template.TLSConfig.Clone(), ReadHeaderTimeout: template.ReadHeaderTimeout, ReadTimeout: template.ReadTimeout, WriteTimeout: template.WriteTimeout, IdleTimeout: template.IdleTimeout, MaxHeaderBytes: template.MaxHeaderBytes, ErrorLog: template.ErrorLog}
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if template.ConnContext != nil {
			ctx = template.ConnContext(ctx, c)
		}
		return context.WithValue(ctx, passServerKey{}, srv)
	}
	srv.ConnState = func(c net.Conn, state http.ConnState) {
		if template.ConnState != nil {
			template.ConnState(c, state)
		}
		if state == http.StateClosed || state == http.StateHijacked {
			once.Do(func() { close(closed) })
			one.Close()
		}
	}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		_ = conn.Close()
		return
	}
	go func() {
		err := srv.ServeTLS(one, "", "")
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			conn.Close()
			once.Do(func() { close(closed) })
			one.Close()
		}
	}()
	<-closed
	_ = srv.Close()
	_ = conn.Close()
}
func (app *application) serveBusiness(template *http.Server, listener net.Listener) error {
	return app.serveBusinessWithDial(template, listener, app.relayDestination)
}
func (app *application) serveBusinessWithDial(template *http.Server, listener net.Listener, dial func(context.Context, string) (net.Conn, error)) error {
	slots := make(chan struct{}, 128)
	for {
		c, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-slots; c.Close() }()
			current := app.current.Load()
			client := clientIP(c.RemoteAddr().String())
			if current != nil && !current.MonitorOnly && app.scopedClient(current.Scope, c.RemoteAddr().String()) && app.pass.active(current, client, time.Now()) {
				inspected, host, err := sniffHello(c)
				if err != nil {
					return
				}
				c = inspected
				action, policy := app.pass.admit(app.current.Load(), client, host, time.Now())
				if action == "block" {
					app.monitor.message(fmt.Sprintf("TLS 透传窗口阻断 · 客户端=%s · SNI=%s", client, host))
					return
				}
				if action == "relay" {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					upstream, err := dial(ctx, host)
					cancel()
					if err != nil {
						app.monitor.message(fmt.Sprintf("TLS 透传连接失败 · 客户端=%s · SNI=%s · %v", client, host, err))
						return
					}
					defer upstream.Close()
					app.monitor.message(fmt.Sprintf("TLS 透传开始 · 客户端=%s · SNI=%s", client, host))
					up, down := relayBytes(c, upstream, policy)
					app.monitor.message(fmt.Sprintf("TLS 透传结束 · 客户端=%s · SNI=%s · 上行=%d · 下行=%d", client, host, up, down))
					return
				}
			}
			serveOneConnection(template, listener, c)
		}()
	}
}
