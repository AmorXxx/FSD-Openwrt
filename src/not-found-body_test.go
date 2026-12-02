package main

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// Exercise actual HTTP transports, including flow control on a body larger than
// the HTTP/2 initial window and the old automatic HTTP/1 body drain threshold.
func TestNotFoundWaitsForUpload(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := "http1"
		if h2 {
			name = "http2"
		}
		t.Run(name, func(t *testing.T) {
			app := testApp(t, config{Version: 1, Sites: []siteConfig{{Domain: "site.home.arpa"}}})
			entered := make(chan struct{}, 1)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { entered <- struct{}{}; app.publicSite(w, r) }))
			srv.Config.ReadTimeout = 5 * time.Second
			if h2 {
				srv.EnableHTTP2 = true
				if e := http2.ConfigureServer(srv.Config, &http2.Server{}); e != nil {
					t.Fatal(e)
				}
			}
			srv.StartTLS()
			defer srv.Close()
			var transport http.RoundTripper
			if h2 {
				transport = &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
			} else {
				transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
			}
			defer transport.(interface{ CloseIdleConnections() }).CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			r, w := io.Pipe()
			defer r.Close()
			defer w.Close()
			req, _ := http.NewRequest("POST", srv.URL+"/unmatched", r)
			req.Host = "site.home.arpa"
			req.ContentLength = 2 * 1024 * 1024
			done := make(chan error, 1)
			go func() {
				res, e := client.Do(req)
				if e == nil {
					defer res.Body.Close()
					_, e = io.Copy(io.Discard, res.Body)
					if res.StatusCode != 404 {
						e = errors.New("expected 404")
					}
					if h2 && res.ProtoMajor != 2 {
						e = errors.New("expected HTTP/2")
					}
				}
				done <- e
			}()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("handler not reached")
			}
			if _, e := w.Write(bytes.Repeat([]byte("a"), 32768)); e != nil {
				t.Fatal(e)
			}
			select {
			case e := <-done:
				t.Fatalf("replied before request finished: %v", e)
			case <-time.After(100 * time.Millisecond):
			}
			if _, e := w.Write(bytes.Repeat([]byte("b"), 2*1024*1024-32768)); e != nil {
				t.Fatal(e)
			}
			w.Close()
			select {
			case e := <-done:
				if e != nil {
					t.Fatal(e)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no final response")
			}
		})
	}
}

type failedBody struct{ err error }

func (b failedBody) Read([]byte) (int, error) { return 0, b.err }
func (b failedBody) Close() error             { return nil }

type bodyTimeout struct{}

func (bodyTimeout) Error() string   { return "read timeout" }
func (bodyTimeout) Timeout() bool   { return true }
func (bodyTimeout) Temporary() bool { return true }
func TestNotFoundIncompleteBody(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{{io.ErrUnexpectedEOF, 400}, {bodyTimeout{}, 408}} {
		req := httptest.NewRequest("POST", "https://site.home.arpa/missing", nil)
		req.Body = failedBody{tc.err}
		w := httptest.NewRecorder()
		notFoundAfterBody(w, req)
		if w.Code != tc.status {
			t.Fatalf("got %d, want %d", w.Code, tc.status)
		}
	}
}
