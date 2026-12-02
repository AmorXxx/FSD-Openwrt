// Copyright 2026 FSD contributors. All rights reserved.
// Use of this source code is governed by the BSD-style license in LICENSE.
package http2

import (
	"errors"
	"net/http"
)

var errRefuseStreamAndClose = errors.New("http2: refuse current stream and close connection")

// RefuseStreamAndClose terminates the handler without an HTTP response. The
// connection writer sends RST_STREAM(REFUSED_STREAM), then GOAWAY(NO_ERROR)
// with lastStreamID=currentStreamID-2 (or zero), flushes, and closes the connection.
// Call only before processing a retryable request or writing any response.
// As in the ESP implementation, closing also interrupts other concurrent streams.
func RefuseStreamAndClose(w http.ResponseWriter) {
	rw, ok := w.(*responseWriter)
	if !ok || rw.rws == nil {
		panic("http2: unsupported ResponseWriter for refusal")
	}
	if rw.rws.wroteHeader || rw.rws.sentHeader {
		panic("http2: cannot refuse a started response")
	}
	panic(errRefuseStreamAndClose)
}
