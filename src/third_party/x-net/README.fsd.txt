Source: golang.org/x/net v0.47.0 (https://go.googlesource.com/net, tag v0.47.0).
This directory contains the packages selected by go mod vendor for FSD, with
upstream LICENSE and PATENTS retained. It is a local module replacement so
regenerating the main module vendor directory cannot silently remove the patch.

Local changes: http2/fsd_refuse.go, http2/server.go, http2/write.go.
The full patch relative to v0.47.0 is fsd-refusal.patch. RefuseStreamAndClose
uses the existing serialized connection writer for RST_STREAM(REFUSED_STREAM),
GOAWAY(NO_ERROR, max(streamID-2,0)), Flush, CloseConn. Ordinary panic resets
remain INTERNAL_ERROR. Only FSD passthrough triggers call the new API.

Behavior intentionally matches the ESP implementation: other streams on the
same connection may be interrupted, and a lower Last-Stream-ID can cause the
client to retry higher streams. This is not an exactly-once delivery mechanism;
never rely on it to safely replay non-idempotent operations. The FSD handler
has not read a trigger body or sent its request to the origin before refusal.

Before updating the upstream version: refresh required upstream packages,
reapply/review the patch, and run the FSD frame-level, mTLS relay, automatic
HTTP/2 retry, and ordinary close-mode regression tests.
