package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func baseSettings() Settings {
	return Settings{SegmentMB: defaultSegmentMB, Interface: "br-lan", DeviceType: "ip", Devices: []string{"192.0.2.10"}, Protocol: "all", Enabled: true}
}
func TestFilter(t *testing.T) {
	s := baseSettings()
	s.Remote = []string{"203.0.113.0/24"}
	s.Ports = []string{"443", "8000-8100"}
	s.Protocol = "tcp"
	f, e := filter(s)
	if e != nil || !strings.Contains(f, "net 203.0.113.0/24") || !strings.Contains(f, "portrange 8000-8100") {
		t.Fatalf("%s %v", f, e)
	}
	for _, bad := range []string{"192.0.2.10;reboot", "$(id)", "192.0.2.10 or host 1.1.1.1", ""} {
		s = baseSettings()
		s.Devices = []string{bad}
		if _, e := filter(s); e == nil {
			t.Fatal(bad)
		}
	}
	s = baseSettings()
	s.DeviceType = "mac"
	s.Devices = []string{"02:00:00:00:00:01"}
	if f, e := filter(s); e != nil || !strings.Contains(f, "ether host") {
		t.Fatal(f, e)
	}
	s = baseSettings()
	s.Protocol = "icmp"
	s.Ports = []string{"53"}
	if _, e := filter(s); e == nil {
		t.Fatal("ICMP port accepted")
	}
	s = baseSettings()
	s.Ports = []string{"65536"}
	if _, e := filter(s); e == nil {
		t.Fatal("bad port accepted")
	}
}
func TestDropCounters(t *testing.T) {
	m := &Manager{}
	m.readStats(strings.NewReader("7 packets dropped by kernel\n7 packets dropped by kernel\n9 packets dropped by kernel\n"))
	if m.totals.Dropped != 9 {
		t.Fatal(m.totals)
	}
	m.readStats(strings.NewReader("2 packets dropped by kernel\n"))
	if m.totals.Dropped != 11 {
		t.Fatal(m.totals)
	}
}
func TestUploadConfirmation(t *testing.T) {
	if !confirmedSize("-rw------- ? 1026 1100 20000000 Nov 24 23:00 capture-test.pcap", "capture-test.pcap", 20000000) {
		t.Fatal("valid report rejected")
	}
	if confirmedSize("-rw------- ? 1026 1100 20 Nov 24 23:00 wrong.pcap", "capture-test.pcap", 20) {
		t.Fatal("wrong file accepted")
	}
}
func TestPacketSegmentation(t *testing.T) {
	for _, tc := range []struct{ mb, files int }{{1, 21}, {7, 3}, {20, 2}, {64, 1}} {
		t.Run(fmt.Sprint(tc.mb), func(t *testing.T) { testPacketSegmentation(t, tc.mb, tc.files) })
	}
}
func testPacketSegmentation(t *testing.T, mb, expected int) {
	// Run only in a disposable container; this directory is the service spool.
	if os.Getenv("CAPTURE_TEST_CONTAINER") != "1" {
		t.Skip("requires disposable container")
	}
	os.MkdirAll(spool+"/open", 0700)
	os.MkdirAll(spool+"/ready", 0700)
	defer os.RemoveAll(spool)
	header := make([]byte, 24)
	copy(header, []byte{0xd4, 0xc3, 0xb2, 0xa1})
	binary.LittleEndian.PutUint16(header[4:], 2)
	binary.LittleEndian.PutUint16(header[6:], 4)
	binary.LittleEndian.PutUint32(header[16:], 262144)
	binary.LittleEndian.PutUint32(header[20:], 1)
	var b bytes.Buffer
	b.Write(header)
	for i := 0; i < 101; i++ {
		r := make([]byte, 16)
		binary.LittleEndian.PutUint32(r[8:], 200000)
		binary.LittleEndian.PutUint32(r[12:], 200000)
		b.Write(r)
		b.Write(make([]byte, 200000))
	}
	settings := baseSettings()
	settings.SegmentMB = mb
	m := &Manager{cfg: Config{Settings: settings}}
	if e := m.writePackets(context.Background(), &b, &exec.Cmd{}, 0); e != io.EOF {
		t.Fatal(e)
	}
	files, _, _ := queue()
	if len(files) != expected || m.totals.Packets != 101 {
		t.Fatal(len(files), m.totals)
	}
	var total uint64
	for _, f := range files {
		data, e := os.ReadFile(f)
		if e != nil {
			t.Fatal(e)
		}
		total += uint64(len(data))
		if _, e := byteOrder(data[:24]); e != nil {
			t.Fatal(e)
		}
		offset := 24
		for offset < len(data) {
			n := int(binary.LittleEndian.Uint32(data[offset+8:]))
			offset += 16 + n
		}
		if offset != len(data) {
			t.Fatal("incomplete pcap record")
		}
	}
	if total != m.totals.CapturedBytes {
		t.Fatal(total, m.totals.CapturedBytes)
	}
	entries, _ := filepath.Glob(spool + "/open/*")
	if len(entries) != 0 {
		t.Fatal(entries)
	}
}

func TestObservedCaptureState(t *testing.T) {
	for _, tc := range []struct {
		state         string
		enabled       bool
		carrier, want string
	}{
		{"capturing", true, "0\n", "waiting_link"},
		{"capturing", true, "1\n", "capturing"},
		{"capturing", true, "", "capturing"},
		{"paused_buffer", true, "0\n", "paused_buffer"},
		{"capturing", false, "1\n", "stopping"},
		{"stopped", false, "0\n", "stopped"},
	} {
		if got := observedCaptureState(tc.state, tc.enabled, tc.carrier); got != tc.want {
			t.Fatalf("%+v: got %s", tc, got)
		}
	}
}

func TestDisconnectSealsSmallCapture(t *testing.T) {
	if os.Getenv("CAPTURE_TEST_CONTAINER") != "1" {
		t.Skip("requires disposable container")
	}
	os.MkdirAll(spool+"/open", 0700)
	os.MkdirAll(spool+"/ready", 0700)
	defer os.RemoveAll(spool)
	data := make([]byte, 24+16+60)
	copy(data, []byte{0xd4, 0xc3, 0xb2, 0xa1})
	binary.LittleEndian.PutUint32(data[32:], 60)
	binary.LittleEndian.PutUint32(data[36:], 60)
	path := filepath.Join(t.TempDir(), "input.pcap")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", `cat "$1"; exec sleep 60`, "capture-test", path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	m := &Manager{cfg: Config{Settings: baseSettings()}}
	result := make(chan error, 1)
	go func() { result <- m.writePackets(context.Background(), out, cmd, 0) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		m.mu.Lock()
		packets := m.totals.Packets
		m.mu.Unlock()
		if packets == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("capture did not write packet")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if stopOnDisconnect(cmd, false) {
		t.Fatal("stopped connected capture")
	}
	if !stopOnDisconnect(cmd, true) {
		t.Fatal("disconnect not handled")
	}
	select {
	case err = <-result:
		if err != io.EOF {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("disconnect did not release blocked reader")
	}
	_ = cmd.Wait()
	files, ready, open := queue()
	if len(files) != 1 || ready != int64(len(data)) || open != 0 {
		t.Fatalf("small capture not sealed: %v %d %d", files, ready, open)
	}
	sealed, err := os.ReadFile(files[0])
	if err != nil || !bytes.Equal(sealed, data) {
		t.Fatal("sealed capture changed", err)
	}
}

func TestSegmentSizeValidationAndCache(t *testing.T) {
	for _, n := range []int{-1, 0, 65, 1000} {
		s := baseSettings()
		s.SegmentMB = n
		if _, err := filter(s); err == nil {
			t.Fatalf("accepted %d", n)
		}
	}
	for _, n := range []int{1, 20, 64} {
		s := baseSettings()
		s.SegmentMB = n
		if _, err := filter(s); err != nil {
			t.Fatal(err)
		}
		if s.segmentBytes() != int64(n)*1000000 {
			t.Fatal("wrong units")
		}
	}
	if !captureCacheFull(40_000_000, 0, 64_000_000) {
		t.Fatal("larger segments exceed budget")
	}
	if captureCacheFull(40_000_000, 0, 1_000_000) {
		t.Fatal("small segments paused unnecessarily")
	}
	if captureCacheFull(0, 0, 64_000_000) {
		t.Fatal("largest segment cannot start")
	}
	if !captureCacheFull(cacheLimit-1_000_000, 0, 1_000_000) {
		t.Fatal("missing packet headroom")
	}
}

func TestLegacySegmentDefault(t *testing.T) {
	if os.Getenv("CAPTURE_TEST_CONTAINER") != "1" {
		t.Skip("requires disposable container")
	}
	os.MkdirAll(dataDir, 0700)
	defer os.RemoveAll(dataDir)
	data := []byte(`{"settings":{"interface":"br-lan","device_type":"ip","devices":["192.0.2.10"],"protocol":"all"},"host":"example.com","port":2223,"user":"capture","directory":"/upload"}`)
	if err := os.WriteFile(dataDir+"/config.json", data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig()
	if err != nil || (cfg.Settings.SegmentMB != 20 || cfg.Settings.SegmentSeconds != 60) {
		t.Fatal(cfg, err)
	}
	cfg.Settings.SegmentMB = 7
	cfg.Settings.SegmentSeconds = 0
	if err := atomicJSON(dataDir+"/config.json", cfg); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadConfig()
	if err != nil || cfg.Settings.SegmentMB != 7 || cfg.Settings.SegmentSeconds != 0 || cfg.Host != "example.com" {
		t.Fatal(cfg, err)
	}
}

func TestManualUploadPreservesStoppedCaptureAndWakesRetry(t *testing.T) {
	m := &Manager{uploadWake: make(chan struct{}, 1), cfg: Config{Settings: baseSettings()}}
	m.cfg.Settings.Enabled = false
	m.uploadNow()
	m.uploadNow()
	if m.cfg.Settings.Enabled || m.epoch != 0 {
		t.Fatal("manual upload started stopped capture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if !m.waitUpload(ctx, 30*time.Second) {
		t.Fatal("manual upload failed to wake retry")
	}
	if len(m.uploadWake) != 0 {
		t.Fatal("duplicate request not coalesced")
	}
}

func TestManualRotationWhileIdleKeepsReaderAndRecords(t *testing.T) {
	if os.Getenv("CAPTURE_TEST_CONTAINER") != "1" {
		t.Skip("disposable container")
	}
	os.MkdirAll(spool+"/open", 0700)
	os.MkdirAll(spool+"/ready", 0700)
	defer os.RemoveAll(spool)
	m := &Manager{cfg: Config{Settings: baseSettings()}, rotateCapture: make(chan struct{}, 1), uploadWake: make(chan struct{}, 1)}
	r, w := io.Pipe()
	defer w.Close()
	done := make(chan error, 1)
	go func() { done <- m.writePackets(context.Background(), r, &exec.Cmd{}, 0) }()
	header := make([]byte, 24)
	copy(header, []byte{0xd4, 0xc3, 0xb2, 0xa1})
	packet := make([]byte, 16+60)
	binary.LittleEndian.PutUint32(packet[8:], 60)
	binary.LittleEndian.PutUint32(packet[12:], 60)
	if _, e := w.Write(append(header, packet...)); e != nil {
		t.Fatal(e)
	}
	waitFor := func(fn func() bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for !fn() {
			if time.Now().After(deadline) {
				t.Fatal("timed out")
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitFor(func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.totals.Packets == 1 })
	m.uploadNow()
	waitFor(func() bool { f, _, _ := queue(); return len(f) == 1 })
	if m.epoch != 0 || !m.cfg.Settings.Enabled {
		t.Fatal("manual rotation changed capture control")
	}
	// The same pipe stays open; even a partial next record must remain intact.
	if _, e := w.Write(packet[:20]); e != nil {
		t.Fatal(e)
	}
	m.uploadNow()
	if _, e := w.Write(packet[20:]); e != nil {
		t.Fatal(e)
	}
	w.Close()
	select {
	case e := <-done:
		if e != io.EOF {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reader did not finish")
	}
	files, _, open := queue()
	if len(files) != 2 || open != 0 || m.totals.Packets != 2 {
		t.Fatal(files, open, m.totals)
	}
	for _, name := range files {
		b, e := os.ReadFile(name)
		if e != nil || !bytes.Equal(b, append(header, packet...)) {
			t.Fatal("record was split or lost", e)
		}
	}
}

func TestTimedRotationWhileIdleKeepsReaderAndRecords(t *testing.T) {
	if os.Getenv("CAPTURE_TEST_CONTAINER") != "1" {
		t.Skip("disposable container")
	}
	os.MkdirAll(spool+"/open", 0700)
	os.MkdirAll(spool+"/ready", 0700)
	defer os.RemoveAll(spool)
	m := &Manager{cfg: Config{Settings: baseSettings()}, rotateCapture: make(chan struct{}, 1), uploadWake: make(chan struct{}, 1)}
	m.cfg.Settings.SegmentSeconds = 1
	r, w := io.Pipe()
	defer w.Close()
	done := make(chan error, 1)
	go func() { done <- m.writePackets(context.Background(), r, &exec.Cmd{}, 0) }()
	header := make([]byte, 24)
	copy(header, []byte{0xd4, 0xc3, 0xb2, 0xa1})
	packet := make([]byte, 16+60)
	binary.LittleEndian.PutUint32(packet[8:], 60)
	binary.LittleEndian.PutUint32(packet[12:], 60)
	if _, e := w.Write(append(header, packet...)); e != nil {
		t.Fatal(e)
	}
	waitFor := func(fn func() bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for !fn() {
			if time.Now().After(deadline) {
				t.Fatal("timed out")
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitFor(func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.totals.Packets == 1 })
	// Let the deadline rotate without any new packets.
	waitFor(func() bool { f, _, _ := queue(); return len(f) == 1 })
	time.Sleep(1100 * time.Millisecond)
	filesBefore, _, _ := queue()
	if len(filesBefore) != 1 {
		t.Fatal("idle timer created empty files", filesBefore)
	}
	if m.epoch != 0 || !m.cfg.Settings.Enabled {
		t.Fatal("timed rotation changed capture control")
	}
	// The same pipe stays open; even a partial next record must remain intact.
	if _, e := w.Write(packet[:20]); e != nil {
		t.Fatal(e)
	}
	m.uploadNow()
	if _, e := w.Write(packet[20:]); e != nil {
		t.Fatal(e)
	}
	w.Close()
	select {
	case e := <-done:
		if e != io.EOF {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reader did not finish")
	}
	files, _, open := queue()
	if len(files) != 2 || open != 0 || m.totals.Packets != 2 {
		t.Fatal(files, open, m.totals)
	}
	for _, name := range files {
		b, e := os.ReadFile(name)
		if e != nil || !bytes.Equal(b, append(header, packet...)) {
			t.Fatal("record was split or lost", e)
		}
	}
}

func TestSegmentAgeValidation(t *testing.T) {
	for _, age := range []int{-1, 3601} {
		s := baseSettings()
		s.SegmentSeconds = age
		if _, e := filter(s); e == nil {
			t.Fatal("invalid age accepted", age)
		}
	}
	for _, age := range []int{0, 1, 60, 3600} {
		s := baseSettings()
		s.SegmentSeconds = age
		if _, e := filter(s); e != nil {
			t.Fatal(e)
		}
	}
}
