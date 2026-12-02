package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Totals struct {
	Since          string `json:"since"`
	CapturedBytes  uint64 `json:"captured_bytes"`
	Packets        uint64 `json:"packets"`
	Dropped        uint64 `json:"kernel_dropped"`
	UploadedBytes  uint64 `json:"uploaded_bytes"`
	UploadedFiles  uint64 `json:"uploaded_files"`
	UploadFailures uint64 `json:"upload_failures"`
	PausedSeconds  uint64 `json:"paused_seconds"`
	LastUpload     string `json:"last_upload"`
}
type Entry struct {
	Time string `json:"time"`
	Text string `json:"text"`
}
type Manager struct {
	uploadWake    chan struct{}
	rotateCapture chan struct{}
	mu            sync.Mutex
	cfg           Config
	totals        Totals
	logs          []Entry
	child         *exec.Cmd
	captureState  string
	targetState   string
	uploadState   string
	lastError     string
	current       string
	cancel        context.CancelFunc
	epoch         uint64
}

func (m *Manager) message(s string) {
	m.mu.Lock()
	m.logs = append(m.logs, Entry{systemNow().Format(displayTimeLayout), s})
	if len(m.logs) > 200 {
		m.logs = m.logs[len(m.logs)-200:]
	}
	m.mu.Unlock()
	log.Print(s)
}
func (m *Manager) persist() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := atomicJSON(dataDir+"/stats.json", m.totals); e != nil {
		log.Print(e)
	}
}
func (m *Manager) haltLocked() {
	if m.child != nil && m.child.Process != nil {
		_ = m.child.Process.Signal(syscall.SIGCONT)
		_ = m.child.Process.Signal(syscall.SIGTERM)
	}
}
func queue() ([]string, int64, int64) {
	files, _ := filepath.Glob(spool + "/ready/*.pcap")
	var ready, open int64
	for _, p := range files {
		if s, e := os.Stat(p); e == nil {
			ready += s.Size()
		}
	}
	active, _ := os.ReadDir(spool + "/open")
	for _, f := range active {
		if s, e := f.Info(); e == nil {
			open += s.Size()
		}
	}
	return files, ready, open
}
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
func (m *Manager) state(s string) { m.mu.Lock(); m.captureState = s; m.mu.Unlock() }
func interfaceDisconnected(iface string) bool {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/carrier")
	return err == nil && strings.TrimSpace(string(b)) == "0"
}

func stopOnDisconnect(cmd *exec.Cmd, disconnected bool) bool {
	if !disconnected {
		return false
	}
	// A cache-paused tcpdump must be resumed so it can handle SIGTERM.
	_ = cmd.Process.Signal(syscall.SIGCONT)
	_ = cmd.Process.Signal(syscall.SIGTERM)
	return true
}

func (m *Manager) capture(ctx context.Context) {
	for ctx.Err() == nil {
		m.mu.Lock()
		s := m.cfg.Settings
		generation := m.epoch
		m.mu.Unlock()
		if !s.Enabled {
			m.state("stopped")
			if !pause(ctx, time.Second) {
				return
			}
			continue
		}
		if m.checkTargets(s) == "offline" {
			m.state("waiting_target")
			if !pause(ctx, 3*time.Second) {
				return
			}
			continue
		}
		_, ready, open := queue()
		if captureCacheFull(ready, open, s.segmentBytes()) {
			m.state("paused_buffer")
			m.mu.Lock()
			m.totals.PausedSeconds++
			m.mu.Unlock()
			if !pause(ctx, time.Second) {
				return
			}
			continue
		}
		if interfaceDisconnected(s.Interface) {
			m.state("waiting_link")
			if !pause(ctx, time.Second) {
				return
			}
			continue
		}
		expression, _ := filter(s)
		cmd := exec.CommandContext(ctx, "tcpdump", "-i", s.Interface, "-nn", "-s", strconv.Itoa(s.SnapLen), "-U", "-B", "2048", "-w", "-", expression)
		stdout, e := cmd.StdoutPipe()
		if e != nil {
			m.message(e.Error())
			return
		}
		stderr, e := cmd.StderrPipe()
		if e != nil {
			m.message(e.Error())
			return
		}
		m.mu.Lock()
		if generation != m.epoch || !m.cfg.Settings.Enabled {
			m.mu.Unlock()
			continue
		}
		e = cmd.Start()
		if e == nil {
			m.child = cmd
			m.captureState = "capturing"
		}
		m.mu.Unlock()
		if e != nil {
			m.state("error")
			m.message("抓包启动失败: " + e.Error())
			if !pause(ctx, 5*time.Second) {
				return
			}
			continue
		}
		m.message("开始抓包: " + expression)
		done := make(chan struct{})
		go func() { m.readStats(stderr); close(done) }()
		signalDone := make(chan struct{})
		go func() {
			t := time.NewTicker(time.Second)
			ticks := 0
			defer t.Stop()
			for {
				select {
				case <-signalDone:
					return
				case <-t.C:
					if stopOnDisconnect(cmd, interfaceDisconnected(s.Interface)) {
						m.state("waiting_link")
						m.message("抓包接口断开，封存当前分段并加入 SFTP 上传队列")
						return
					}
					ticks++
					if ticks%3 == 0 && m.checkTargets(s) == "offline" {
						stopOnDisconnect(cmd, true)
						m.state("waiting_target")
						m.message("全部目标设备离线，停止抓包并封存上传；上线后自动恢复")
						return
					}
					if ticks%5 == 0 {
						_ = cmd.Process.Signal(syscall.SIGUSR1)
					}
				}
			}
		}()
		e = m.writePackets(ctx, stdout, cmd, generation)
		_ = cmd.Process.Signal(syscall.SIGCONT)
		_ = cmd.Process.Signal(syscall.SIGTERM)
		close(signalDone)
		<-done
		_ = cmd.Wait()
		m.mu.Lock()
		m.child = nil
		m.current = ""
		m.mu.Unlock()
		if e != nil && !errors.Is(e, io.EOF) && ctx.Err() == nil {
			m.message("抓包结束: " + e.Error())
		}
		m.persist()
		if !pause(ctx, time.Second) {
			return
		}
	}
}

var dropsPattern = regexp.MustCompile(`^(\d+) packets dropped by kernel`)

func (m *Manager) readStats(r io.Reader) {
	var previous uint64
	scan := bufio.NewScanner(r)
	for scan.Scan() {
		line := scan.Text()
		if match := dropsPattern.FindStringSubmatch(line); match != nil {
			n, _ := strconv.ParseUint(match[1], 10, 64)
			m.mu.Lock()
			if n >= previous {
				m.totals.Dropped += n - previous
			}
			m.mu.Unlock()
			previous = n
		} else if !strings.Contains(line, "packets captured") && !strings.Contains(line, "packets received by filter") {
			m.message(line)
		}
	}
}
func byteOrder(header []byte) (binary.ByteOrder, error) {
	if len(header) != 24 {
		return nil, errors.New("invalid pcap header")
	}
	switch string(header[:4]) {
	case "\xd4\xc3\xb2\xa1", "\x4d\x3c\xb2\xa1":
		return binary.LittleEndian, nil
	case "\xa1\xb2\xc3\xd4", "\xa1\xb2\x3c\x4d":
		return binary.BigEndian, nil
	default:
		return nil, errors.New("unsupported pcap format")
	}
}
func (m *Manager) writePackets(ctx context.Context, r io.Reader, cmd *exec.Cmd, generation uint64) error {
	m.mu.Lock()
	segmentSize := m.cfg.Settings.segmentBytes()
	segmentAge := time.Duration(m.cfg.Settings.SegmentSeconds) * time.Second
	m.mu.Unlock()
	header := make([]byte, 24)
	if _, e := io.ReadFull(r, header); e != nil {
		return e
	}
	order, e := byteOrder(header)
	if e != nil {
		return e
	}
	// Read whole PCAP records independently so an idle pipe cannot block rotation.
	type record struct {
		header, payload []byte
		err             error
	}
	records := make(chan record, 1)
	stopReader, readerDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			item := record{header: make([]byte, 16)}
			_, item.err = io.ReadFull(r, item.header)
			if item.err == nil {
				length := order.Uint32(item.header[8:12])
				if length > 262144 {
					item.err = errors.New("pcap packet exceeds safety limit")
				} else {
					item.payload = make([]byte, length)
					_, item.err = io.ReadFull(r, item.payload)
				}
			}
			select {
			case records <- item:
			case <-stopReader:
				return
			}
			if item.err != nil {
				return
			}
		}
	}()
	defer func() {
		close(stopReader)
		if closer, ok := r.(io.Closer); ok {
			_ = closer.Close()
		}
		<-readerDone
	}()
	var file *os.File
	var size int64
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	var deadline <-chan time.Time
	stopTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		deadline = nil
	}
	closeFile := func() {
		stopTimer()
		if file != nil {
			if size <= 24 {
				name := file.Name()
				_ = file.Close()
				_ = os.Remove(name)
				file = nil
				return
			}
			_ = file.Truncate(size)
			_ = file.Sync()
			_ = file.Close()
			dest := spool + "/ready/" + strings.TrimSuffix(filepath.Base(file.Name()), ".part") + ".pcap"
			if e := os.Rename(file.Name(), dest); e != nil {
				m.message("分段封存失败: " + e.Error())
			} else {
				m.wakeUploader()
			}
			file = nil
			size = 0
			m.mu.Lock()
			m.current = ""
			m.mu.Unlock()
		}
	}
	defer closeFile()
	for {
		m.mu.Lock()
		changed := generation != m.epoch || !m.cfg.Settings.Enabled
		m.mu.Unlock()
		if changed || ctx.Err() != nil {
			return nil
		}
		_, ready, open := queue()
		if captureCacheFull(ready, open, segmentSize) {
			_ = cmd.Process.Signal(syscall.SIGSTOP)
			m.state("paused_buffer")
			for captureCacheFull(ready, open, segmentSize) {
				select {
				case <-m.rotateCapture:
					closeFile()
				case <-deadline:
					closeFile()
				default:
				}
				m.mu.Lock()
				changed = generation != m.epoch || !m.cfg.Settings.Enabled
				settings := m.cfg.Settings
				iface := settings.Interface
				m.mu.Unlock()
				if interfaceDisconnected(iface) || m.checkTargets(settings) == "offline" {
					return nil
				}
				if changed || ctx.Err() != nil {
					return nil
				}
				if !pause(ctx, time.Second) {
					return nil
				}
				m.mu.Lock()
				m.totals.PausedSeconds++
				m.mu.Unlock()
				_, ready, open = queue()
			}
			_ = cmd.Process.Signal(syscall.SIGCONT)
			m.state("capturing")
		}
		var item record
		select {
		case <-ctx.Done():
			return nil
		case <-deadline:
			closeFile()
			continue
		case <-m.rotateCapture:
			closeFile()
			continue
		case item = <-records:
			if item.err != nil {
				return item.err
			}
		}
		rec, packet := item.header, item.payload
		length := uint32(len(packet))
		if file == nil {
			file, e = os.CreateTemp(spool+"/open", "capture-"+time.Now().UTC().Format("20060102T150405Z")+"-*.part")
			if e != nil {
				return e
			}
			file.Chmod(0600)
			if _, e = file.Write(header); e != nil {
				return e
			}
			size = 24
			if segmentAge > 0 {
				timer.Reset(segmentAge)
				deadline = timer.C
			}
			m.mu.Lock()
			m.current = filepath.Base(file.Name())
			m.totals.CapturedBytes += 24
			m.mu.Unlock()
		}
		if _, e = file.Write(rec); e != nil {
			return e
		}
		if _, e = file.Write(packet); e != nil {
			return e
		}
		n := 16 + int64(length)
		size += n
		m.mu.Lock()
		m.totals.CapturedBytes += uint64(n)
		m.totals.Packets++
		m.mu.Unlock()
		if size >= segmentSize {
			closeFile()
		}
	}
}

// One uploader owns the queue; manual requests only wake it, never start a second transfer.
func (m *Manager) wakeUploader() {
	select {
	case m.uploadWake <- struct{}{}:
	default:
	}
}
func (m *Manager) waitUpload(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-m.uploadWake:
		return true
	case <-timer.C:
		return true
	}
}
func (m *Manager) uploadNow() {
	select {
	case m.rotateCapture <- struct{}{}:
	default:
	}
	m.message("已请求立即上传：封存当前分段并处理待传文件，抓包进程持续运行")
	m.wakeUploader()
}
func (m *Manager) upload(ctx context.Context) {
	for ctx.Err() == nil {
		files, _, _ := queue()
		if len(files) == 0 {
			m.mu.Lock()
			m.uploadState = "idle"
			m.mu.Unlock()
			if !m.waitUpload(ctx, 2*time.Second) {
				return
			}
			continue
		}
		file := files[0]
		name := filepath.Base(file)
		if !safeName.MatchString(name) {
			m.message("跳过异常文件名")
			if !m.waitUpload(ctx, 30*time.Second) {
				return
			}
			continue
		}
		info, e := os.Stat(file)
		if e != nil {
			continue
		}
		m.mu.Lock()
		c := m.cfg
		m.uploadState = "uploading"
		if !validUpload(c) {
			m.uploadState = "unconfigured"
		}
		m.mu.Unlock()
		if !validUpload(c) {
			if !m.waitUpload(ctx, 30*time.Second) {
				return
			}
			continue
		}
		batch := fmt.Sprintf("cd %s\nput %s %s.part\nrename %s.part %s\nls -ln %s\n", c.Directory, file, name, name, name, name)
		job, cancel := context.WithTimeout(ctx, 180*time.Second)
		cmd := exec.CommandContext(job, "sftp", "-S", "/usr/libexec/packet-capture/ssh-client", "-P", strconv.Itoa(c.Port), "-b", "-", c.User+"@"+c.Host)
		cmd.Stdin = strings.NewReader(batch)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			if cmd.Process != nil {
				return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			return nil
		}
		cmd.WaitDelay = 2 * time.Second
		output, e := cmd.CombinedOutput()
		cancel()
		if e == nil && confirmedSize(string(output), name, info.Size()) {
			if e = os.Remove(file); e != nil {
				m.message("已上传但本地删除失败: " + e.Error())
				if !m.waitUpload(ctx, 30*time.Second) {
					return
				}
				continue
			}
			m.mu.Lock()
			m.totals.UploadedBytes += uint64(info.Size())
			m.totals.UploadedFiles++
			m.totals.LastUpload = systemNow().Format(displayTimeLayout)
			m.uploadState = "idle"
			m.lastError = ""
			m.mu.Unlock()
			m.persist()
			m.message(fmt.Sprintf("上传成功并删除本地副本: %s (%d 字节)", name, info.Size()))
		} else {
			if ctx.Err() != nil {
				return
			}
			lines := strings.Split(strings.TrimSpace(string(output)), "\n")
			detail := lines[len(lines)-1]
			if len(detail) > 250 {
				detail = detail[:250]
			}
			m.mu.Lock()
			m.totals.UploadFailures++
			m.uploadState = "retrying"
			m.lastError = detail
			m.mu.Unlock()
			m.persist()
			m.message("上传未确认，保留本地文件，30 秒后重试: " + detail)
			if !m.waitUpload(ctx, 30*time.Second) {
				return
			}
		}
	}
}
func confirmedSize(output, name string, size int64) bool {
	for _, line := range strings.Split(output, "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && strings.HasPrefix(f[0], "-") && (f[len(f)-1] == name || f[len(f)-1] == "./"+name) {
			n, e := strconv.ParseInt(f[4], 10, 64)
			if e == nil && n == size {
				return true
			}
		}
	}
	return false
}
