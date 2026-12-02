package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

func run(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}
func loadStats() Totals {
	var t Totals
	b, e := os.ReadFile(dataDir + "/stats.json")
	if e == nil {
		_ = json.Unmarshal(b, &t)
	}
	if t.Since == "" {
		t.Since = systemNow().Format(displayTimeLayout)
	}
	return t
}
func systemInfo() map[string]any {
	names := []string{}
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		if i.Name != "lo" {
			names = append(names, i.Name)
		}
	}
	leases := []map[string]string{}
	b, _ := os.ReadFile("/tmp/dhcp.leases")
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 {
			leases = append(leases, map[string]string{"mac": f[1], "ip": f[2], "name": f[3]})
		}
	}
	_, e := run(time.Second, "/etc/init.d/packet-capture", "enabled")
	return map[string]any{"interfaces": names, "leases": leases, "autostart": e == nil}
}

// Reconcile the process state with current link state on every status request.
func observedCaptureState(state string, enabled bool, carrier string) string {
	if !enabled && state != "stopped" {
		return "stopping"
	}
	if state == "capturing" && strings.TrimSpace(carrier) == "0" {
		return "waiting_link"
	}
	return state
}
func (m *Manager) snapshot() map[string]any {
	files, ready, open := queue()
	var fs syscall.Statfs_t
	_ = syscall.Statfs(spool, &fs)
	m.mu.Lock()
	settings := m.cfg.Settings
	uploadConfig := map[string]any{"host": m.cfg.Host, "port": m.cfg.Port, "user": m.cfg.User, "directory": m.cfg.Directory}
	totals := m.totals
	logs := append([]Entry{}, m.logs...)
	state := m.captureState
	target := m.targetState
	upload := m.uploadState
	last := m.lastError
	current := m.current
	destination := fmt.Sprintf("%s:%d%s", m.cfg.Host, m.cfg.Port, m.cfg.Directory)
	m.mu.Unlock()
	carrier, _ := os.ReadFile("/sys/class/net/" + settings.Interface + "/carrier")
	state = observedCaptureState(state, settings.Enabled, string(carrier))
	expression, _ := filter(settings)
	info := systemInfo()
	return map[string]any{"running": true, "upload_config": uploadConfig, "settings": settings, "totals": totals, "logs": logs, "capture_state": state, "target_state": target, "upload_state": upload, "last_error": last, "current_file": current, "filter": expression, "queue_files": len(files), "queue_bytes": ready, "open_bytes": open, "cache_bytes": ready + open, "cache_limit": cacheLimit, "cache_free": fs.Bavail * uint64(fs.Bsize), "segment_bytes": settings.segmentBytes(), "destination": destination, "interfaces": info["interfaces"], "leases": info["leases"], "autostart": info["autostart"]}
}
func (m *Manager) apply(s Settings) error {
	expression, e := filter(s)
	if e != nil {
		return e
	}
	if _, e = net.InterfaceByName(s.Interface); e != nil {
		return fmt.Errorf("接口不存在: %s", s.Interface)
	}
	if out, e := run(3*time.Second, "tcpdump", "-i", s.Interface, "-d", expression); e != nil {
		return fmt.Errorf("抓包过滤器无效: %s", strings.TrimSpace(string(out)))
	}
	m.mu.Lock()
	next := m.cfg
	next.Settings = s
	e = atomicJSON(dataDir+"/config.json", next)
	if e == nil {
		m.cfg = next
		m.epoch++
		m.haltLocked()
	}
	m.mu.Unlock()
	if e == nil {
		m.message("抓包配置已保存；当前分段封存后按新规则继续")
	}
	return e
}
func (m *Manager) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case "/status":
		reply(m.snapshot())
	case "/save_upload":
		var c Config
		if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&c) != nil || !validUpload(c) {
			reply(map[string]string{"error": "无效的 SFTP 地址、端口、账号或目录"})
			return
		}
		m.mu.Lock()
		next := m.cfg
		next.Host, next.Port, next.User, next.Directory = c.Host, c.Port, c.User, c.Directory
		err := atomicJSON(dataDir+"/config.json", next)
		if err == nil {
			m.cfg = next
		}
		m.mu.Unlock()
		if err != nil {
			reply(map[string]string{"error": err.Error()})
			return
		}
		select {
		case m.uploadWake <- struct{}{}:
		default:
		}
		reply(map[string]bool{"ok": true})
	case "/save":
		var s Settings
		if e := json.NewDecoder(io.LimitReader(r.Body, 32768)).Decode(&s); e != nil {
			reply(map[string]string{"error": "配置 JSON 无效"})
			return
		}
		if e := m.apply(s); e != nil {
			reply(map[string]string{"error": e.Error()})
			return
		}
		reply(map[string]bool{"ok": true})
	case "/control":
		var input struct {
			Action string `json:"action"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&input) != nil {
			reply(map[string]string{"error": "无效操作"})
			return
		}
		if input.Action == "upload_now" {
			m.uploadNow()
			reply(map[string]any{"ok": true, "message": "已请求立即上传，请查看上传状态和日志；无待传数据时不生成空文件"})
			return
		}
		if input.Action == "enable_boot" || input.Action == "disable_boot" {
			action := "enable"
			if input.Action == "disable_boot" {
				action = "disable"
			}
			if _, e := run(3*time.Second, "/etc/init.d/packet-capture", action); e != nil {
				reply(map[string]string{"error": e.Error()})
				return
			}
		} else {
			m.mu.Lock()
			s := m.cfg.Settings
			m.mu.Unlock()
			switch input.Action {
			case "start", "restart":
				s.Enabled = true
			case "stop":
				s.Enabled = false
			default:
				reply(map[string]string{"error": "未知操作"})
				return
			}
			if e := m.apply(s); e != nil {
				reply(map[string]string{"error": e.Error()})
				return
			}
		}
		reply(map[string]bool{"ok": true})
	default:
		w.WriteHeader(404)
		reply(map[string]string{"error": "not found"})
	}
}
func rpc(args []string) {
	reply := func(v any) { _ = json.NewEncoder(os.Stdout).Encode(v) }
	if len(args) == 1 && args[0] == "list" {
		reply(map[string]any{"status": struct{}{}, "save": map[string]string{"settings": ""}, "save_upload": map[string]string{"settings": ""}, "control": map[string]string{"action": ""}})
		return
	}
	if len(args) != 2 || args[0] != "call" {
		reply(map[string]string{"error": "无效 RPC"})
		return
	}
	method := args[1]
	var input struct {
		Settings string `json:"settings"`
		Action   string `json:"action"`
	}
	_ = json.NewDecoder(io.LimitReader(os.Stdin, 65536)).Decode(&input)
	if method != "status" && method != "save" && method != "save_upload" && method != "control" {
		reply(map[string]string{"error": "无效 RPC 方法"})
		return
	}
	body := ""
	if method == "save" || method == "save_upload" {
		body = input.Settings
	}
	if method == "control" {
		b, _ := json.Marshal(map[string]string{"action": input.Action})
		body = string(b)
	}
	client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
	}}}
	res, e := client.Post("http://capture/"+method, "application/json", strings.NewReader(body))
	if e == nil {
		defer res.Body.Close()
		_, _ = io.Copy(os.Stdout, io.LimitReader(res.Body, 262144))
		return
	}
	if method == "status" {
		cfg, _ := loadConfig()
		info := systemInfo()
		reply(map[string]any{"running": false, "settings": cfg.Settings, "totals": loadStats(), "logs": []Entry{}, "interfaces": info["interfaces"], "leases": info["leases"], "autostart": info["autostart"], "capture_state": "offline"})
		return
	}
	if method == "control" && (input.Action == "start" || input.Action == "enable_boot" || input.Action == "disable_boot") {
		action := input.Action
		if action == "enable_boot" {
			action = "enable"
		}
		if action == "disable_boot" {
			action = "disable"
		}
		if action == "start" {
			cfg, e := loadConfig()
			if e != nil {
				reply(map[string]string{"error": e.Error()})
				return
			}
			cfg.Settings.Enabled = true
			if _, e = filter(cfg.Settings); e != nil {
				reply(map[string]string{"error": e.Error()})
				return
			}
			if e = atomicJSON(dataDir+"/config.json", cfg); e != nil {
				reply(map[string]string{"error": e.Error()})
				return
			}
		}
		if _, e := run(5*time.Second, "/etc/init.d/packet-capture", action); e == nil {
			reply(map[string]bool{"ok": true})
			return
		}
	}
	reply(map[string]string{"error": "抓包后台未运行，请启动服务后重试"})
}
func main() {
	log.SetFlags(0)
	log.SetOutput(systemLogWriter{output: os.Stderr})
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-rpcd":
			rpc(os.Args[2:])
			return
		case "-migrate":
			if e := migrate(); e != nil {
				log.Fatal(e)
			}
			return
		}
	}
	cfg, e := loadConfig()
	if e != nil {
		log.Fatal(e)
	}
	for _, dir := range []string{spool + "/open", spool + "/ready", filepath.Dir(socketPath)} {
		if e = os.MkdirAll(dir, 0700); e != nil {
			log.Fatal(e)
		}
	}
	// Persist fresh disabled defaults once, preserving future autostart preferences.
	if _, err := os.Stat(dataDir + "/config.json"); os.IsNotExist(err) {
		if err = atomicJSON(dataDir+"/config.json", cfg); err != nil {
			log.Fatal(err)
		}
	}
	// Recover files from a previous capture process, preserving cached traffic.
	entries, _ := os.ReadDir(spool + "/open")
	for _, entry := range entries {
		p := spool + "/open/" + entry.Name()
		if !safeName.MatchString(entry.Name()) || entry.IsDir() {
			continue
		}
		if s, e := entry.Info(); e == nil && s.Size() > 24 {
			dest := spool + "/ready/" + strings.TrimSuffix(entry.Name(), ".part") + ".pcap"
			if _, e := os.Stat(dest); os.IsNotExist(e) {
				_ = os.Rename(p, dest)
			}
		} else if e == nil && s.Size() <= 24 {
			_ = os.Remove(p)
		}
	}
	if old, e := net.DialTimeout("unix", socketPath, 100*time.Millisecond); e == nil {
		old.Close()
		log.Fatal("capture manager already running")
	}
	_ = os.Remove(socketPath)
	listener, e := net.Listen("unix", socketPath)
	if e != nil {
		log.Fatal(e)
	}
	defer os.Remove(socketPath)
	os.Chmod(socketPath, 0600)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	m := &Manager{uploadWake: make(chan struct{}, 1), rotateCapture: make(chan struct{}, 1), cfg: cfg, totals: loadStats(), captureState: "starting", uploadState: "idle", cancel: cancel}
	server := http.Server{Handler: http.HandlerFunc(m.handler), ReadHeaderTimeout: 3 * time.Second}
	go server.Serve(listener)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); m.capture(ctx) }()
	go func() { defer wg.Done(); m.upload(ctx) }()
	m.message("FSD 抓包管理服务已启动；统计从记录起点累计")
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.persist()
		case <-ctx.Done():
			m.mu.Lock()
			m.haltLocked()
			m.mu.Unlock()
			wg.Wait()
			m.persist()
			server.Close()
			return
		}
	}
}
