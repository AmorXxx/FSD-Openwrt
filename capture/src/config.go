package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const dataDir = "/etc/packet-capture"
const spool = "/tmp/mu300-capture"
const socketPath = "/var/run/packet-capture/api.sock"
const defaultSegmentMB = 20
const defaultSegmentSeconds = 60
const cacheLimit int64 = 85 * 1024 * 1024
const maxPacketRecord int64 = 262144 + 16

var safeName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

type Settings struct {
	SegmentSeconds int      `json:"segment_seconds"`
	SegmentMB      int      `json:"segment_mb"`
	Interface      string   `json:"interface"`
	DeviceType     string   `json:"device_type"`
	Devices        []string `json:"devices"`
	Remote         []string `json:"remote"`
	Ports          []string `json:"ports"`
	Protocol       string   `json:"protocol"`
	SnapLen        int      `json:"snaplen"`
	Enabled        bool     `json:"enabled"`
}
type Config struct {
	Settings  Settings `json:"settings"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	User      string   `json:"user"`
	Directory string   `json:"directory"`
}

func (s Settings) segmentBytes() int64 { return int64(s.SegmentMB) * 1_000_000 }

// Reserve a complete segment and one maximum-size packet, so changing the
// segment size cannot overrun the memory budget while old files await upload.
func captureCacheFull(ready, open, segment int64) bool {
	if open > segment {
		segment = open
	}
	return ready+segment+maxPacketRecord+24 > cacheLimit
}
func filter(s Settings) (string, error) {
	if s.SegmentSeconds < 0 || s.SegmentSeconds > 3600 {
		return "", errors.New("最长等待时间必须为 0–3600 秒的整数，0 表示关闭")
	}
	if s.SegmentMB < 1 || s.SegmentMB > 64 {
		return "", errors.New("单文件上传大小必须为 1–64 MB 的整数")
	}

	if !safeName.MatchString(s.Interface) || len(s.Interface) > 15 {
		return "", errors.New("无效的网络接口")
	}
	if s.DeviceType != "ip" && s.DeviceType != "mac" {
		return "", errors.New("设备类型必须为 IP 或 MAC")
	}
	if len(s.Devices) == 0 || len(s.Devices) > 16 {
		return "", errors.New("请输入 1–16 个目标设备地址")
	}
	if len(s.Remote) > 32 || len(s.Ports) > 32 {
		return "", errors.New("远端地址和端口各最多 32 项")
	}
	if s.SnapLen != 0 && s.SnapLen != 128 {
		return "", errors.New("抓取长度必须为完整包或前 128 字节")
	}
	var devices, remote, ports []string
	for _, v := range s.Devices {
		if s.DeviceType == "ip" {
			a, e := netip.ParseAddr(v)
			if e != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
				return "", fmt.Errorf("无效的设备 IP: %s", v)
			}
			devices = append(devices, "host "+a.Unmap().String())
		} else {
			a, e := net.ParseMAC(v)
			if e != nil || len(a) != 6 || a[0]&1 != 0 {
				return "", fmt.Errorf("无效的 MAC: %s", v)
			}
			devices = append(devices, "ether host "+a.String())
		}
	}
	for _, v := range s.Remote {
		if a, e := netip.ParseAddr(v); e == nil && a.Zone() == "" {
			remote = append(remote, "host "+a.Unmap().String())
		} else if p, e := netip.ParsePrefix(v); e == nil {
			remote = append(remote, "net "+p.Masked().String())
		} else {
			return "", fmt.Errorf("无效的远端 IP/网段: %s", v)
		}
	}
	for _, v := range s.Ports {
		parts := strings.Split(v, "-")
		if len(parts) > 2 {
			return "", errors.New("端口格式应为 443 或 8000-8100")
		}
		nums := []int{}
		for _, p := range parts {
			n, e := strconv.Atoi(p)
			if e != nil || n < 1 || n > 65535 {
				return "", errors.New("端口范围为 1–65535")
			}
			nums = append(nums, n)
		}
		if len(nums) == 2 {
			if nums[1] < nums[0] {
				return "", errors.New("端口范围顺序错误")
			}
			ports = append(ports, fmt.Sprintf("portrange %d-%d", nums[0], nums[1]))
		} else {
			ports = append(ports, fmt.Sprintf("port %d", nums[0]))
		}
	}
	clauses := []string{"(" + strings.Join(devices, " or ") + ")"}
	if len(remote) > 0 {
		clauses = append(clauses, "("+strings.Join(remote, " or ")+")")
	}
	switch s.Protocol {
	case "all":
	case "tcp", "udp":
		clauses = append(clauses, s.Protocol)
	case "icmp":
		if len(ports) > 0 {
			return "", errors.New("ICMP 不能设置端口")
		}
		clauses = append(clauses, "(icmp or icmp6)")
	default:
		return "", errors.New("无效的协议")
	}
	if len(ports) > 0 {
		clauses = append(clauses, "(tcp or udp)", "("+strings.Join(ports, " or ")+")")
	}
	return strings.Join(clauses, " and "), nil
}
func atomicJSON(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".save-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	f.Chmod(0600)
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	f.Close()
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func defaultConfig() Config {
	return Config{Settings: Settings{SegmentMB: defaultSegmentMB, SegmentSeconds: defaultSegmentSeconds, Interface: "br-lan", DeviceType: "ip", Protocol: "all"}, Port: 22, Directory: "/captures"}
}
func validUpload(c Config) bool {
	return regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`).MatchString(c.Host) && safeName.MatchString(c.User) && regexp.MustCompile(`^/[A-Za-z0-9_/-]+$`).MatchString(c.Directory) && c.Port >= 1 && c.Port <= 65535
}
func loadConfig() (Config, error) {
	var c Config
	c.Settings.SegmentMB = defaultSegmentMB
	c.Settings.SegmentSeconds = defaultSegmentSeconds
	b, e := os.ReadFile(dataDir + "/config.json")
	if os.IsNotExist(e) {
		return defaultConfig(), nil
	}
	if e == nil {
		e = json.Unmarshal(b, &c)
	}
	if e == nil && (c.Settings.Enabled || len(c.Settings.Devices) > 0) {
		_, e = filter(c.Settings)
	}
	if e == nil && (c.Host != "" || c.User != "") && !validUpload(c) {
		e = errors.New("无效的上传配置")
	}

	return c, e
}
func migrate() error {
	if _, e := os.Stat(dataDir + "/config.json"); e == nil {
		return nil
	}
	b, e := os.ReadFile("/etc/mu300-capture/capture.conf")
	if e != nil {
		return e
	}
	v := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		kv := strings.SplitN(line, "=", 2)
		if len(kv) == 2 {
			v[kv[0]] = kv[1]
		}
	}
	port, e := strconv.Atoi(v["NAS_PORT"])
	if e != nil {
		return e
	}
	c := Config{Settings: Settings{SegmentMB: defaultSegmentMB, SegmentSeconds: defaultSegmentSeconds, Interface: v["INTERFACE"], DeviceType: "ip", Devices: []string{v["TARGET"]}, Protocol: "all", Enabled: true}, Host: v["NAS_HOST"], Port: port, User: v["NAS_USER"], Directory: v["NAS_DIR"]}
	if _, e = filter(c.Settings); e != nil {
		return e
	}
	return atomicJSON(dataDir+"/config.json", c)
}
