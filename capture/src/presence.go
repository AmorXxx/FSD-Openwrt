package main

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"time"
)

func macAddress(s string) string {
	m, e := net.ParseMAC(s)
	if e != nil || len(m) != 6 {
		return ""
	}
	return strings.ToLower(m.String())
}

// Leases and neighbor entries identify devices, but never prove they are online.
func addressMappings(leases, neighbors, static string) map[string]string {
	result := map[string]string{}
	for _, line := range strings.Split(neighbors, "\n") {
		f := strings.Fields(line)
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "lladdr" {
				if m := macAddress(f[i+1]); m != "" {
					result[f[0]] = m
				}
			}
		}
	}
	for _, line := range strings.Split(leases, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 {
			if m := macAddress(f[1]); m != "" {
				result[f[2]] = m
			}
		}
	}
	entries := map[string]map[string]string{}
	for _, line := range strings.Split(static, "\n") {
		pair := strings.SplitN(line, "=", 2)
		if len(pair) != 2 {
			continue
		}
		pos := strings.LastIndex(pair[0], ".")
		if pos < 0 {
			continue
		}
		section, key := pair[0][:pos], pair[0][pos+1:]
		if entries[section] == nil {
			entries[section] = map[string]string{}
		}
		entries[section][key] = strings.Trim(pair[1], "'\"")
	}
	for _, e := range entries {
		if m := macAddress(e["mac"]); m != "" && net.ParseIP(e["ip"]) != nil {
			result[e["ip"]] = m
		}
	}
	return result
}
func classifyTargets(s Settings, mapping map[string]string, stations map[string]bool, reliable bool) string {
	unknown := !reliable
	for _, target := range s.Devices {
		mac := macAddress(target)
		if s.DeviceType == "ip" {
			mac = mapping[target]
		}
		if mac == "" {
			unknown = true
			continue
		}
		if stations[mac] {
			return "online"
		}
	}
	if unknown || len(s.Devices) == 0 {
		return "unknown"
	}
	return "offline"
}

func targetPresence(s Settings) string {
	leases, _ := os.ReadFile("/tmp/dhcp.leases")
	neighbors, _ := run(time.Second, "ip", "neigh", "show", "dev", s.Interface)
	static, _ := run(time.Second, "uci", "show", "dhcp")
	mapping := addressMappings(string(leases), string(neighbors), string(static))
	raw, err := run(2*time.Second, "ubus", "call", "network.wireless", "status")
	if err != nil {
		return "unknown"
	}
	var radios map[string]struct {
		Up         bool `json:"up"`
		Interfaces []struct {
			Ifname string `json:"ifname"`
			Config struct {
				Mode    string   `json:"mode"`
				Ifname  string   `json:"ifname"`
				Network []string `json:"network"`
			} `json:"config"`
		} `json:"interfaces"`
	}
	if json.Unmarshal(raw, &radios) != nil {
		return "unknown"
	}
	stations := map[string]bool{}
	found, reliable := false, true
	for _, radio := range radios {
		for _, iface := range radio.Interfaces {
			if iface.Config.Mode != "ap" {
				continue
			}
			matches := iface.Ifname == s.Interface || iface.Config.Ifname == s.Interface
			for _, network := range iface.Config.Network {
				b, e := run(time.Second, "ubus", "call", "network.interface."+network, "status")
				var n struct {
					Device string `json:"device"`
					L3     string `json:"l3_device"`
				}
				if e == nil && json.Unmarshal(b, &n) == nil && (n.Device == s.Interface || n.L3 == s.Interface) {
					matches = true
				}
			}
			if !matches {
				continue
			}
			found = true
			if !radio.Up {
				continue
			}
			name := iface.Ifname
			if name == "" {
				name = iface.Config.Ifname
			}
			if name == "" {
				reliable = false
				continue
			}
			b, e := run(time.Second, "ubus", "call", "hostapd."+name, "get_clients")
			var clients struct {
				Clients map[string]json.RawMessage `json:"clients"`
			}
			if e != nil || json.Unmarshal(b, &clients) != nil || clients.Clients == nil {
				reliable = false
				continue
			}
			for mac, data := range clients.Clients {
				var state struct {
					Assoc bool `json:"assoc"`
				}
				if json.Unmarshal(data, &state) == nil && state.Assoc {
					stations[macAddress(mac)] = true
				}
			}
		}
	}
	return classifyTargets(s, mapping, stations, found && reliable)
}
func (m *Manager) checkTargets(s Settings) string {
	state := targetPresence(s)
	m.mu.Lock()
	previous := m.targetState
	m.targetState = state
	m.mu.Unlock()
	if state != previous {
		m.message("目标设备在线状态: " + map[string]string{"online": "在线", "offline": "离线", "unknown": "未知（继续监听，不按离线处理）"}[state])
	}
	return state
}
