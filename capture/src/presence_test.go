package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTargetPresenceClassification(t *testing.T) {
	s := baseSettings()
	mapping := addressMappings("0 02:00:00:00:00:01 192.0.2.10 target *\n", "", "")
	if classifyTargets(s, mapping, map[string]bool{}, true) != "offline" {
		t.Fatal("infinite lease treated as online")
	}
	if classifyTargets(s, mapping, map[string]bool{"02:00:00:00:00:01": true}, true) != "online" {
		t.Fatal("association not online")
	}
	if classifyTargets(s, nil, nil, true) != "unknown" {
		t.Fatal("missing mapping treated as offline")
	}
	if classifyTargets(s, mapping, nil, false) != "unknown" {
		t.Fatal("failed lookup treated as offline")
	}
	s.DeviceType = "mac"
	s.Devices = []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}
	if classifyTargets(s, nil, map[string]bool{"02:00:00:00:00:02": true}, true) != "online" {
		t.Fatal("one online target must continue")
	}
	if classifyTargets(s, nil, nil, true) != "offline" {
		t.Fatal("all targets offline")
	}
	mapped := addressMappings("", "192.0.2.11 lladdr 02:00:00:00:00:03 STALE\n", "dhcp.test.mac='02:00:00:00:00:04'\ndhcp.test.ip='192.0.2.12'\n")
	if mapped["192.0.2.11"] != "02:00:00:00:00:03" || mapped["192.0.2.12"] != "02:00:00:00:00:04" {
		t.Fatal(mapped)
	}
}
func TestTargetPresenceFromSystem(t *testing.T) {
	bin := t.TempDir()
	scripts := map[string]string{
		"ip":  "#!/bin/sh\nexit 0\n",
		"uci": "#!/bin/sh\necho \"dhcp.test.mac='02:00:00:00:00:01'\"\necho \"dhcp.test.ip='192.0.2.10'\"\n",
		"ubus": `#!/bin/sh
case "$2" in
 network.wireless) echo '{"radio0":{"up":true,"interfaces":[{"ifname":"wlan0","config":{"mode":"ap","network":["lan"]}}]}}';;
 network.interface.lan) echo '{"device":"br-lan","l3_device":"br-lan"}';;
 hostapd.wlan0)
  case "$TEST_ASSOC" in
   online) echo '{"clients":{"02:00:00:00:00:01":{"assoc":true}}}';;
   offline) echo '{"clients":{}}';;
   *) exit 1;;
  esac;;
esac
`,
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	for _, want := range []string{"online", "offline", "online", "unknown"} {
		t.Setenv("TEST_ASSOC", want)
		if got := targetPresence(baseSettings()); got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	}
}
