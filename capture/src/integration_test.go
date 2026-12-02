package main

import "testing"

func TestFreshInstallDefaults(t *testing.T) {
	c := defaultConfig()
	if c.Settings.Enabled || len(c.Settings.Devices) != 0 || c.Host != "" || c.User != "" {
		t.Fatal("fresh install must not capture or contain personal destinations")
	}
	if validUpload(c) {
		t.Fatal("empty upload destination accepted")
	}
	c.Settings.Enabled = true
	if _, err := filter(c.Settings); err == nil {
		t.Fatal("capture without a target accepted")
	}
}
func TestSharedUploadValidation(t *testing.T) {
	c := defaultConfig()
	c.Host, c.User = "sftp.example.com", "capture"
	if !validUpload(c) {
		t.Fatal("valid destination rejected")
	}
	for _, host := range []string{"-oProxyCommand=test", "host name", "host\ncommand", ""} {
		bad := c
		bad.Host = host
		if validUpload(bad) {
			t.Fatalf("accepted host %q", host)
		}
	}
	c.Directory = "/captures\nrm file"
	if validUpload(c) {
		t.Fatal("SFTP batch injection accepted")
	}
}
