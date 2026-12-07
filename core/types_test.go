package core

import "testing"

func TestParseTargetArgs(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    Target
		wantErr bool
	}{
		{name: "two args hostname", args: []string{"git.corp.internal", "22"}, want: Target{Host: "git.corp.internal", Port: 22}},
		{name: "one arg host:port", args: []string{"bastion.example.com:2222"}, want: Target{Host: "bastion.example.com", Port: 2222}},
		{name: "one arg ipv6", args: []string{"[2001:db8::1]:22"}, want: Target{Host: "2001:db8::1", Port: 22}},
		{name: "two args ipv6", args: []string{"[2001:db8::1]", "22"}, want: Target{Host: "2001:db8::1", Port: 22}},
		{name: "invalid port zero", args: []string{"host", "0"}, wantErr: true},
		{name: "invalid port too large", args: []string{"host", "70000"}, wantErr: true},
		{name: "empty host", args: []string{":22"}, wantErr: true},
		{name: "too many args", args: []string{"a", "22", "extra"}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTargetArgs(tc.args)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestSettingsValidate(t *testing.T) {
	cfg := DefaultSettings()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default settings invalid: %v", err)
	}

	bad := DefaultSettings()
	bad.Tunnel.ConnectPort = 0
	if err := bad.Validate(); err == nil {
		t.Fatal("expected invalid connect_port error")
	}

	badDNS := DefaultSettings()
	badDNS.DNS.Split = []SplitDNSRule{{Suffix: ".corp.internal", Servers: []string{"not-an-ip"}}}
	if err := badDNS.Validate(); err == nil {
		t.Fatal("expected invalid split dns IP error")
	}
}
