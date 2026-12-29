package integrationutil

import "testing"

func TestCrashIn(t *testing.T) {
	tests := []struct {
		name string
		log  string
		want string
	}{
		{
			name: "ssh host key holding the word",
			log:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFTNsipanici3uFz root@ts\n",
		},
		{
			name: "runtime panic",
			log:  "panic: runtime error: index out of range [3] with length 3\n\ngoroutine 1 [running]:\n",
			want: "panic: ",
		},
		{
			name: "recovered and repanicked",
			log:  "panic: boom [recovered]\n\tpanic: boom\n",
			want: "panic: ",
		},
		{
			name: "chi recoverer without a logger",
			log:  "\n\x1b[36m panic: \x1b[0mboom\n",
			want: "panic: ",
		},
		{
			name: "runtime fatal error",
			log:  "fatal error: concurrent map writes\n",
			want: "fatal error: ",
		},
		{
			name: "race detector",
			log:  "==================\nWARNING: DATA RACE\nWrite at 0x00c000\n",
			want: "WARNING: DATA RACE",
		},
		{
			name: "net/http recover",
			log:  "2026/12/29 10:00:00 http: panic serving 10.0.0.1:1234: boom\n",
			want: "http: panic serving",
		},
		{
			name: "headscale request logger",
			log:  "ERR http handler panic panic=boom stack=\"goroutine 7\"\n",
			want: "http handler panic",
		},
		{
			name: "config error is no crash",
			log:  "fatal error reading config file: open x.yaml: no such file\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CrashIn(tt.log); got != tt.want {
				t.Errorf("CrashIn() = %q, want %q", got, tt.want)
			}
		})
	}
}
