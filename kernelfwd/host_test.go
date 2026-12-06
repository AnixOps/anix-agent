package kernelfwd

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, root, path, text string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func systemctl(out string, err error) func(string, ...string) ([]byte, error) {
	return func(string, ...string) ([]byte, error) { return []byte(out), err }
}

func TestScanBootFindsFlushRulesetInTheFileAndItsIncludes(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/nftables.conf", "#!/usr/sbin/nft -f\n# flush ruleset\ninclude \"/etc/nftables.d/*.nft\"\ninclude \"extra.nft\"\n")
	write(t, root, "etc/nftables.d/10-base.nft", "table inet filter {}\n")
	write(t, root, "etc/nftables.d/20-reset.nft", "flush ruleset\ntable inet filter {}\n")
	write(t, root, "etc/extra.nft", "# nothing\n")
	boot := scanBoot(root, systemctl("enabled\n", nil))
	if !boot.FlushRuleset || !boot.ServiceEnabled || boot.ServiceState != "enabled" || len(boot.Files) != 4 {
		t.Fatalf("%+v", boot)
	}
}

func TestScanBootIgnoresCommentsAndToleratesAbsence(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/sysconfig/nftables.conf", "# flush ruleset\ntable ip nat {}\n")
	boot := scanBoot(root, systemctl("disabled\n", errors.New("exit status 1")))
	if boot.FlushRuleset || boot.ServiceEnabled || boot.ServiceState != "disabled" || len(boot.Files) != 1 {
		t.Fatalf("%+v", boot)
	}
	// No files, no systemctl.
	boot = scanBoot(t.TempDir(), systemctl("", errors.New("not found")))
	if boot.FlushRuleset || boot.ServiceEnabled || boot.ServiceState != "" || len(boot.Files) != 0 {
		t.Fatalf("%+v", boot)
	}
	// A statement after a semicolon counts.
	root = t.TempDir()
	write(t, root, "etc/nftables.conf", "flush ruleset; table ip nat {}\n")
	if !scanBoot(root, systemctl("", nil)).FlushRuleset {
		t.Fatal("flush ruleset after nothing but the line start")
	}
}

func TestDetectCloud(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ali":
			w.WriteHeader(http.StatusUnauthorized) // a token is required: still that provider's service
		case "/huawei":
			_, _ = w.Write([]byte(`{"uuid":"x"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	// A provider address nothing answers on.
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	probes := []cloudProbe{
		{id: "aliyun", url: server.URL + "/ali", anyStatus: true},
		{id: "tencent", url: closedURL + "/none", anyStatus: true},
		{id: "huawei", url: server.URL + "/huawei", dmi: []string{"huawei"}},
		{id: "baidu", url: server.URL + "/huawei", dmi: []string{"baidu"}},
	}
	ctx := context.Background()
	if got := detectCloud(ctx, probes[1:], ""); got != "" {
		t.Fatalf("a connection failure is no hit: %q", got)
	}
	missing := []cloudProbe{{id: "volcengine", url: server.URL + "/missing", anyStatus: true}}
	if got := detectCloud(ctx, missing, ""); got != "volcengine" {
		t.Fatalf("any HTTP answer (here 404) from a provider-only address counts: %q", got)
	}
	if got := detectCloud(ctx, probes, ""); got != "aliyun" {
		t.Fatalf("a refusal from the provider's own address counts: %q", got)
	}
	if got := detectCloud(ctx, probes[2:], "openstack\nhuaweicloud"); got != "huawei" {
		t.Fatalf("shared address with the provider's DMI: %q", got)
	}
	if got := detectCloud(ctx, probes[2:], "openstack\nsome other vendor"); got != "" {
		t.Fatalf("shared address without the DMI word: %q", got)
	}
}

func TestDetectCloudGivesUpAtTheDeadline(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer server.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	if got := detectCloud(ctx, []cloudProbe{{id: "aliyun", url: server.URL, anyStatus: true}}, ""); got != "" || time.Since(started) > 2*time.Second {
		t.Fatalf("%q after %v", got, time.Since(started))
	}
}
