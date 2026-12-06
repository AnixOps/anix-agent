package kernelfwd

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Boot is what the host does with nftables when it starts: whether the
// service is enabled and whether its configuration starts by emptying the
// ruleset, which would remove the Agent's table the next time the service
// loads (a restart or reload of it).
type Boot struct {
	// Files are the configuration files read (the main file and the files
	// it includes, one level deep).
	Files []string `json:"files,omitempty"`
	// FlushRuleset is set when one of them has a `flush ruleset` statement.
	FlushRuleset bool `json:"flush_ruleset"`
	// ServiceState is what `systemctl is-enabled nftables` printed
	// ("enabled", "disabled", "masked", ...), empty without systemd or the
	// service.
	ServiceState string `json:"service_state,omitempty"`
	// ServiceEnabled is set when the service starts at boot.
	ServiceEnabled bool `json:"service_enabled"`
}

// bootConfigs are the places the service reads its configuration from.
var bootConfigs = []string{"/etc/nftables.conf", "/etc/sysconfig/nftables.conf"}

var (
	flushRuleset = regexp.MustCompile(`(?i)(^|[;{}\s])flush\s+ruleset\b`)
	includeLine  = regexp.MustCompile(`(?i)^\s*include\s+"([^"]+)"`)
)

// ScanBoot reads the host's boot configuration; it only reads.
func ScanBoot() Boot {
	return scanBoot("", func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, args...).Output() // #nosec G204 -- fixed command, fixed arguments.
	})
}

// scanBoot reads the configuration under root ("" for the host's own).
func scanBoot(root string, run func(name string, args ...string) ([]byte, error)) Boot {
	var boot Boot
	seen := map[string]bool{}
	read := func(path string) (string, bool) {
		if seen[path] {
			return "", false
		}
		seen[path] = true
		data, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			return "", false
		}
		boot.Files = append(boot.Files, path)
		return string(data), true
	}
	for _, path := range bootConfigs {
		text, ok := read(path)
		if !ok {
			continue
		}
		active := stripComments(text)
		boot.FlushRuleset = boot.FlushRuleset || flushRuleset.MatchString(active)
		scanner := bufio.NewScanner(strings.NewReader(active))
		for scanner.Scan() {
			match := includeLine.FindStringSubmatch(scanner.Text())
			if match == nil {
				continue
			}
			for _, included := range includedFiles(root, filepath.Dir(path), match[1]) {
				if text, ok := read(included); ok {
					boot.FlushRuleset = boot.FlushRuleset || flushRuleset.MatchString(stripComments(text))
				}
			}
		}
	}
	if out, err := run("systemctl", "is-enabled", "nftables"); out != nil || err != nil {
		// is-enabled exits non-zero for disabled; its output still names the state.
		boot.ServiceState = strings.TrimSpace(string(firstLine(out)))
		boot.ServiceEnabled = boot.ServiceState == "enabled" || boot.ServiceState == "enabled-runtime"
	}
	return boot
}

func firstLine(out []byte) []byte {
	line, _, _ := bytes.Cut(out, []byte("\n"))
	return line
}

// includedFiles resolves an include path (a glob; nft resolves a relative
// one against /etc and the including file's directory).
func includedFiles(root, dir, pattern string) []string {
	candidates := []string{pattern}
	if !filepath.IsAbs(pattern) {
		candidates = []string{filepath.Join(dir, pattern), filepath.Join("/etc", pattern)}
	}
	var out []string
	for _, candidate := range candidates {
		matches, _ := filepath.Glob(filepath.Join(root, candidate))
		for _, match := range matches {
			if root == "" {
				out = append(out, match)
			} else if rel, err := filepath.Rel(root, match); err == nil {
				out = append(out, "/"+filepath.ToSlash(rel))
			}
		}
	}
	return out
}

// stripComments leaves out the `#` comments of nft's configuration.
func stripComments(text string) string {
	var b strings.Builder
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// cloudProbe asks one provider's metadata service.
type cloudProbe struct {
	id  string
	url string
	// anyStatus: the address exists only inside that provider's network, so
	// any HTTP answer from it (200, 401, 403, 404, ...) counts as a hit; a
	// connection failure or a timeout does not. Without anyStatus the
	// address is shared by several providers: the answer must be 200 and
	// one of dmi's words must be in the machine's DMI strings.
	anyStatus bool
	dmi       []string
}

// cloudProbes lists the provider-internal addresses, in the order a tie is
// resolved. The paths are the ones each provider documents for its
// instance-id.
func cloudProbes() []cloudProbe {
	return []cloudProbe{
		{id: "aliyun", url: "http://100.100.100.200/latest/meta-data/instance-id", anyStatus: true},
		{id: "tencent", url: "http://metadata.tencentyun.com/latest/meta-data/instance-id", anyStatus: true},
		{id: "volcengine", url: "http://100.96.0.96/latest/meta-data/instance-id", anyStatus: true},
		{id: "ucloud", url: "http://100.80.80.80/meta-data/v1/uhost/instance-id", anyStatus: true},
		{id: "huawei", url: "http://169.254.169.254/openstack/latest/meta_data.json", dmi: []string{"huawei"}},
		{id: "baidu", url: "http://169.254.169.254/2009-04-04/meta-data/instance-id", dmi: []string{"baidu"}},
		{id: "jd", url: "http://169.254.169.254/latest/meta-data/instance-id", dmi: []string{"jdcloud", "jd cloud"}},
		{id: "ksyun", url: "http://169.254.169.254/latest/meta-data/instance-id", dmi: []string{"ksyun", "kingsoft"}},
	}
}

var dmiFiles = []string{"sys_vendor", "product_name", "chassis_asset_tag", "board_vendor", "bios_vendor"}

// DetectCloudProvider answers the short id of the cloud this host runs on
// (aliyun, tencent, huawei, baidu, volcengine, ucloud, jd, ksyun), or ""
// when it is none of them or does not answer. It asks only provider-internal
// addresses, all at once, and gives up after one second in all.
func DetectCloudProvider() string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return detectCloud(ctx, cloudProbes(), readDMI("/sys/class/dmi/id"))
}

// readDMI answers the DMI strings joined, in lower case.
func readDMI(dir string) string {
	var parts []string
	for _, name := range dmiFiles {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			parts = append(parts, strings.ToLower(strings.TrimSpace(string(data))))
		}
	}
	return strings.Join(parts, "\n")
}

func detectCloud(ctx context.Context, probes []cloudProbe, dmi string) string {
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	found := make([]bool, len(probes))
	var wg sync.WaitGroup
	for i, probe := range probes {
		if !probe.anyStatus && !hasAny(dmi, probe.dmi) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, probe.url, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			found[i] = probe.anyStatus || resp.StatusCode == http.StatusOK
		}()
	}
	wg.Wait()
	for i, probe := range probes {
		if found[i] {
			return probe.id
		}
	}
	return ""
}

func hasAny(text string, words []string) bool {
	for _, word := range words {
		if strings.Contains(text, word) {
			return true
		}
	}
	return false
}
