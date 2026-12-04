//go:build meshkernelintegration

package anixcore

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AnixOps/anix-agent/v5/conf"
)

// This test runs only on an isolated Linux runner with a pinned real kernel.
// The file-mode shim changes only Agent's transport detection; exec replaces
// the shim with that same kernel. Never write the management token to logs.
func TestRealMeshKernelRestart(t *testing.T) {
	kernel := os.Getenv("ANIXOPS_REAL_MESH_KERNEL")
	if !filepath.IsAbs(kernel) {
		t.Fatal("the integration workflow must supply an absolute kernel path")
	}
	wantedExe, err := os.Stat(kernel)
	if err != nil {
		t.Fatal(err)
	}
	for _, transport := range []string{"stdin", "file"} {
		for _, disabled := range []string{"omitted", "MeshRegions", "MeshHostGroups", "MeshBackbone"} {
			t.Run(transport+"/"+disabled, func(t *testing.T) {
				dir := t.TempDir()
				binary := kernel
				if transport == "file" {
					binary = filepath.Join(dir, "exec-real-kernel")
					if err := os.WriteFile(binary, []byte("#!/bin/sh\nexec \"$ANIXOPS_REAL_MESH_KERNEL\" \"$@\"\n"), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				settings := map[string]any{"Type": "anixcore", "BinaryPath": binary, "RuntimeDir": dir, "RestartDelaySeconds": 1}
				if disabled != "omitted" {
					settings[disabled] = false
				}
				doc, err := json.Marshal(settings)
				if err != nil {
					t.Fatal(err)
				}
				var entry conf.CoreConfig
				if err := json.Unmarshal(doc, &entry); err != nil {
					t.Fatal(err)
				}
				driver, err := New(&entry)
				if err != nil {
					t.Fatal(err)
				}
				c := driver.(*Core)
				t.Cleanup(func() { _ = c.Close() })
				if err := c.Start(); err != nil {
					t.Fatal(err)
				}

				// Wait for a different live PID after the supervised restart.
				// Read the kernel's response itself, not an Agent cache or config.
				observe := func(previous int) *os.Process {
					t.Helper()
					deadline := time.Now().Add(25 * time.Second)
					for time.Now().Before(deadline) {
						c.mu.Lock()
						cmd, client := c.process, c.client
						c.mu.Unlock()
						if cmd != nil && cmd.Process != nil && cmd.Process.Pid != previous && client != nil {
							ctx, cancel := context.WithTimeout(context.Background(), time.Second)
							var status struct{ Features []string }
							err := client.do(ctx, "GET", "/v1/status", nil, &status)
							cancel()
							if err == nil {
								pid := cmd.Process.Pid
								exe, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
								if err != nil || !os.SameFile(wantedExe, exe) {
									t.Fatal("status did not come from the pinned kernel process")
								}
								configArg := filepath.Join(dir, "anixcore.json")
								if transport == "stdin" {
									configArg = "-"
								}
								argv, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
								if err != nil || !slices.Equal(splitKernelArgs(argv), []string{"run", "-c", configArg}) {
									t.Fatalf("kernel did not use the requested %s transport", transport)
								}
								want := map[string]bool{"mesh": true, "mesh_paths": false, "mesh_external_bridge": false, "mesh_legacy_forwarding_v1": false}
								want["mesh_region_probe"] = disabled != "MeshRegions"
								want["mesh_region_request_state"] = disabled != "MeshRegions"
								want["mesh_host_groups"] = disabled != "MeshHostGroups"
								want["mesh_backbone"] = disabled != "MeshBackbone"
								for feature, enabled := range want {
									if slices.Contains(status.Features, feature) != enabled {
										t.Fatalf("real status: feature %s must be %t", feature, enabled)
									}
								}
								return cmd.Process
							}
						}
						time.Sleep(50 * time.Millisecond)
					}
					t.Fatal("no new ready kernel process before the restart deadline")
					return nil
				}
				first := observe(0)
				if err := first.Kill(); err != nil {
					t.Fatal(err)
				}
				second := observe(first.Pid)
				t.Logf("real status verified before and after supervised restart: %s, %s; distinct PIDs %d and %d", transport, disabled, first.Pid, second.Pid)
			})
		}
	}
}

func splitKernelArgs(raw []byte) []string {
	parts := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	if len(parts) < 2 {
		return nil
	}
	return parts[1:]
}
