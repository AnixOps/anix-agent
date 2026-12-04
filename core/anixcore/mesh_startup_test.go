package anixcore

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AnixOps/anix-agent/v5/conf"
)

// The fixture impersonates only the child startup/status protocol. It records
// the selected Mesh keys, never management credentials or the whole document.
func TestMeshStartupFixture(t *testing.T) {
	if os.Getenv("ANIX_AGENT_MESH_CHILD") != "1" {
		return
	}
	arg := os.Args[len(os.Args)-1]
	wantMode := os.Getenv("ANIX_AGENT_MESH_MODE")
	if (arg == "-") != (wantMode == "stdin") {
		t.Fatalf("wrong child config transport: want %s", wantMode)
	}
	var input io.Reader = os.Stdin
	if arg != "-" {
		f, err := os.Open(arg)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		input = f
	}
	var doc map[string]json.RawMessage
	if err := json.NewDecoder(input).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	var management struct{ Listen, Token string }
	if err := json.Unmarshal(doc["management"], &management); err != nil {
		t.Fatal(err)
	}
	flags := make(map[string]json.RawMessage)
	for k, v := range doc {
		if strings.HasPrefix(k, "mesh_") {
			flags[k] = v
		}
	}
	snapshot, err := json.Marshal(flags)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	name := filepath.Join(os.Getenv("ANIX_AGENT_MESH_RECEIPTS"), strconv.Itoa(os.Getpid()))
	server := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/status" || r.Header.Get("Authorization") != "Bearer "+management.Token {
			http.NotFound(w, r)
			return
		}
		once.Do(func() {
			if err := os.WriteFile(name+".tmp", snapshot, 0o600); err != nil {
				t.Error(err)
				return
			}
			if err := os.Rename(name+".tmp", name+".json"); err != nil {
				t.Error(err)
			}
		})
		_, _ = io.WriteString(w, `{"features":[],"types":[]}`)
	})
	t.Fatal(http.ListenAndServe(management.Listen, server))
}

func TestManagedMeshSettingsSurviveChildRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux child launcher fixture uses a POSIX shell")
	}
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, mode, fields string
		want               map[string]string
	}{
		{"omitted", "stdin", "", map[string]string{}},
		{"regions-off", "file", `,"MeshRegions":false,"MeshHostGroups":true`, map[string]string{"mesh_regions": "false", "mesh_host_groups": "true"}},
		{"groups-off", "stdin", `,"MeshHostGroups":false,"MeshBackbone":true`, map[string]string{"mesh_host_groups": "false", "mesh_backbone": "true"}},
		{"backbone-off", "file", `,"MeshBackbone":false,"MeshRegions":true`, map[string]string{"mesh_backbone": "false", "mesh_regions": "true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			receipts := t.TempDir()
			t.Setenv("ANIX_AGENT_MESH_TEST_BINARY", testBinary)
			t.Setenv("ANIX_AGENT_MESH_RECEIPTS", receipts)
			t.Setenv("ANIX_AGENT_MESH_MODE", tc.mode)
			binary := filepath.Join(dir, "fixture")
			script := "#!/bin/sh\n"
			if tc.mode == "stdin" {
				script += "# features: config-stdin\n"
			}
			script += "export ANIX_AGENT_MESH_CHILD=1\nexec \"$ANIX_AGENT_MESH_TEST_BINARY\" -test.run='^TestMeshStartupFixture$' -- \"$@\"\n"
			if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}

			var local conf.CoreConfig
			if err := json.Unmarshal([]byte(fmt.Sprintf(`{"Type":"anixcore","BinaryPath":%q,"RuntimeDir":%q,"RestartDelaySeconds":0%s}`, binary, dir, tc.fields)), &local); err != nil {
				t.Fatal(err)
			}
			driver, err := New(&local)
			if err != nil {
				t.Fatal(err)
			}
			c := driver.(*Core)
			t.Cleanup(func() { _ = c.Close() })
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			first := c.process.Process
			c.mu.Unlock()
			if err := first.Kill(); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(10 * time.Second)
			for {
				files, err := filepath.Glob(filepath.Join(receipts, "*.json"))
				if err != nil {
					t.Fatal(err)
				}
				if len(files) == 2 {
					for _, path := range files {
						data, err := os.ReadFile(path)
						if err != nil {
							t.Fatal(err)
						}
						var raw map[string]json.RawMessage
						if err := json.Unmarshal(data, &raw); err != nil {
							t.Fatal(err)
						}
						got := make(map[string]string)
						for k, v := range raw {
							got[k] = string(v)
						}
						if !maps.Equal(got, tc.want) {
							t.Fatalf("child startup flags = %v; want %v", got, tc.want)
						}
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("got %d child receipts; want 2", len(files))
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}
