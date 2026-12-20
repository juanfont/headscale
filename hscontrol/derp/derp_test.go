package derp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

func testDERPRegion(id tailcfg.DERPRegionID) *tailcfg.DERPRegion {
	region := &tailcfg.DERPRegion{RegionID: id}
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		region.Nodes = append(region.Nodes, &tailcfg.DERPNode{Name: name, RegionID: id})
	}

	return region
}

// Clients close their home relay when its node order changes.
func TestGetDERPMapKeepsOrderAcrossRefreshes(t *testing.T) {
	source := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: testDERPRegion(1),
		2: testDERPRegion(2),
	}}
	original := source.Clone()
	load := func(seed string) *tailcfg.DERPMap {
		t.Helper()
		dm, err := GetDERPMap(t.Context(), types.DERPConfig{DERPMap: source}, seed)
		require.NoError(t, err)

		return dm
	}

	first := load("installation-a")

	require.NotEqual(t, first, load("installation-b"))
	require.Equal(t, first, load("installation-a"))
	require.Equal(t, original, source)

	delete(source.Regions, 1)
	require.Equal(t, first.Regions[2], load("installation-a").Regions[2])
}

func derpNodeOrder(region *tailcfg.DERPRegion) string {
	var order strings.Builder
	for _, node := range region.Nodes {
		order.WriteString(node.Name)
	}

	return order.String()
}

// Pin the order so upgrades don't silently move clients to a different relay.
func TestShuffleDERPMapDeterministic(t *testing.T) {
	for _, tt := range []struct {
		seed string
		id   tailcfg.DERPRegionID
		want string
	}{
		{"installation-a", 1, "abedc"},
		{"installation-a", 2, "cdeba"},
		{"installation-b", 1, "ceabd"},
		{"installation-b", 2, "bcdea"},
	} {
		region := testDERPRegion(tt.id)
		dm := &tailcfg.DERPMap{
			Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{tt.id: region},
		}
		shuffleDERPMap(dm, tt.seed)

		if got := derpNodeOrder(region); got != tt.want {
			t.Errorf("%s region %d: got %q, want %q", tt.seed, tt.id, got, tt.want)
		}
	}
}

func TestShuffleDERPMapUsesRegionID(t *testing.T) {
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: testDERPRegion(1),
		2: testDERPRegion(2),
	}}
	shuffleDERPMap(dm, "installation-a")

	// Compare names only. The node records always differ by RegionID.
	require.NotEqual(t, derpNodeOrder(dm.Regions[1]), derpNodeOrder(dm.Regions[2]))
}

func TestShuffleDERPMapFirstChoice(t *testing.T) {
	// Every relay should be first for some installations, including the upstream first.
	first := map[string]int{}

	for i := range 256 {
		region := testDERPRegion(1)
		dm := &tailcfg.DERPMap{
			Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: region},
		}
		shuffleDERPMap(dm, strconv.Itoa(i))
		require.ElementsMatch(t, testDERPRegion(1).Nodes, region.Nodes)
		first[region.Nodes[0].Name]++
	}

	require.Len(t, first, len(testDERPRegion(1).Nodes))

	for name, count := range first {
		require.InDelta(t, 256.0/5, count, 25, "first choice %s", name)
	}
}

func TestShuffleDERPMapEdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		derpMap *tailcfg.DERPMap
	}{
		{
			name:    "nil derp map",
			derpMap: nil,
		},
		{
			name: "empty derp map",
			derpMap: &tailcfg.DERPMap{
				Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{},
			},
		},
		{
			name: "region with no nodes",
			derpMap: &tailcfg.DERPMap{
				Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
					1: {
						RegionID:   1,
						RegionCode: "empty",
						RegionName: "Empty Region",
						Nodes:      []*tailcfg.DERPNode{},
					},
				},
			},
		},
		{
			name: "region with single node",
			derpMap: &tailcfg.DERPMap{
				Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
					1: {
						RegionID:   1,
						RegionCode: "single",
						RegionName: "Single Node Region",
						Nodes: []*tailcfg.DERPNode{
							{Name: "1a", RegionID: 1, HostName: "derp1a.tailscale.com"},
						},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shuffleDERPMap(tt.derpMap, "")
		})
	}
}

func TestLoadDERPMapFromPath(t *testing.T) {
	want := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			999: {
				RegionID:   999,
				RegionCode: "test",
				Nodes: []*tailcfg.DERPNode{
					{
						Name:             "999a",
						RegionID:         999,
						HostName:         "derp.test",
						DERPPort:         443,
						InsecureForTests: true,
					},
				},
			},
		},
		HomeParams: &tailcfg.DERPHomeParams{
			RegionScore: map[tailcfg.DERPRegionID]float64{999: 0.5},
		},
	}

	tailcfgJSON, err := json.Marshal(want)
	require.NoError(t, err)

	yamlMap := `regions:
  999:
    regionid: 999
    regioncode: test
    nodes:
      - name: 999a
        regionid: 999
        hostname: derp.test
        derpport: 443
        insecurefortests: true
homeparams:
  regionscore:
    999: 0.5
`

	tests := []struct {
		name    string
		file    string
		content string
		wantErr bool
	}{
		{
			name:    "yaml",
			file:    "derp.yaml",
			content: yamlMap,
		},
		{
			name:    "yml",
			file:    "derp.yml",
			content: yamlMap,
		},
		{
			name:    "flow-style yaml",
			file:    "derp.yaml",
			content: "{regions: {999: {regionid: 999, regioncode: test, nodes: [{name: 999a, regionid: 999, hostname: derp.test, derpport: 443, insecurefortests: true}]}}, homeparams: {regionscore: {999: 0.5}}}",
		},
		{
			name:    "tailcfg json",
			file:    "derp.json",
			content: string(tailcfgJSON),
		},
		{
			name: "tailcfg json with comments and trailing comma",
			file: "derp.json",
			content: "// test map\n" + strings.TrimSuffix(
				string(tailcfgJSON),
				"}",
			) + ",}",
		},
		{
			name:    "tailcfg hujson",
			file:    "derp.hujson",
			content: "// test map\n" + string(tailcfgJSON),
		},
		{
			name:    "tailcfg json with unterminated comment",
			file:    "derp.json",
			content: string(tailcfgJSON) + " /*",
			wantErr: true,
		},
		{
			name:    "json as yaml decodes to nothing",
			file:    "derp.yaml",
			content: string(tailcfgJSON),
			wantErr: true,
		},
		{
			name:    "misspelt yaml key",
			file:    "derp.yaml",
			content: "homeparams: {regionscores: {999: 0.5}}",
			wantErr: true,
		},
		{
			name:    "unknown json key",
			file:    "derp.json",
			content: `{"HomeParams": {"Bogus": 1}}`,
			wantErr: true,
		},
		{
			name:    "region id not its key",
			file:    "derp.json",
			content: `{"Regions": {"999": {"RegionID": 998, "Nodes": [{"Name": "a", "RegionID": 999}]}}}`,
			wantErr: true,
		},
		{
			name:    "node in another region",
			file:    "derp.json",
			content: `{"Regions": {"999": {"RegionID": 999, "Nodes": [{"Name": "a", "RegionID": 998}]}}}`,
			wantErr: true,
		},
		{
			name:    "region without nodes",
			file:    "derp.json",
			content: `{"Regions": {"999": {"RegionID": 999}}}`,
			wantErr: true,
		},
		{
			name:    "null node",
			file:    "derp.json",
			content: `{"Regions": {"999": {"RegionID": 999, "Nodes": [null]}}}`,
			wantErr: true,
		},
		{
			name:    "empty",
			file:    "derp.yaml",
			content: "",
			wantErr: true,
		},
		{
			name:    "no extension",
			file:    "derp",
			content: yamlMap,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tt.file)
			require.NoError(t, os.WriteFile(path, []byte(tt.content), 0o600))

			got, err := loadDERPMapFromPath(path)
			if tt.wantErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)

			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("loadDERPMapFromPath() mismatch (-want +got):\n%s", diff)
			}
		})
	}

	// A null region removes one and has nothing to check.
	path := filepath.Join(t.TempDir(), "drop.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"Regions": {"1": null}}`), 0o600))

	_, err = loadDERPMapFromPath(path)
	require.NoError(t, err)
}

// TestLoadDERPMapFromPathNeedsARegularFile: a pipe or a directory is refused
// before it is read, as a pipe's read would hold a refresh, and shutdown with
// it, past any cancel. A link to a regular file still loads: operators link
// their config files.
func TestLoadDERPMapFromPathNeedsARegularFile(t *testing.T) {
	dir := t.TempDir()

	file := filepath.Join(dir, "derp.json")
	require.NoError(
		t,
		os.WriteFile(
			file,
			[]byte(
				`{"Regions": {"1": {"RegionID": 1, "Nodes": [{"Name": "1a", "RegionID": 1}]}}}`,
			),
			0o600,
		),
	)

	link := filepath.Join(dir, "link.json")
	require.NoError(t, os.Symlink(file, link))

	fifo := filepath.Join(dir, "fifo.json")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))

	sub := filepath.Join(dir, "dir.json")
	require.NoError(t, os.Mkdir(sub, 0o700))

	// Opening a pipe with no writer must not wait for one.
	opened := make(chan error, 1)

	go func() {
		_, err := loadDERPMapFromPath(fifo)
		opened <- err
	}()

	select {
	case err := <-opened:
		require.ErrorIs(t, err, errDERPMapNotFile)
	case <-time.After(10 * time.Second):
		t.Fatal("opening a pipe with no writer blocked")
	}

	for _, path := range []string{file, link} {
		_, err := GetDERPMap(t.Context(), types.DERPConfig{Paths: []string{path}}, "")
		require.NoError(t, err, path)
	}

	for _, path := range []string{fifo, sub} {
		_, err := GetDERPMap(t.Context(), types.DERPConfig{Paths: []string{path}}, "")
		require.ErrorIs(t, err, errDERPMapNotFile, path)
		require.ErrorContains(t, err, path)
	}
}

// TestLoadDERPMapFromURLValidates pins that a fetched map meets the region
// rules a derp.paths file does.
func TestLoadDERPMapFromURLValidates(t *testing.T) {
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(
				[]byte(
					`{"Regions": {"1": {"RegionID": 2, "Nodes": [{"Name": "a", "RegionID": 1}]}}}`,
				),
			)
		}),
	)
	defer srv.Close()

	addr, err := url.Parse(srv.URL)
	require.NoError(t, err)

	_, err = loadDERPMapFromURL(t.Context(), *addr)
	require.ErrorIs(t, err, ErrRegionIDKey)
}

// TestGetDERPMapSkipsFailedSources: a derp.urls server is often run by a
// third party, so one failing source must not cost the regions of the others
// (https://github.com/juanfont/headscale/issues/3142).
func TestGetDERPMapSkipsFailedSources(t *testing.T) {
	good := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(
				[]byte(
					`{"Regions": {"1": {"RegionID": 1, "Nodes": [{"Name": "1a", "RegionID": 1}]}}}`,
				),
			)
		}),
	)
	defer good.Close()

	down := httptest.NewServer(http.NotFoundHandler())
	defer down.Close()

	goodURL, err := url.Parse(good.URL)
	require.NoError(t, err)

	downURL, err := url.Parse(down.URL)
	require.NoError(t, err)

	goodPath := filepath.Join(t.TempDir(), "good.yaml")
	require.NoError(t, os.WriteFile(
		goodPath,
		[]byte(`
regions:
  2:
    regionid: 2
    nodes:
      - name: 2a
        regionid: 2
`),
		0o600,
	))

	brokenPath := filepath.Join(t.TempDir(), "broken.yaml")
	require.NoError(t, os.WriteFile(brokenPath, []byte("regions: [\n"), 0o600))

	dm, err := GetDERPMap(
		t.Context(),
		types.DERPConfig{
			URLs: []types.HTTPURL{
				types.HTTPURL(goodURL.String()),
				types.HTTPURL(downURL.String()),
			},
			Paths: []string{
				goodPath,
				brokenPath,
				filepath.Join(t.TempDir(), "missing.yaml"),
			},
		},
		"",
	)
	require.ErrorIs(t, err, errDERPMapStatus)
	require.ErrorContains(t, err, down.URL)
	require.ErrorContains(t, err, brokenPath)
	require.ErrorContains(t, err, "missing.yaml")
	require.Contains(t, dm.Regions, tailcfg.DERPRegionID(1))
	require.Contains(t, dm.Regions, tailcfg.DERPRegionID(2))
}

// TestGetDERPMapURLParseError: url.Parse errors quote the URL or parts of
// it, credentials included, so the error names only the setting.
func TestGetDERPMapURLParseError(t *testing.T) {
	//nolint:gosec // test marker, not a real credential
	const marker = "derp-parse-password-marker"

	for _, u := range []string{
		"https://alice:" + marker + "@derp.example/%zz",
		"https://alice:" + marker + "?@derp.example/map",
		"https://alice:" + marker + "#@derp.example/map",
		"https://alice:" + marker,
	} {
		t.Run(u, func(t *testing.T) {
			_, err := GetDERPMap(
				t.Context(),
				types.DERPConfig{URLs: []types.HTTPURL{types.HTTPURL(u)}},
				"",
			)
			require.EqualError(t, err, "derp.urls[0]: invalid URL syntax")
			require.NotContains(t, err.Error(), marker)
		})
	}
}

// TestLoadDERPMapFromURLRejectsHTTPError: an error page that happens to be
// JSON must not pass as an empty map, or a refresh drops that URL's regions.
func TestLoadDERPMapFromURLRejectsHTTPError(t *testing.T) {
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"message": "down for maintenance"}`))
		}),
	)
	defer srv.Close()

	addr, err := url.Parse(srv.URL)
	require.NoError(t, err)

	_, err = loadDERPMapFromURL(t.Context(), *addr)
	require.ErrorIs(t, err, errDERPMapStatus)
}

// TestGetDERPMapStopsWhenCancelled: a cancelled ctx ends the request in
// flight and skips the sources after it, so a refresh that shutdown waits
// for ends at once rather than after each source's timeout.
func TestGetDERPMapStopsWhenCancelled(t *testing.T) {
	held := make(chan struct{})

	first := httptest.NewServer(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			close(held)
			<-r.Context().Done()
		}),
	)
	defer first.Close()

	var requested atomic.Int32

	second := httptest.NewServer(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requested.Add(1) }),
	)
	defer second.Close()

	ctx, cancel := context.WithCancel(t.Context())

	go func() {
		<-held
		cancel()
	}()

	_, err := GetDERPMap(
		ctx,
		types.DERPConfig{
			URLs: []types.HTTPURL{types.HTTPURL(first.URL), types.HTTPURL(second.URL)},
		},
		"",
	)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, requested.Load(), "a source after the cancel was read")
}
