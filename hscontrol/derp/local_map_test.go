package derp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadLocalDERPMap(t *testing.T) {
	for name, data := range map[string]string{
		"map.json":   `{"Regions":{"901":{"RegionID":901,"Nodes":[{"HostName":"relay.example.com"}]}}}`,
		"lower.json": `{"regions":{"901":{"regionid":901,"nodes":[{"hostname":"relay.example.com"}]}}}`,
		"map.yaml":   "regions:\n  901:\n    regionid: 901\n    nodes:\n      - hostname: relay.example.com\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			require.NoError(t, os.WriteFile(path, []byte(data), 0o600))

			m, err := loadDERPMapFromPath(path)
			require.NoError(t, err)

			r := m.Regions[901]
			require.NotNil(t, r)
			require.EqualValues(t, 901, r.RegionID)
			require.Len(t, r.Nodes, 1)
			require.Equal(t, "relay.example.com", r.Nodes[0].HostName)
		})
	}
}
