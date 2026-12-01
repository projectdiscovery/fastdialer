package metafiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/retryabledns"
	"github.com/stretchr/testify/require"
)

func TestLoadHostsFileStoresNormalizedHostnames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	content := "10.1.2.3 MyHost.Example.COM other.test\n10.9.9.9 lower.test.\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	t.Setenv("HOSTS_PATH", path)

	hm, err := hybrid.New(hybrid.DefaultMemoryOptions)
	require.NoError(t, err)
	defer func() { _ = hm.Close() }()
	require.NoError(t, loadHostsFile(hm, MaxHostsEntires))

	for host, want := range map[string]string{
		"myhost.example.com": "10.1.2.3",
		"other.test":         "10.1.2.3",
		"lower.test":         "10.9.9.9",
	} {
		raw, ok := hm.Get(host)
		require.True(t, ok, host)
		var data retryabledns.DNSData
		require.NoError(t, data.Unmarshal(raw))
		require.Equal(t, []string{want}, data.A, host)
	}
}

func TestNormalizeHost(t *testing.T) {
	require.Equal(t, "example.com", NormalizeHost("Example.COM."))
	require.Equal(t, "example.com", NormalizeHost("example.com"))
	require.Equal(t, "", NormalizeHost("."))
}
