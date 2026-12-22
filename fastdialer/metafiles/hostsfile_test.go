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

func TestLoadHostsFileEnforcesMaxParameter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	// First line alone adds 3 hosts; limit max=2 must cap entries at 2 instead
	// of falling through to global MaxHostsEntires or bypassing "==".
	content := "10.0.0.1 a.test b.test c.test\n10.0.0.2 d.test\n10.0.0.3 a.test\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	t.Setenv("HOSTS_PATH", path)

	hm, err := hybrid.New(hybrid.DefaultMemoryOptions)
	require.NoError(t, err)
	defer func() { _ = hm.Close() }()
	require.NoError(t, loadHostsFile(hm, 2))

	require.Equal(t, int64(2), hm.Size())
	_, hasA := hm.Get("a.test")
	_, hasB := hm.Get("b.test")
	_, hasC := hm.Get("c.test")
	_, hasD := hm.Get("d.test")
	require.True(t, hasA)
	require.True(t, hasB)
	require.False(t, hasC)
	require.False(t, hasD)
}
