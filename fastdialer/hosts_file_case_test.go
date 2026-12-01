package fastdialer

import (
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/retryabledns"
	"github.com/stretchr/testify/require"
)

func TestHostsFileLookupIsCaseAndTrailingDotInsensitive(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultMemoryOptions)
	require.NoError(t, err)
	defer func() { _ = hm.Close() }()

	raw, err := (&retryabledns.DNSData{Host: "myhost.example.com", A: []string{"10.1.2.3"}}).Marshal()
	require.NoError(t, err)
	require.NoError(t, hm.Set("myhost.example.com", raw))

	d := &Dialer{hostsFileData: hm}
	for _, host := range []string{"myhost.example.com", "MyHost.Example.COM", "MYHOST.example.com."} {
		data, err := d.GetDNSDataFromCache(host)
		require.NoError(t, err, host)
		require.Equal(t, []string{"10.1.2.3"}, data.A, host)
	}
}
