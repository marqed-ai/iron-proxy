package dnsguard

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDialControl_ZoneForms checks six zoned address forms that fall inside a
// denied prefix once the zone is ignored. A dial to a zoned address still
// connects, so every form must be denied. The first three overlap
// TestDialControl_Zones; unspecified, link-local and RFC 1918 are not covered
// there.
func TestDialControl_ZoneForms(t *testing.T) {
	g, err := New([]string{"127.0.0.0/8", "::1/128", "::/128", "fe80::/10", "10.0.0.0/8"})
	require.NoError(t, err)

	cases := []struct {
		name    string
		address string
	}{
		{"ipv4 loopback", "127.0.0.1%x:443"},
		{"4-in-6 mapped loopback", "[::ffff:127.0.0.1%x]:443"},
		{"ipv6 loopback", "[::1%lo]:443"},
		{"ipv6 unspecified", "[::%lo]:443"},
		{"ipv6 link-local", "[fe80::1%eth0]:443"},
		{"rfc1918", "10.0.0.1%x:443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := g.DialControl("tcp", tc.address, nil)
			require.True(t, IsDenyError(err), "want DenyError, got %v", err)
		})
	}

	// Counter-case: the guard strips the zone and then matches prefixes, so a
	// zoned address outside every prefix is allowed, as upstream intends (see
	// "zoned public ipv6" in TestDialControl_Zones). Only an address it cannot
	// parse is refused outright (fail-closed). This keeps a guard that denies
	// every zoned address from passing the cases above.
	t.Run("zoned address outside the prefixes is allowed", func(t *testing.T) {
		require.NoError(t, g.DialControl("tcp", "[2001:db8::1%eth0]:443", nil))
	})
}
