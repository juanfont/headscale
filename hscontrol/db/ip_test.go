package db

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/net/tsaddr"
)

var mpp = func(pref string) *netip.Prefix {
	p := netip.MustParsePrefix(pref)
	return &p
}

var na = netip.MustParseAddr

var nap = func(pref string) *netip.Addr {
	n := na(pref)
	return &n
}

// TestIPAllocatorPrefixOverlappingTheViaRange pins that a prefix overlapping
// the via range hands out no address inside it, whatever its shape: the walk
// starts past the range and crosses it whole. When the prefix is the range
// itself, nothing is left to allocate, and when a wrapping walk lands on the
// prefix's first address — inside the range — only the used pool keeps it
// from being handed out. The wrap is driven under the sequential strategy
// alone: the walk is shared, only its start differs by strategy, and a random
// start cannot be aimed at the top of the prefix without filling it.
func TestIPAllocatorPrefixOverlappingTheViaRange(t *testing.T) {
	via := tsaddr.TailscaleViaRange()

	// A /63 whose first half is the via range.
	overlapping := netip.PrefixFrom(via.Masked().Addr(), via.Bits()-1)
	_, viaTop := util.GetIPPrefixEndpoints(via)
	firstPast := viaTop.Next()

	for _, strategy := range []types.IPAllocationStrategy{
		types.IPAllocationStrategySequential,
		types.IPAllocationStrategyRandom,
	} {
		t.Run(string(strategy), func(t *testing.T) {
			alloc, err := NewIPAllocator(nil, nil, &via, strategy)
			require.NoError(t, err)

			_, _, err = alloc.Next()
			require.ErrorIs(
				t,
				err,
				ErrCouldNotAllocateIP,
				"a prefix that is the via range holds no node address",
			)

			alloc, err = NewIPAllocator(nil, nil, &overlapping, strategy)
			require.NoError(t, err)

			for i := range 8 {
				_, got, err := alloc.Next()
				require.NoError(t, err)
				require.False(
					t,
					via.Contains(*got),
					"an address in the via range is a route, never a node's",
				)

				if strategy == types.IPAllocationStrategySequential && i == 0 {
					require.Equal(
						t,
						firstPast,
						*got,
						"the walk starts past the range, not inside it",
					)
				}
			}
		})
	}

	// The wrap: from just below the top of the /63 the walk leaves the
	// prefix and lands on its first address, in the via range. The used
	// pool holds it — the endpoints NewIPAllocator seeds — and the walk
	// goes on past the range.
	alloc, err := NewIPAllocator(
		nil,
		nil,
		&overlapping,
		types.IPAllocationStrategySequential,
	)
	require.NoError(t, err)

	_, top := util.GetIPPrefixEndpoints(overlapping)
	alloc.usedIPs.Add(top)
	alloc.usedIPs.Add(top.Prev())
	alloc.usedIPs.Add(top.Prev().Prev())

	got, err := alloc.next(top.Prev().Prev().Prev(), &overlapping)
	require.NoError(t, err)
	require.Equal(
		t,
		firstPast,
		*got,
		"a wrapped walk hands out the address past the range, not the range's first",
	)
}

func TestIPAllocatorSequentialReusesFreedIPs(t *testing.T) {
	prefix := netip.MustParsePrefix("100.64.0.0/29")
	alloc, err := NewIPAllocator(nil, &prefix, nil, types.IPAllocationStrategySequential)
	require.NoError(t, err)

	issued := make([]netip.Addr, 0, 6)

	for range 6 {
		ip, _, err := alloc.Next()
		require.NoError(t, err)

		issued = append(issued, *ip)
	}

	_, _, err = alloc.Next()
	require.ErrorIs(t, err, ErrCouldNotAllocateIP)

	alloc.FreeIPs([]netip.Addr{issued[1]})
	ip, _, err := alloc.Next()
	require.NoError(t, err)
	require.Equal(t, issued[1], *ip)
	alloc.FreeIPs([]netip.Addr{issued[0], issued[4]})
	ip, _, err = alloc.Next()
	require.NoError(t, err)
	require.Equal(t, issued[4], *ip, "advance before wrapping to an earlier hole")
	ip, _, err = alloc.Next()
	require.NoError(t, err)
	require.Equal(t, issued[0], *ip)
}

func TestIPAllocatorSequentialChurn(t *testing.T) {
	prefix4 := netip.MustParsePrefix("100.64.0.0/30")
	prefix6 := netip.MustParsePrefix("fd7a:115c:a1e0::/126")
	alloc, err := NewIPAllocator(
		nil,
		&prefix4,
		&prefix6,
		types.IPAllocationStrategySequential,
	)
	require.NoError(t, err)

	for range 20 {
		ip4, ip6, err := alloc.Next()
		require.NoError(t, err)
		alloc.FreeIPs([]netip.Addr{*ip4, *ip6})
	}
}

func TestIPAllocatorSequential(t *testing.T) {
	tests := []struct {
		name   string
		dbFunc func() *HSDatabase

		prefix4  *netip.Prefix
		prefix6  *netip.Prefix
		getCount int
		want4    []netip.Addr
		want6    []netip.Addr
	}{
		{
			name: "simple",
			dbFunc: func() *HSDatabase {
				return nil
			},

			prefix4: mpp("100.64.0.0/10"),
			prefix6: mpp("fd7a:115c:a1e0::/48"),

			getCount: 1,

			want4: []netip.Addr{
				na("100.64.0.1"),
			},
			want6: []netip.Addr{
				na("fd7a:115c:a1e0::1"),
			},
		},
		{
			name: "simple-v4",
			dbFunc: func() *HSDatabase {
				return nil
			},

			prefix4: mpp("100.64.0.0/10"),

			getCount: 1,

			want4: []netip.Addr{
				na("100.64.0.1"),
			},
		},
		{
			name: "simple-v6",
			dbFunc: func() *HSDatabase {
				return nil
			},

			prefix6: mpp("fd7a:115c:a1e0::/48"),

			getCount: 1,

			want6: []netip.Addr{
				na("fd7a:115c:a1e0::1"),
			},
		},
		{
			name: "simple-with-db",
			dbFunc: func() *HSDatabase {
				db := dbForTest(t)
				user := types.User{Name: ""}
				db.DB.Save(&user)

				db.DB.Save(&types.Node{
					User: &user,
					IPv4: nap("100.64.0.1"),
					IPv6: nap("fd7a:115c:a1e0::1"),
				})

				return db
			},

			prefix4: mpp("100.64.0.0/10"),
			prefix6: mpp("fd7a:115c:a1e0::/48"),

			getCount: 1,

			want4: []netip.Addr{
				na("100.64.0.2"),
			},
			want6: []netip.Addr{
				na("fd7a:115c:a1e0::2"),
			},
		},
		{
			name: "before-after-free-middle-in-db",
			dbFunc: func() *HSDatabase {
				db := dbForTest(t)
				user := types.User{Name: ""}
				db.DB.Save(&user)

				db.DB.Save(&types.Node{
					User: &user,
					IPv4: nap("100.64.0.2"),
					IPv6: nap("fd7a:115c:a1e0::2"),
				})

				return db
			},

			prefix4: mpp("100.64.0.0/10"),
			prefix6: mpp("fd7a:115c:a1e0::/48"),

			getCount: 2,

			want4: []netip.Addr{
				na("100.64.0.1"),
				na("100.64.0.3"),
			},
			want6: []netip.Addr{
				na("fd7a:115c:a1e0::1"),
				na("fd7a:115c:a1e0::3"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := tt.dbFunc()

			alloc, _ := NewIPAllocator(
				db,
				tt.prefix4,
				tt.prefix6,
				types.IPAllocationStrategySequential,
			)

			var (
				got4s []netip.Addr
				got6s []netip.Addr
			)

			for range tt.getCount {
				got4, got6, err := alloc.Next()
				if err != nil {
					t.Fatalf("allocating next IP: %s", err)
				}

				if got4 != nil {
					got4s = append(got4s, *got4)
				}

				if got6 != nil {
					got6s = append(got6s, *got6)
				}
			}

			if diff := cmp.Diff(tt.want4, got4s, util.Comparers...); diff != "" {
				t.Errorf("IPAllocator 4s unexpected result (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tt.want6, got6s, util.Comparers...); diff != "" {
				t.Errorf("IPAllocator 6s unexpected result (-want +got):\n%s", diff)
			}
		})
	}
}

func TestIPAllocatorRandom(t *testing.T) {
	tests := []struct {
		name   string
		dbFunc func() *HSDatabase

		getCount int

		prefix4 *netip.Prefix
		prefix6 *netip.Prefix
		want4   bool
		want6   bool
	}{
		{
			name: "simple",
			dbFunc: func() *HSDatabase {
				return nil
			},

			prefix4: mpp("100.64.0.0/10"),
			prefix6: mpp("fd7a:115c:a1e0::/48"),

			getCount: 1,

			want4: true,
			want6: true,
		},
		{
			name: "simple-v4",
			dbFunc: func() *HSDatabase {
				return nil
			},

			prefix4: mpp("100.64.0.0/10"),

			getCount: 1,

			want4: true,
			want6: false,
		},
		{
			name: "simple-v6",
			dbFunc: func() *HSDatabase {
				return nil
			},

			prefix6: mpp("fd7a:115c:a1e0::/48"),

			getCount: 1,

			want4: false,
			want6: true,
		},
		{
			name: "generate-lots-of-random",
			dbFunc: func() *HSDatabase {
				return nil
			},

			prefix4: mpp("100.64.0.0/10"),
			prefix6: mpp("fd7a:115c:a1e0::/48"),

			getCount: 1000,

			want4: true,
			want6: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := tt.dbFunc()

			alloc, _ := NewIPAllocator(
				db,
				tt.prefix4,
				tt.prefix6,
				types.IPAllocationStrategyRandom,
			)

			for range tt.getCount {
				got4, got6, err := alloc.Next()
				if err != nil {
					t.Fatalf("allocating next IP: %s", err)
				}

				t.Logf("addrs ipv4: %v, ipv6: %v", got4, got6)

				if tt.want4 {
					if got4 == nil {
						t.Fatalf("expected ipv4 addr, got nil")
					}
				}

				if tt.want6 {
					if got6 == nil {
						t.Fatalf("expected ipv4 addr, got nil")
					}
				}
			}
		})
	}
}

func TestBackfillIPAddresses(t *testing.T) {
	fullNodeP := func(i int) *types.Node {
		v4 := fmt.Sprintf("100.64.0.%d", i)
		v6 := fmt.Sprintf("fd7a:115c:a1e0::%d", i)

		return &types.Node{
			IPv4: nap(v4),
			IPv6: nap(v6),
		}
	}
	tests := []struct {
		name   string
		dbFunc func() *HSDatabase

		prefix4 *netip.Prefix
		prefix6 *netip.Prefix
		want    types.Nodes
	}{
		{
			name: "simple-backfill-ipv6",
			dbFunc: func() *HSDatabase {
				db := dbForTest(t)
				user := types.User{Name: ""}
				db.DB.Save(&user)

				db.DB.Save(&types.Node{
					User: &user,
					IPv4: nap("100.64.0.1"),
				})

				return db
			},

			prefix4: mpp("100.64.0.0/10"),
			prefix6: mpp("fd7a:115c:a1e0::/48"),

			want: types.Nodes{
				&types.Node{
					IPv4: nap("100.64.0.1"),
					IPv6: nap("fd7a:115c:a1e0::1"),
				},
			},
		},
		{
			name: "simple-backfill-ipv4",
			dbFunc: func() *HSDatabase {
				db := dbForTest(t)
				user := types.User{Name: ""}
				db.DB.Save(&user)

				db.DB.Save(&types.Node{
					User: &user,
					IPv6: nap("fd7a:115c:a1e0::1"),
				})

				return db
			},

			prefix4: mpp("100.64.0.0/10"),
			prefix6: mpp("fd7a:115c:a1e0::/48"),

			want: types.Nodes{
				&types.Node{
					IPv4: nap("100.64.0.1"),
					IPv6: nap("fd7a:115c:a1e0::1"),
				},
			},
		},
		{
			name: "simple-backfill-remove-ipv6",
			dbFunc: func() *HSDatabase {
				db := dbForTest(t)
				user := types.User{Name: ""}
				db.DB.Save(&user)

				db.DB.Save(&types.Node{
					User: &user,
					IPv4: nap("100.64.0.1"),
					IPv6: nap("fd7a:115c:a1e0::1"),
				})

				return db
			},

			prefix4: mpp("100.64.0.0/10"),

			want: types.Nodes{
				&types.Node{
					IPv4: nap("100.64.0.1"),
				},
			},
		},
		{
			name: "simple-backfill-remove-ipv4",
			dbFunc: func() *HSDatabase {
				db := dbForTest(t)
				user := types.User{Name: ""}
				db.DB.Save(&user)

				db.DB.Save(&types.Node{
					User: &user,
					IPv4: nap("100.64.0.1"),
					IPv6: nap("fd7a:115c:a1e0::1"),
				})

				return db
			},

			prefix6: mpp("fd7a:115c:a1e0::/48"),

			want: types.Nodes{
				&types.Node{
					IPv6: nap("fd7a:115c:a1e0::1"),
				},
			},
		},
		{
			name: "multi-backfill-ipv6",
			dbFunc: func() *HSDatabase {
				db := dbForTest(t)
				user := types.User{Name: ""}
				db.DB.Save(&user)

				db.DB.Save(&types.Node{
					User: &user,
					IPv4: nap("100.64.0.1"),
				})
				db.DB.Save(&types.Node{
					User: &user,
					IPv4: nap("100.64.0.2"),
				})
				db.DB.Save(&types.Node{
					User: &user,
					IPv4: nap("100.64.0.3"),
				})
				db.DB.Save(&types.Node{
					User: &user,
					IPv4: nap("100.64.0.4"),
				})

				return db
			},

			prefix4: mpp("100.64.0.0/10"),
			prefix6: mpp("fd7a:115c:a1e0::/48"),

			want: types.Nodes{
				fullNodeP(1),
				fullNodeP(2),
				fullNodeP(3),
				fullNodeP(4),
			},
		},
	}

	comps := append(util.Comparers, cmpopts.IgnoreFields(
		types.Node{},
		"ID",
		"User",
		"UserID",
		"Endpoints",
		"Hostinfo",
		"CreatedAt",
		"UpdatedAt",
	))

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := tt.dbFunc()

			alloc, err := NewIPAllocator(
				db,
				tt.prefix4,
				tt.prefix6,
				types.IPAllocationStrategySequential,
			)
			if err != nil {
				t.Fatalf("failed to set up ip alloc: %s", err)
			}

			logs, _, _, err := db.BackfillNodeIPs(alloc)
			if err != nil {
				t.Fatalf("failed to backfill: %s", err)
			}

			t.Logf("backfill log: \n%s", strings.Join(logs, "\n"))

			got, err := db.ListNodes()
			if err != nil {
				t.Fatalf("failed to get nodes: %s", err)
			}

			if diff := cmp.Diff(tt.want, got, comps...); diff != "" {
				t.Errorf("Backfill unexpected result (-want +got):\n%s", diff)
			}
		})
	}
}

func TestIPAllocatorNextNoReservedIPs(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	defer db.Close()

	alloc, err := NewIPAllocator(
		db,
		new(tsaddr.CGNATRange()),
		new(tsaddr.TailscaleULARange()),
		types.IPAllocationStrategySequential,
	)
	if err != nil {
		t.Fatalf("failed to set up ip alloc: %s", err)
	}

	// Validate that we do not give out 100.100.100.100
	nextQuad100, err := alloc.next(na("100.100.100.99"), new(tsaddr.CGNATRange()))
	require.NoError(t, err)
	assert.Equal(t, na("100.100.100.101"), *nextQuad100)

	// Validate that we do not give out fd7a:115c:a1e0::53
	nextQuad100v6, err := alloc.next(
		na("fd7a:115c:a1e0::52"),
		new(tsaddr.TailscaleULARange()),
	)
	require.NoError(t, err)
	assert.Equal(t, na("fd7a:115c:a1e0::54"), *nextQuad100v6)

	// Validate that we do not give out fd7a:115c:a1e0::53
	nextChrome, err := alloc.next(na("100.115.91.255"), new(tsaddr.CGNATRange()))
	t.Logf("chrome: %s", nextChrome.String())
	require.NoError(t, err)
	assert.Equal(t, na("100.115.94.0"), *nextChrome)

	// Validate that we do not give out the via range: the client reads
	// its addresses as IPv4 routes mapped into IPv6, never as a node's.
	nextVia, err := alloc.next(
		na("fd7a:115c:a1e0:b19:ffff:ffff:ffff:ffff"),
		new(tsaddr.TailscaleULARange()),
	)
	require.NoError(t, err)
	assert.Equal(t, na("fd7a:115c:a1e0:b1b::"), *nextVia)
}

// TestIPAllocatorNextIPv6OnlyExhausted pins that an IPv6 failure with no IPv4
// prefix has no IPv4 address to release.
func TestIPAllocatorNextIPv6OnlyExhausted(t *testing.T) {
	alloc, err := NewIPAllocator(
		nil,
		nil,
		mpp("fd7a:115c:a1e0::/127"),
		types.IPAllocationStrategySequential,
	)
	require.NoError(t, err)

	_, _, err = alloc.Next()
	require.ErrorIs(t, err, ErrCouldNotAllocateIP)
}

// TestIPAllocatorNextReleasesIPv4WhenIPv6Fails uses a /127 because both of its
// addresses are reserved as network and broadcast, so IPv6 always fails. Both
// /30 addresses must stay free afterwards; the prev4 restore only shows under
// sequential, as random ignores prev4.
func TestIPAllocatorNextReleasesIPv4WhenIPv6Fails(t *testing.T) {
	tests := []struct {
		name     string
		strategy types.IPAllocationStrategy
	}{
		{
			name:     "sequential",
			strategy: types.IPAllocationStrategySequential,
		},
		{
			name:     "random",
			strategy: types.IPAllocationStrategyRandom,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alloc, err := NewIPAllocator(
				nil,
				mpp("100.64.0.0/30"),
				mpp("fd7a:115c:a1e0::/127"),
				tt.strategy,
			)
			require.NoError(t, err)

			got4, got6, err := alloc.Next()
			require.ErrorIs(t, err, ErrCouldNotAllocateIP)
			assert.Nil(t, got4)
			assert.Nil(t, got6)

			got := make([]netip.Addr, 0, 2)

			for range 2 {
				ip, err := alloc.allocateNext(&alloc.prev4, alloc.prefix4)
				require.NoError(t, err)

				got = append(got, *ip)
			}

			assert.ElementsMatch(t, []netip.Addr{na("100.64.0.1"), na("100.64.0.2")}, got)
		})
	}
}
