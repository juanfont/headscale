package util

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/oschwald/netipz"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/views"
)

// SocketDialer dials a local unix-domain socket, letting the HTTP CLI client
// reach the headscale API over its unix socket.
func SocketDialer(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer

	return d.DialContext(ctx, "unix", addr)
}

func PrefixesToString(prefixes []netip.Prefix) []string {
	return PrefixViewToString(views.SliceOf(prefixes))
}

func PrefixViewToString(prefixes views.Slice[netip.Prefix]) []string {
	ret := make([]string, 0, prefixes.Len())
	for _, prefix := range prefixes.All() {
		ret = append(ret, prefix.String())
	}

	return ret
}

func MustStringsToPrefixes(strings []string) []netip.Prefix {
	prefixes, err := StringToIPPrefix(strings)
	if err != nil {
		panic(err)
	}

	return prefixes
}

// TheInternet returns the [netipz.IPSet] for the Internet.
// https://www.youtube.com/watch?v=iDbyYGrswtg
var TheInternet = sync.OnceValue(func() *netipz.IPSet {
	var internetBuilder netipz.IPSetBuilder
	internetBuilder.AddPrefix(netip.MustParsePrefix("2000::/3"))
	internetBuilder.AddPrefix(tsaddr.AllIPv4())

	// Delete Private network addresses
	// https://datatracker.ietf.org/doc/html/rfc1918
	internetBuilder.RemovePrefix(netip.MustParsePrefix("fc00::/7"))
	internetBuilder.RemovePrefix(netip.MustParsePrefix("10.0.0.0/8"))
	internetBuilder.RemovePrefix(netip.MustParsePrefix("172.16.0.0/12"))
	internetBuilder.RemovePrefix(netip.MustParsePrefix("192.168.0.0/16"))

	// Delete Tailscale networks
	internetBuilder.RemovePrefix(tsaddr.TailscaleULARange())
	internetBuilder.RemovePrefix(tsaddr.CGNATRange())

	// Delete "can't find DHCP networks"
	internetBuilder.RemovePrefix(netip.MustParsePrefix("fe80::/10")) // link-local
	internetBuilder.RemovePrefix(netip.MustParsePrefix("169.254.0.0/16"))

	theInternetSet, _ := internetBuilder.IPSet()

	return theInternetSet
})

// HasInternetDestination reports whether set contains any address in [TheInternet].
// Exit routes provide a path; packet filters still restrict the permitted traffic.
func HasInternetDestination(set *netipz.IPSet) bool {
	return set.Overlaps(TheInternet())
}

// IPSetSubsetOf reports whether every prefix of candidate is contained in
// container. A nil candidate or container returns false.
func IPSetSubsetOf(candidate, container *netipz.IPSet) bool {
	if candidate == nil || container == nil {
		return false
	}

	for _, pref := range candidate.Prefixes() {
		if !container.ContainsPrefix(pref) {
			return false
		}
	}

	return true
}
