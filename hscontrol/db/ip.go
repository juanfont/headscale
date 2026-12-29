package db

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"sync"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/zerolog/log"
	"go4.org/netipx"
	"gorm.io/gorm"
	"tailscale.com/net/tsaddr"
)

var (
	errGeneratedIPBytesInvalid = errors.New("generated ip bytes are invalid ip")
	errGeneratedIPNotInPrefix  = errors.New("generated ip not in prefix")
	errIPAllocatorNil          = errors.New("ip allocator was nil")
)

// IPAllocator is a singleton responsible for allocating
// IP addresses for nodes and making sure the same
// address is not handed out twice. There can only be one
// and it needs to be created before any other database
// writes occur.
type IPAllocator struct {
	mu sync.Mutex

	prefix4 *netip.Prefix
	prefix6 *netip.Prefix

	// Previous IPs handed out
	prev4 netip.Addr
	prev6 netip.Addr

	// strategy used for handing out IP addresses.
	strategy types.IPAllocationStrategy

	// Set of all IPs handed out.
	// This might not be in sync with the database,
	// but it is more conservative. If saves to the
	// database fails, the IP will be allocated here
	// until the next restart of Headscale.
	usedIPs netipx.IPSetBuilder
}

// NewIPAllocator returns a new [IPAllocator] singleton which
// can be used to hand out unique IP addresses within the
// provided IPv4 and IPv6 prefix. It needs to be created
// when headscale starts and needs to finish its read
// transaction before any writes to the database occur.
func NewIPAllocator(
	db *HSDatabase,
	prefix4, prefix6 *netip.Prefix,
	strategy types.IPAllocationStrategy,
) (*IPAllocator, error) {
	ret := IPAllocator{
		prefix4: prefix4,
		prefix6: prefix6,

		strategy: strategy,
	}

	var (
		v4s []sql.NullString
		v6s []sql.NullString
	)

	if db != nil {
		err := db.Read(func(rx *gorm.DB) error {
			return rx.Model(&types.Node{}).Pluck("ipv4", &v4s).Error
		})
		if err != nil {
			return nil, fmt.Errorf("reading IPv4 addresses from database: %w", err)
		}

		err = db.Read(func(rx *gorm.DB) error {
			return rx.Model(&types.Node{}).Pluck("ipv6", &v6s).Error
		})
		if err != nil {
			return nil, fmt.Errorf("reading IPv6 addresses from database: %w", err)
		}
	}

	var ips netipx.IPSetBuilder

	// Add network and broadcast addrs to used pool so they
	// are not handed out to nodes.
	if prefix4 != nil {
		network4, broadcast4 := util.GetIPPrefixEndpoints(*prefix4)
		ips.Add(network4)
		ips.Add(broadcast4)

		// Use network as starting point, it will be used to call .Next()
		// TODO(kradalby): Could potentially take all the IPs loaded from
		// the database into account to start at a more "educated" location.
		ret.prev4 = network4
	}

	if prefix6 != nil {
		network6, broadcast6 := util.GetIPPrefixEndpoints(*prefix6)
		ips.Add(network6)
		ips.Add(broadcast6)

		ret.prev6 = network6
	}

	// Fetch all the IP Addresses currently handed out from the Database
	// and add them to the used IP set.
	for _, addrStr := range append(v4s, v6s...) {
		if addrStr.Valid {
			addr, err := netip.ParseAddr(addrStr.String)
			if err != nil {
				return nil, fmt.Errorf("parsing IP address from database: %w", err)
			}

			ips.Add(addr)
		}
	}

	// Build the initial IPSet to validate that we can use it.
	_, err := ips.IPSet()
	if err != nil {
		return nil, fmt.Errorf(
			"building initial IP Set: %w",
			err,
		)
	}

	ret.usedIPs = ips

	return &ret, nil
}

func (i *IPAllocator) Next() (*netip.Addr, *netip.Addr, error) {
	i.mu.Lock()
	defer i.mu.Unlock()

	var (
		err  error
		ret4 *netip.Addr
		ret6 *netip.Addr
	)

	prev4 := i.prev4

	if i.prefix4 != nil {
		ret4, err = i.allocateNextLocked(&i.prev4, i.prefix4)
		if err != nil {
			return nil, nil, fmt.Errorf("allocating IPv4 address: %w", err)
		}
	}

	if i.prefix6 != nil {
		ret6, err = i.allocateNextLocked(&i.prev6, i.prefix6)
		if err != nil {
			// ret4 never reaches a caller, so nothing would ever free it, and
			// sequential allocation does not wrap back to it on its own.
			if ret4 != nil {
				i.usedIPs.Remove(*ret4)
				i.prev4 = prev4
			}

			return nil, nil, fmt.Errorf("allocating IPv6 address: %w", err)
		}
	}

	return ret4, ret6, nil
}

var ErrCouldNotAllocateIP = errors.New("failed to allocate IP")

// allocateNext allocates the next address from prefix under i.mu, advancing
// prev so a run of allocations (e.g. BackfillNodeIPs) does not rescan
// already-issued addresses, and so prev is read under the lock rather than in
// the caller's frame.
func (i *IPAllocator) allocateNext(
	prev *netip.Addr,
	prefix *netip.Prefix,
) (*netip.Addr, error) {
	i.mu.Lock()
	defer i.mu.Unlock()

	return i.allocateNextLocked(prev, prefix)
}

// allocateNextLocked is [IPAllocator.allocateNext] for a caller holding i.mu.
func (i *IPAllocator) allocateNextLocked(
	prev *netip.Addr,
	prefix *netip.Prefix,
) (*netip.Addr, error) {
	ret, err := i.next(*prev, prefix)
	if err != nil {
		return nil, err
	}

	*prev = *ret

	return ret, nil
}

func (i *IPAllocator) next(prev netip.Addr, prefix *netip.Prefix) (*netip.Addr, error) {
	var (
		err error
		ip  netip.Addr
	)

	switch i.strategy {
	case types.IPAllocationStrategySequential:
		// Get the first IP in our prefix
		ip = prev.Next()
	case types.IPAllocationStrategyRandom:
		ip, err = randomNext(*prefix)
		if err != nil {
			return nil, fmt.Errorf("getting random IP: %w", err)
		}
	}

	// TODO(kradalby): maybe this can be done less often.
	set, err := i.usedIPs.IPSet()
	if err != nil {
		return nil, err
	}

	// Walk forward from the starting address until a free, non-reserved
	// address inside the prefix is found. The random strategy only picks the
	// starting point at random and then scans deterministically: this keeps
	// the loop finite, so an exhausted prefix returns ErrCouldNotAllocateIP
	// instead of re-drawing in-prefix addresses forever under i.mu.
	if !prefix.Contains(ip) {
		ip = prefix.Masked().Addr()
	}

	// The via range is a /64 the client reads as IPv4 routes mapped into
	// IPv6, never as a node's address: start past it, and cross it whole
	// when the walk reaches it, as one address at a time would never get
	// across.
	ip = pastVia(ip)
	if !prefix.Contains(ip) {
		ip = prefix.Masked().Addr()
	}

	start := ip
	for {
		if !set.Contains(ip) && !isTailscaleReservedIP(ip) {
			i.usedIPs.Add(ip)

			return &ip, nil
		}

		ip = pastVia(ip.Next())

		// Wrap so addresses freed behind the cursor can be reused.
		if !prefix.Contains(ip) {
			ip = prefix.Masked().Addr()
		}

		if ip == start {
			return nil, ErrCouldNotAllocateIP
		}
	}
}

// pastVia is ip, unless it is inside the via range, in which case it is
// the first address after it. A walk that lands in the range jumps over
// it whole; a start inside it begins past it, so the walk's termination
// on its start still holds.
func pastVia(ip netip.Addr) netip.Addr {
	if r := tsaddr.TailscaleViaRange(); r.Contains(ip) {
		return netipx.RangeOfPrefix(r).To().Next()
	}

	return ip
}

func randomNext(pfx netip.Prefix) (netip.Addr, error) {
	rang := netipx.RangeOfPrefix(pfx)
	fromIP, toIP := rang.From(), rang.To()

	var from, to big.Int

	from.SetBytes(fromIP.AsSlice())
	to.SetBytes(toIP.AsSlice())

	// Find the max, this is how we can do "random range",
	// get the "max" as 0 -> to - from and then add back from
	// after.
	tempMax := big.NewInt(0).Sub(&to, &from)

	// A single-address prefix (/32 or /128) has from == to, so tempMax is 0 and
	// rand.Int would panic on a non-positive bound. Return the sole address.
	if tempMax.Sign() <= 0 {
		return fromIP, nil
	}

	out, err := rand.Int(rand.Reader, tempMax)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("generating random IP: %w", err)
	}

	valInRange := big.NewInt(0).Add(&from, out)

	// big.Int.Bytes() strips leading zero bytes, so a value with a zero high
	// byte yields a too-short slice that AddrFromSlice rejects. Pad to the
	// prefix's address width.
	ip, ok := netip.AddrFromSlice(
		valInRange.FillBytes(make([]byte, len(fromIP.AsSlice()))),
	)
	if !ok {
		return netip.Addr{}, errGeneratedIPBytesInvalid
	}

	if !pfx.Contains(ip) {
		return netip.Addr{}, fmt.Errorf(
			"%w: ip(%s) not in prefix(%s)",
			errGeneratedIPNotInPrefix,
			ip.String(),
			pfx.String(),
		)
	}

	return ip, nil
}

// isTailscaleReservedIP names the single addresses no node may hold. The
// via range is not among them: the walk jumps it whole ([pastVia]), as one
// address at a time would never get across, so it is excluded once there.
func isTailscaleReservedIP(ip netip.Addr) bool {
	return tsaddr.ChromeOSVMRange().Contains(ip) ||
		tsaddr.TailscaleServiceIP() == ip ||
		tsaddr.TailscaleServiceIPv6() == ip
}

// BackfillNodeIPs will take a database transaction, and
// iterate through all of the current nodes ([types.Node]) in headscale
// and ensure it has IP addresses according to the current
// configuration.
// This means that if both IPv4 and IPv6 is set in the
// config, and some nodes are missing that type of IP,
// it will be added.
// If a prefix type has been removed (IPv4 or IPv6), it
// will remove the IPs in that family from the node.
//
// TODO(0.33): remove with /api/v1, the only caller of State.BackfillNodeIPs.
//
// When its transaction failed before COMMIT, so rolled back for certain, it
// also returns the addresses it took from i, for the caller to free. A failed
// COMMIT may still land: then it returns none. Once committed, it returns
// every node as stored, so no read after the COMMIT is needed.
func (db *HSDatabase) BackfillNodeIPs(
	i *IPAllocator,
) ([]string, types.Nodes, []netip.Addr, error) {
	var (
		err    error
		ret    []string
		nodes  types.Nodes
		taken  []netip.Addr
		fnDone bool
	)

	err = db.Write(func(tx *gorm.DB) error {
		if i == nil {
			return fmt.Errorf("backfilling IPs: %w", errIPAllocatorNil)
		}

		log.Trace().Caller().Msgf("starting to backfill IPs")

		ret = nil

		nodes, err = ListNodes(tx)
		if err != nil {
			return fmt.Errorf("listing nodes to backfill IPs: %w", err)
		}

		for _, node := range nodes {
			log.Trace().
				Caller().
				EmbedObject(node).
				Msg("ip backfill check started because node found in database")

			changed := false
			// IPv4 prefix is set, but node ip is missing, alloc
			if i.prefix4 != nil && node.IPv4 == nil {
				ret4, err := i.allocateNext(&i.prev4, i.prefix4)
				if err != nil {
					return fmt.Errorf("allocating IPv4 for node(%d): %w", node.ID, err)
				}

				node.IPv4 = ret4
				taken = append(taken, *ret4)
				changed = true

				ret = append(
					ret,
					fmt.Sprintf(
						"assigned IPv4 %q to Node(%d) %q",
						ret4.String(),
						node.ID,
						node.Hostname,
					),
				)
			}

			// IPv6 prefix is set, but node ip is missing, alloc
			if i.prefix6 != nil && node.IPv6 == nil {
				ret6, err := i.allocateNext(&i.prev6, i.prefix6)
				if err != nil {
					return fmt.Errorf("allocating IPv6 for node(%d): %w", node.ID, err)
				}

				node.IPv6 = ret6
				taken = append(taken, *ret6)
				changed = true

				ret = append(
					ret,
					fmt.Sprintf(
						"assigned IPv6 %q to Node(%d) %q",
						ret6.String(),
						node.ID,
						node.Hostname,
					),
				)
			}

			// IPv4 prefix is not set, but node has IP, remove
			if i.prefix4 == nil && node.IPv4 != nil {
				ret = append(
					ret,
					fmt.Sprintf(
						"removing IPv4 %q from Node(%d) %q",
						node.IPv4.String(),
						node.ID,
						node.Hostname,
					),
				)
				node.IPv4 = nil
				changed = true
			}

			// IPv6 prefix is not set, but node has IP, remove
			if i.prefix6 == nil && node.IPv6 != nil {
				ret = append(
					ret,
					fmt.Sprintf(
						"removing IPv6 %q from Node(%d) %q",
						node.IPv6.String(),
						node.ID,
						node.Hostname,
					),
				)
				node.IPv6 = nil
				changed = true
			}

			if changed {
				// Use Updates() with Select() to only update IP fields, avoiding overwriting
				// other fields like Expiry. We need Select() because Updates() alone skips
				// zero values, but we DO want to update IPv4/IPv6 to nil when removing them.
				err := tx.Model(node).Select("ipv4", "ipv6").Updates(node).Error
				if err != nil {
					return fmt.Errorf(
						"saving node(%d) after adding IPs: %w",
						node.ID,
						err,
					)
				}
			}
		}

		fnDone = true

		return nil
	})

	if fnDone {
		taken = nil
	}

	if err != nil {
		return nil, nil, taken, err
	}

	return ret, nodes, nil, nil
}

// InUseForTesting reports whether ip is handed out.
func (i *IPAllocator) InUseForTesting(ip netip.Addr) bool {
	i.mu.Lock()
	defer i.mu.Unlock()

	set, err := i.usedIPs.IPSet()

	return err == nil && set.Contains(ip)
}

func (i *IPAllocator) FreeIPs(ips []netip.Addr) {
	i.mu.Lock()
	defer i.mu.Unlock()

	for _, ip := range ips {
		i.usedIPs.Remove(ip)
	}
}
