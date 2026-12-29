package v2

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// Tailscale's policy file `tests` block validates a policy against operator
// assertions: from a given src, named dst:port pairs must be accepted, and
// (optionally) other dst:port pairs must be denied. `headscale policy set`
// and file-mode reload after a change reject the write if any assertion
// fails; `headscale check policy` runs them against stand-ins, see
// [CheckPolicy].
// Boot-time loading of an already-stored policy runs them too but only logs
// failures, so a stale referenced entity (e.g. a deleted user) cannot lock
// the server out.
//
// The tests evaluate against the compiled global filter rules, which fold in
// both `acls` and `grants`, so the `tests` block validates the whole policy.

// errPolicyTestsFailed and errSSHPolicyTestsFailed share the
// "test(s) failed" prefix but stay distinct so callers can use
// [errors.Is] to tell ACL-test and SSH-test failures apart.
var (
	errPolicyTestsFailed    = errors.New("test(s) failed")
	errSSHPolicyTestsFailed = errors.New("test(s) failed")
	errTestDestinationNoIP  = errors.New("destination resolved to no IP addresses")
	errTestSourceUnknown    = errors.New("unknown user or host")
	errTestDestinationMany  = errors.New(
		"a test destination must be one user, group, tag, host or IP address",
	)
)

// PolicyTest is one entry in the policy's `tests` block.
type PolicyTest struct {
	// Src is a single source alias (user, group, tag, host, autogroup, or IP).
	// Tailscale only supports a single src per test entry.
	Src string `json:"src"`

	// Proto restricts the test to one protocol. Empty asks for TCP or UDP.
	Proto Protocol `json:"proto,omitempty"`

	// Accept lists destinations in `host:port` form that must be reachable
	// from Src. A test fails if any entry is denied by the compiled filter.
	Accept []string `json:"accept,omitempty"`

	// Deny lists destinations in `host:port` form that must NOT be reachable
	// from Src. A test fails if any entry is allowed by the compiled filter.
	Deny []string `json:"deny,omitempty"`
}

// SSHPolicyTest is one entry in the policy's `sshTests` block. The
// accept/deny/check arrays carry usernames, not destinations — every
// listed user is asserted against every entry in [SSHPolicyTest.Dst].
type SSHPolicyTest struct {
	// Src is a single source alias (user, group, tag, host, or IP).
	Src Alias `json:"src"`

	// Dst lists destinations the test exercises (tag, host, or SSH-
	// compatible autogroup). Ports, CIDRs, and autogroup:internet are
	// rejected at parse time.
	Dst SSHTestDestinations `json:"dst"`

	// Accept lists users that must reach every Dst without a check.
	Accept []SSHUser `json:"accept,omitempty"`

	// Deny lists users that must NOT reach any Dst.
	Deny []SSHUser `json:"deny,omitempty"`

	// Check lists users that must reach every Dst through a check.
	Check []SSHUser `json:"check,omitempty"`
}

// SSHTestDestinations is the typed list of destination aliases an
// sshTests entry targets. [validateSSHTestDestination] enforces the
// SSH-specific shape rules (no :port, no CIDR, no autogroup:internet,
// known tag).
type SSHTestDestinations []Alias

func (d *SSHTestDestinations) UnmarshalJSON(b []byte) error {
	var aliases []AliasEnc

	err := json.Unmarshal(b, &aliases, policyJSONOpts...)
	if err != nil {
		return err
	}

	*d = make([]Alias, len(aliases))
	for i, a := range aliases {
		(*d)[i] = a.Alias
	}

	return nil
}

// UnmarshalJSON parses each typed field. An empty src lands as a nil
// [Alias] so validation surfaces [ErrSSHTestEmptySrc] rather than a parser
// failure.
func (t *SSHPolicyTest) UnmarshalJSON(b []byte) error {
	var raw struct {
		Src    string              `json:"src"`
		Dst    SSHTestDestinations `json:"dst"`
		Accept []SSHUser           `json:"accept,omitempty"`
		Deny   []SSHUser           `json:"deny,omitempty"`
		Check  []SSHUser           `json:"check,omitempty"`
	}

	err := json.Unmarshal(b, &raw, policyJSONOpts...)
	if err != nil {
		return err
	}

	trimmedSrc := strings.TrimSpace(raw.Src)
	if trimmedSrc != "" {
		alias, parseErr := parseAlias(trimmedSrc)
		if parseErr != nil {
			return parseErr
		}

		t.Src = alias
	}

	t.Dst = raw.Dst
	t.Accept = raw.Accept
	t.Deny = raw.Deny
	t.Check = raw.Check

	return nil
}

// PolicyTestResult is the outcome of a single [PolicyTest].
type PolicyTestResult struct {
	Src    string   `json:"src"`
	Proto  Protocol `json:"proto,omitempty"`
	Passed bool     `json:"passed"`

	// Errors are non-assertion problems: src failed to resolve, dst was
	// malformed, etc. These cause the test to fail.
	Errors []string `json:"errors,omitempty"`
	// sourceErr is why Src did not resolve, for [Explain].
	sourceErr error

	// AcceptOK / AcceptFail / DenyOK / DenyFail partition the per-dst
	// outcomes for diagnostics.
	AcceptOK   []string `json:"accept_ok,omitempty"`
	AcceptFail []string `json:"accept_fail,omitempty"`
	DenyOK     []string `json:"deny_ok,omitempty"`
	DenyFail   []string `json:"deny_fail,omitempty"`
}

// PolicyTestResults aggregates a run.
type PolicyTestResults struct {
	AllPassed bool               `json:"all_passed"`
	Results   []PolicyTestResult `json:"results"`
}

// Errors renders the per-test failure breakdown joined by newlines.
// Tailscale SaaS itself only returns the literal "test(s) failed" — we
// keep the per-test detail because it is significantly more useful in
// CLI / config-reload paths where the user does not have a separate
// audit endpoint to consult.
//
// The breakdown is bounded by [testFailures].
func (r PolicyTestResults) Errors() string {
	if r.AllPassed {
		return ""
	}

	var failures testFailures

	for _, res := range r.Results {
		if res.Passed {
			continue
		}

		src := clipTestLabel(res.Src)

		protoSuffix := ""
		if res.Proto != "" {
			protoSuffix = fmt.Sprintf(" (%s)", res.Proto)
		}

		for _, e := range res.Errors {
			failures.addf("%s%s: %s", src, protoSuffix, clipTestLabel(e))
		}

		for _, dst := range res.AcceptFail {
			failures.addf(
				"%s -> %s%s: expected ALLOWED, got DENIED",
				src,
				clipTestLabel(dst),
				protoSuffix,
			)
		}

		for _, dst := range res.DenyFail {
			failures.addf(
				"%s -> %s%s: expected DENIED, got ALLOWED",
				src,
				clipTestLabel(dst),
				protoSuffix,
			)
		}
	}

	return failures.String()
}

// The policy author sizes both the labels on a failure line and the
// number of failures, so a breakdown rendered in full grows with their
// product. It is rendered on the write path and, for a stored policy
// whose tests stopped passing, at every boot, so both factors are capped.
const (
	maxTestFailureLines = 100
	maxTestLabelBytes   = 256
)

// testFailures collects the lines of a `tests` or `sshTests` failure
// breakdown. Failures past [maxTestFailureLines] are counted, not
// rendered.
type testFailures struct {
	lines   []string
	omitted int
}

func (f *testFailures) full() bool {
	return len(f.lines) >= maxTestFailureLines
}

func (f *testFailures) addf(format string, args ...any) {
	if f.full() {
		f.omitted++

		return
	}

	f.lines = append(f.lines, fmt.Sprintf(format, args...))
}

func (f *testFailures) String() string {
	lines := f.lines
	if f.omitted > 0 {
		lines = append(lines, fmt.Sprintf("... and %d more", f.omitted))
	}

	return strings.Join(lines, "\n")
}

// clipTestLabel shortens s to [maxTestLabelBytes] for a failure line.
func clipTestLabel(s string) string {
	if len(s) <= maxTestLabelBytes {
		return s
	}

	return strings.ToValidUTF8(s[:maxTestLabelBytes], "") + "..."
}

// TestFailure is one failing tests or sshTests entry: its src as written and
// its lines of the failure breakdown.
type TestFailure struct {
	Src    string
	Errors []string
}

// TestsFailedError is a failed tests or sshTests run. It reads as the whole
// breakdown; Failures holds it per entry, and [Explain] reads it as data.
type TestsFailedError struct {
	err      error
	Failures []TestFailure

	failed []FailedTest
	// unevaluated are the entries that could not be run, by entry.
	unevaluated []testError
}

func (e *TestsFailedError) Error() string { return e.err.Error() }

func (e *TestsFailedError) Unwrap() error { return e.err }

// failures is the breakdown apart per failing entry, so an API answer can
// name each entry's src.
func (r PolicyTestResults) failures() []TestFailure {
	var out []TestFailure

	for _, res := range r.Results {
		if !res.Passed {
			one := PolicyTestResults{Results: []PolicyTestResult{res}}
			out = append(
				out,
				TestFailure{Src: res.Src, Errors: strings.Split(one.Errors(), "\n")},
			)
		}
	}

	return out
}

// testReport is the outcome of a tests or sshTests run.
type testReport interface {
	Errors() string
	failures() []TestFailure
	data() ([]FailedTest, []testError)
}

// wrapTestResult returns nil when every test passed, otherwise wraps the
// rendered failure breakdown in sentinel. The report is rendered only on the
// failure path.
func wrapTestResult(sentinel error, allPassed bool, r testReport) error {
	if allPassed {
		return nil
	}

	failed, unevaluated := r.data()

	return &TestsFailedError{
		err:         fmt.Errorf("%w:\n%s", sentinel, r.Errors()),
		Failures:    r.failures(),
		failed:      failed,
		unevaluated: unevaluated,
	}
}

// data is every assertion that did not hold, and every entry that could not
// be run, by its index in tests.
func (r PolicyTestResults) data() ([]FailedTest, []testError) {
	var (
		failed      []FailedTest
		unevaluated []testError
	)

	for i, res := range r.Results {
		for _, e := range res.Errors {
			if res.sourceErr != nil {
				e = sourceSentence(res.Src, res.sourceErr)
			}

			unevaluated = append(
				unevaluated,
				testError{block: "tests", index: i, message: e},
			)
		}

		for _, dst := range res.AcceptFail {
			failed = append(
				failed,
				FailedTest{
					Kind:  "acl",
					Index: i,
					Src:   res.Src,
					Dst:   dst,
					Want:  testAccept,
					Got:   testDeny,
				},
			)
		}

		for _, dst := range res.DenyFail {
			failed = append(
				failed,
				FailedTest{
					Kind:  "acl",
					Index: i,
					Src:   res.Src,
					Dst:   dst,
					Want:  testDeny,
					Got:   testAccept,
				},
			)
		}
	}

	return failed, unevaluated
}

// RunTests evaluates the policy's own `tests` block against the live compiled
// filter and returns a wrapped error when any test fails. Callers that need
// the per-test breakdown can call runPolicyTests directly.
func (pm *PolicyManager) RunTests() error {
	if pm == nil || pm.pol == nil || len(pm.pol.Tests) == 0 {
		return nil
	}

	pm.mu.RLock()
	defer pm.mu.RUnlock()

	rules := slices.Concat(pm.filter, pm.resolvedPol.viaTestRules(pm.users, pm.nodes))
	results := runPolicyTests(pm.resolvedPol, rules, pm.users, pm.nodes)

	return wrapTestResult(errPolicyTestsFailed, results.AllPassed, results)
}

// evaluateTests runs the `tests` block against a fresh compilation of pol.
// It is the user-write sandbox: the live [PolicyManager] state is left
// untouched, so a failing test rejects the write without side effects.
func evaluateTests(
	pol *Policy,
	users []types.User,
	nodes views.Slice[types.NodeView],
) error {
	if pol == nil || len(pol.Tests) == 0 {
		return nil
	}

	pol = pol.withResolvedGroups(users, nodes)
	grants := pol.compileGrants(users, nodes)

	var filter []tailcfg.FilterRule
	if pol.ACLs == nil && pol.Grants == nil {
		filter = noRulesFilter(users, nodes)
	} else {
		filter = globalFilterRules(grants)
	}

	rules := slices.Concat(filter, pol.viaTestRules(users, nodes))
	results := runPolicyTests(pol, rules, users, nodes)

	return wrapTestResult(errPolicyTestsFailed, results.AllPassed, results)
}

// viaTestRules are the rules of pol's via grants for its tests. Which router
// serves such a grant is routing: the global filter leaves its rules out, but
// it does let its sources reach its destinations.
func (pol *Policy) viaTestRules(
	users types.Users,
	nodes views.Slice[types.NodeView],
) []tailcfg.FilterRule {
	var rules []tailcfg.FilterRule

	for _, g := range pol.Grants {
		if !g.HasVia() {
			continue
		}

		g.Via, g.App = nil, nil

		// The compile refused what fails here before the tests run.
		cg, err := pol.compileOneGrant(g, users, nodes, sourceCache{})
		if err == nil && cg != nil {
			rules = append(rules, cg.rules...)
		}
	}

	return rules
}

// runPolicyTests is the pure evaluation function: given a policy, the
// compiled filter rules derived from it, and the active users/nodes, run
// every test and return the aggregated outcome. It does not lock anything
// or mutate any input.
func runPolicyTests(
	pol *Policy,
	filter []tailcfg.FilterRule,
	users []types.User,
	nodes views.Slice[types.NodeView],
) PolicyTestResults {
	results := PolicyTestResults{
		AllPassed: true,
		Results:   make([]PolicyTestResult, 0, len(pol.Tests)),
	}

	rules := parseTestRules(filter)

	for _, test := range pol.Tests {
		res := runPolicyTest(test, pol, rules, users, nodes)
		if !res.Passed {
			results.AllPassed = false
		}

		results.Results = append(results.Results, res)
	}

	return results
}

// runPolicyTest evaluates one [PolicyTest].
func runPolicyTest(
	test PolicyTest,
	pol *Policy,
	rules []testRule,
	users []types.User,
	nodes views.Slice[types.NodeView],
) PolicyTestResult {
	res := PolicyTestResult{
		Src:    test.Src,
		Proto:  test.Proto,
		Passed: true,
	}

	srcs, err := resolveTestSource(test.Src, pol, users, nodes)
	if err != nil {
		res.Passed = false
		res.Errors = append(
			res.Errors,
			fmt.Sprintf("failed to resolve source %q: %v", test.Src, err),
		)
		res.sourceErr = err

		return res
	}

	if len(srcs) == 0 {
		res.Passed = false
		res.Errors = append(
			res.Errors,
			fmt.Sprintf("source %q resolved to no IP addresses", test.Src),
		)

		return res
	}

	check := func(dsts []string, wantAllowed bool, ok, fail *[]string) {
		for _, dst := range dsts {
			allowed, err := evalReachability(
				srcs,
				dst,
				test.Proto,
				pol,
				rules,
				users,
				nodes,
				wantAllowed,
			)
			if err != nil {
				res.Passed = false
				res.Errors = append(
					res.Errors,
					fmt.Sprintf("error testing %q: %v", dst, err),
				)

				continue
			}

			if allowed == wantAllowed {
				*ok = append(*ok, dst)
			} else {
				res.Passed = false

				*fail = append(*fail, dst)
			}
		}
	}

	check(test.Accept, true, &res.AcceptOK, &res.AcceptFail)
	check(test.Deny, false, &res.DenyOK, &res.DenyFail)

	return res
}

// resolveTestSource resolves the Src alias of a [PolicyTest] into the
// addresses of each node behind it, see [nodeTargets].
// [parseAlias] + [Alias.Resolve] cover every alias type the rest
// of the policy engine supports, so tests inherit alias semantics for free.
func resolveTestSource(
	src string,
	pol *Policy,
	users []types.User,
	nodes views.Slice[types.NodeView],
) ([][]netip.Prefix, error) {
	alias, err := parseAlias(src)
	if err != nil {
		return nil, fmt.Errorf("invalid alias: %w", err)
	}

	// Tailscale SaaS finds no user or host behind these, so a test from
	// them fails, whether it accepts or denies.
	_, prefix := alias.(*Prefix)
	if !namesOne(pol, alias) || prefix && strings.Contains(src, "/") {
		return nil, fmt.Errorf("%w: %q", errTestSourceUnknown, src)
	}

	// Rules tolerate unregistered users; a test naming one must still
	// fail (SaaS: policytest-src-unknown-user-email).
	if u, ok := alias.(*Username); ok {
		_, err := u.resolveUser(users)
		if err != nil {
			return nil, fmt.Errorf("resolving: %w", err)
		}
	}

	addrs, err := alias.Resolve(pol, users, nodes)
	if err != nil {
		return nil, fmt.Errorf("resolving: %w", err)
	}

	if addrs == nil || addrs.Empty() {
		return nil, nil
	}

	return nodeTargets(addrs, nodes), nil
}

// evalReachability reports whether traffic from every source to dst (in
// `host:port` form) is allowed by rules for the requested protocol. With
// everyNode, as an accept asks, each node behind dst must be reached, as on
// Tailscale SaaS; otherwise any address of dst will do, so a deny passes only
// when none is reached.
//
// Empty proto asks for either TCP or UDP, as on Tailscale SaaS.
func evalReachability(
	srcs [][]netip.Prefix,
	dst string,
	proto Protocol,
	pol *Policy,
	rules []testRule,
	users []types.User,
	nodes views.Slice[types.NodeView],
	everyNode bool,
) (bool, error) {
	awp, err := parseDestinationAlias(dst)
	if err != nil {
		return false, fmt.Errorf("invalid destination %q: %w", dst, err)
	}

	if !namesOne(pol, awp.Alias) {
		return false, errTestDestinationMany
	}

	dstAddrs, err := awp.Resolve(pol, users, nodes)
	if err != nil {
		return false, fmt.Errorf("resolving destination: %w", err)
	}

	if dstAddrs == nil || dstAddrs.Empty() {
		return false, fmt.Errorf("%w: %q", errTestDestinationNoIP, dst)
	}

	targets := [][]netip.Prefix{dstAddrs.Prefixes()}
	if everyNode {
		targets = nodeTargets(dstAddrs, nodes)
	}

	// Tailscale's tests semantics: ALL sources must reach the dst for the
	// test to consider it allowed. A partial allow is a fail. A node reaches
	// it from any of its addresses.
	for _, src := range srcs {
		for _, target := range targets {
			if !srcReachesDst(src, target, awp.Ports, proto, rules) {
				return false, nil
			}
		}
	}

	return true, nil
}

// nodeTargets splits dst into the addresses of each node it holds and,
// when any is left, the addresses no node holds.
func nodeTargets(
	dst ResolvedAddresses,
	nodes views.Slice[types.NodeView],
) [][]netip.Prefix {
	var (
		out  [][]netip.Prefix
		rest netipx.IPSetBuilder
	)

	for _, p := range dst.Prefixes() {
		rest.AddPrefix(p)
	}

	for _, n := range nodes.All() {
		var own []netip.Prefix

		for _, ip := range n.IPs() {
			if dst.Contains(ip) {
				own = append(own, netip.PrefixFrom(ip, ip.BitLen()))
				rest.Remove(ip)
			}
		}

		if len(own) > 0 {
			out = append(out, own)
		}
	}

	// The builder only holds valid prefixes, so it cannot fail.
	set, _ := rest.IPSet()
	if left := set.Prefixes(); len(left) > 0 {
		out = append(out, left)
	}

	return out
}

// parseDestinationAlias is a thin wrapper over [AliasWithPorts.UnmarshalJSON]
// so callers can hand it a bare `"host:port"` string without re-implementing
// the parse logic. A test may name port 0, as one of a protocol without ports
// does; a rule may not.
func parseDestinationAlias(dst string) (*AliasWithPorts, error) {
	var awp AliasWithPorts

	host, zero := strings.CutSuffix(dst, ":0")
	if zero {
		dst = host + ":1"
	}

	// [AliasWithPorts.UnmarshalJSON] expects a quoted JSON string, so wrap.
	err := awp.UnmarshalJSON([]byte(`"` + dst + `"`))
	if err != nil {
		return nil, err
	}

	if zero {
		awp.Ports = []tailcfg.PortRange{{}}
	}

	return &awp, nil
}

// testRule is a [tailcfg.FilterRule] with its addresses parsed. A run
// compares every assertion with every rule, and the policy author chooses
// how many there are of both, so the filter is parsed once per run rather
// than once per comparison.
type testRule struct {
	srcs   testAddrs
	protos []int
	// dsts merges the rule's DstPorts entries by port range, so a
	// destination is looked up once per range instead of once per entry.
	dsts []testRuleDst
}

// testRuleDst holds every address a rule allows a port range on.
type testRuleDst struct {
	ips   testAddrs
	ports tailcfg.PortRange
}

// testAddrs is the sorted, non-overlapping [netipx.IPSet.Ranges] of a set.
type testAddrs []netipx.IPRange

// overlapsPrefix is [netipx.IPSet.OverlapsPrefix] without walking the set.
func (a testAddrs) overlapsPrefix(p netip.Prefix) bool {
	r := netipx.RangeOfPrefix(p)

	// The first range that does not end before r is the only candidate:
	// the ones after it start later still.
	i, _ := slices.BinarySearchFunc(
		a, r.From(), func(x netipx.IPRange, from netip.Addr) int {
			return x.To().Compare(from)
		},
	)

	return i < len(a) && a[i].From().Compare(r.To()) <= 0
}

// parseTestRules parses filter for [srcReachesDst].
// [tailcfg.FilterRule.SrcIPs] and [tailcfg.NetPortRange.IP] may be CIDR, single
// addresses, IP ranges (`a-b`), or `*`; we use [util.ParseIPSet] to cover all
// of those uniformly. Unparseable entries are skipped (the rule compiler emits
// well-formed strings, so this is defence-in-depth, not error handling).
func parseTestRules(filter []tailcfg.FilterRule) []testRule {
	rules := make([]testRule, 0, len(filter))

	for _, rule := range filter {
		var srcs netipx.IPSetBuilder

		for _, raw := range rule.SrcIPs {
			set, err := util.ParseIPSet(raw, nil)
			if err != nil {
				continue
			}

			srcs.AddSet(set)
		}

		dsts := make(map[tailcfg.PortRange]*netipx.IPSetBuilder)

		for _, dp := range rule.DstPorts {
			set, err := util.ParseIPSet(dp.IP, nil)
			if err != nil {
				continue
			}

			if dsts[dp.Ports] == nil {
				dsts[dp.Ports] = new(netipx.IPSetBuilder)
			}

			dsts[dp.Ports].AddSet(set)
		}

		parsed := testRule{
			srcs:   buildTestAddrs(&srcs),
			protos: rule.IPProto,
			dsts:   make([]testRuleDst, 0, len(dsts)),
		}

		for ports, b := range dsts {
			parsed.dsts = append(
				parsed.dsts,
				testRuleDst{ips: buildTestAddrs(b), ports: ports},
			)
		}

		rules = append(rules, parsed)
	}

	return rules
}

// buildTestAddrs returns the addresses added to b. The builder only fails on
// invalid input, which [util.ParseIPSet] has already refused.
func buildTestAddrs(b *netipx.IPSetBuilder) testAddrs {
	set, err := b.IPSet()
	if err != nil {
		return nil
	}

	return set.Ranges()
}

// srcReachesDst reports whether rules allow traffic under proto from any
// prefix in srcPrefixes to any in dstPrefixes on one of ports, as the
// client's packet filter would, which Tailscale SaaS answers alike:
//
//   - an empty proto asks for either TCP or UDP;
//   - ICMP of the packet's own family passes wherever any rule reaches,
//     whatever its protocols and ports;
//   - another protocol without ports needs a rule for all of them.
//
// A packet has one address family, so only prefixes of the same one pair.
func srcReachesDst(
	srcPrefixes []netip.Prefix,
	dstPrefixes []netip.Prefix,
	ports []tailcfg.PortRange,
	proto Protocol,
	rules []testRule,
) bool {
	protos := proto.toIANAProtocolNumbers()

	switch proto { //nolint:exhaustive // the rest have no ports
	case "":
		protos = []int{ProtocolTCP, ProtocolUDP}
	case ProtocolNameTCP, ProtocolNameUDP, ProtocolNameSCTP:
	default:
		ports = []tailcfg.PortRange{tailcfg.PortRangeAny}
	}

	for _, rule := range rules {
		matches := ruleMatchesProto(rule, protos)

		for _, src := range srcPrefixes {
			if !rule.srcs.overlapsPrefix(src) {
				continue
			}

			is4 := src.Addr().Is4()
			icmp := proto == ProtocolNameICMP && is4 ||
				proto == ProtocolNameIPv6ICMP && !is4

			for _, dst := range rule.dsts {
				if !icmp && (!matches || !portsAllowed(ports, dst.ports)) {
					continue
				}

				if slices.ContainsFunc(dstPrefixes, func(p netip.Prefix) bool {
					return p.Addr().Is4() == is4 && dst.ips.overlapsPrefix(p)
				}) {
					return true
				}
			}
		}
	}

	return false
}

// ruleMatchesProto reports whether the rule permits any of protos. An unset
// [tailcfg.FilterRule.IPProto] means the client's default set, TCP, UDP and
// ICMP of either family.
func ruleMatchesProto(rule testRule, protos []int) bool {
	allowed := rule.protos
	if len(allowed) == 0 {
		allowed = []int{ProtocolTCP, ProtocolUDP, ProtocolICMP, ProtocolIPv6ICMP}
	}

	return slices.ContainsFunc(
		allowed,
		func(p int) bool { return slices.Contains(protos, p) },
	)
}

// portsAllowed reports whether at least one requested port is contained
// in allowed.
func portsAllowed(requested []tailcfg.PortRange, allowed tailcfg.PortRange) bool {
	for _, r := range requested {
		if r.First >= allowed.First && r.Last <= allowed.Last {
			return true
		}
	}

	return false
}

// Stand-in nodes take addresses from the ranges headscale allocates from
// by default, so `*` and whole-tailnet ranges reach them as they reach real
// nodes.
var (
	standInPrefix4 = netip.MustParsePrefix("100.64.0.0/10")
	standInPrefix6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// CheckPolicy runs [ValidatePolicy], the check `headscale policy set` runs,
// against stand-ins from [standIns] instead of a tailnet.
func CheckPolicy(b []byte) error {
	pol, err := ParsePolicy(b)
	if err != nil {
		return &contextError{context: "parsing policy", err: err, beforeTests: true}
	}

	var (
		users types.Users
		nodes types.Nodes
	)

	// Empty input parses to no policy, which ValidatePolicy refuses.
	if pol != nil {
		users, nodes = standIns(pol)
	}

	return ValidatePolicy(b, users, nodes.ViewSlice())
}

// ValidatePolicy reports whether a policy write of b would be accepted
// against users and nodes. It runs the [PolicyManager.SetPolicy] write
// boundary, `tests` and `sshTests` included, on a throwaway manager.
func ValidatePolicy(
	b []byte,
	users types.Users,
	nodes views.Slice[types.NodeView],
) error {
	_, err := PreparePolicy(b, users, nodes)

	return err
}

// standIns returns the users and nodes [CheckPolicy] evaluates pol
// against: a user, with one node, for every user pol names, one for each
// `user:*@domain` in that domain, and a node for every tag pol declares.
// Without a tailnet, every user pol names is taken to exist, an IP address
// or host matches no stand-in, no user has two nodes, no node has two tags,
// and `alice@` and `alice@example.com` are two users. The stand-ins skip
// every address inside a prefix pol names, so a rule written with an IP
// never reaches one by accident.
func standIns(pol *Policy) (types.Users, types.Nodes) {
	names := make(map[string]bool)

	var free4, free6 netipx.IPSetBuilder

	free4.AddPrefix(standInPrefix4)
	free4.Remove(standInPrefix4.Addr())
	free6.AddPrefix(standInPrefix6)
	free6.Remove(standInPrefix6.Addr())

	add := func(v any) {
		switch a := v.(type) {
		case *Username:
			// The user: prefix is dropped: user:*@domain becomes a user
			// named and mailed *@domain, user:alice@ the user alice.
			names[strings.TrimSuffix(strings.TrimPrefix(string(*a), "user:"), "@")] = true
		case *Prefix:
			p := netip.Prefix(*a)
			if p.Bits() > standInPrefix4.Bits() && p.Addr().Is4() ||
				p.Bits() > standInPrefix6.Bits() && p.Addr().Is6() {
				free4.RemovePrefix(p)
				free6.RemovePrefix(p)
			}
		}
	}

	pol.walkNames(add)

	// The builders hold only valid prefixes, so they cannot fail.
	set4, _ := free4.IPSet()
	set6, _ := free6.IPSet()
	next4, next6 := standInAddrs(set4), standInAddrs(set6)

	users := make(types.Users, 0, len(names))

	for i, name := range slices.Sorted(maps.Keys(names)) {
		//nolint:gosec // bounded by the policy's size
		u := types.User{ID: uint(i + 1), Name: name}

		if strings.Contains(name, "@") {
			u.Email = name
		}

		users = append(users, u)
	}

	tags := slices.Sorted(maps.Keys(pol.TagOwners))
	nodes := make(types.Nodes, 0, len(users)+len(tags))

	newNode := func(hostname string) *types.Node {
		n := &types.Node{
			//nolint:gosec // bounded by the policy's size
			ID:       types.NodeID(len(nodes) + 1),
			Hostname: hostname,
			IPv4:     next4(),
			IPv6:     next6(),
		}
		nodes = append(nodes, n)

		return n
	}

	for i := range users {
		n := newNode(users[i].Name)
		n.User = &users[i]
		n.UserID = &users[i].ID
	}

	for _, tag := range tags {
		newNode(string(tag)).Tags = []string{string(tag)}
	}

	return users, nodes
}

// standInAddrs returns a function yielding the addresses of set in order,
// then nil once they run out.
func standInAddrs(set *netipx.IPSet) func() *netip.Addr {
	ranges := set.Ranges()

	var next netip.Addr

	return func() *netip.Addr {
		for len(ranges) > 0 {
			if !next.IsValid() || next.Compare(ranges[0].From()) < 0 {
				next = ranges[0].From()
			}

			if next.Compare(ranges[0].To()) <= 0 {
				a := next
				next = next.Next()

				return &a
			}

			ranges = ranges[1:]
		}

		return nil
	}
}

// walkNames calls fn with every user, alias, owner, auto approver and
// prefix pol names, test entries included.
func (pol *Policy) walkNames(fn func(any)) {
	for _, members := range pol.Groups {
		for i := range members {
			fn(&members[i])
		}
	}

	for _, p := range pol.Hosts {
		fn(&p)
	}

	for _, owners := range pol.TagOwners {
		for _, o := range owners {
			fn(o)
		}
	}

	for route, approvers := range pol.AutoApprovers.Routes {
		fn(new(Prefix(route)))

		for _, a := range approvers {
			fn(a)
		}
	}

	for _, a := range pol.AutoApprovers.ExitNode {
		fn(a)
	}

	for _, acl := range pol.ACLs {
		for _, a := range acl.Sources {
			fn(a)
		}

		for _, d := range acl.Destinations {
			fn(d.Alias)
		}
	}

	for _, g := range pol.Grants {
		for _, a := range g.Sources {
			fn(a)
		}

		for _, a := range g.Destinations {
			fn(a)
		}
	}

	for _, na := range pol.NodeAttrs {
		for _, a := range na.Targets {
			fn(a)
		}
	}

	for _, ssh := range pol.SSHs {
		for _, a := range ssh.Sources {
			fn(a)
		}

		for _, a := range ssh.Destinations {
			fn(a)
		}
	}

	for _, test := range pol.Tests {
		// A malformed entry names nothing here; running the tests reports it.
		src, err := parseAlias(test.Src)
		if err == nil {
			fn(src)
		}

		for _, dst := range slices.Concat(test.Accept, test.Deny) {
			awp, err := parseDestinationAlias(dst)
			if err == nil {
				fn(awp.Alias)
			}
		}
	}

	for _, test := range pol.SSHTests {
		fn(test.Src)

		for _, a := range test.Dst {
			fn(a)
		}
	}
}

// sourceSentence says why the source src of a test did not resolve, without
// the steps that wrap the reason.
func sourceSentence(src string, err error) string {
	switch {
	case errors.Is(err, ErrUserNotFound):
		return fmt.Sprintf("the source %q matches no user", src)
	case errors.Is(err, ErrMultipleUsersFound):
		return fmt.Sprintf("the source %q matches more than one user", src)
	case errors.Is(err, errTestSourceUnknown):
		return fmt.Sprintf("the source %q names no user or host", src)
	}

	inner := errors.Unwrap(err)
	if inner != nil {
		err = inner
	}

	return fmt.Sprintf("the source %q cannot be resolved: %v", src, err)
}
