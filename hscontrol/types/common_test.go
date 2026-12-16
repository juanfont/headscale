package types

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestNewSSHCheckAuthRequestBinding verifies that an SSH-check [AuthRequest]
// captures the (src, dst) node pair at construction time and rejects
// callers that try to read [AuthRequest.RegistrationData] from it.
func TestNewSSHCheckAuthRequestBinding(t *testing.T) {
	const src, dst NodeID = 7, 11

	req := NewSSHCheckAuthRequest(src, dst)

	require.True(t, req.IsSSHCheck(), "SSH-check request must report IsSSHCheck=true")
	require.False(
		t,
		req.IsRegistration(),
		"SSH-check request must not report IsRegistration",
	)

	binding := req.SSHCheckBinding()
	assert.Equal(t, src, binding.SrcNodeID, "SrcNodeID must match")
	assert.Equal(t, dst, binding.DstNodeID, "DstNodeID must match")

	assert.Panics(t, func() {
		_ = req.RegistrationData()
	}, "RegistrationData() must panic on an SSH-check AuthRequest")
}

// TestNewRegisterAuthRequestPayload verifies that a registration
// [AuthRequest] carries the supplied [RegistrationData] and rejects callers
// that try to read SSH-check binding from it.
func TestNewRegisterAuthRequestPayload(t *testing.T) {
	data := &RegistrationData{Hostname: "node-a"}

	req := NewRegisterAuthRequest(data)

	require.True(
		t,
		req.IsRegistration(),
		"registration request must report IsRegistration=true",
	)
	require.False(t, req.IsSSHCheck(), "registration request must not report IsSSHCheck")
	assert.Same(
		t,
		data,
		req.RegistrationData(),
		"RegistrationData() must return the supplied pointer",
	)

	assert.Panics(t, func() {
		_ = req.SSHCheckBinding()
	}, "SSHCheckBinding() must panic on a registration AuthRequest")
}

func TestAuthRequestPrepareForCacheOwnsRegistration(t *testing.T) {
	expiry := time.Date(2027, time.January, 2, 3, 4, 5, 6, time.UTC)
	data := &RegistrationData{
		MachineKey: key.NewMachine().Public(),
		NodeKey:    key.NewNode().Public(),
		DiscoKey:   key.NewDisco().Public(),
		Hostname:   "router-a",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "router-a",
			IPNVersion:  "1.104.0",
			OS:          "linux",
			OSVersion:   "6.18.0",
			Distro:      "nixos",
			Container:   "false",
			Userspace:   "true",
			RequestTags: []string{"tag:router", "tag:production"},
			RoutableIPs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("2001:db8::/64"),
			},
			WoLMACs: []string{"00:11:22:33:44:55"},
			Services: []tailcfg.Service{
				{Proto: tailcfg.TCP, Port: 22, Description: "ssh"},
			},
			SSH_HostKeys: []string{"ssh-ed25519 initial-host-key"},
			NetInfo: &tailcfg.NetInfo{
				WorkingUDP:    "true",
				WorkingIPv6:   "false",
				PreferredDERP: 1,
				DERPLatency:   map[string]float64{"1-v4": 0.01, "2-v6": 0.02},
			},
			Location: &tailcfg.Location{
				Country:   "Norway",
				City:      "Tromsø",
				Latitude:  69.65,
				Longitude: 18.96,
			},
			TPM: &tailcfg.TPMInfo{Manufacturer: "MSFT", Model: 1},
		},
		Endpoints: []netip.AddrPort{
			netip.MustParseAddrPort("192.0.2.1:41641"),
			netip.MustParseAddrPort("[2001:db8::1]:41641"),
		},
		Expiry: &expiry,
	}
	want := *data
	want.Hostinfo = data.Hostinfo.Clone()
	want.Endpoints = append([]netip.AddrPort(nil), data.Endpoints...)
	wantExpiry := expiry
	want.Expiry = &wantExpiry

	req := NewRegisterAuthRequest(data)
	require.NoError(t, req.PrepareForCache())
	assert.True(t, req.IsRegistration())
	assert.False(t, req.IsSSHCheck())
	assert.Nil(t, req.regData, "prepared requests must release the decoded payload")
	assert.Equal(t, &want, req.RegistrationData())

	data.Hostname = "changed"
	data.Hostinfo.RequestTags[0] = "tag:changed"
	data.Hostinfo.RoutableIPs[0] = netip.MustParsePrefix("192.0.2.0/24")
	data.Hostinfo.Services[0].Description = "changed"
	data.Hostinfo.NetInfo.DERPLatency["1-v4"] = 1
	data.Hostinfo.Location.City = "changed"
	data.Hostinfo.TPM.Manufacturer = "changed"
	data.Endpoints[0] = netip.MustParseAddrPort("192.0.2.2:1")
	*data.Expiry = time.Time{}

	assert.Equal(
		t,
		&want,
		req.RegistrationData(),
		"the producer must not retain ownership of cached data",
	)

	got := req.RegistrationData()
	got.Hostname = "changed by consumer"
	got.Hostinfo.RequestTags[0] = "tag:consumer"
	got.Hostinfo.Services[0].Description = "changed by consumer"
	got.Hostinfo.NetInfo.DERPLatency["1-v4"] = 2
	got.Endpoints[0] = netip.MustParseAddrPort("192.0.2.3:1")
	*got.Expiry = time.Time{}

	require.NoError(t, req.PrepareForCache())
	assert.Equal(
		t,
		&want,
		req.RegistrationData(),
		"access and repeated preparation must leave cached data unchanged",
	)
}

func TestAuthRequestPrepareForCachePayloadLimit(t *testing.T) {
	const limit = MaxRegistrationPayloadBytes

	for _, test := range []struct {
		name string
		size int
	}{
		{name: "below limit", size: limit - 1},
		{name: "exact limit", size: limit},
		{name: "over limit", size: limit + 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := &RegistrationData{Hostinfo: &tailcfg.Hostinfo{OS: "linux"}}
			base, err := json.Marshal(data)
			require.NoError(t, err)

			data.Hostinfo.OS = strings.Repeat(
				"a",
				test.size-len(base)+len(data.Hostinfo.OS),
			)
			encoded, err := json.Marshal(data)
			require.NoError(t, err)
			require.Len(t, encoded, test.size)

			req := NewRegisterAuthRequest(data)

			err = req.PrepareForCache()
			if test.size > limit {
				require.ErrorIs(
					t,
					err,
					ErrRegistrationPayloadTooLarge,
					"oversize payloads must be rejected instead of truncated",
				)
				assert.Empty(t, req.regDataJSON)
				assert.Same(
					t,
					data,
					req.RegistrationData(),
					"failed preparation must leave the original data intact",
				)

				return
			}

			require.NoError(t, err)
			assert.Nil(t, req.regData)
			assert.Len(t, req.regDataJSON, test.size)
			assert.Equal(t, data, req.RegistrationData())
		})
	}
}

func TestAuthRequestPrepareForCacheRouteAndServiceMetadata(t *testing.T) {
	data := &RegistrationData{
		MachineKey: key.NewMachine().Public(),
		NodeKey:    key.NewNode().Public(),
		Hostname:   "regional-router",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "regional-router",
			OS:          "linux",
			OSVersion:   "6.18.0",
			IPNVersion:  "1.104.0",
			RequestTags: []string{"tag:router", "tag:production"},
		},
	}
	for i := range 128 {
		data.Hostinfo.RoutableIPs = append(
			data.Hostinfo.RoutableIPs,
			netip.MustParsePrefix(fmt.Sprintf("10.42.%d.0/24", i)),
			netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/64", i)),
		)
	}

	for port := uint16(8000); port < 8064; port++ {
		data.Hostinfo.Services = append(data.Hostinfo.Services, tailcfg.Service{
			Proto:       tailcfg.TCP,
			Port:        port,
			Description: fmt.Sprintf("regional-service-%d", port),
		})
	}

	req := NewRegisterAuthRequest(data)
	require.NoError(t, req.PrepareForCache())
	assert.Nil(t, req.regData)
	assert.LessOrEqual(t, len(req.regDataJSON), MaxRegistrationPayloadBytes)
	assert.Equal(t, data, req.RegistrationData())
}

func TestAuthRequestPrepareForCacheInvalidPayload(t *testing.T) {
	invalidExpiry := time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name string
		data *RegistrationData
	}{
		{
			name: "invalid expiry",
			data: &RegistrationData{Expiry: &invalidExpiry},
		},
		{
			name: "invalid latency",
			data: &RegistrationData{Hostinfo: &tailcfg.Hostinfo{
				NetInfo: &tailcfg.NetInfo{DERPLatency: map[string]float64{"1-v4": math.NaN()}},
			}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := NewRegisterAuthRequest(test.data)
			require.Error(t, req.PrepareForCache())
			assert.Empty(t, req.regDataJSON)
			assert.Same(t, test.data, req.RegistrationData())
		})
	}
}

func TestAuthRequestPrepareForCacheNilValues(t *testing.T) {
	for _, data := range []*RegistrationData{
		{},
		{Hostinfo: &tailcfg.Hostinfo{}},
		{Hostinfo: &tailcfg.Hostinfo{NetInfo: &tailcfg.NetInfo{}}},
		{Expiry: &time.Time{}},
		{Endpoints: []netip.AddrPort{}},
	} {
		req := NewRegisterAuthRequest(data)
		require.NoError(t, req.PrepareForCache())
		assert.True(t, req.IsRegistration())
		assert.Equal(t, data, req.RegistrationData())
	}

	for _, req := range []*AuthRequest{NewAuthRequest(), NewRegisterAuthRequest(nil), NewSSHCheckAuthRequest(7, 11)} {
		require.NoError(t, req.PrepareForCache())
		require.NoError(t, req.PrepareForCache())
		assert.False(t, req.IsRegistration())
		assert.Panics(t, func() { _ = req.RegistrationData() })

		if req.IsSSHCheck() {
			assert.Equal(
				t,
				&SSHCheckBinding{SrcNodeID: 7, DstNodeID: 11},
				req.SSHCheckBinding(),
			)
		}
	}
}

// TestNewAuthRequestEmptyPayload verifies that a payload-less
// [AuthRequest] reports both Is* helpers as false and panics on either
// payload accessor.
func TestNewAuthRequestEmptyPayload(t *testing.T) {
	req := NewAuthRequest()

	assert.False(t, req.IsRegistration())
	assert.False(t, req.IsSSHCheck())

	assert.Panics(t, func() { _ = req.RegistrationData() })
	assert.Panics(t, func() { _ = req.SSHCheckBinding() })
}

// TestPendingRegistrationConfirmation verifies that the OIDC callback
// can stash a pending confirmation onto an [AuthRequest] and that the
// /register/confirm POST handler can read it back unchanged.
func TestPendingRegistrationConfirmation(t *testing.T) {
	req := NewRegisterAuthRequest(&RegistrationData{Hostname: "phish-test"})

	require.Nil(
		t,
		req.PendingConfirmation(),
		"new AuthRequest must have no pending confirmation",
	)

	pending := &PendingRegistrationConfirmation{
		UserID: 42,
		CSRF:   "csrf-marker",
	}
	req.SetPendingConfirmation(pending)

	got := req.PendingConfirmation()
	require.NotNil(t, got, "PendingConfirmation must return the stored value")
	assert.Equal(t, uint(42), got.UserID)
	assert.Equal(t, "csrf-marker", got.CSRF)
}

func TestDefaultBatcherWorkersFor(t *testing.T) {
	tests := []struct {
		cpuCount int
		expected int
	}{
		{1, 1},   // (1*3)/4 = 0, should be minimum 1
		{2, 1},   // (2*3)/4 = 1
		{4, 3},   // (4*3)/4 = 3
		{8, 6},   // (8*3)/4 = 6
		{12, 9},  // (12*3)/4 = 9
		{16, 12}, // (16*3)/4 = 12
		{20, 15}, // (20*3)/4 = 15
		{24, 18}, // (24*3)/4 = 18
	}

	for _, test := range tests {
		result := DefaultBatcherWorkersFor(test.cpuCount)
		if result != test.expected {
			t.Errorf(
				"DefaultBatcherWorkersFor(%d) = %d, expected %d",
				test.cpuCount,
				result,
				test.expected,
			)
		}
	}
}

func TestDefaultBatcherWorkers(t *testing.T) {
	// Just verify it returns a valid value (>= 1)
	result := DefaultBatcherWorkers()
	if result < 1 {
		t.Errorf("DefaultBatcherWorkers() = %d, expected value >= 1", result)
	}
}

func TestAuthIDFromStringRejectsNonHex(t *testing.T) {
	generated := MustAuthID()
	parsed, err := AuthIDFromString(generated.Raw())
	require.NoError(t, err)
	require.Equal(t, generated, parsed)

	_, err = AuthIDFromString(authIDPrefix + "0123456789abcdef01234567")
	require.NoError(t, err)

	_, err = AuthIDFromString("wrong-prefix" + strings.Repeat(";", authIDRandomLength))
	require.ErrorIs(t, err, ErrInvalidAuthIDPrefix)

	_, err = AuthIDFromString(authIDPrefix + ";")
	require.ErrorIs(t, err, ErrInvalidAuthIDLength)

	for _, tt := range []struct {
		name string
		bad  string
	}{
		{name: "semicolon", bad: ";"},
		{name: "substitution", bad: "$()"},
		{name: "space", bad: " "},
		{name: "newline", bad: "\n"},
		{name: "uppercase", bad: "A"},
		{name: "beyond f", bad: "g"},
		{name: "underscore", bad: "_"},
		{name: "non-ASCII", bad: "é"},
	} {
		for _, position := range []string{"start", "end"} {
			t.Run(tt.name+"/"+position, func(t *testing.T) {
				padding := strings.Repeat("a", authIDRandomLength-len(tt.bad))
				suffix := tt.bad + padding

				if position == "end" {
					suffix = padding + tt.bad
				}

				parsed, err := AuthIDFromString(authIDPrefix + suffix)
				require.ErrorIs(t, err, ErrInvalidAuthIDChars)
				require.Empty(t, parsed)
			})
		}
	}
}

// TestAuthIDPrintsHidden: every way a value is printed or encoded by
// default gives the hidden form; only Raw and a conversion give the ID. A
// JSON map key is the one exception: encoding/json writes a key of string
// kind as it is.
func TestAuthIDPrintsHidden(t *testing.T) {
	id := MustAuthID()
	raw := string(id)

	type holder struct{ ID AuthID }

	js, err := json.Marshal(holder{id})
	require.NoError(t, err)

	for name, out := range map[string]string{
		"String": id.String(),
		"%s":     fmt.Sprintf("the %s", id),
		"%v":     fmt.Sprintf("%v", id),
		"%q":     fmt.Sprintf("%q", id),
		"%x":     fmt.Sprintf("%x", id),
		"%#v":    fmt.Sprintf("%#v", id),
		"%+v":    fmt.Sprintf("%+v", holder{id}),
		"%#v{}":  fmt.Sprintf("%#v", holder{id}),
		"json":   string(js),
		"error":  fmt.Errorf("%w: %v", ErrInvalidAuthIDChars, id).Error(),
	} {
		require.NotContains(t, out, raw, name)
		require.NotContains(t, out, fmt.Sprintf("%x", raw), name)
	}

	require.Equal(t, raw, id.Raw())

	var back holder

	require.NoError(
		t,
		json.Unmarshal([]byte(`{"ID":"`+raw+`"}`), &back),
		"a decode keeps the ID",
	)
	require.Equal(t, id, back.ID)
}

var errExpiredForTest = errors.New("expired")

// verdictWithin is rn's verdict, failing t when rn is not decided soon.
func verdictWithin(t *testing.T, rn *AuthRequest) AuthVerdict {
	t.Helper()

	select {
	case <-rn.WaitForAuth():
		return rn.Verdict()
	case <-time.After(10 * time.Second):
		t.Fatal("the request was never decided")

		return AuthVerdict{}
	}
}

// TestAuthRequestClaim: a claim makes the caller the one to decide the
// request; while it holds it, any other verdict is dropped, and of two
// claims at once one wins.
func TestAuthRequestClaim(t *testing.T) {
	expired := AuthVerdict{Err: errExpiredForTest}

	t.Run("unclaimed", func(t *testing.T) {
		rn := NewAuthRequest()
		rn.FinishAuth(expired)
		require.ErrorIs(t, verdictWithin(t, rn).Err, errExpiredForTest)
		require.False(t, rn.Claim())
	})

	// FinishAuth is no timeout: a timeout is recorded with Expire, and
	// outlives the claim.
	t.Run("released without a verdict", func(t *testing.T) {
		rn := NewAuthRequest()
		require.True(t, rn.Claim())

		rn.FinishAuth(expired)
		require.False(t, rn.IsFinished(), "a verdict beside the claim is dropped")

		rn.Release()
		require.False(t, rn.IsFinished())
		require.True(t, rn.Claim(), "pending again")
	})

	t.Run("decided", func(t *testing.T) {
		rn := NewAuthRequest()
		require.True(t, rn.Claim())

		rn.FinishAuth(expired)
		rn.Deliver(AuthVerdict{})
		require.True(t, verdictWithin(t, rn).Accept())

		rn.FinishAuth(expired)
		require.True(t, rn.Verdict().Accept(), "one verdict")
		require.False(t, rn.Claim())
	})

	t.Run("two claims at once", func(t *testing.T) {
		for range 1000 {
			rn := NewAuthRequest()

			var (
				won atomic.Int32
				wg  sync.WaitGroup
			)

			for range 2 {
				wg.Go(func() {
					if rn.Claim() {
						won.Add(1)
						rn.Deliver(AuthVerdict{})
					}
				})
			}

			wg.Wait()
			require.EqualValues(t, 1, won.Load(), "one verdict, one refusal")
		}
	})

	t.Run("a release without a claim is a misuse", func(t *testing.T) {
		require.Panics(t, func() { NewAuthRequest().Release() })
	})
}

// TestAuthRequestExpireAndWait: a timeout is recorded on the request, never
// waits, and wins over every claim that comes after it; an answer that meets
// a held claim waits for how it ends, and stops waiting when its context
// ends or the request times out.
func TestAuthRequestExpireAndWait(t *testing.T) {
	expired := AuthVerdict{Err: errExpiredForTest}

	t.Run("unheld", func(t *testing.T) {
		rn := NewAuthRequest()
		rn.Expire(expired)
		require.ErrorIs(t, verdictWithin(t, rn).Err, errExpiredForTest)
		require.False(t, rn.Claim())

		ok, err := rn.ClaimWait(t.Context())
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("the holder releases", func(t *testing.T) {
		rn := NewAuthRequest()
		require.True(t, rn.Claim())

		rn.Expire(expired)
		require.False(t, rn.IsFinished(), "the timeout did not wait, nor answer")

		rn.Release()
		require.ErrorIs(t, verdictWithin(t, rn).Err, errExpiredForTest)
		require.False(t, rn.Claim())
	})

	t.Run("the holder delivers", func(t *testing.T) {
		rn := NewAuthRequest()
		require.True(t, rn.Claim())

		rn.Expire(expired)
		rn.Deliver(AuthVerdict{})
		require.True(t, verdictWithin(t, rn).Accept())
	})

	// The timeout's Expire runs after the release's first look and before
	// its unlock, so it finds the request held and records only.
	t.Run("a timeout before the unlock", func(t *testing.T) {
		rn := NewAuthRequest()
		require.True(t, rn.Claim())

		rn.releasing = func() {
			rn.Expire(expired)
			require.False(t, rn.IsFinished(), "the timeout found the request held")
		}

		rn.Release()
		require.ErrorIs(t, verdictWithin(t, rn).Err, errExpiredForTest)
	})

	// Same timeout, and a claim that holds the request's pointer comes
	// between the unlock and the second look: it finds the timeout recorded,
	// gives its verdict and is refused.
	t.Run("a stale claim after the unlock", func(t *testing.T) {
		rn := NewAuthRequest()
		require.True(t, rn.Claim())

		rn.releasing = func() { rn.Expire(expired) }
		rn.released = func() {
			require.False(t, rn.Claim(), "a claim after the timeout was recorded")
			require.True(t, rn.IsFinished(), "the claim gave the timeout's verdict")
		}

		rn.Release()
		require.ErrorIs(t, verdictWithin(t, rn).Err, errExpiredForTest)
	})

	// The next claim comes between the release's unlock and its second look,
	// and the timeout is recorded under it: that claim's verdict stands, and
	// the release gives none.
	t.Run("a timeout under the next claim", func(t *testing.T) {
		rn := NewAuthRequest()
		require.True(t, rn.Claim())

		rn.released = func() {
			require.True(t, rn.Claim(), "the next claim")
			rn.Expire(expired)
			require.False(t, rn.IsFinished(), "the timeout found it held")

			rn.released = nil
			rn.Deliver(AuthVerdict{})
		}

		rn.Release()
		require.True(t, verdictWithin(t, rn).Accept(), "the next claim's verdict")
	})

	// A holder that gives no verdict, a claim that waits, and the timeout
	// beside the release: every round ends decided.
	t.Run("at once", func(t *testing.T) {
		for range 1000 {
			rn := NewAuthRequest()
			require.True(t, rn.Claim())

			var wg sync.WaitGroup

			wg.Go(func() {
				if ok, _ := rn.ClaimWait(t.Context()); ok {
					rn.Release()
				}
			})
			wg.Go(func() { rn.Expire(expired) })
			wg.Go(func() { rn.Release() })
			wg.Wait()

			require.ErrorIs(
				t,
				verdictWithin(t, rn).Err,
				errExpiredForTest,
				"a request ended with no verdict",
			)
		}
	})

	// waiting starts a ClaimWait on rn, which another holds, and returns once
	// it waits.
	waiting := func(t *testing.T, ctx context.Context, rn *AuthRequest) <-chan error {
		t.Helper()

		started := make(chan struct{})

		rn.SetWaitHookForTesting(func() { close(started) })

		done := make(chan error, 1)

		go func() {
			ok, err := rn.ClaimWait(ctx)
			if err == nil && !ok {
				err = errRefusedForTest
			}

			if ok {
				rn.Deliver(AuthVerdict{})
			}

			done <- err
		}()

		select {
		case <-started:
		case err := <-done:
			t.Fatalf("a claim ended (%v) while another held the request", err)
		case <-time.After(10 * time.Second):
			t.Fatal("the claim never came to wait")
		}

		return done
	}

	for _, tc := range []struct {
		name    string
		end     func(rn *AuthRequest)
		claim   error
		verdict error
	}{
		{"the holder delivers", func(rn *AuthRequest) { rn.Deliver(AuthVerdict{Err: errAnsweredForTest}) }, errRefusedForTest, errAnsweredForTest},
		{"the holder fails", func(rn *AuthRequest) { rn.Release() }, nil, nil},
		{"the holder fails after the timeout", func(rn *AuthRequest) { rn.Expire(expired); rn.Release() }, errRefusedForTest, errExpiredForTest},
	} {
		t.Run("a waiting claim when "+tc.name, func(t *testing.T) {
			rn := NewAuthRequest()
			require.True(t, rn.Claim())

			done := waiting(t, t.Context(), rn)
			require.Empty(t, done, "the claim waits while the holder holds")

			tc.end(rn)

			require.ErrorIs(t, within(t, done), tc.claim)

			require.ErrorIs(t, verdictWithin(t, rn).Err, tc.verdict)
		})
	}

	// The waiter's caller is gone: it stops waiting while the holder holds,
	// and the holder's failure leaves the request to the next answer.
	t.Run("a waiting claim whose context ends", func(t *testing.T) {
		rn := NewAuthRequest()
		require.True(t, rn.Claim())

		ctx, cancel := context.WithCancel(t.Context())
		done := waiting(t, ctx, rn)

		cancel()
		require.ErrorIs(t, within(t, done), context.Canceled)
		require.False(t, rn.IsFinished())

		rn.Release()
		require.False(t, rn.IsFinished(), "the gone caller did not answer")
		require.True(t, rn.Claim(), "the request still waits")
	})

	// A context that ended while the claim came free is refused before the
	// caller acts.
	t.Run("a context that ended before the handoff", func(t *testing.T) {
		rn := NewAuthRequest()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		ok, err := rn.ClaimWait(ctx)
		require.ErrorIs(t, err, context.Canceled)
		require.False(t, ok)
		require.True(t, rn.Claim(), "the request still waits")
	})

	// The timeout wakes the waiter while the holder still holds.
	t.Run("a waiting claim when the request times out", func(t *testing.T) {
		rn := NewAuthRequest()
		require.True(t, rn.Claim())

		done := waiting(t, t.Context(), rn)

		rn.Expire(expired)
		require.ErrorIs(t, within(t, done), errRefusedForTest)
		require.False(t, rn.IsFinished(), "the holder still holds")

		rn.Release()
		require.ErrorIs(t, verdictWithin(t, rn).Err, errExpiredForTest)
	})
}

// within is what done gives, failing t when it gives nothing soon.
func within[T any](t *testing.T, done <-chan T) T {
	t.Helper()

	select {
	case v := <-done:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("nothing came")

		var zero T

		return zero
	}
}

var (
	errRefusedForTest  = errors.New("refused")
	errAnsweredForTest = errors.New("answered")
)
