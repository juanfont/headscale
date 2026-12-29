// Compatibility tests for tags owned by tags and autogroups: which tags a user, a tagged
// auth key and an OAuth client may apply under tagOwners, as
// Tailscale SaaS answered joins, relogins, key and client mints, tokens and device tags.
//
// Test data source: ../../servertest/testdata/steps/{tag-owner-chain,tag-member,tag-tagged,
// tag-part,tag-part-again,tag-current}.hujson,
// loaded by name; the servertest step captures live there.
// Source format:    github.com/juanfont/headscale/hscontrol/types/testcapture

package v2

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/require"
)

// tagOwnerSkipReasons lists checks where headscale differs from SaaS, keyed
// <test_id>/<step>/<function>. A listed check that matches fails, so a fix
// must delete its entry.
var tagOwnerSkipReasons = map[string]string{}

// TestTagOwnerChainCompat compares each SaaS verdict on a tag request with
// the policy function headscale asks for that request:
//   - a join with a user's untagged key and requested tags: UserCanHaveTag,
//     and NodeCanHaveTag for a node the policy does not know yet;
//   - a relogin of the user's existing node with requested tags:
//     NodeCanHaveTag for that node;
//   - a join with a tagged key and requested tags, and an OAuth token's mint of a key
//     or a client, or a token with fewer or other tags: TagsRefused with the tags held;
//   - a token's tags for a device: SetDeviceTags, the same set as now, or TagsRefused
//     with nothing refused of the tags now and of those asked.
//
// A forced login with a key checks the presented credential even when
// the device already has tags. TestReauthCompat also checks the resulting
// device and ownership through registration.
func TestTagOwnerChainCompat(t *testing.T) {
	t.Parallel()

	for _, id := range []string{
		"tag-owner-chain",
		"tag-member",
		"tag-tagged",
		"tag-part",
		"tag-part-again",
		"tag-current",
	} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			runTagOwnerCompat(t, id)
		})
	}
}

//nolint:gocyclo // one case per kind of action, read in order
func runTagOwnerCompat(t *testing.T, id string) {
	t.Helper()

	c, err := testcapture.Read(
		filepath.Join("..", "..", "servertest", "testdata", "steps", id+".hujson"),
	)
	require.NoError(t, err)
	require.NotEmpty(t, c.Steps, "%s: not a step capture", id)

	users := setupGrantsCompatUsers()
	nodes := buildGrantsNodesFromCapture(users, c)

	current, err := NewPolicyManager([]byte(c.Input.FullPolicy), users, nodes.ViewSlice())
	require.NoError(t, err)

	byName := func(name string) *types.User {
		i := slices.IndexFunc(users, func(u types.User) bool { return u.Name == name })
		require.GreaterOrEqual(t, i, 0, "no user %s", name)

		return &users[i]
	}

	// credentialTags holds the tags of each tagged key and OAuth client, and
	// keyUsers the owner of each untagged key, by label.
	credentialTags := map[string][]string{}
	keyUsers := map[string]*types.User{}

	// tokenTags holds the tags of each client's token, and deviceTags the tags of each
	// device, by label.
	tokenTags := map[string][]string{}
	deviceTags := map[string][]string{}

	gives := func(pm *PolicyManager, held, asked []string) func() bool {
		return func() bool { return len(pm.TagsRefused(held, asked)) == 0 }
	}

	// One verdict per step and function, read in order: a mint's tags are
	// known only once its step has been read.
	type row struct {
		step, function string
		want           bool
		got            func() bool
	}

	var rows []row

	for _, step := range c.Steps {
		if step.Result != "observed" && step.Result != "expected-refusal" {
			continue
		}

		// Deferred checks must retain the policy in force before the probe restores it.
		if policy := stepPolicy(t, step); policy != nil {
			current, err = NewPolicyManager(policy, users, nodes.ViewSlice())
			require.NoError(t, err, step.Name)
		}

		pm := current

		for _, a := range step.Actions {
			switch {
			case a.Kind == "token":
				held := credentialTags[a.Client]
				if a.RequestTags != nil {
					asked := strings.Fields(strings.Join(*a.RequestTags, " "))
					rows = append(
						rows,
						row{
							step.Name,
							"TagsRefused",
							a.Status == http.StatusOK,
							gives(pm, held, asked),
						},
					)
					held = asked
				}

				if a.Status == http.StatusOK {
					tokenTags[a.Client] = held
				}

			case a.Kind == "api" && a.Method == http.MethodPost && a.Path == "/tailnet/-/keys":
				var body struct {
					Tags         []string `json:"tags"`
					Capabilities struct {
						Devices struct {
							Create struct {
								Tags []string `json:"tags"`
							} `json:"create"`
						} `json:"devices"`
					} `json:"capabilities"`
				}
				require.NoError(
					t,
					json.Unmarshal(a.Body, &body),
					"%s: mint body",
					step.Name,
				)

				tags := body.Capabilities.Devices.Create.Tags
				if a.Client != "" {
					tags = body.Tags
				}

				client, byToken := strings.CutPrefix(a.Principal, "token:")

				switch {
				case byToken:
					owners, ok := tokenTags[client]
					if !ok {
						owners = credentialTags[client]
					}

					rows = append(
						rows,
						row{
							step.Name,
							"TagsRefused",
							a.Status == http.StatusOK,
							gives(pm, owners, tags),
						},
					)

					if a.Status == http.StatusOK {
						credentialTags[cmp.Or(a.Client, a.Key)] = tags
					}
				case a.Client != "":
					credentialTags[a.Client] = tags
				case len(tags) > 0:
					credentialTags[a.Key] = tags
				default:
					owner := byName("odin")
					if name, ok := strings.CutPrefix(a.Principal, "user:"); ok {
						owner = byName(name)
					}

					keyUsers[a.Key] = owner
				}

			case a.Kind == "api" && a.Method == http.MethodPost &&
				strings.HasPrefix(a.Path, "/device/{device:") && strings.HasSuffix(a.Path, "}/tags"):
				var body struct {
					Tags []string `json:"tags"`
				}
				require.NoError(
					t,
					json.Unmarshal(a.Body, &body),
					"%s: tags body",
					step.Name,
				)

				device := strings.TrimSuffix(
					strings.TrimPrefix(a.Path, "/device/{device:"),
					"}/tags",
				)

				if client, byToken := strings.CutPrefix(a.Principal, "token:"); byToken {
					now, held := deviceTags[device], tokenTags[client]

					rows = append(
						rows,
						row{
							step.Name,
							"SetDeviceTags",
							a.Status == http.StatusOK,
							func() bool {
								return sameTags(now, body.Tags) ||
									gives(pm, held, now)() && gives(pm, held, body.Tags)()
							},
						},
					)
				}

				if a.Status == http.StatusOK {
					deviceTags[device] = body.Tags
				}

			case a.Kind == "join" && a.RequestTags == nil:
				if held, tagged := credentialTags[a.Key]; tagged {
					deviceTags[a.Node] = held
				}

			case (a.Kind == "join" || a.Kind == "relogin") && a.RequestTags != nil:
				tags := *a.RequestTags
				want := tagsGranted(t, step, a.Node, tags)

				if want {
					deviceTags[a.Node] = tags
				}

				if held, tagged := credentialTags[a.Key]; tagged {
					rows = append(
						rows,
						row{step.Name, "TagsRefused", want, gives(pm, held, tags)},
					)

					continue
				}

				user := keyUsers[a.Key]
				require.NotNil(t, user, "%s: unknown key %s", step.Name, a.Key)
				rows = append(rows, row{step.Name, "UserCanHaveTag", want, func() bool {
					return allTags(
						tags,
						func(tag string) bool { return pm.UserCanHaveTag(user.View(), tag) },
					)
				}})

				// A forced login with a user key cannot borrow the device's tags.
				node := findGrantsNode(nodes, a.Node)
				if a.Kind == "join" {
					// Outside the policy's node set, as a node that is only now registering.
					node = &types.Node{
						ID:     types.NodeID(len(nodes) + 1), //nolint:gosec
						User:   user,
						UserID: &user.ID,
						IPv4:   ptrAddr("100.64.255.254"),
					}
				} else {
					require.NotNil(
						t,
						node,
						"%s: %s is not in the topology",
						step.Name,
						a.Node,
					)

					if a.Force && node.IsTagged() {
						continue
					}
				}

				rows = append(rows, row{step.Name, "NodeCanHaveTag", want, func() bool {
					return allTags(
						tags,
						func(tag string) bool { return pm.NodeCanHaveTag(node.View(), tag) },
					)
				}})
			}
		}
	}

	require.NotEmpty(t, rows)

	evaluated := map[string]bool{}

	for _, step := range c.Steps {
		stepRows := slices.DeleteFunc(
			slices.Clone(rows),
			func(r row) bool { return r.step != step.Name },
		)
		if len(stepRows) == 0 {
			continue
		}

		for _, r := range stepRows {
			evaluated[id+"/"+r.step+"/"+r.function] = true
		}

		t.Run(step.Name, func(t *testing.T) {
			t.Parallel()

			for _, r := range stepRows {
				compatCheck(
					t,
					tagOwnerSkipReasons,
					id+"/"+r.step+"/"+r.function,
					func() string {
						if got := r.got(); got != r.want {
							return fmt.Sprintf(
								"SaaS allowed %t, headscale %t",
								r.want,
								got,
							)
						}

						return ""
					},
				)
			}
		})
	}

	for k := range tagOwnerSkipReasons {
		if strings.HasPrefix(k, id+"/") && !evaluated[k] {
			t.Errorf("skip entry %q names no check", k)
		}
	}
}

// tagsGranted reports whether SaaS gave node's device every requested tag:
// the step's device list holds a device on node's machine carrying them.
func tagsGranted(t *testing.T, step testcapture.Step, node string, tags []string) bool {
	t.Helper()

	for _, a := range slices.Backward(step.Actions) {
		if a.Kind != "api" || a.Method != http.MethodGet ||
			!strings.HasPrefix(a.Path, "/tailnet/-/devices") {
			continue
		}

		var out struct {
			Devices []struct {
				MachineKey string   `json:"machineKey"`
				Tags       []string `json:"tags"`
			} `json:"devices"`
		}
		require.NoError(t, json.Unmarshal(a.Response, &out), "%s: device list", step.Name)

		return slices.ContainsFunc(out.Devices, func(d struct {
			MachineKey string   `json:"machineKey"`
			Tags       []string `json:"tags"`
		},
		) bool {
			return d.MachineKey == "{machine:"+node+"}" &&
				allTags(
					tags,
					func(tag string) bool { return slices.Contains(d.Tags, tag) },
				)
		})
	}

	t.Fatalf("%s: no device list", step.Name)

	return false
}

func sameTags(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func allTags(tags []string, ok func(string) bool) bool {
	return len(tags) > 0 &&
		!slices.ContainsFunc(tags, func(tag string) bool { return !ok(tag) })
}

// TestTagOwnerWildcardCompat holds headscale to the policies SaaS refused
// for naming every user of a domain as a tag owner.
func TestTagOwnerWildcardCompat(t *testing.T) {
	t.Parallel()

	c, err := testcapture.Read(
		filepath.Join(
			"..",
			"..",
			"servertest",
			"testdata",
			"steps",
			"tag-wildcard.hujson",
		),
	)
	require.NoError(t, err)

	refused := 0

	for _, step := range c.Steps {
		for _, a := range step.Actions {
			if a.Kind != "policy" || a.Status != http.StatusBadRequest {
				continue
			}

			refused++

			var resp struct {
				Message string `json:"message"`
			}
			require.NoError(
				t,
				json.Unmarshal(a.Response, &resp),
				"%s: response",
				step.Name,
			)

			pol, err := unmarshalPolicy(a.Body)
			if err == nil {
				err = pol.validate()
			}

			require.ErrorContains(t, err, resp.Message, step.Name)
		}
	}

	require.Positive(t, refused, "the capture holds no refused policy")
}
