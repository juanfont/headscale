package v2

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
	xmaps "golang.org/x/exp/maps"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
)

// TestUnmarshalPolicy tests the unmarshalling of JSON into Policy objects and the marshalling
// back to JSON (round-trip). It ensures that:
// 1. JSON can be correctly unmarshalled into a Policy object
// 2. A Policy object can be correctly marshalled back to JSON
// 3. The unmarshalled Policy matches the expected Policy
// 4. The marshalled and then unmarshalled Policy is semantically equivalent to the original
//    (accounting for nil vs empty map/slice differences)
//
// This test also verifies that all the required struct fields are properly marshalled and
// unmarshalled, maintaining semantic equivalence through a complete JSON round-trip.

// TestMarshalJSON tests explicit marshalling of Policy objects to JSON.
// This test ensures our custom MarshalJSON methods properly encode
// the various data structures used in the Policy.
func TestMarshalJSON(t *testing.T) {
	// Create a complex test policy
	policy := &Policy{
		Groups: Groups{
			Group("group:example"): []Username{Username("user@example.com")},
		},
		Hosts: Hosts{
			"host-1": Prefix(mp("100.100.100.100/32")),
		},
		TagOwners: TagOwners{
			Tag("tag:test"): Owners{up("user@example.com")},
		},
		ACLs: []ACL{
			{
				Action:   "accept",
				Protocol: "tcp",
				Sources: Aliases{
					new(Username("user@example.com")),
				},
				Destinations: []AliasWithPorts{
					{
						Alias: new(Username("other@example.com")),
						Ports: []tailcfg.PortRange{{First: 80, Last: 80}},
					},
				},
			},
		},
	}

	// Marshal the policy to JSON
	marshalled, err := json.MarshalIndent(policy, "", "  ")
	require.NoError(t, err)

	// Make sure all expected fields are present in the JSON
	jsonString := string(marshalled)
	assert.Contains(t, jsonString, "group:example")
	assert.Contains(t, jsonString, "user@example.com")
	assert.Contains(t, jsonString, "host-1")
	assert.Contains(t, jsonString, "100.100.100.100/32")
	assert.Contains(t, jsonString, "tag:test")
	assert.Contains(t, jsonString, "accept")
	assert.Contains(t, jsonString, "tcp")
	assert.Contains(t, jsonString, "80")

	// Unmarshal back to verify round trip
	var roundTripped Policy

	err = json.Unmarshal(marshalled, &roundTripped)
	require.NoError(t, err)

	// Compare the original and round-tripped policies
	cmps := append(
		util.Comparers,
		cmp.Comparer(func(x, y Prefix) bool {
			return x == y
		}),
		cmpopts.IgnoreUnexported(Policy{}),
		cmpopts.EquateEmpty(),
	)

	if diff := cmp.Diff(policy, &roundTripped, cmps...); diff != "" {
		t.Fatalf("round trip policy (-original +roundtripped):\n%s", diff)
	}
}

func TestUnmarshalPolicy(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    *Policy
		wantErr string
	}{
		{
			name:  "empty",
			input: "{}",
			want:  &Policy{},
		},
		{
			name: "groups",
			input: `
{
	"groups": {
		"group:example": [
			"derp@headscale.net",
		],
	},
}
`,
			want: &Policy{
				Groups: Groups{
					Group("group:example"): []Username{Username("derp@headscale.net")},
				},
			},
		},
		{
			name: "basic-types",
			input: `
{
	"groups": {
		"group:example": [
			"testuser@headscale.net",
		],
		"group:other": [
			"otheruser@headscale.net",
		],
		"group:noat": [
			"noat@",
		],
	},

	"tagOwners": {
		"tag:user": ["testuser@headscale.net"],
		"tag:group": ["group:other"],
		"tag:userandgroup": ["testuser@headscale.net", "group:other"],
	},

	"hosts": {
		"host-1": "100.100.100.100",
		"subnet-1": "100.100.101.100/24",
		"outside": "192.168.0.0/16",
	},

	"acls": [
	    // All
		{
			"action": "accept",
			"proto": "tcp",
			"src": ["*"],
			"dst": ["*:*"],
		},
		// Users
		{
			"action": "accept",
			"proto": "tcp",
			"src": ["testuser@headscale.net"],
			"dst": ["otheruser@headscale.net:80"],
		},
		// Groups
		{
			"action": "accept",
			"proto": "tcp",
			"src": ["group:example"],
			"dst": ["group:other:80"],
		},
		// Tailscale IP
		{
			"action": "accept",
			"proto": "tcp",
			"src": ["100.101.102.103"],
			"dst": ["100.101.102.104:80"],
		},
		// Subnet
		{
			"action": "accept",
			"proto": "udp",
			"src": ["10.0.0.0/8"],
			"dst": ["172.16.0.0/16:80"],
		},
		// Hosts
		{
			"action": "accept",
			"proto": "tcp",
			"src": ["subnet-1"],
			"dst": ["host-1:80-88"],
		},
		// Tags
		{
			"action": "accept",
			"proto": "tcp",
			"src": ["tag:group"],
			"dst": ["tag:user:80,443"],
		},
		// Autogroup
		{
			"action": "accept",
			"proto": "tcp",
			"src": ["tag:group"],
			"dst": ["autogroup:internet:80"],
		},
	],
}
`,
			want: &Policy{
				Groups: Groups{
					Group("group:example"): []Username{
						Username("testuser@headscale.net"),
					},
					Group("group:other"): []Username{
						Username("otheruser@headscale.net"),
					},
					Group("group:noat"): []Username{
						Username("noat@"),
					},
				},
				TagOwners: TagOwners{
					Tag("tag:user"): Owners{
						up("testuser@headscale.net"),
					},
					Tag("tag:group"): Owners{
						gp("group:other"),
					},
					Tag("tag:userandgroup"): Owners{
						up("testuser@headscale.net"),
						gp("group:other"),
					},
				},
				Hosts: Hosts{
					"host-1":   Prefix(mp("100.100.100.100/32")),
					"subnet-1": Prefix(mp("100.100.101.100/24")),
					"outside":  Prefix(mp("192.168.0.0/16")),
				},
				ACLs: []ACL{
					{
						Action:   "accept",
						Protocol: "tcp",
						Sources: Aliases{
							Wildcard,
						},
						Destinations: []AliasWithPorts{
							{
								// TODO(kradalby): Should this be host?
								// It is:
								// Includes any destination (no restrictions).
								Alias: Wildcard,
								Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
					{
						Action:   "accept",
						Protocol: "tcp",
						Sources: Aliases{
							new(Username("testuser@headscale.net")),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: new(Username("otheruser@headscale.net")),
								Ports: []tailcfg.PortRange{{First: 80, Last: 80}},
							},
						},
					},
					{
						Action:   "accept",
						Protocol: "tcp",
						Sources: Aliases{
							gp("group:example"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: gp("group:other"),
								Ports: []tailcfg.PortRange{{First: 80, Last: 80}},
							},
						},
					},
					{
						Action:   "accept",
						Protocol: "tcp",
						Sources: Aliases{
							pp("100.101.102.103/32"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: pp("100.101.102.104/32"),
								Ports: []tailcfg.PortRange{{First: 80, Last: 80}},
							},
						},
					},
					{
						Action:   "accept",
						Protocol: "udp",
						Sources: Aliases{
							pp("10.0.0.0/8"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: pp("172.16.0.0/16"),
								Ports: []tailcfg.PortRange{{First: 80, Last: 80}},
							},
						},
					},
					{
						Action:   "accept",
						Protocol: "tcp",
						Sources: Aliases{
							hp("subnet-1"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: hp("host-1"),
								Ports: []tailcfg.PortRange{{First: 80, Last: 88}},
							},
						},
					},
					{
						Action:   "accept",
						Protocol: "tcp",
						Sources: Aliases{
							tp("tag:group"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: tp("tag:user"),
								Ports: []tailcfg.PortRange{
									{First: 80, Last: 80},
									{First: 443, Last: 443},
								},
							},
						},
					},
					{
						Action:   "accept",
						Protocol: "tcp",
						Sources: Aliases{
							tp("tag:group"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: agp("autogroup:internet"),
								Ports: []tailcfg.PortRange{
									{First: 80, Last: 80},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "2652-asterix-error-better-explain",
			input: `
{
	"ssh": [
		{
			"action": "accept",
			"src": [
				"*"
			],
			"dst": [
				"*"
			],
			"users": ["root"]
		}
	]
}
			`,
			wantErr: `[ssh] "*" is not allowed`,
		},
		{
			name: "invalid-username",
			input: `
{
	"groups": {
		"group:example": [
			"valid@",
			"invalid",
		],
	},
}
`,
			wantErr: `username must contain @, got: "invalid"`,
		},
		{
			name: "invalid-group",
			input: `
{
	"groups": {
		"grou:example": [
			"valid@",
		],
	},
}
`,
			wantErr: `group must start with 'group:', got: "grou:example"`,
		},
		{
			name: "group-in-group",
			input: `
{
	"groups": {
		"group:inner": [],
		"group:example": [
			"group:inner",
		],
	},
}
`,
			wantErr: `groups["group:example"]: "group:inner": group members cannot be recursive`,
		},
		{
			// SaaS reports the deepest non-leaf parent first: for
			// the three-deep chain `a -> b -> c -> user`, the
			// reported pair is `b -> c` rather than `a -> b`.
			name: "group-nested-three-deep",
			input: `
{
	"groups": {
		"group:a": ["group:b"],
		"group:b": ["group:c"],
		"group:c": ["thor@example.org"],
	},
}
`,
			wantErr: `groups["group:b"]: "group:c": group members cannot be recursive`,
		},
		{
			// Cycle `a <-> b`: reported as `b -> a` so the body
			// matches SaaS exactly.
			name: "group-nested-cycle",
			input: `
{
	"groups": {
		"group:a": ["group:b"],
		"group:b": ["group:a"],
	},
}
`,
			wantErr: `groups["group:b"]: "group:a": group members cannot be recursive`,
		},
		{
			// Self-cycle: the same group appears as its own
			// member. Same wording.
			name: "group-nested-self-cycle",
			input: `
{
	"groups": {
		"group:a": ["group:a"],
	},
}
`,
			wantErr: `groups["group:a"]: "group:a": group members cannot be recursive`,
		},
		{
			name: "invalid-addr",
			input: `
{
	"hosts": {
		"derp": "10.0",
	},
}
`,
			wantErr: `hostname contains invalid IP address: hostname "derp" address "10.0"`,
		},
		{
			name: "invalid-prefix",
			input: `
{
			"hosts": {
				"derp": "10.0/42",
			},
}
`,
			wantErr: `hostname contains invalid IP address: hostname "derp" address "10.0/42"`,
		},
		// TODO(kradalby): Figure out why this doesn't work.
		// 		{
		// 			name: "invalid-hostname",
		// 			input: `
		// {
		// 			"hosts": {
		// 				"derp:merp": "10.0.0.0/31",
		// 			},
		// }
		// `,
		// 			wantErr: `Hostname "derp:merp" is invalid`,
		// 		},
		{
			name: "invalid-auto-group",
			input: `
{
	"acls": [
		// Autogroup
		{
			"action": "accept",
			"proto": "tcp",
			"src": ["tag:group"],
			"dst": ["autogroup:invalid:80"],
		},
	],
}
`,
			wantErr: `invalid autogroup: got "autogroup:invalid", must be one of [autogroup:internet autogroup:member autogroup:nonroot autogroup:tagged autogroup:self autogroup:danger-all]`,
		},
		{
			name: "undefined-hostname-errors-2490",
			input: `
{
  "acls": [
    {
      "action": "accept",
      "src": [
        "user1"
      ],
      "dst": [
        "user1:*"
      ]
    }
  ]
}
`,
			wantErr: `host not defined in policy: "user1"`,
		},
		{
			name: "defined-hostname-does-not-err-2490",
			input: `
{
  "hosts": {
		"user1": "100.100.100.100",
  },
  "acls": [
    {
      "action": "accept",
      "src": [
        "user1"
      ],
      "dst": [
        "user1:*"
      ]
    }
  ]
}
`,
			want: &Policy{
				Hosts: Hosts{
					"user1": Prefix(mp("100.100.100.100/32")),
				},
				ACLs: []ACL{
					{
						Action: "accept",
						Sources: Aliases{
							hp("user1"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: hp("user1"),
								Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "autogroup:internet-in-dst-allowed",
			input: `
{
  "acls": [
    {
      "action": "accept",
      "src": [
        "10.0.0.1"
      ],
      "dst": [
        "autogroup:internet:*"
      ]
    }
  ]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action: "accept",
						Sources: Aliases{
							pp("10.0.0.1/32"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: new(AutoGroup("autogroup:internet")),
								Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "autogroup:internet-in-src-not-allowed",
			input: `
{
  "acls": [
    {
      "action": "accept",
      "src": [
        "autogroup:internet"
      ],
      "dst": [
        "10.0.0.1:*"
      ]
    }
  ]
}
`,
			wantErr: `autogroup:internet can only be used in ACL destinations`,
		},
		{
			name: "autogroup:internet-in-ssh-src-not-allowed",
			input: `
{
  "ssh": [
    {
      "action": "accept",
      "src": [
        "autogroup:internet"
      ],
      "dst": [
        "tag:test"
      ]
    }
  ]
}
`,
			wantErr: `tag not found: "tag:test"`,
		},
		{
			name: "autogroup:internet-in-ssh-dst-not-allowed",
			input: `
{
  "ssh": [
    {
      "action": "accept",
      "src": [
        "tag:test"
      ],
      "dst": [
        "autogroup:internet"
      ]
    }
  ]
}
`,
			wantErr: `[ssh] invalid dst "autogroup:internet"`,
		},
		{
			name: "ssh-basic",
			input: `
{
  "groups": {
    "group:admins": ["admin@example.com"]
  },
  "tagOwners": {
    "tag:servers": ["group:admins"]
  },
  "ssh": [
    {
      "action": "accept",
      "src": [
        "group:admins"
      ],
      "dst": [
        "tag:servers"
      ],
      "users": ["root", "admin"]
    }
  ]
}
`,
			want: &Policy{
				Groups: Groups{
					Group("group:admins"): []Username{Username("admin@example.com")},
				},
				TagOwners: TagOwners{
					Tag("tag:servers"): Owners{gp("group:admins")},
				},
				SSHs: []SSH{
					{
						Action: "accept",
						Sources: SSHSrcAliases{
							gp("group:admins"),
						},
						Destinations: SSHDstAliases{
							tp("tag:servers"),
						},
						Users: []SSHUser{
							SSHUser("root"),
							SSHUser("admin"),
						},
					},
				},
			},
		},
		{
			name: "ssh-with-tag-and-wildcard-user",
			input: `
{
  "tagOwners": {
    "tag:web": ["admin@example.com"],
    "tag:server": ["admin@example.com"]
  },
  "ssh": [
    {
      "action": "accept",
      "src": [
        "tag:web"
      ],
      "dst": [
        "tag:server"
      ],
      "users": ["*"]
    }
  ]
}
`,
			wantErr: `user "*" is not valid`,
		},
		{
			name: "ssh-with-check-period",
			input: `
{
  "groups": {
    "group:admins": ["admin@example.com"]
  },
  "ssh": [
    {
      "action": "check",
      "src": [
        "group:admins"
      ],
      "dst": [
        "autogroup:self"
      ],
      "users": ["root"],
      "checkPeriod": "24h"
    }
  ]
}
`,
			want: &Policy{
				Groups: Groups{
					Group("group:admins"): []Username{Username("admin@example.com")},
				},
				SSHs: []SSH{
					{
						Action: "check",
						Sources: SSHSrcAliases{
							gp("group:admins"),
						},
						Destinations: SSHDstAliases{
							agp("autogroup:self"),
						},
						Users: []SSHUser{
							SSHUser("root"),
						},
						CheckPeriod: &SSHCheckPeriod{Duration: 24 * time.Hour},
					},
				},
			},
		},
		{
			name: "group-must-be-defined-acl-src",
			input: `
{
  "acls": [
    {
      "action": "accept",
      "src": [
        "group:notdefined"
      ],
      "dst": [
        "autogroup:internet:*"
      ]
    }
  ]
}
`,
			wantErr: `group not found: "group:notdefined"`,
		},
		{
			name: "group-must-be-defined-acl-dst",
			input: `
{
  "acls": [
    {
      "action": "accept",
      "src": [
        "*"
      ],
      "dst": [
        "group:notdefined:*"
      ]
    }
  ]
}
`,
			wantErr: `group not found: "group:notdefined"`,
		},
		{
			name: "group-must-be-defined-acl-ssh-src",
			input: `
{
  "ssh": [
    {
      "action": "accept",
      "src": [
        "group:notdefined"
      ],
      "dst": [
        "user@"
      ]
    }
  ]
}
`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name: "group-must-be-defined-acl-tagOwner",
			input: `
{
  "tagOwners": {
    "tag:test": ["group:notdefined"],
  },
}
`,
			wantErr: `group not found: "group:notdefined"`,
		},
		{
			name: "group-must-be-defined-acl-autoapprover-route",
			input: `
{
  "autoApprovers": {
    "routes": {
      "10.0.0.0/16": ["group:notdefined"]
    }
  },
}
`,
			wantErr: `group not found: "group:notdefined"`,
		},
		{
			name: "group-must-be-defined-acl-autoapprover-exitnode",
			input: `
{
  "autoApprovers": {
    "exitNode": ["group:notdefined"]
   },
}
`,
			wantErr: `group not found: "group:notdefined"`,
		},
		{
			name: "tag-must-be-defined-acl-src",
			input: `
{
  "acls": [
    {
      "action": "accept",
      "src": [
        "tag:notdefined"
      ],
      "dst": [
        "autogroup:internet:*"
      ]
    }
  ]
}
`,
			wantErr: `tag not found: "tag:notdefined"`,
		},
		{
			name: "tag-must-be-defined-acl-dst",
			input: `
{
  "acls": [
    {
      "action": "accept",
      "src": [
        "*"
      ],
      "dst": [
        "tag:notdefined:*"
      ]
    }
  ]
}
`,
			wantErr: `tag not found: "tag:notdefined"`,
		},
		{
			name: "tag-must-be-defined-acl-ssh-src",
			input: `
{
  "ssh": [
    {
      "action": "accept",
      "src": [
        "tag:notdefined"
      ],
      "dst": [
        "user@"
      ]
    }
  ]
}
`,
			wantErr: `tag not found: "tag:notdefined"`,
		},
		{
			name: "tag-must-be-defined-acl-ssh-dst",
			input: `
{
  "groups": {
  	"group:defined": ["user@"],
  },
  "ssh": [
    {
      "action": "accept",
      "src": [
        "group:defined"
      ],
      "dst": [
        "tag:notdefined",
      ],
    }
  ]
}
`,
			wantErr: `tag not found: "tag:notdefined"`,
		},
		{
			name: "tag-must-be-defined-acl-autoapprover-route",
			input: `
{
  "autoApprovers": {
    "routes": {
      "10.0.0.0/16": ["tag:notdefined"]
    }
  },
}
`,
			wantErr: `tag not found: "tag:notdefined"`,
		},
		{
			name: "tag-must-be-defined-acl-autoapprover-exitnode",
			input: `
{
  "autoApprovers": {
    "exitNode": ["tag:notdefined"]
   },
}
`,
			wantErr: `tag not found: "tag:notdefined"`,
		},
		{
			name: "missing-dst-port-is-err",
			input: `
			{
  "acls": [
    {
      "action": "accept",
      "src": [
        "*"
      ],
      "dst": [
        "100.64.0.1"
      ]
    }
  ]
}
`,
			wantErr: `hostport must contain a colon`,
		},
		{
			name: "dst-port-zero-is-err",
			input: `
			{
  "acls": [
    {
      "action": "accept",
      "src": [
        "*"
      ],
      "dst": [
        "100.64.0.1:0"
      ]
    }
  ]
}
`,
			wantErr: `first port must be >0, or use '*' for wildcard`,
		},
		{
			name: "disallow-unsupported-fields",
			input: `
{
  // rules doesnt exists, we have "acls"
  "rules": [
  ]
}
`,
			wantErr: `unknown field: "rules"`,
		},
		{
			name: "disallow-unsupported-fields-nested",
			input: `
{
    "acls": [
        { "action": "accept", "BAD": ["FOO:BAR:FOO:BAR"], "NOT": ["BAD:BAD:BAD:BAD"] }
      ]
}
`,
			wantErr: `unknown field`,
		},
		{
			name: "invalid-group-name",
			input: `
{
  "groups": {
    "group:test": ["user@example.com"],
    "INVALID_GROUP_FIELD": ["user@example.com"]
  }
}
`,
			wantErr: `group must start with 'group:', got: "INVALID_GROUP_FIELD"`,
		},
		{
			name: "invalid-group-datatype",
			input: `
{
  "groups": {
    "group:test": ["user@example.com"],
    "group:invalid": "should fail"
  }
}
`,
			wantErr: `group value must be an array of users: group "group:invalid" got string: "should fail"`,
		},
		{
			name: "invalid-group-name-and-datatype-fails-on-name-first",
			input: `
{
  "groups": {
    "group:test": ["user@example.com"],
    "INVALID_GROUP_FIELD": "should fail"
  }
}
`,
			wantErr: `group must start with 'group:', got: "INVALID_GROUP_FIELD"`,
		},
		{
			name: "disallow-unsupported-fields-hosts-level",
			input: `
{
  "hosts": {
    "host1": "10.0.0.1",
    "INVALID_HOST_FIELD": "should fail"
  }
}
`,
			wantErr: `hostname contains invalid IP address: hostname "INVALID_HOST_FIELD" address "should fail"`,
		},
		{
			name: "disallow-unsupported-fields-tagowners-level",
			input: `
{
  "tagOwners": {
    "tag:test": ["user@example.com"],
    "INVALID_TAG_FIELD": "should fail"
  }
}
`,
			wantErr: `tag must start with 'tag:', got: "INVALID_TAG_FIELD"`,
		},
		{
			name: "disallow-unsupported-fields-acls-level",
			input: `
{
  "acls": [
    {
      "action": "accept",
      "proto": "tcp",
      "src": ["*"],
      "dst": ["*:*"],
      "INVALID_ACL_FIELD": "should fail"
    }
  ]
}
`,
			wantErr: `unknown field: "INVALID_ACL_FIELD"`,
		},
		{
			name: "disallow-unsupported-fields-ssh-level",
			input: `
{
  "ssh": [
    {
      "action": "accept",
      "src": ["user@example.com"],
      "dst": ["user@example.com"],
      "users": ["root"],
      "INVALID_SSH_FIELD": "should fail"
    }
  ]
}
`,
			wantErr: `unknown field: "INVALID_SSH_FIELD"`,
		},
		{
			name: "disallow-unsupported-fields-policy-level",
			input: `
{
  "acls": [
    {
      "action": "accept",
      "proto": "tcp",
      "src": ["*"],
      "dst": ["*:*"]
    }
  ],
  "INVALID_POLICY_FIELD": "should fail at policy level"
}
`,
			wantErr: `unknown field: "INVALID_POLICY_FIELD"`,
		},
		{
			name: "disallow-unsupported-fields-autoapprovers-level",
			input: `
{
  "autoApprovers": {
    "routes": {
      "10.0.0.0/8": ["user@example.com"]
    },
    "exitNode": ["user@example.com"],
    "INVALID_AUTO_APPROVER_FIELD": "should fail"
  }
}
`,
			wantErr: `unknown field: "INVALID_AUTO_APPROVER_FIELD"`,
		},
		// headscale-admin uses # in some field names to add metadata, so we will ignore
		// those to ensure it doesnt break.
		// https://github.com/GoodiesHQ/headscale-admin/blob/214a44a9c15c92d2b42383f131b51df10c84017c/src/lib/common/acl.svelte.ts#L38
		{
			name: "hash-fields-are-allowed-but-ignored",
			input: `
{
  "acls": [
    {
      "#ha-test": "SOME VALUE",
      "action": "accept",
      "src": [
        "10.0.0.1"
      ],
      "dst": [
        "autogroup:internet:*"
      ]
    }
  ]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action: "accept",
						Sources: Aliases{
							pp("10.0.0.1/32"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: new(AutoGroup("autogroup:internet")),
								Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "ssh-asterix-invalid-acl-input",
			input: `
{
	"ssh": [
		{
			"action": "accept",
			"src": [
				"user@example.com"
			],
			"dst": [
				"user@example.com"
			],
			"users": ["root"],
			"proto": "tcp"
		}
	]
}
`,
			wantErr: `unknown field: "proto"`,
		},
		{
			name: "protocol-wildcard-not-allowed",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "*",
			"src": ["*"],
			"dst": ["*:*"]
		}
	]
}
`,
			wantErr: `proto name "*" not known; use protocol number 0-255 or protocol name (icmp, tcp, udp, etc.)`,
		},
		{
			name: "protocol-case-insensitive-uppercase",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "ICMP",
			"src": ["*"],
			"dst": ["*:*"]
		}
	]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action:   "accept",
						Protocol: "icmp",
						Sources: Aliases{
							Wildcard,
						},
						Destinations: []AliasWithPorts{
							{
								Alias: Wildcard,
								Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "protocol-case-insensitive-mixed",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "IcmP",
			"src": ["*"],
			"dst": ["*:*"]
		}
	]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action:   "accept",
						Protocol: "icmp",
						Sources: Aliases{
							Wildcard,
						},
						Destinations: []AliasWithPorts{
							{
								Alias: Wildcard,
								Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "protocol-leading-zero-not-permitted",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "0",
			"src": ["*"],
			"dst": ["*:*"]
		}
	]
}
`,
			wantErr: `leading 0 not permitted in protocol number: "0"`,
		},
		{
			name: "protocol-empty-applies-to-tcp-udp-only",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"src": ["*"],
			"dst": ["*:80"]
		}
	]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action:   "accept",
						Protocol: "",
						Sources: Aliases{
							Wildcard,
						},
						Destinations: []AliasWithPorts{
							{
								Alias: Wildcard,
								Ports: []tailcfg.PortRange{{First: 80, Last: 80}},
							},
						},
					},
				},
			},
		},
		{
			name: "protocol-icmp-with-specific-port-not-allowed",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "icmp",
			"src": ["*"],
			"dst": ["*:80"]
		}
	]
}
`,
			wantErr: `protocol does not support specific ports: "icmp", only "*" is allowed`,
		},
		{
			name: "protocol-icmp-with-wildcard-port-allowed",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "icmp",
			"src": ["*"],
			"dst": ["*:*"]
		}
	]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action:   "accept",
						Protocol: "icmp",
						Sources: Aliases{
							Wildcard,
						},
						Destinations: []AliasWithPorts{
							{
								Alias: Wildcard,
								Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "protocol-gre-with-specific-port-not-allowed",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "gre",
			"src": ["*"],
			"dst": ["*:443"]
		}
	]
}
`,
			wantErr: `protocol does not support specific ports: "gre", only "*" is allowed`,
		},
		{
			name: "protocol-tcp-with-specific-port-allowed",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "tcp",
			"src": ["*"],
			"dst": ["*:80"]
		}
	]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action:   "accept",
						Protocol: "tcp",
						Sources: Aliases{
							Wildcard,
						},
						Destinations: []AliasWithPorts{
							{
								Alias: Wildcard,
								Ports: []tailcfg.PortRange{{First: 80, Last: 80}},
							},
						},
					},
				},
			},
		},
		{
			name: "protocol-udp-with-specific-port-allowed",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "udp",
			"src": ["*"],
			"dst": ["*:53"]
		}
	]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action:   "accept",
						Protocol: "udp",
						Sources: Aliases{
							Wildcard,
						},
						Destinations: []AliasWithPorts{
							{
								Alias: Wildcard,
								Ports: []tailcfg.PortRange{{First: 53, Last: 53}},
							},
						},
					},
				},
			},
		},
		{
			name: "protocol-sctp-with-specific-port-allowed",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "sctp",
			"src": ["*"],
			"dst": ["*:9000"]
		}
	]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action:   "accept",
						Protocol: "sctp",
						Sources: Aliases{
							Wildcard,
						},
						Destinations: []AliasWithPorts{
							{
								Alias: Wildcard,
								Ports: []tailcfg.PortRange{{First: 9000, Last: 9000}},
							},
						},
					},
				},
			},
		},
		{
			name: "tags-can-own-other-tags",
			input: `
{
  "tagOwners": {
    "tag:bigbrother": [],
    "tag:smallbrother": ["tag:bigbrother"],
  },
  "acls": [
    {
      "action": "accept",
      "proto": "tcp",
      "src": ["*"],
      "dst": ["tag:smallbrother:9000"]
    }
  ]
}
`,
			want: &Policy{
				TagOwners: TagOwners{
					Tag("tag:bigbrother"):   {},
					Tag("tag:smallbrother"): {new(Tag("tag:bigbrother"))},
				},
				ACLs: []ACL{
					{
						Action:   "accept",
						Protocol: "tcp",
						Sources: Aliases{
							Wildcard,
						},
						Destinations: []AliasWithPorts{
							{
								Alias: new(Tag("tag:smallbrother")),
								Ports: []tailcfg.PortRange{{First: 9000, Last: 9000}},
							},
						},
					},
				},
			},
		},
		{
			name: "tag-owner-references-undefined-tag",
			input: `
{
  "tagOwners": {
    "tag:child": ["tag:nonexistent"],
  },
}
`,
			wantErr: `tagOwners["tag:child"]: "tag:nonexistent": does not exist`,
		},
		// SSH source/destination validation tests (#3009, #3010)
		{
			name: "ssh-check-tag-src-rejected",
			input: `
{
  "tagOwners": {"tag:client": ["admin@"], "tag:server": ["admin@"]},
  "ssh": [{
    "action": "check",
    "src": ["admin@", "tag:client"],
    "dst": ["tag:server"],
    "users": ["root"]
  }]
}
`,
			wantErr: `[ssh] "check" action does not support tags in src`,
		},
		{
			name: "ssh-check-autogroup-tagged-src-rejected",
			input: `
{
  "tagOwners": {"tag:server": ["admin@"]},
  "ssh": [{
    "action": "check",
    "src": ["admin@", "autogroup:tagged"],
    "dst": ["tag:server"],
    "users": ["root"]
  }]
}
`,
			wantErr: `[ssh] "check" action does not support tags in src`,
		},
		{
			name: "ssh-tag-to-user-rejected",
			input: `
{
  "tagOwners": {"tag:server": ["admin@"]},
  "ssh": [{
    "action": "accept",
    "src": ["tag:server"],
    "dst": ["admin@"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name: "ssh-autogroup-tagged-to-user-rejected",
			input: `
{
  "ssh": [{
    "action": "accept",
    "src": ["autogroup:tagged"],
    "dst": ["admin@"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name: "ssh-tag-to-autogroup-self-rejected",
			input: `
{
  "tagOwners": {"tag:server": ["admin@"]},
  "ssh": [{
    "action": "accept",
    "src": ["tag:server"],
    "dst": ["autogroup:self"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			wantErr: `[ssh] "tag:server" is not allowed in src for autogroup:self`,
		},
		{
			name: "ssh-group-to-user-rejected",
			input: `
{
  "groups": {"group:admins": ["admin@", "user1@"]},
  "ssh": [{
    "action": "accept",
    "src": ["group:admins"],
    "dst": ["admin@"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name: "ssh-same-user-to-user-allowed",
			input: `
{
  "ssh": [{
    "action": "accept",
    "src": ["admin@"],
    "dst": ["admin@"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			want: &Policy{
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{up("admin@")},
						Destinations: SSHDstAliases{up("admin@")},
						Users:        []SSHUser{SSHUser(AutoGroupNonRoot)},
					},
				},
			},
		},
		{
			name: "ssh-group-to-autogroup-self-allowed",
			input: `
{
  "groups": {"group:admins": ["admin@", "user1@"]},
  "ssh": [{
    "action": "accept",
    "src": ["group:admins"],
    "dst": ["autogroup:self"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			want: &Policy{
				Groups: Groups{
					Group("group:admins"): []Username{
						Username("admin@"),
						Username("user1@"),
					},
				},
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{gp("group:admins")},
						Destinations: SSHDstAliases{agp("autogroup:self")},
						Users:        []SSHUser{SSHUser(AutoGroupNonRoot)},
					},
				},
			},
		},
		{
			name: "ssh-autogroup-tagged-to-autogroup-member-rejected",
			input: `
{
  "ssh": [{
    "action": "accept",
    "src": ["autogroup:tagged"],
    "dst": ["autogroup:member"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			wantErr: `[ssh] invalid dst "autogroup:member"`,
		},
		{
			name: "ssh-autogroup-tagged-to-autogroup-tagged-allowed",
			input: `
{
  "ssh": [{
    "action": "accept",
    "src": ["autogroup:tagged"],
    "dst": ["autogroup:tagged"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			want: &Policy{
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{agp("autogroup:tagged")},
						Destinations: SSHDstAliases{agp("autogroup:tagged")},
						Users:        []SSHUser{SSHUser(AutoGroupNonRoot)},
					},
				},
			},
		},
		{
			name: "ssh-wildcard-destination-rejected",
			input: `
{
  "groups": {"group:admins": ["admin@"]},
  "ssh": [{
    "action": "accept",
    "src": ["group:admins"],
    "dst": ["*"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			wantErr: `[ssh] invalid dst "*"`,
		},
		{
			name: "ssh-group-to-tag-allowed",
			input: `
{
  "tagOwners": {"tag:server": ["admin@"]},
  "groups": {"group:admins": ["admin@"]},
  "ssh": [{
    "action": "accept",
    "src": ["group:admins"],
    "dst": ["tag:server"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			want: &Policy{
				TagOwners: TagOwners{
					Tag("tag:server"): Owners{up("admin@")},
				},
				Groups: Groups{
					Group("group:admins"): []Username{Username("admin@")},
				},
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{gp("group:admins")},
						Destinations: SSHDstAliases{tp("tag:server")},
						Users:        []SSHUser{SSHUser(AutoGroupNonRoot)},
					},
				},
			},
		},
		{
			name: "ssh-user-to-tag-allowed",
			input: `
{
  "tagOwners": {"tag:server": ["admin@"]},
  "ssh": [{
    "action": "accept",
    "src": ["admin@"],
    "dst": ["tag:server"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			want: &Policy{
				TagOwners: TagOwners{
					Tag("tag:server"): Owners{up("admin@")},
				},
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{up("admin@")},
						Destinations: SSHDstAliases{tp("tag:server")},
						Users:        []SSHUser{SSHUser(AutoGroupNonRoot)},
					},
				},
			},
		},
		{
			name: "ssh-autogroup-member-to-autogroup-tagged-allowed",
			input: `
{
  "ssh": [{
    "action": "accept",
    "src": ["autogroup:member"],
    "dst": ["autogroup:tagged"],
    "users": ["autogroup:nonroot"]
  }]
}
`,
			want: &Policy{
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{agp("autogroup:member")},
						Destinations: SSHDstAliases{agp("autogroup:tagged")},
						Users:        []SSHUser{SSHUser(AutoGroupNonRoot)},
					},
				},
			},
		},
		// Issue #2754: IPv6 addresses with brackets in ACL destinations.
		{
			name: "2754-bracketed-ipv6-single-port",
			input: `
{
	"acls": [{
		"action": "accept",
		"src": ["alice@"],
		"dst": ["[fd7a:115c:a1e0::87e1]:443"]
	}]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action: "accept",
						Sources: Aliases{
							up("alice@"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: pp("fd7a:115c:a1e0::87e1/128"),
								Ports: []tailcfg.PortRange{{First: 443, Last: 443}},
							},
						},
					},
				},
			},
		},
		{
			name: "ssh-localpart-valid",
			input: `
{
  "tagOwners": {"tag:prod": ["admin@"]},
  "ssh": [{
    "action": "accept",
    "src": ["autogroup:member"],
    "dst": ["tag:prod"],
    "users": ["localpart:*@example.com"]
  }]
}
`,
			want: &Policy{
				TagOwners: TagOwners{
					Tag("tag:prod"): Owners{up("admin@")},
				},
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{agp("autogroup:member")},
						Destinations: SSHDstAliases{tp("tag:prod")},
						Users:        []SSHUser{SSHUser("localpart:*@example.com")},
					},
				},
			},
		},
		{
			name: "2754-bracketed-ipv6-multiple-ports",
			input: `
{
	"acls": [{
		"action": "accept",
		"src": ["alice@"],
		"dst": ["[fd7a:115c:a1e0::87e1]:80,443"]
	}]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action: "accept",
						Sources: Aliases{
							up("alice@"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: pp("fd7a:115c:a1e0::87e1/128"),
								Ports: []tailcfg.PortRange{
									{First: 80, Last: 80},
									{First: 443, Last: 443},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "ssh-localpart-with-other-users",
			input: `
{
  "tagOwners": {"tag:prod": ["admin@"]},
  "ssh": [{
    "action": "accept",
    "src": ["autogroup:member"],
    "dst": ["tag:prod"],
    "users": ["localpart:*@example.com", "root", "autogroup:nonroot"]
  }]
}
`,
			want: &Policy{
				TagOwners: TagOwners{
					Tag("tag:prod"): Owners{up("admin@")},
				},
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{agp("autogroup:member")},
						Destinations: SSHDstAliases{tp("tag:prod")},
						Users: []SSHUser{
							SSHUser("localpart:*@example.com"),
							"root",
							SSHUser(AutoGroupNonRoot),
						},
					},
				},
			},
		},
		{
			name: "2754-bracketed-ipv6-wildcard-port",
			input: `
{
	"acls": [{
		"action": "accept",
		"src": ["alice@"],
		"dst": ["[fd7a:115c:a1e0::87e1]:*"]
	}]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action: "accept",
						Sources: Aliases{
							up("alice@"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: pp("fd7a:115c:a1e0::87e1/128"),
								Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "2754-bracketed-ipv6-cidr-inside-rejected",
			input: `
{
	"acls": [{
		"action": "accept",
		"src": ["alice@"],
		"dst": ["[fd7a:115c:a1e0::/48]:443"]
	}]
}
`,
			wantErr: "square brackets are only valid around IPv6 addresses",
		},
		{
			name: "2754-bracketed-ipv6-port-range",
			input: `
{
	"acls": [{
		"action": "accept",
		"src": ["alice@"],
		"dst": ["[::1]:80-443"]
	}]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action: "accept",
						Sources: Aliases{
							up("alice@"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: pp("::1/128"),
								Ports: []tailcfg.PortRange{{First: 80, Last: 443}},
							},
						},
					},
				},
			},
		},
		{
			name: "2754-bracketed-ipv6-cidr-outside-brackets",
			input: `
{
	"acls": [{
		"action": "accept",
		"src": ["alice@"],
		"dst": ["[fd7a:115c:a1e0::2905]/128:80,443"]
	}]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action: "accept",
						Sources: Aliases{
							up("alice@"),
						},
						Destinations: []AliasWithPorts{
							{
								Alias: pp("fd7a:115c:a1e0::2905/128"),
								Ports: []tailcfg.PortRange{
									{First: 80, Last: 80},
									{First: 443, Last: 443},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "2754-bracketed-ipv4-rejected",
			input: `
{
	"acls": [{
		"action": "accept",
		"src": ["alice@"],
		"dst": ["[192.168.1.1]:80"]
	}]
}
`,
			wantErr: "square brackets are only valid around IPv6 addresses",
		},
		{
			name: "2754-bracketed-hostname-rejected",
			input: `
{
	"acls": [{
		"action": "accept",
		"src": ["alice@"],
		"dst": ["[my-hostname]:80"]
	}]
}
`,
			wantErr: "square brackets are only valid around IPv6 addresses",
		},
		// Non-canonical `localpart:` strings flow through as literal
		// user names per SaaS behaviour — captured in
		// ssh-malformed-user-localpart-{no-at,no-glob,no-domain}.
		{
			name: "ssh-localpart-non-canonical-no-at-sign",
			input: `
{
  "tagOwners": {"tag:prod": ["admin@"]},
  "ssh": [{
    "action": "accept",
    "src": ["autogroup:member"],
    "dst": ["tag:prod"],
    "users": ["localpart:foo"]
  }]
}
`,
			want: &Policy{
				TagOwners: TagOwners{
					Tag("tag:prod"): Owners{new(Username("admin@"))},
				},
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{agp("autogroup:member")},
						Destinations: SSHDstAliases{tp("tag:prod")},
						Users:        []SSHUser{SSHUser("localpart:foo")},
					},
				},
			},
		},
		{
			name: "ssh-localpart-non-canonical-non-wildcard",
			input: `
{
  "tagOwners": {"tag:prod": ["admin@"]},
  "ssh": [{
    "action": "accept",
    "src": ["autogroup:member"],
    "dst": ["tag:prod"],
    "users": ["localpart:alice@example.com"]
  }]
}
`,
			want: &Policy{
				TagOwners: TagOwners{
					Tag("tag:prod"): Owners{new(Username("admin@"))},
				},
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{agp("autogroup:member")},
						Destinations: SSHDstAliases{tp("tag:prod")},
						Users:        []SSHUser{SSHUser("localpart:alice@example.com")},
					},
				},
			},
		},
		{
			name: "ssh-localpart-non-canonical-empty-domain",
			input: `
{
  "tagOwners": {"tag:prod": ["admin@"]},
  "ssh": [{
    "action": "accept",
    "src": ["autogroup:member"],
    "dst": ["tag:prod"],
    "users": ["localpart:*@"]
  }]
}
`,
			want: &Policy{
				TagOwners: TagOwners{
					Tag("tag:prod"): Owners{new(Username("admin@"))},
				},
				SSHs: []SSH{
					{
						Action:       "accept",
						Sources:      SSHSrcAliases{agp("autogroup:member")},
						Destinations: SSHDstAliases{tp("tag:prod")},
						Users:        []SSHUser{SSHUser("localpart:*@")},
					},
				},
			},
		},
		// A test entry with neither accept nor deny asserts nothing
		// and is silently accepted today. Tailscale rejects the policy.
		{
			name: "tests-empty-assertions",
			input: `
{
	"acls": [
		{"action": "accept", "src": ["*"], "dst": ["*:22"]}
	],
	"tests": [
		{"src": "*"}
	]
}
`,
			wantErr: `test entry must have at least one of "accept" or "deny"`,
		},
		// Tests can only describe connection-oriented reachability, so
		// proto must be tcp, udp, sctp, or empty. Tailscale rejects
		// proto=icmp on a test entry even though icmp is valid in rules.
		{
			name: "tests-proto-icmp-not-allowed",
			input: `
{
	"acls": [
		{"action": "accept", "proto": "icmp", "src": ["*"], "dst": ["*:*"]}
	],
	"tests": [
		{"src": "*", "proto": "icmp", "accept": ["*:*"]}
	]
}
`,
			wantErr: `test protocol must be tcp, udp, sctp, or empty`,
		},
		// A test asserts one connection attempt to one specific port.
		// Port ranges, lists, and wildcards conflate multiple attempts
		// and have no single answer; Tailscale rejects them in tests.
		{
			name: "tests-dst-port-range-not-allowed",
			input: `
{
	"acls": [
		{"action": "accept", "src": ["*"], "dst": ["*:8000-8100"]}
	],
	"tests": [
		{"src": "*", "accept": ["*:8000-8100"]}
	]
}
`,
			wantErr: `test destination port must be a single port`,
		},
		// autogroup:internet is delivered via exit-node AllowedIPs, not
		// packet-filter rules, so reachability to it has no meaning in
		// the filter model used by tests. Tailscale rejects it in
		// test destinations even though it is valid in rule destinations.
		{
			name: "tests-dst-autogroup-internet-not-allowed",
			input: `
{
	"tagOwners": {
		"tag:client": ["admin@example.com"]
	},
	"acls": [
		{"action": "accept", "src": ["tag:client"], "dst": ["autogroup:internet:*"]}
	],
	"tests": [
		{"src": "tag:client", "deny": ["autogroup:internet:*"]}
	]
}
`,
			wantErr: `autogroup:internet not valid as a test destination`,
		},
		// A test asserts one connection attempt to one specific host.
		// Tailscale rejects raw `/N` notation in test dsts even when
		// the prefix is `/32` — the alias parser distinguishes a bare
		// IP literal from an explicit single-host CIDR even though
		// they cover the same address.
		{
			name: "tests-dst-cidr-prefix32-not-allowed",
			input: `
{
	"tagOwners": {
		"tag:client": ["admin@example.com"]
	},
	"acls": [
		{"action": "accept", "src": ["tag:client"], "dst": ["100.64.0.16/32:22"]}
	],
	"tests": [
		{"src": "tag:client", "accept": ["100.64.0.16/32:22"]}
	]
}
`,
			wantErr: `test destination must be a single host, not a CIDR range`,
		},
		// Multi-host prefixes in test dsts are rejected for the same
		// reason port ranges are: the assertion has no single answer
		// once the prefix covers more than one host.
		{
			name: "tests-dst-cidr-multi-host-not-allowed",
			input: `
{
	"tagOwners": {
		"tag:client": ["admin@example.com"]
	},
	"acls": [
		{"action": "accept", "src": ["tag:client"], "dst": ["10.0.0.0/8:22"]}
	],
	"tests": [
		{"src": "tag:client", "accept": ["10.0.0.0/8:22"]}
	]
}
`,
			wantErr: `test destination must be a single host, not a CIDR range`,
		},
		// hosts: aliases with a multi-host RHS are rejected after
		// resolution. The alias text has no slash but the alias still
		// resolves to a range, which is the rule SaaS enforces.
		{
			name: "tests-dst-host-alias-cidr-not-allowed",
			input: `
{
	"tagOwners": {
		"tag:client": ["admin@example.com"]
	},
	"hosts": {
		"internal": "10.0.0.0/8"
	},
	"acls": [
		{"action": "accept", "src": ["tag:client"], "dst": ["internal:22"]}
	],
	"tests": [
		{"src": "tag:client", "accept": ["internal:22"]}
	]
}
`,
			wantErr: `test destination must be a single host, not a CIDR range`,
		},
		// Tailscale accepts numeric IANA protocol form ("6", "17",
		// "132") wherever the named form is allowed, including with
		// specific ports. validateProtocolPortCompatibility today only
		// recognises the named constants and rejects the numeric form.
		{
			name: "protocol-numeric-tcp-with-specific-port-allowed",
			input: `
{
	"acls": [
		{
			"action": "accept",
			"proto": "6",
			"src": ["*"],
			"dst": ["*:443"]
		}
	]
}
`,
			want: &Policy{
				ACLs: []ACL{
					{
						Action:   "accept",
						Protocol: "tcp",
						Sources: Aliases{
							Wildcard,
						},
						Destinations: []AliasWithPorts{
							{
								Alias: Wildcard,
								Ports: []tailcfg.PortRange{{First: 443, Last: 443}},
							},
						},
					},
				},
			},
		},
	}

	cmps := append(
		util.Comparers,
		cmp.Comparer(func(x, y Prefix) bool {
			return x == y
		}),
		cmpopts.IgnoreUnexported(Policy{}),
	)

	// For round-trip testing, we'll normalize the policies before comparing

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test unmarshalling
			policy, err := unmarshalPolicy([]byte(tt.input))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unmarshalling: got %v; want no error", err)
				}
			} else {
				if err == nil {
					t.Fatalf("unmarshalling: got nil; want error %q", tt.wantErr)
				} else if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("unmarshalling: got err %v; want error %q", err, tt.wantErr)
				}

				requireSentences(t, []byte(tt.input), err)

				return // Skip the rest of the test if we expected an error
			}

			if diff := cmp.Diff(tt.want, policy, cmps...); diff != "" {
				t.Fatalf("unexpected policy (-want +got):\n%s", diff)
			}

			// Test round-trip marshalling/unmarshalling
			if policy != nil {
				// Marshal the policy back to JSON
				marshalled, err := json.MarshalIndent(policy, "", "  ")
				if err != nil {
					t.Fatalf("marshalling: %v", err)
				}

				// Unmarshal it again
				roundTripped, err := unmarshalPolicy(marshalled)
				if err != nil {
					t.Fatalf("round-trip unmarshalling: %v", err)
				}

				// Add EquateEmpty to handle nil vs empty maps/slices
				roundTripCmps := append(
					cmps,
					cmpopts.EquateEmpty(),
					cmpopts.IgnoreUnexported(Policy{}),
				)

				// Compare using the enhanced comparers for round-trip testing
				if diff := cmp.Diff(policy, roundTripped, roundTripCmps...); diff != "" {
					t.Fatalf("round trip policy (-original +roundtripped):\n%s", diff)
				}
			}
		})
	}
}

func TestUnmarshalPolicyCommentsMatchPlainJSON(t *testing.T) {
	const plain = `{
		"groups": {"group:admins": ["admin@example.com"]},
		"hosts": {"db": "100.64.0.10"},
		"acls": [{"action": "accept", "src": ["group:admins"], "dst": ["db:5432"]}]
	}`

	want, err := unmarshalPolicy([]byte(plain))
	require.NoError(t, err)

	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{
			name:  "plain json",
			input: plain,
		},
		{
			name: "line comments",
			input: `{
				// people allowed to reach the database
				"groups": {"group:admins": ["admin@example.com"]}, // on-call rota
				"hosts": {"db": "100.64.0.10"},
				// postgres only
				"acls": [{"action": "accept", "src": ["group:admins"], "dst": ["db:5432"]}]
			}`,
		},
		{
			name: "block comments",
			input: `/* production policy */
			{
				"groups": {"group:admins": [/* lead */ "admin@example.com"]},
				"hosts": {"db": "100.64.0.10"},
				/*
				  postgres only
				*/
				"acls": [{"action": "accept", "src": ["group:admins"], "dst": ["db:5432"]}]
			}`,
		},
		{
			name: "trailing commas",
			input: `{
				"groups": {"group:admins": ["admin@example.com",],},
				"hosts": {"db": "100.64.0.10",},
				"acls": [{"action": "accept", "src": ["group:admins",], "dst": ["db:5432",],},],
			}`,
		},
		{
			name: "comments and trailing commas mixed",
			input: `{
				"groups": {
					"group:admins": [
						"admin@example.com", // lead
					],
				},
				/* inventory */
				"hosts": {"db": "100.64.0.10",},
				"acls": [
					{"action": "accept", "src": ["group:admins"], "dst": ["db:5432"]}, // postgres
				],
			}`,
		},
		{
			name:    "unterminated block comment",
			input:   `{"acls": [] /* never closed`,
			wantErr: "parsing HuJSON",
		},
	}

	cmps := append(
		util.Comparers,
		cmp.Comparer(func(x, y Prefix) bool {
			return x == y
		}),
		cmpopts.IgnoreUnexported(Policy{}),
	)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := unmarshalPolicy([]byte(tt.input))
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				requireSentences(t, []byte(tt.input), err)

				return
			}

			require.NoError(t, err)

			if diff := cmp.Diff(want, got, cmps...); diff != "" {
				t.Errorf("unmarshalPolicy mismatch (-plain +commented):\n%s", diff)
			}
		})
	}
}

func gp(s string) *Group          { return new(Group(s)) }
func up(s string) *Username       { return new(Username(s)) }
func hp(s string) *Host           { return new(Host(s)) }
func tp(s string) *Tag            { return new(Tag(s)) }
func agp(s string) *AutoGroup     { return new(AutoGroup(s)) }
func mp(pref string) netip.Prefix { return netip.MustParsePrefix(pref) }
func ap(addr string) *netip.Addr  { return new(netip.MustParseAddr(addr)) }
func pp(pref string) *Prefix      { return new(Prefix(mp(pref))) }
func p(pref string) Prefix        { return Prefix(mp(pref)) }

func TestResolveUserDomainUsesCurrentUsers(t *testing.T) {
	const allowed = "alice@allowed.example"

	tests := []struct {
		name      string
		email     string
		nodeUser  *types.User
		tags      []string
		omitUsers bool
		omitKey   bool
		twoUsers  bool
		want      bool
	}{
		{
			name:     "current user revoked",
			email:    "alice@removed.example",
			nodeUser: &types.User{ID: 1, Email: allowed},
		},
		{
			name:     "current user joined",
			email:    allowed,
			nodeUser: &types.User{ID: 1, Email: "alice@removed.example"},
			want:     true,
		},
		{
			name:     "current user unchanged",
			email:    allowed,
			nodeUser: &types.User{ID: 1, Email: allowed},
			want:     true,
		},
		{
			name:     "second matching user",
			email:    allowed,
			nodeUser: &types.User{ID: 2},
			twoUsers: true,
			want:     true,
		},
		{
			name:     "association without foreign key",
			email:    allowed,
			nodeUser: &types.User{ID: 1},
			omitKey:  true,
			want:     true,
		},
		{
			name:     "cleared email",
			nodeUser: &types.User{ID: 1, Email: allowed},
		},
		{
			name:     "malformed email",
			email:    "alice.allowed.example",
			nodeUser: &types.User{ID: 1, Email: allowed},
		},
		{
			name:     "case folded domain",
			email:    "alice@ALLOWED.EXAMPLE",
			nodeUser: &types.User{ID: 1},
			want:     true,
		},
		{
			name:     "domain suffix",
			email:    "alice@allowed.example.evil",
			nodeUser: &types.User{ID: 1, Email: allowed},
		},
		{
			name:     "domain prefix",
			email:    "alice@notallowed.example",
			nodeUser: &types.User{ID: 1, Email: allowed},
		},
		{
			name:      "user missing from current list",
			omitUsers: true,
			nodeUser:  &types.User{ID: 1, Email: allowed},
		},
		{
			name:     "different user ID",
			email:    allowed,
			nodeUser: &types.User{ID: 2, Email: allowed},
		},
		{
			name:  "unhydrated owner",
			email: allowed,
		},
		{
			name:     "tagged node",
			email:    allowed,
			nodeUser: &types.User{ID: 1, Email: allowed},
			tags:     []string{"tag:server"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			users := types.Users{{ID: 1, Name: allowed, Email: tt.email}}
			if tt.twoUsers {
				users = append(users, types.User{ID: 2, Email: allowed})
			}

			if tt.omitUsers {
				users = nil
			}

			userID := new(uint(1))
			if tt.omitKey {
				userID = nil
			}

			nodes := types.Nodes{
				{
					ID:     1,
					IPv4:   ap("100.64.0.1"),
					UserID: userID,
					User:   tt.nodeUser,
					Tags:   tt.tags,
				},
			}
			token := Username("user:*@allowed.example")
			addresses, err := token.Resolve(nil, users, nodes.ViewSlice())
			require.NoError(t, err)

			var want []netip.Prefix
			if tt.want {
				want = []netip.Prefix{mp("100.64.0.1/32")}
			}

			require.ElementsMatch(t, want, addresses.Prefixes())
		})
	}
}

func TestResolvePolicy(t *testing.T) {
	users := map[string]types.User{
		"testuser":   {ID: 1, Name: "testuser"},
		"groupuser":  {ID: 2, Name: "groupuser"},
		"groupuser1": {ID: 3, Name: "groupuser1"},
		"groupuser2": {ID: 4, Name: "groupuser2"},
		"notme":      {ID: 5, Name: "notme"},
		"testuser2":  {ID: 6, Name: "testuser2"},
	}

	tests := []struct {
		name      string
		nodes     types.Nodes
		pol       *Policy
		toResolve Alias
		want      []netip.Prefix
		wantErr   string
	}{
		{
			name:      "prefix",
			toResolve: pp("100.100.101.101/32"),
			want:      []netip.Prefix{mp("100.100.101.101/32")},
		},
		{
			name: "host",
			pol: &Policy{
				Hosts: Hosts{
					"testhost": p("100.100.101.102/32"),
				},
			},
			toResolve: hp("testhost"),
			want:      []netip.Prefix{mp("100.100.101.102/32")},
		},
		{
			name:      "username",
			toResolve: new(Username("testuser@")),
			nodes: types.Nodes{
				// Not matching other user
				{
					User: new(users["notme"]),
					IPv4: ap("100.100.101.1"),
				},
				// Not matching forced tags
				{
					User: new(users["testuser"]),
					Tags: []string{"tag:anything"},
					IPv4: ap("100.100.101.2"),
				},
				// not matching because it's tagged (tags copied from AuthKey)
				{
					User: new(users["testuser"]),
					Tags: []string{"alsotagged"},
					IPv4: ap("100.100.101.3"),
				},
				{
					User: new(users["testuser"]),
					IPv4: ap("100.100.101.103"),
				},
				{
					User: new(users["testuser"]),
					IPv4: ap("100.100.101.104"),
				},
			},
			want: []netip.Prefix{mp("100.100.101.103/32"), mp("100.100.101.104/32")},
		},
		{
			name:      "group",
			toResolve: new(Group("group:testgroup")),
			nodes: types.Nodes{
				// Not matching other user
				{
					User: new(users["notme"]),
					IPv4: ap("100.100.101.4"),
				},
				// Not matching forced tags
				{
					User: new(users["groupuser"]),
					Tags: []string{"tag:anything"},
					IPv4: ap("100.100.101.5"),
				},
				// not matching because it's tagged (tags copied from AuthKey)
				{
					User: new(users["groupuser"]),
					Tags: []string{"tag:alsotagged"},
					IPv4: ap("100.100.101.6"),
				},
				{
					User: new(users["groupuser"]),
					IPv4: ap("100.100.101.203"),
				},
				{
					User: new(users["groupuser"]),
					IPv4: ap("100.100.101.204"),
				},
			},
			pol: &Policy{
				Groups: Groups{
					"group:testgroup":  Usernames{"groupuser"},
					"group:othergroup": Usernames{"notmetoo"},
				},
			},
			want: []netip.Prefix{mp("100.100.101.203/32"), mp("100.100.101.204/32")},
		},
		{
			name:      "tag",
			toResolve: tp("tag:test"),
			nodes: types.Nodes{
				// Not matching other user
				{
					User: new(users["notme"]),
					IPv4: ap("100.100.101.9"),
				},
				// Not matching forced tags
				{
					Tags: []string{"tag:anything"},
					IPv4: ap("100.100.101.10"),
				},
				// not matching pak tag
				{
					AuthKey: &types.Credential{
						Tags: []string{"tag:alsotagged"},
					},
					IPv4: ap("100.100.101.11"),
				},
				// Not matching forced tags
				{
					Tags: []string{"tag:test"},
					IPv4: ap("100.100.101.234"),
				},
				// matching tag (tags copied from AuthKey during registration)
				{
					Tags: []string{"tag:test"},
					IPv4: ap("100.100.101.239"),
				},
			},
			// TODO(kradalby): tests handling TagOwners + hostinfo
			pol:  &Policy{},
			want: []netip.Prefix{mp("100.100.101.234/32"), mp("100.100.101.239/32")},
		},
		{
			name:      "tag-owned-by-tag-call-child",
			toResolve: tp("tag:smallbrother"),
			pol: &Policy{
				TagOwners: TagOwners{
					Tag("tag:bigbrother"):   {},
					Tag("tag:smallbrother"): {new(Tag("tag:bigbrother"))},
				},
			},
			nodes: types.Nodes{
				// Should not match as we resolve the "child" tag.
				{
					Tags: []string{"tag:bigbrother"},
					IPv4: ap("100.100.101.234"),
				},
				// Should match.
				{
					Tags: []string{"tag:smallbrother"},
					IPv4: ap("100.100.101.239"),
				},
			},
			want: []netip.Prefix{mp("100.100.101.239/32")},
		},
		{
			name:      "tag-owned-by-tag-call-parent",
			toResolve: tp("tag:bigbrother"),
			pol: &Policy{
				TagOwners: TagOwners{
					Tag("tag:bigbrother"):   {},
					Tag("tag:smallbrother"): {new(Tag("tag:bigbrother"))},
				},
			},
			nodes: types.Nodes{
				// Should match - we are resolving "tag:bigbrother" which this node has.
				{
					Tags: []string{"tag:bigbrother"},
					IPv4: ap("100.100.101.234"),
				},
				// Should not match - this node has "tag:smallbrother", not the tag we're resolving.
				{
					Tags: []string{"tag:smallbrother"},
					IPv4: ap("100.100.101.239"),
				},
			},
			want: []netip.Prefix{mp("100.100.101.234/32")},
		},
		{
			name:      "empty-policy",
			toResolve: pp("100.100.101.101/32"),
			pol:       &Policy{},
			want:      []netip.Prefix{mp("100.100.101.101/32")},
		},
		{
			name:      "invalid-host",
			toResolve: hp("invalidhost"),
			pol: &Policy{
				Hosts: Hosts{
					"testhost": p("100.100.101.102/32"),
				},
			},
			wantErr: `resolving host: "invalidhost"`,
		},
		{
			name:      "multiple-groups",
			toResolve: new(Group("group:testgroup")),
			nodes: types.Nodes{
				{
					User: new(users["groupuser1"]),
					IPv4: ap("100.100.101.203"),
				},
				{
					User: new(users["groupuser2"]),
					IPv4: ap("100.100.101.204"),
				},
			},
			pol: &Policy{
				Groups: Groups{
					"group:testgroup": Usernames{"groupuser1@", "groupuser2@"},
				},
			},
			want: []netip.Prefix{mp("100.100.101.203/32"), mp("100.100.101.204/32")},
		},
		{
			name:      "autogroup-internet",
			toResolve: agp("autogroup:internet"),
			want:      util.TheInternet().Prefixes(),
		},
		{
			// Unregistered users resolve to nothing, without an error (#3513).
			name:      "invalid-username",
			toResolve: new(Username("invaliduser@")),
			nodes: types.Nodes{
				{
					User: new(users["testuser"]),
					IPv4: ap("100.100.101.103"),
				},
			},
		},
		{
			// One unregistered member must not void the group (#3513).
			name:      "group-with-unregistered-member",
			toResolve: new(Group("group:testgroup")),
			nodes: types.Nodes{
				{
					User: new(users["groupuser"]),
					IPv4: ap("100.100.101.203"),
				},
			},
			pol: &Policy{
				Groups: Groups{
					"group:testgroup": Usernames{"groupuser@", "invaliduser@"},
				},
			},
			want: []netip.Prefix{mp("100.100.101.203/32")},
		},
		{
			name:      "invalid-tag",
			toResolve: tp("tag:invalid"),
			nodes: types.Nodes{
				{
					Tags: []string{"tag:test"},
					IPv4: ap("100.100.101.234"),
				},
			},
		},
		{
			name:      "ipv6-address",
			toResolve: pp("fd7a:115c:a1e0::1/128"),
			want:      []netip.Prefix{mp("fd7a:115c:a1e0::1/128")},
		},
		{
			name:      "wildcard-alias",
			toResolve: Wildcard,
			want: []netip.Prefix{
				mp("100.64.0.0/11"),
				mp("100.96.0.0/12"),
				mp("100.112.0.0/15"),
				mp("100.114.0.0/16"),
				mp("100.115.0.0/18"),
				mp("100.115.64.0/20"),
				mp("100.115.80.0/21"),
				mp("100.115.88.0/22"),
				mp("100.115.94.0/23"),
				mp("100.115.96.0/19"),
				mp("100.115.128.0/17"),
				mp("100.116.0.0/14"),
				mp("100.120.0.0/13"),
				tsaddr.TailscaleULARange(),
			},
		},
		{
			name:      "autogroup-member-comprehensive",
			toResolve: new(AutoGroupMember),
			nodes: types.Nodes{
				// Node with no tags (should be included - is a member)
				{
					User: new(users["testuser"]),
					IPv4: ap("100.100.101.1"),
				},
				// Node with single tag (should be excluded - tagged nodes are not members)
				{
					User: new(users["testuser"]),
					Tags: []string{"tag:test"},
					IPv4: ap("100.100.101.2"),
				},
				// Node with multiple tags, all defined in policy (should be excluded)
				{
					User: new(users["testuser"]),
					Tags: []string{"tag:test", "tag:other"},
					IPv4: ap("100.100.101.3"),
				},
				// Node with tag not defined in policy (should be excluded - still tagged)
				{
					User: new(users["testuser"]),
					Tags: []string{"tag:undefined"},
					IPv4: ap("100.100.101.4"),
				},
				// Node with mixed tags - some defined, some not (should be excluded)
				{
					User: new(users["testuser"]),
					Tags: []string{"tag:test", "tag:undefined"},
					IPv4: ap("100.100.101.5"),
				},
				// Another untagged node from different user (should be included)
				{
					User: new(users["testuser2"]),
					IPv4: ap("100.100.101.6"),
				},
			},
			pol: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"):  Owners{new(Username("testuser@"))},
					Tag("tag:other"): Owners{new(Username("testuser@"))},
				},
			},
			want: []netip.Prefix{
				mp("100.100.101.1/32"), // No tags - is a member
				mp("100.100.101.6/32"), // No tags, different user - is a member
			},
		},
		{
			name:      "autogroup-tagged",
			toResolve: new(AutoGroupTagged),
			nodes: types.Nodes{
				// Node with no tags (should be excluded - not tagged)
				{
					User: new(users["testuser"]),
					IPv4: ap("100.100.101.1"),
				},
				// Node with single tag defined in policy (should be included)
				{
					User: new(users["testuser"]),
					Tags: []string{"tag:test"},
					IPv4: ap("100.100.101.2"),
				},
				// Node with multiple tags, all defined in policy (should be included)
				{
					User: new(users["testuser"]),
					Tags: []string{"tag:test", "tag:other"},
					IPv4: ap("100.100.101.3"),
				},
				// Node with tag not defined in policy (should be included - still tagged)
				{
					User: new(users["testuser"]),
					Tags: []string{"tag:undefined"},
					IPv4: ap("100.100.101.4"),
				},
				// Node with mixed tags - some defined, some not (should be included)
				{
					User: new(users["testuser"]),
					Tags: []string{"tag:test", "tag:undefined"},
					IPv4: ap("100.100.101.5"),
				},
				// Another untagged node from different user (should be excluded)
				{
					User: new(users["testuser2"]),
					IPv4: ap("100.100.101.6"),
				},
				// Tagged node from different user (should be included)
				{
					User: new(users["testuser2"]),
					Tags: []string{"tag:server"},
					IPv4: ap("100.100.101.7"),
				},
			},
			pol: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"):   Owners{new(Username("testuser@"))},
					Tag("tag:other"):  Owners{new(Username("testuser@"))},
					Tag("tag:server"): Owners{new(Username("testuser2@"))},
				},
			},
			want: []netip.Prefix{
				mp("100.100.101.2/31"), // .2, .3 consecutive tagged nodes
				mp("100.100.101.4/31"), // .4, .5 consecutive tagged nodes
				mp("100.100.101.7/32"), // Tagged node from different user
			},
		},
		{
			name:      "autogroup-self",
			toResolve: new(AutoGroupSelf),
			nodes: types.Nodes{
				{
					User: new(users["testuser"]),
					IPv4: ap("100.100.101.1"),
				},
				{
					User: new(users["testuser2"]),
					IPv4: ap("100.100.101.2"),
				},
				{
					User: new(users["testuser"]),
					Tags: []string{"tag:test"},
					IPv4: ap("100.100.101.3"),
				},
				{
					User: new(users["testuser2"]),
					Tags: []string{"tag:test"},
					IPv4: ap("100.100.101.4"),
				},
			},
			pol: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{new(Username("testuser@"))},
				},
			},
			wantErr: "autogroup:self requires per-node resolution",
		},
		{
			name:      "autogroup-invalid",
			toResolve: new(AutoGroup("autogroup:invalid")),
			wantErr:   "unknown autogroup",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips, err := tt.toResolve.Resolve(
				tt.pol,
				xmaps.Values(users),
				tt.nodes.ViewSlice(),
			)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("got %v; want no error", err)
				}
			} else {
				if err == nil {
					t.Fatalf("got nil; want error %q", tt.wantErr)
				} else if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("got err %v; want error %q", err, tt.wantErr)
				}
			}

			var prefs []netip.Prefix

			if ips != nil {
				if p := ips.Prefixes(); len(p) > 0 {
					prefs = p
				}
			}

			if diff := cmp.Diff(tt.want, prefs, util.Comparers...); diff != "" {
				t.Fatalf("unexpected prefs (-want +got):\n%s", diff)
			}
		})
	}
}

// TestTagResolveIndexedMatchesScan resolves tags with and without the
// per-compile tag index: the index must name exactly the nodes HasTag does.
func TestTagResolveIndexedMatchesScan(t *testing.T) {
	v4 := func(s string) *netip.Addr { a := netip.MustParseAddr(s); return &a }

	nodes := types.Nodes{
		{
			ID:   1,
			IPv4: v4("100.64.0.1"),
			IPv6: v4("fd7a:115c:a1e0::1"),
			Tags: []string{"tag:a", "tag:b"},
		},
		{
			ID:   2,
			IPv4: v4("100.64.0.2"),
			Tags: []string{"tag:b"},
		},
		{
			ID:   3,
			IPv4: v4("100.64.0.3"),
		},
		{
			ID:   4,
			IPv4: v4("100.64.0.4"),
			Tags: []string{"tag:a", "tag:a"},
		},
		{
			ID:   5,
			IPv6: v4("fd7a:115c:a1e0::5"),
			Tags: []string{"tag:c"},
		},
	}

	pol := &Policy{}
	indexed := pol.withNodesByTag(nodes.ViewSlice())

	for _, tag := range []Tag{"tag:a", "tag:b", "tag:c", "tag:missing"} {
		want, err := tag.resolve(pol, nil, nodes.ViewSlice())
		require.NoError(t, err)

		got, err := tag.resolve(indexed, nil, nodes.ViewSlice())
		require.NoError(t, err)

		assert.Equal(t, want.Prefixes(), got.Prefixes(), "%s", tag)
	}
}

func TestResolveAutoApprovers(t *testing.T) {
	users := types.Users{
		{ID: 1, Name: "user1"},
		{ID: 2, Name: "user2"},
		{ID: 3, Name: "user3"},
	}

	nodes := types.Nodes{
		{
			IPv4: ap("100.64.0.1"),
			User: &users[0],
		},
		{
			IPv4: ap("100.64.0.2"),
			User: &users[1],
		},
		{
			IPv4: ap("100.64.0.3"),
			User: &users[2],
		},
		{
			IPv4: ap("100.64.0.4"),
			Tags: []string{"tag:testtag"},
		},
		{
			IPv4: ap("100.64.0.5"),
			Tags: []string{"tag:exittest"},
		},
	}

	tests := []struct {
		name            string
		policy          *Policy
		want            map[netip.Prefix]*netipx.IPSet
		wantAllIPRoutes *netipx.IPSet
		wantErr         bool
	}{
		{
			name: "single-route",
			policy: &Policy{
				AutoApprovers: AutoApproverPolicy{
					Routes: map[netip.Prefix]AutoApprovers{
						mp("10.0.0.0/24"): {new(Username("user1@"))},
					},
				},
			},
			want: map[netip.Prefix]*netipx.IPSet{
				mp("10.0.0.0/24"): mustIPSet("100.64.0.1/32"),
			},
			wantAllIPRoutes: nil,
			wantErr:         false,
		},
		{
			name: "multiple-routes",
			policy: &Policy{
				AutoApprovers: AutoApproverPolicy{
					Routes: map[netip.Prefix]AutoApprovers{
						mp("10.0.0.0/24"): {new(Username("user1@"))},
						mp("10.0.1.0/24"): {new(Username("user2@"))},
					},
				},
			},
			want: map[netip.Prefix]*netipx.IPSet{
				mp("10.0.0.0/24"): mustIPSet("100.64.0.1/32"),
				mp("10.0.1.0/24"): mustIPSet("100.64.0.2/32"),
			},
			wantAllIPRoutes: nil,
			wantErr:         false,
		},
		{
			name: "exit-node",
			policy: &Policy{
				AutoApprovers: AutoApproverPolicy{
					ExitNode: AutoApprovers{new(Username("user1@"))},
				},
			},
			want:            map[netip.Prefix]*netipx.IPSet{},
			wantAllIPRoutes: mustIPSet("100.64.0.1/32"),
			wantErr:         false,
		},
		{
			name: "group-route",
			policy: &Policy{
				Groups: Groups{
					"group:testgroup": Usernames{"user1@", "user2@"},
				},
				AutoApprovers: AutoApproverPolicy{
					Routes: map[netip.Prefix]AutoApprovers{
						mp("10.0.0.0/24"): {new(Group("group:testgroup"))},
					},
				},
			},
			want: map[netip.Prefix]*netipx.IPSet{
				mp("10.0.0.0/24"): mustIPSet("100.64.0.1/32", "100.64.0.2/32"),
			},
			wantAllIPRoutes: nil,
			wantErr:         false,
		},
		{
			name: "tag-route-and-exit",
			policy: &Policy{
				TagOwners: TagOwners{
					"tag:testtag": Owners{
						new(Username("user1@")),
						new(Username("user2@")),
					},
					"tag:exittest": Owners{
						new(Group("group:exitgroup")),
					},
				},
				Groups: Groups{
					"group:exitgroup": Usernames{"user2@"},
				},
				AutoApprovers: AutoApproverPolicy{
					ExitNode: AutoApprovers{new(Tag("tag:exittest"))},
					Routes: map[netip.Prefix]AutoApprovers{
						mp("10.0.1.0/24"): {new(Tag("tag:testtag"))},
					},
				},
			},
			want: map[netip.Prefix]*netipx.IPSet{
				mp("10.0.1.0/24"): mustIPSet("100.64.0.4/32"),
			},
			wantAllIPRoutes: mustIPSet("100.64.0.5/32"),
			wantErr:         false,
		},
		{
			name: "mixed-routes-and-exit-nodes",
			policy: &Policy{
				Groups: Groups{
					"group:testgroup": Usernames{"user1@", "user2@"},
				},
				AutoApprovers: AutoApproverPolicy{
					Routes: map[netip.Prefix]AutoApprovers{
						mp("10.0.0.0/24"): {new(Group("group:testgroup"))},
						mp("10.0.1.0/24"): {new(Username("user3@"))},
					},
					ExitNode: AutoApprovers{new(Username("user1@"))},
				},
			},
			want: map[netip.Prefix]*netipx.IPSet{
				mp("10.0.0.0/24"): mustIPSet("100.64.0.1/32", "100.64.0.2/32"),
				mp("10.0.1.0/24"): mustIPSet("100.64.0.3/32"),
			},
			wantAllIPRoutes: mustIPSet("100.64.0.1/32"),
			wantErr:         false,
		},
	}

	cmps := append(util.Comparers, cmp.Comparer(ipSetComparer))

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, gotAllIPRoutes, err := resolveAutoApprovers(
				tt.policy,
				users,
				nodes.ViewSlice(),
			)
			if (err != nil) != tt.wantErr {
				t.Errorf("resolveAutoApprovers() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if diff := cmp.Diff(tt.want, got, cmps...); diff != "" {
				t.Errorf("resolveAutoApprovers() mismatch (-want +got):\n%s", diff)
			}

			if tt.wantAllIPRoutes != nil {
				if gotAllIPRoutes == nil {
					t.Error(
						"resolveAutoApprovers() expected non-nil allIPRoutes, got nil",
					)
				} else if diff := cmp.Diff(tt.wantAllIPRoutes, gotAllIPRoutes, cmps...); diff != "" {
					t.Errorf(
						"resolveAutoApprovers() allIPRoutes mismatch (-want +got):\n%s",
						diff,
					)
				}
			} else if gotAllIPRoutes != nil {
				t.Error("resolveAutoApprovers() expected nil allIPRoutes, got non-nil")
			}
		})
	}
}

func TestSSHUsers_NormalUsers(t *testing.T) {
	tests := []struct {
		name  string
		users SSHUsers
		want  []SSHUser
	}{
		{
			name:  "empty users",
			users: SSHUsers{},
			want:  nil,
		},
		{
			name:  "only root",
			users: SSHUsers{"root"},
			want:  nil,
		},
		{
			name:  "only autogroup:nonroot",
			users: SSHUsers{SSHUser(AutoGroupNonRoot)},
			want:  nil,
		},
		{
			name:  "only normal user",
			users: SSHUsers{"ssh-it-user"},
			want:  []SSHUser{"ssh-it-user"},
		},
		{
			name:  "multiple normal users",
			users: SSHUsers{"ubuntu", "admin", "user1"},
			want:  []SSHUser{"ubuntu", "admin", "user1"},
		},
		{
			name:  "mixed users with root",
			users: SSHUsers{"ubuntu", "root", "admin"},
			want:  []SSHUser{"ubuntu", "admin"},
		},
		{
			name:  "mixed users with autogroup:nonroot",
			users: SSHUsers{"ubuntu", SSHUser(AutoGroupNonRoot), "admin"},
			want:  []SSHUser{"ubuntu", "admin"},
		},
		{
			name:  "mixed users with both root and autogroup:nonroot",
			users: SSHUsers{"ubuntu", "root", SSHUser(AutoGroupNonRoot), "admin"},
			want:  []SSHUser{"ubuntu", "admin"},
		},
		{
			name: "excludes localpart entries",
			users: SSHUsers{
				"ubuntu",
				"root",
				SSHUser(AutoGroupNonRoot),
				SSHUser("localpart:*@example.com"),
				"admin",
			},
			want: []SSHUser{"ubuntu", "admin"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.users.NormalUsers()
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("NormalUsers() unexpected result (-want +got):\n%s", diff)
			}
		})
	}
}

func TestSSHUsers_ContainsRoot(t *testing.T) {
	tests := []struct {
		name     string
		users    SSHUsers
		expected bool
	}{
		{
			name:     "empty users",
			users:    SSHUsers{},
			expected: false,
		},
		{
			name:     "contains root",
			users:    SSHUsers{"root"},
			expected: true,
		},
		{
			name:     "does not contain root",
			users:    SSHUsers{"ubuntu", "admin"},
			expected: false,
		},
		{
			name:     "contains root among others",
			users:    SSHUsers{"ubuntu", "root", "admin"},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.users.ContainsRoot()
			assert.Equal(
				t,
				tt.expected,
				result,
				"ContainsRoot() should return expected result",
			)
		})
	}
}

func TestSSHUsers_ContainsNonRoot(t *testing.T) {
	tests := []struct {
		name     string
		users    SSHUsers
		expected bool
	}{
		{
			name:     "empty users",
			users:    SSHUsers{},
			expected: false,
		},
		{
			name:     "contains autogroup:nonroot",
			users:    SSHUsers{SSHUser(AutoGroupNonRoot)},
			expected: true,
		},
		{
			name:     "does not contain autogroup:nonroot",
			users:    SSHUsers{"ubuntu", "admin", "root"},
			expected: false,
		},
		{
			name:     "contains autogroup:nonroot among others",
			users:    SSHUsers{"ubuntu", SSHUser(AutoGroupNonRoot), "admin"},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.users.ContainsNonRoot()
			assert.Equal(
				t,
				tt.expected,
				result,
				"ContainsNonRoot() should return expected result",
			)
		})
	}
}

func TestSSHUsers_ContainsLocalpart(t *testing.T) {
	tests := []struct {
		name     string
		users    SSHUsers
		expected bool
	}{
		{
			name:     "empty users",
			users:    SSHUsers{},
			expected: false,
		},
		{
			name:     "contains localpart",
			users:    SSHUsers{SSHUser("localpart:*@example.com")},
			expected: true,
		},
		{
			name:     "does not contain localpart",
			users:    SSHUsers{"ubuntu", "admin", "root"},
			expected: false,
		},
		{
			name:     "contains localpart among others",
			users:    SSHUsers{"ubuntu", SSHUser("localpart:*@example.com"), "admin"},
			expected: true,
		},
		{
			name: "multiple localpart entries",
			users: SSHUsers{
				SSHUser("localpart:*@a.com"),
				SSHUser("localpart:*@b.com"),
			},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.users.ContainsLocalpart()
			assert.Equal(
				t,
				tt.expected,
				result,
				"ContainsLocalpart() should return expected result",
			)
		})
	}
}

func TestSSHUsers_LocalpartEntries(t *testing.T) {
	tests := []struct {
		name  string
		users SSHUsers
		want  []SSHUser
	}{
		{
			name:  "empty users",
			users: SSHUsers{},
			want:  nil,
		},
		{
			name:  "no localpart entries",
			users: SSHUsers{"root", "ubuntu", SSHUser(AutoGroupNonRoot)},
			want:  nil,
		},
		{
			name:  "single localpart entry",
			users: SSHUsers{"root", SSHUser("localpart:*@example.com"), "ubuntu"},
			want:  []SSHUser{SSHUser("localpart:*@example.com")},
		},
		{
			name: "multiple localpart entries",
			users: SSHUsers{
				SSHUser("localpart:*@a.com"),
				"root",
				SSHUser("localpart:*@b.com"),
			},
			want: []SSHUser{SSHUser("localpart:*@a.com"), SSHUser("localpart:*@b.com")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.users.LocalpartEntries()
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("LocalpartEntries() unexpected result (-want +got):\n%s", diff)
			}
		})
	}
}

func TestSSHUser_ParseLocalpart(t *testing.T) {
	tests := []struct {
		name           string
		user           SSHUser
		expectedDomain string
		expectErr      bool
	}{
		{
			name:           "valid localpart",
			user:           SSHUser("localpart:*@example.com"),
			expectedDomain: "example.com",
		},
		{
			name:           "valid localpart with subdomain",
			user:           SSHUser("localpart:*@corp.example.com"),
			expectedDomain: "corp.example.com",
		},
		{
			name:      "missing prefix",
			user:      SSHUser("ubuntu"),
			expectErr: true,
		},
		{
			name:      "missing @ sign",
			user:      SSHUser("localpart:foo"),
			expectErr: true,
		},
		{
			name:      "non-wildcard local part",
			user:      SSHUser("localpart:alice@example.com"),
			expectErr: true,
		},
		{
			name:      "empty domain",
			user:      SSHUser("localpart:*@"),
			expectErr: true,
		},
		{
			name:      "just prefix",
			user:      SSHUser("localpart:"),
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			domain, err := tt.user.ParseLocalpart()
			if tt.expectErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expectedDomain, domain)
			}
		})
	}
}

func mustIPSet(prefixes ...string) *netipx.IPSet {
	var builder netipx.IPSetBuilder
	for _, p := range prefixes {
		builder.AddPrefix(mp(p))
	}

	ipSet, _ := builder.IPSet()

	return ipSet
}

func ipSetComparer(x, y *netipx.IPSet) bool {
	if x == nil || y == nil {
		return x == y
	}

	return cmp.Equal(x.Prefixes(), y.Prefixes(), util.Comparers...)
}

func TestNodeCanApproveRoute(t *testing.T) {
	users := types.Users{
		{ID: 1, Name: "user1"},
		{ID: 2, Name: "user2"},
		{ID: 3, Name: "user3"},
	}

	nodes := types.Nodes{
		{
			IPv4: ap("100.64.0.1"),
			User: &users[0],
		},
		{
			IPv4: ap("100.64.0.2"),
			User: &users[1],
		},
		{
			IPv4: ap("100.64.0.3"),
			User: &users[2],
		},
	}

	tests := []struct {
		name    string
		policy  *Policy
		node    *types.Node
		route   netip.Prefix
		want    bool
		wantErr bool
	}{
		{
			name: "single-route-approval",
			policy: &Policy{
				AutoApprovers: AutoApproverPolicy{
					Routes: map[netip.Prefix]AutoApprovers{
						mp("10.0.0.0/24"): {new(Username("user1@"))},
					},
				},
			},
			node:  nodes[0],
			route: mp("10.0.0.0/24"),
			want:  true,
		},
		{
			name: "multiple-routes-approval",
			policy: &Policy{
				AutoApprovers: AutoApproverPolicy{
					Routes: map[netip.Prefix]AutoApprovers{
						mp("10.0.0.0/24"): {new(Username("user1@"))},
						mp("10.0.1.0/24"): {new(Username("user2@"))},
					},
				},
			},
			node:  nodes[1],
			route: mp("10.0.1.0/24"),
			want:  true,
		},
		{
			name: "exit-node-approval",
			policy: &Policy{
				AutoApprovers: AutoApproverPolicy{
					ExitNode: AutoApprovers{new(Username("user1@"))},
				},
			},
			node:  nodes[0],
			route: tsaddr.AllIPv4(),
			want:  true,
		},
		{
			name: "group-route-approval",
			policy: &Policy{
				Groups: Groups{
					"group:testgroup": Usernames{"user1@", "user2@"},
				},
				AutoApprovers: AutoApproverPolicy{
					Routes: map[netip.Prefix]AutoApprovers{
						mp("10.0.0.0/24"): {new(Group("group:testgroup"))},
					},
				},
			},
			node:  nodes[1],
			route: mp("10.0.0.0/24"),
			want:  true,
		},
		{
			name: "mixed-routes-and-exit-nodes-approval",
			policy: &Policy{
				Groups: Groups{
					"group:testgroup": Usernames{"user1@", "user2@"},
				},
				AutoApprovers: AutoApproverPolicy{
					Routes: map[netip.Prefix]AutoApprovers{
						mp("10.0.0.0/24"): {new(Group("group:testgroup"))},
						mp("10.0.1.0/24"): {new(Username("user3@"))},
					},
					ExitNode: AutoApprovers{new(Username("user1@"))},
				},
			},
			node:  nodes[0],
			route: tsaddr.AllIPv4(),
			want:  true,
		},
		{
			name: "no-approval",
			policy: &Policy{
				AutoApprovers: AutoApproverPolicy{
					Routes: map[netip.Prefix]AutoApprovers{
						mp("10.0.0.0/24"): {new(Username("user2@"))},
					},
				},
			},
			node:  nodes[0],
			route: mp("10.0.0.0/24"),
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := json.Marshal(tt.policy)
			require.NoError(t, err)

			pm, err := NewPolicyManager(b, users, nodes.ViewSlice())
			require.NoErrorf(t, err, "NewPolicyManager() error = %v", err)

			got := pm.NodeCanApproveRoute(tt.node.View(), tt.route)
			if got != tt.want {
				t.Errorf("NodeCanApproveRoute() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestNodeCanApproveRouteAsStaged: a node that a write is about to give another
// owner is judged for that owner, not for the one the compile knows, also when
// the compile does not know the new owner yet.
func TestNodeCanApproveRouteAsStaged(t *testing.T) {
	alice, bob := types.User{ID: 1, Name: "alice"}, types.User{ID: 2, Name: "bob"}
	// Alice by a name that the policy lets approve, as a login read it.
	was := types.User{ID: 1, Name: "bob"}
	route := mp("10.0.1.0/24")
	node := types.Node{ID: 1, IPv4: ap("100.64.0.1"), Approved: true}

	as := func(id types.NodeID, user *types.User, tags ...string) *types.Node {
		n := node
		n.ID, n.User, n.Tags = id, user, tags

		if user != nil {
			n.UserID = &user.ID
		}

		return &n
	}

	for _, tt := range []struct {
		name       string
		held, node *types.Node
		want       bool
	}{
		{"as compiled", as(1, &alice), as(1, &alice), false},
		{"new owner, unknown yet", as(1, &alice), as(1, &bob), true},
		{"owner gone", as(1, &alice), as(1, nil, "tag:other"), false},
		{"new tag", as(1, &alice), as(1, nil, "tag:router"), true},
		{"tag gone", as(1, nil, "tag:router"), as(1, &alice), false},
		{"new node", as(1, &alice), as(0, &bob), true},
		{"new node of a user renamed since", as(1, &alice), as(0, &was), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pm, err := NewPolicyManager(
				[]byte(`{
				"tagOwners": {"tag:router": [], "tag:other": []},
				"autoApprovers": {"routes": {"10.0.0.0/8": ["bob@", "tag:router"]}}
			}`),
				types.Users{alice},
				types.Nodes{tt.held}.ViewSlice(),
			)
			require.NoError(t, err)

			require.Equal(t, tt.want, pm.NodeCanApproveRoute(tt.node.View(), route))
		})
	}
}

func TestResolveTagOwners(t *testing.T) {
	users := types.Users{
		{ID: 1, Name: "user1"},
		{ID: 2, Name: "user2"},
		{ID: 3, Name: "user3"},
	}

	nodes := types.Nodes{
		{
			IPv4: ap("100.64.0.1"),
			User: &users[0],
		},
		{
			IPv4: ap("100.64.0.2"),
			User: &users[1],
		},
		{
			IPv4: ap("100.64.0.3"),
			User: &users[2],
		},
	}

	tests := []struct {
		name    string
		policy  *Policy
		want    map[Tag]*netipx.IPSet
		wantErr bool
	}{
		{
			name: "single-tag-owner",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{new(Username("user1@"))},
				},
			},
			want: map[Tag]*netipx.IPSet{
				Tag("tag:test"): mustIPSet("100.64.0.1/32"),
			},
			wantErr: false,
		},
		{
			name: "multiple-tag-owners",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{
						new(Username("user1@")),
						new(Username("user2@")),
					},
				},
			},
			want: map[Tag]*netipx.IPSet{
				Tag("tag:test"): mustIPSet("100.64.0.1/32", "100.64.0.2/32"),
			},
			wantErr: false,
		},
		{
			name: "group-tag-owner",
			policy: &Policy{
				Groups: Groups{
					"group:testgroup": Usernames{"user1@", "user2@"},
				},
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{new(Group("group:testgroup"))},
				},
			},
			want: map[Tag]*netipx.IPSet{
				Tag("tag:test"): mustIPSet("100.64.0.1/32", "100.64.0.2/32"),
			},
			wantErr: false,
		},
		{
			name: "tag-owns-tag",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:bigbrother"):   Owners{new(Username("user1@"))},
					Tag("tag:smallbrother"): Owners{new(Tag("tag:bigbrother"))},
				},
			},
			want: map[Tag]*netipx.IPSet{
				Tag("tag:bigbrother"):   mustIPSet("100.64.0.1/32"),
				Tag("tag:smallbrother"): mustIPSet(),
			},
			wantErr: false,
		},
		{
			name: "tag-owner-chain-keeps-direct-owners",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:a"): Owners{new(Username("user1@"))},
					Tag("tag:b"): Owners{new(Tag("tag:a"))},
					Tag("tag:c"): Owners{new(Tag("tag:b")), new(Username("user2@"))},
				},
			},
			want: map[Tag]*netipx.IPSet{
				Tag("tag:a"): mustIPSet("100.64.0.1/32"),
				Tag("tag:b"): mustIPSet(),
				Tag("tag:c"): mustIPSet("100.64.0.2/32"),
			},
		},
		{
			name: "tag-owner-cycle",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:a"): Owners{new(Tag("tag:b")), new(Username("user1@"))},
					Tag("tag:b"): Owners{new(Tag("tag:a"))},
				},
			},
			want: map[Tag]*netipx.IPSet{
				Tag("tag:a"): mustIPSet("100.64.0.1/32"),
				Tag("tag:b"): mustIPSet(),
			},
		},
	}

	cmps := append(util.Comparers, cmp.Comparer(ipSetComparer))

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveTagOwners(tt.policy, users, nodes.ViewSlice())
			if (err != nil) != tt.wantErr {
				t.Errorf("resolveTagOwners() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if diff := cmp.Diff(tt.want, got, cmps...); diff != "" {
				t.Errorf("resolveTagOwners() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestNodeCanHaveTag(t *testing.T) {
	users := types.Users{
		{ID: 1, Name: "user1"},
		{ID: 2, Name: "user2"},
		{ID: 3, Name: "user3"},
	}

	nodes := types.Nodes{
		{
			IPv4: ap("100.64.0.1"),
			User: &users[0],
		},
		{
			IPv4: ap("100.64.0.2"),
			User: &users[1],
		},
		{
			IPv4: ap("100.64.0.3"),
			User: &users[2],
		},
	}

	tests := []struct {
		name    string
		policy  *Policy
		node    *types.Node
		tag     string
		want    bool
		wantErr string
	}{
		{
			name: "single-tag-owner",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{new(Username("user1@"))},
				},
			},
			node: nodes[0],
			tag:  "tag:test",
			want: true,
		},
		{
			name: "multiple-tag-owners",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{
						new(Username("user1@")),
						new(Username("user2@")),
					},
				},
			},
			node: nodes[1],
			tag:  "tag:test",
			want: true,
		},
		{
			name: "group-tag-owner",
			policy: &Policy{
				Groups: Groups{
					"group:testgroup": Usernames{"user1@", "user2@"},
				},
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{new(Group("group:testgroup"))},
				},
			},
			node: nodes[1],
			tag:  "tag:test",
			want: true,
		},
		{
			name: "invalid-group",
			policy: &Policy{
				Groups: Groups{
					"group:testgroup": Usernames{"invalid"},
				},
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{new(Group("group:testgroup"))},
				},
			},
			node:    nodes[0],
			tag:     "tag:test",
			want:    false,
			wantErr: "username must contain @",
		},
		{
			name: "node-cannot-have-tag",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{new(Username("user2@"))},
				},
			},
			node: nodes[0],
			tag:  "tag:test",
			want: false,
		},
		{
			name: "node-with-unauthorized-tag-different-user",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:prod"): Owners{new(Username("user1@"))},
				},
			},
			node: nodes[2], // user3's node
			tag:  "tag:prod",
			want: false,
		},
		{
			name: "node-with-multiple-tags-one-unauthorized",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:web"):      Owners{new(Username("user1@"))},
					Tag("tag:database"): Owners{new(Username("user2@"))},
				},
			},
			node: nodes[0], // user1's node
			tag:  "tag:database",
			want: false, // user1 cannot have tag:database (owned by user2)
		},
		{
			name: "empty-tagowners-map",
			policy: &Policy{
				TagOwners: TagOwners{},
			},
			node: nodes[0],
			tag:  "tag:test",
			want: false, // No one can have tags if tagOwners is empty
		},
		{
			name: "tag-not-in-tagowners",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:prod"): Owners{new(Username("user1@"))},
				},
			},
			node: nodes[0],
			tag:  "tag:dev", // This tag is not defined in tagOwners
			want: false,
		},
		// Test cases for nodes without IPs (new registration scenario)
		// These test the user-based fallback in NodeCanHaveTag
		{
			name: "node-without-ip-user-owns-tag",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{new(Username("user1@"))},
				},
			},
			node: &types.Node{
				// No IPv4 or IPv6 - simulates new node registration
				User:   &users[0],
				UserID: new(users[0].ID),
			},
			tag:  "tag:test",
			want: true, // Should succeed via user-based fallback
		},
		{
			name: "node-without-ip-user-does-not-own-tag",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{new(Username("user2@"))},
				},
			},
			node: &types.Node{
				// No IPv4 or IPv6 - simulates new node registration
				User:   &users[0], // user1, but tag owned by user2
				UserID: new(users[0].ID),
			},
			tag:  "tag:test",
			want: false, // user1 does not own tag:test
		},
		{
			name: "node-without-ip-group-owns-tag",
			policy: &Policy{
				Groups: Groups{
					"group:admins": Usernames{"user1@", "user2@"},
				},
				TagOwners: TagOwners{
					Tag("tag:admin"): Owners{new(Group("group:admins"))},
				},
			},
			node: &types.Node{
				// No IPv4 or IPv6 - simulates new node registration
				User:   &users[1], // user2 is in group:admins
				UserID: new(users[1].ID),
			},
			tag:  "tag:admin",
			want: true, // Should succeed via group membership
		},
		{
			name: "node-without-ip-not-in-group",
			policy: &Policy{
				Groups: Groups{
					"group:admins": Usernames{"user1@"},
				},
				TagOwners: TagOwners{
					Tag("tag:admin"): Owners{new(Group("group:admins"))},
				},
			},
			node: &types.Node{
				// No IPv4 or IPv6 - simulates new node registration
				User:   &users[1], // user2 is NOT in group:admins
				UserID: new(users[1].ID),
			},
			tag:  "tag:admin",
			want: false, // user2 is not in group:admins
		},
		{
			name: "node-without-ip-no-user",
			policy: &Policy{
				TagOwners: TagOwners{
					Tag("tag:test"): Owners{new(Username("user1@"))},
				},
			},
			node: &types.Node{
				// No IPv4, IPv6, or User - edge case
			},
			tag:  "tag:test",
			want: false, // No user means can't authorize via user-based fallback
		},
		{
			name: "node-without-ip-mixed-owners-user-match",
			policy: &Policy{
				Groups: Groups{
					"group:ops": Usernames{"user3@"},
				},
				TagOwners: TagOwners{
					Tag("tag:server"): Owners{
						new(Username("user1@")),
						new(Group("group:ops")),
					},
				},
			},
			node: &types.Node{
				User:   &users[0], // user1 directly owns the tag
				UserID: new(users[0].ID),
			},
			tag:  "tag:server",
			want: true,
		},
		{
			name: "node-without-ip-mixed-owners-group-match",
			policy: &Policy{
				Groups: Groups{
					"group:ops": Usernames{"user3@"},
				},
				TagOwners: TagOwners{
					Tag("tag:server"): Owners{
						new(Username("user1@")),
						new(Group("group:ops")),
					},
				},
			},
			node: &types.Node{
				User:   &users[2], // user3 is in group:ops
				UserID: new(users[2].ID),
			},
			tag:  "tag:server",
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := json.Marshal(tt.policy)
			require.NoError(t, err)

			pm, err := NewPolicyManager(b, users, nodes.ViewSlice())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)

			got := pm.NodeCanHaveTag(tt.node.View(), tt.tag)
			if got != tt.want {
				t.Errorf("NodeCanHaveTag() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestUserMatchesOwner(t *testing.T) {
	users := types.Users{
		{ID: 1, Name: "user1"},
		{ID: 2, Name: "user2"},
		{ID: 3, Name: "user3"},
	}

	tests := []struct {
		name   string
		policy *Policy
		user   types.User
		owner  Owner
		want   bool
	}{
		{
			name:   "username-match",
			policy: &Policy{},
			user:   users[0],
			owner:  new(Username("user1@")),
			want:   true,
		},
		{
			name:   "username-no-match",
			policy: &Policy{},
			user:   users[0],
			owner:  new(Username("user2@")),
			want:   false,
		},
		{
			name: "group-match",
			policy: &Policy{
				Groups: Groups{
					"group:admins": Usernames{"user1@", "user2@"},
				},
			},
			user:  users[1], // user2 is in group:admins
			owner: new(Group("group:admins")),
			want:  true,
		},
		{
			name: "group-no-match",
			policy: &Policy{
				Groups: Groups{
					"group:admins": Usernames{"user1@"},
				},
			},
			user:  users[1], // user2 is NOT in group:admins
			owner: new(Group("group:admins")),
			want:  false,
		},
		{
			name: "group-not-defined",
			policy: &Policy{
				Groups: Groups{},
			},
			user:  users[0],
			owner: new(Group("group:undefined")),
			want:  false,
		},
		{
			name:   "nil-username-owner",
			policy: &Policy{},
			user:   users[0],
			owner:  (*Username)(nil),
			want:   false,
		},
		{
			name:   "nil-group-owner",
			policy: &Policy{},
			user:   users[0],
			owner:  (*Group)(nil),
			want:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a minimal PolicyManager for testing
			// We need nodes with IPs to initialize the tagOwnerMap
			nodes := types.Nodes{
				{
					IPv4: ap("100.64.0.1"),
					User: &users[0],
				},
			}

			b, err := json.Marshal(tt.policy)
			require.NoError(t, err)

			pm, err := NewPolicyManager(b, users, nodes.ViewSlice())
			require.NoError(t, err)

			got := pm.userMatchesOwner(tt.user.View(), tt.owner)
			if got != tt.want {
				t.Errorf("userMatchesOwner() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestACL_UnmarshalJSON_WithCommentFields(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected ACL
		wantErr  bool
	}{
		{
			name: "basic ACL with comment fields",
			input: `{
				"#comment": "This is a comment",
				"action": "accept",
				"proto": "tcp",
				"src": ["user1@example.com"],
				"dst": ["tag:server:80"]
			}`,
			expected: ACL{
				Action:   "accept",
				Protocol: "tcp",
				Sources:  []Alias{mustParseAlias("user1@example.com")},
				Destinations: []AliasWithPorts{
					{
						Alias: mustParseAlias("tag:server"),
						Ports: []tailcfg.PortRange{{First: 80, Last: 80}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "multiple comment fields",
			input: `{
				"#description": "Allow access to web servers",
				"#note": "Created by admin",
				"#created_date": "2024-01-15",
				"action": "accept",
				"proto": "tcp",
				"src": ["group:developers"],
				"dst": ["10.0.0.0/24:443"]
			}`,
			expected: ACL{
				Action:   "accept",
				Protocol: "tcp",
				Sources:  []Alias{mustParseAlias("group:developers")},
				Destinations: []AliasWithPorts{
					{
						Alias: mustParseAlias("10.0.0.0/24"),
						Ports: []tailcfg.PortRange{{First: 443, Last: 443}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "comment field with complex object value",
			input: `{
				"#metadata": {
					"description": "Complex comment object",
					"tags": ["web", "production"],
					"created_by": "admin"
				},
				"action": "accept",
				"proto": "udp",
				"src": ["*"],
				"dst": ["autogroup:internet:53"]
			}`,
			expected: ACL{
				Action:   ActionAccept,
				Protocol: "udp",
				Sources:  []Alias{Wildcard},
				Destinations: []AliasWithPorts{
					{
						Alias: mustParseAlias("autogroup:internet"),
						Ports: []tailcfg.PortRange{{First: 53, Last: 53}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "invalid action should fail",
			input: `{
				"action": "deny",
				"proto": "tcp",
				"src": ["*"],
				"dst": ["*:*"]
			}`,
			wantErr: true,
		},
		{
			name: "no comment fields",
			input: `{
				"action": "accept",
				"proto": "icmp",
				"src": ["tag:client"],
				"dst": ["tag:server:*"]
			}`,
			expected: ACL{
				Action:   ActionAccept,
				Protocol: "icmp",
				Sources:  []Alias{mustParseAlias("tag:client")},
				Destinations: []AliasWithPorts{
					{
						Alias: mustParseAlias("tag:server"),
						Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "only comment fields",
			input: `{
				"#comment": "This rule is disabled",
				"#reason": "Temporary disable for maintenance"
			}`,
			expected: ACL{
				Action:       Action(""),
				Protocol:     Protocol(""),
				Sources:      nil,
				Destinations: nil,
			},
			wantErr: false,
		},
		{
			name: "invalid JSON",
			input: `{
				"#comment": "This is a comment",
				"action": "accept",
				"proto": "tcp"
				"src": ["invalid json"]
			}`,
			wantErr: true,
		},
		{
			name: "invalid field after comment filtering",
			input: `{
				"#comment": "This is a comment",
				"action": "accept",
				"proto": "tcp",
				"src": ["user1@example.com"],
				"dst": ["invalid-destination"]
			}`,
			wantErr: true,
		},
	}

	// The entry is validated as part of a whole policy, the only path that
	// filters '#' members, so groups and tags used below must be declared.
	const wrapper = `{
		"groups": {"group:developers": ["user1@example.com"]},
		"tagOwners": {
			"tag:client": ["user1@example.com"],
			"tag:server": ["user1@example.com"]
		},
		"acls": [%s]
	}`

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pol, err := unmarshalPolicy(fmt.Appendf(nil, wrapper, tt.input))

			if tt.wantErr {
				assert.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.Len(t, pol.ACLs, 1)

			acl := pol.ACLs[0]
			assert.Equal(t, tt.expected.Action, acl.Action)
			assert.Equal(t, tt.expected.Protocol, acl.Protocol)
			assert.Len(t, acl.Sources, len(tt.expected.Sources))
			assert.Len(t, acl.Destinations, len(tt.expected.Destinations))

			// Compare sources
			for i, expectedSrc := range tt.expected.Sources {
				if i < len(acl.Sources) {
					assert.Equal(t, expectedSrc, acl.Sources[i])
				}
			}

			// Compare destinations
			for i, expectedDst := range tt.expected.Destinations {
				if i < len(acl.Destinations) {
					assert.Equal(t, expectedDst.Alias, acl.Destinations[i].Alias)
					assert.Equal(t, expectedDst.Ports, acl.Destinations[i].Ports)
				}
			}
		})
	}
}

func TestACL_UnmarshalJSON_Roundtrip(t *testing.T) {
	// Test that marshaling and unmarshaling preserves data (excluding comments)
	original := ACL{
		Action:   "accept",
		Protocol: "tcp",
		Sources:  []Alias{mustParseAlias("group:admins")},
		Destinations: []AliasWithPorts{
			{
				Alias: mustParseAlias("tag:server"),
				Ports: []tailcfg.PortRange{{First: 22, Last: 22}, {First: 80, Last: 80}},
			},
		},
	}

	// Marshal to JSON
	jsonBytes, err := json.Marshal(original)
	require.NoError(t, err)

	// Unmarshal back
	var unmarshaled ACL

	err = json.Unmarshal(jsonBytes, &unmarshaled)
	require.NoError(t, err)

	// Should be equal
	assert.Equal(t, original.Action, unmarshaled.Action)
	assert.Equal(t, original.Protocol, unmarshaled.Protocol)
	assert.Len(t, unmarshaled.Sources, len(original.Sources))
	assert.Len(t, unmarshaled.Destinations, len(original.Destinations))
}

func TestACL_UnmarshalJSON_PolicyIntegration(t *testing.T) {
	// Test that ACL unmarshaling works within a Policy context
	policyJSON := `{
		"groups": {
			"group:developers": ["user1@example.com", "user2@example.com"]
		},
		"tagOwners": {
			"tag:server": ["group:developers"]
		},
		"acls": [
			{
				"#description": "Allow developers to access servers",
				"#priority": "high",
				"action": "accept",
				"proto": "tcp",
				"src": ["group:developers"],
				"dst": ["tag:server:22,80,443"]
			},
			{
				"#note": "Allow all other traffic",
				"action": "accept",
				"proto": "tcp",
				"src": ["*"],
				"dst": ["*:*"]
			}
		]
	}`

	policy, err := unmarshalPolicy([]byte(policyJSON))
	require.NoError(t, err)
	require.NotNil(t, policy)

	// Check that ACLs were parsed correctly
	require.Len(t, policy.ACLs, 2)

	// First ACL
	acl1 := policy.ACLs[0]
	assert.Equal(t, ActionAccept, acl1.Action)
	assert.Equal(t, Protocol("tcp"), acl1.Protocol)
	require.Len(t, acl1.Sources, 1)
	require.Len(t, acl1.Destinations, 1)

	// Second ACL
	acl2 := policy.ACLs[1]
	assert.Equal(t, ActionAccept, acl2.Action)
	assert.Equal(t, Protocol("tcp"), acl2.Protocol)
	require.Len(t, acl2.Sources, 1)
	require.Len(t, acl2.Destinations, 1)
}

func TestACL_UnmarshalJSON_InvalidAction(t *testing.T) {
	// Test that invalid actions are rejected
	policyJSON := `{
		"acls": [
			{
				"action": "deny",
				"proto": "tcp",
				"src": ["*"],
				"dst": ["*:*"]
			}
		]
	}`

	_, err := unmarshalPolicy([]byte(policyJSON))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `action="deny" is not supported`)
}

// Helper function to parse aliases for testing.
func mustParseAlias(s string) Alias {
	alias, err := parseAlias(s)
	if err != nil {
		panic(err)
	}

	return alias
}

func TestSSHCheckPeriodUnmarshal(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    *SSHCheckPeriod
		wantErr bool
	}{
		{
			name:  "always",
			input: `"always"`,
			want:  &SSHCheckPeriod{Always: true},
		},
		{
			name:  "1h",
			input: `"1h"`,
			want:  &SSHCheckPeriod{Duration: time.Hour},
		},
		{
			name:  "30m",
			input: `"30m"`,
			want:  &SSHCheckPeriod{Duration: 30 * time.Minute},
		},
		{
			name:  "168h",
			input: `"168h"`,
			want:  &SSHCheckPeriod{Duration: 168 * time.Hour},
		},
		{
			name:    "invalid",
			input:   `"notaduration"`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got SSHCheckPeriod

			err := json.Unmarshal([]byte(tt.input), &got)
			if tt.wantErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, *tt.want, got)
		})
	}
}

func TestSSHCheckPeriodRoundTrip(t *testing.T) {
	tests := []struct {
		name  string
		input SSHCheckPeriod
	}{
		{
			name:  "always",
			input: SSHCheckPeriod{Always: true},
		},
		{
			name:  "2h",
			input: SSHCheckPeriod{Duration: 2 * time.Hour},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(tt.input)
			require.NoError(t, err)

			var got SSHCheckPeriod

			err = json.Unmarshal(data, &got)
			require.NoError(t, err)

			assert.Equal(t, tt.input, got)
		})
	}
}

func TestSSHCheckPeriodNilInSSH(t *testing.T) {
	input := `{
		"action": "check",
		"src": ["user@"],
		"dst": ["autogroup:member"],
		"users": ["root"]
	}`

	var ssh SSH

	err := json.Unmarshal([]byte(input), &ssh)
	require.NoError(t, err)
	assert.Nil(t, ssh.CheckPeriod)
}

func TestSSHCheckPeriodValidate(t *testing.T) {
	tests := []struct {
		name    string
		period  SSHCheckPeriod
		wantErr error
	}{
		{
			name:   "always is valid",
			period: SSHCheckPeriod{Always: true},
		},
		{
			name:   "zero duration is valid",
			period: SSHCheckPeriod{Duration: 0},
		},
		{
			name:   "30s below previous minimum is valid (matches SaaS)",
			period: SSHCheckPeriod{Duration: 30 * time.Second},
		},
		{
			name:   "1m valid",
			period: SSHCheckPeriod{Duration: time.Minute},
		},
		{
			name:   "168h maximum valid",
			period: SSHCheckPeriod{Duration: 168 * time.Hour},
		},
		{
			name:    "168h0m1s above maximum",
			period:  SSHCheckPeriod{Duration: 168*time.Hour + time.Second},
			wantErr: ErrSSHCheckPeriodAboveMax,
		},
		{
			name:    "169h above maximum",
			period:  SSHCheckPeriod{Duration: 169 * time.Hour},
			wantErr: ErrSSHCheckPeriodAboveMax,
		},
		{
			name:    "negative duration rejected",
			period:  SSHCheckPeriod{Duration: -time.Minute},
			wantErr: ErrSSHCheckPeriodNegative,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.period.Validate()
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestSSHCheckPeriodPolicyValidation(t *testing.T) {
	tests := []struct {
		name    string
		ssh     SSH
		wantErr error
	}{
		{
			name: "check with nil period is valid",
			ssh: SSH{
				Action:       SSHActionCheck,
				Sources:      SSHSrcAliases{up("user@")},
				Destinations: SSHDstAliases{agp("autogroup:self")},
				Users:        SSHUsers{"root"},
			},
		},
		{
			name: "check with always is valid",
			ssh: SSH{
				Action:       SSHActionCheck,
				Sources:      SSHSrcAliases{up("user@")},
				Destinations: SSHDstAliases{agp("autogroup:self")},
				Users:        SSHUsers{"root"},
				CheckPeriod:  &SSHCheckPeriod{Always: true},
			},
		},
		{
			name: "check with 1h is valid",
			ssh: SSH{
				Action:       SSHActionCheck,
				Sources:      SSHSrcAliases{up("user@")},
				Destinations: SSHDstAliases{agp("autogroup:self")},
				Users:        SSHUsers{"root"},
				CheckPeriod:  &SSHCheckPeriod{Duration: time.Hour},
			},
		},
		{
			name: "accept with checkPeriod is invalid",
			ssh: SSH{
				Action:       SSHActionAccept,
				Sources:      SSHSrcAliases{up("user@")},
				Destinations: SSHDstAliases{agp("autogroup:self")},
				Users:        SSHUsers{"root"},
				CheckPeriod:  &SSHCheckPeriod{Duration: time.Hour},
			},
			wantErr: ErrSSHCheckPeriodOnNonCheck,
		},
		{
			name: "check with 30s is valid (matches SaaS, no minimum)",
			ssh: SSH{
				Action:       SSHActionCheck,
				Sources:      SSHSrcAliases{up("user@")},
				Destinations: SSHDstAliases{agp("autogroup:self")},
				Users:        SSHUsers{"root"},
				CheckPeriod:  &SSHCheckPeriod{Duration: 30 * time.Second},
			},
		},
		{
			name: "check with 168h exactly is valid",
			ssh: SSH{
				Action:       SSHActionCheck,
				Sources:      SSHSrcAliases{up("user@")},
				Destinations: SSHDstAliases{agp("autogroup:self")},
				Users:        SSHUsers{"root"},
				CheckPeriod:  &SSHCheckPeriod{Duration: 168 * time.Hour},
			},
		},
		{
			name: "check with 168h0m1s just above max is invalid",
			ssh: SSH{
				Action:       SSHActionCheck,
				Sources:      SSHSrcAliases{up("user@")},
				Destinations: SSHDstAliases{agp("autogroup:self")},
				Users:        SSHUsers{"root"},
				CheckPeriod:  &SSHCheckPeriod{Duration: 168*time.Hour + time.Second},
			},
			wantErr: ErrSSHCheckPeriodAboveMax,
		},
		{
			name: "check with 200h above max is invalid",
			ssh: SSH{
				Action:       SSHActionCheck,
				Sources:      SSHSrcAliases{up("user@")},
				Destinations: SSHDstAliases{agp("autogroup:self")},
				Users:        SSHUsers{"root"},
				CheckPeriod:  &SSHCheckPeriod{Duration: 200 * time.Hour},
			},
			wantErr: ErrSSHCheckPeriodAboveMax,
		},
		{
			name: "check with negative duration is invalid",
			ssh: SSH{
				Action:       SSHActionCheck,
				Sources:      SSHSrcAliases{up("user@")},
				Destinations: SSHDstAliases{agp("autogroup:self")},
				Users:        SSHUsers{"root"},
				CheckPeriod:  &SSHCheckPeriod{Duration: -time.Minute},
			},
			wantErr: ErrSSHCheckPeriodNegative,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pol := &Policy{SSHs: []SSH{tt.ssh}}
			err := pol.validate()

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestSSHRuleSaaSValidation exercises the SaaS-aligned rejections
// added to match the API body strings exactly.
func TestSSHRuleSaaSValidation(t *testing.T) {
	baseSSH := func(modify func(*SSH)) SSH {
		ssh := SSH{
			Action:       SSHActionAccept,
			Sources:      SSHSrcAliases{up("user@")},
			Destinations: SSHDstAliases{agp("autogroup:self")},
			Users:        SSHUsers{"root"},
		}
		if modify != nil {
			modify(&ssh)
		}

		return ssh
	}

	tests := []struct {
		name    string
		ssh     SSH
		wantErr error
	}{
		{
			name:    "users empty rejected",
			ssh:     baseSSH(func(s *SSH) { s.Users = nil }),
			wantErr: ErrSSHUsersMustBeSpecified,
		},
		{
			name:    "users empty array rejected",
			ssh:     baseSSH(func(s *SSH) { s.Users = SSHUsers{} }),
			wantErr: ErrSSHUsersMustBeSpecified,
		},
		{
			name:    "user empty string rejected",
			ssh:     baseSSH(func(s *SSH) { s.Users = SSHUsers{""} }),
			wantErr: ErrSSHUserInvalid,
		},
		{
			name:    "user wildcard rejected",
			ssh:     baseSSH(func(s *SSH) { s.Users = SSHUsers{"*"} }),
			wantErr: ErrSSHUserInvalid,
		},
		{
			name:    "acceptEnv empty entry rejected",
			ssh:     baseSSH(func(s *SSH) { s.AcceptEnv = []string{"FOO", ""} }),
			wantErr: ErrSSHAcceptEnvEmpty,
		},
		{
			name:    "action empty rejected",
			ssh:     baseSSH(func(s *SSH) { s.Action = "" }),
			wantErr: ErrSSHActionMustBeSpecified,
		},
		{
			name: "user autogroup non-nonroot accepted (literal)",
			ssh: baseSSH(func(s *SSH) {
				s.Users = SSHUsers{"autogroup:internet"}
			}),
		},
		{
			name: "user malformed localpart accepted (literal)",
			ssh: baseSSH(func(s *SSH) {
				s.Users = SSHUsers{"localpart:foo"}
			}),
		},
		{
			name: "acceptEnv double-glob accepted",
			ssh: baseSSH(func(s *SSH) {
				s.AcceptEnv = []string{"**"}
			}),
		},
		{
			// SaaS rejects hosts-table aliases on SSH dst with
			// `invalid dst "srv"`. headscale validates the same
			// regardless of whether the alias resolves to a
			// single IP or a CIDR.
			name: "host alias as SSH dst rejected",
			ssh: baseSSH(func(s *SSH) {
				s.Destinations = SSHDstAliases{hp("srv")}
			}),
			wantErr: ErrSSHInvalidDst,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pol := &Policy{
				Hosts: Hosts{Host("srv"): Prefix(mp("100.64.0.16/32"))},
				SSHs:  []SSH{tt.ssh},
			}
			err := pol.validate()

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestSSHRuleErrorsLabelled verifies every error raised for an SSH rule
// carries the [ssh] label, including errors from checks shared with ACLs
// and grants (#3335).
func TestSSHRuleErrorsLabelled(t *testing.T) {
	tests := []struct {
		name    string
		rules   string
		wantErr string
	}{
		{
			name:    "users missing",
			rules:   `{"action": "accept", "src": ["odin@"], "dst": ["autogroup:self"]}`,
			wantErr: `[ssh] users must be specified`,
		},
		{
			name:    "action missing",
			rules:   `{"src": ["odin@"], "dst": ["autogroup:self"], "users": ["root"]}`,
			wantErr: `[ssh] action must be specified`,
		},
		{
			name:    "wildcard user",
			rules:   `{"action": "accept", "src": ["odin@"], "dst": ["autogroup:self"], "users": ["*"]}`,
			wantErr: `[ssh] user "*" is not valid`,
		},
		{
			name:    "empty acceptEnv",
			rules:   `{"action": "accept", "src": ["odin@"], "dst": ["autogroup:self"], "users": ["root"], "acceptEnv": [""]}`,
			wantErr: `[ssh] acceptEnv values cannot be empty`,
		},
		{
			name:    "checkPeriod on accept",
			rules:   `{"action": "accept", "src": ["odin@"], "dst": ["autogroup:self"], "users": ["root"], "checkPeriod": "1h"}`,
			wantErr: `[ssh] "checkPeriod" can only be specified for the "check" action`,
		},
		{
			name:    "checkPeriod above max",
			rules:   `{"action": "check", "src": ["odin@"], "dst": ["autogroup:self"], "users": ["root"], "checkPeriod": "200h"}`,
			wantErr: `[ssh] checkPeriod 200h0m0s is above the max (168h)`,
		},
		{
			name:    "unknown tag in src",
			rules:   `{"action": "accept", "src": ["tag:nope"], "dst": ["tag:server"], "users": ["root"]}`,
			wantErr: `[ssh] tag not found: "tag:nope"`,
		},
		{
			name:    "unknown tag in dst",
			rules:   `{"action": "accept", "src": ["odin@"], "dst": ["tag:nope"], "users": ["root"]}`,
			wantErr: `[ssh] tag not found: "tag:nope"`,
		},
		{
			name:    "unknown group in src",
			rules:   `{"action": "accept", "src": ["group:nope"], "dst": ["tag:server"], "users": ["root"]}`,
			wantErr: `[ssh] group not found: "group:nope"`,
		},
		{
			name:    "wildcard src",
			rules:   `{"action": "accept", "src": ["*"], "dst": ["tag:server"], "users": ["root"]}`,
			wantErr: `[ssh] "*" is not allowed`,
		},
		{
			name:    "IP src",
			rules:   `{"action": "accept", "src": ["100.64.0.1"], "dst": ["tag:server"], "users": ["root"]}`,
			wantErr: `[ssh] "100.64.0.1": IPs and CIDRs are not allowed`,
		},
		{
			name:    "host src",
			rules:   `{"action": "accept", "src": ["srv"], "dst": ["tag:server"], "users": ["root"]}`,
			wantErr: `[ssh] "srv": hosts are not allowed`,
		},
		{
			name:    "autogroup:self src",
			rules:   `{"action": "accept", "src": ["autogroup:self"], "dst": ["tag:server"], "users": ["root"]}`,
			wantErr: `[ssh] "autogroup:self" is not allowed in src`,
		},
		{
			name:    "CIDR dst",
			rules:   `{"action": "accept", "src": ["odin@"], "dst": ["100.64.0.0/24"], "users": ["root"]}`,
			wantErr: `[ssh] invalid dst "100.64.0.0/24"`,
		},
		{
			name:    "group dst",
			rules:   `{"action": "accept", "src": ["odin@"], "dst": ["group:admins"], "users": ["root"]}`,
			wantErr: `[ssh] groups are not allowed dst`,
		},
		{
			name:    "autogroup:member dst",
			rules:   `{"action": "accept", "src": ["odin@"], "dst": ["autogroup:member"], "users": ["root"]}`,
			wantErr: `[ssh] invalid dst "autogroup:member"`,
		},
		{
			name:    "autogroup:internet dst",
			rules:   `{"action": "accept", "src": ["odin@"], "dst": ["autogroup:internet"], "users": ["root"]}`,
			wantErr: `[ssh] invalid dst "autogroup:internet"`,
		},
		{
			name:    "check with tag src",
			rules:   `{"action": "check", "src": ["tag:server"], "dst": ["tag:server"], "users": ["root"]}`,
			wantErr: `[ssh] "check" action does not support tags in src`,
		},
		{
			name: "error in second rule",
			rules: `{"action": "accept", "src": ["odin@"], "dst": ["autogroup:self"], "users": ["root"]},
				{"action": "accept", "src": ["odin@"], "dst": ["autogroup:self"]}`,
			wantErr: `[ssh] users must be specified`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := unmarshalPolicy([]byte(`{
				"tagOwners": {"tag:server": ["odin@"]},
				"groups": {"group:admins": ["odin@"]},
				"hosts": {"srv": "100.64.0.9"},
				"ssh": [` + tt.rules + `]
			}`))
			require.EqualError(t, err, tt.wantErr)
		})
	}
}

// TestSSHUserOwnedDestinations verifies which sources may reach a user in
// dst or autogroup:self. Texts and verdicts follow SaaS, except for
// autogroup:tagged sources; see validateSSHSrcDstCombination.
func TestSSHUserOwnedDestinations(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		dst     string
		wantErr string
	}{
		{
			name: "same user",
			src:  `"odin@"`,
			dst:  `"odin@"`,
		},
		{
			name: "group of only that user",
			src:  `"group:odin"`,
			dst:  `"odin@"`,
		},
		{
			name:    "autogroup:tagged and that user",
			src:     `"autogroup:tagged", "odin@"`,
			dst:     `"odin@"`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name:    "group of two users",
			src:     `"group:both"`,
			dst:     `"odin@"`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name:    "other user",
			src:     `"thor@"`,
			dst:     `"odin@"`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name:    "autogroup:member",
			src:     `"autogroup:member"`,
			dst:     `"odin@"`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name:    "only autogroup:tagged",
			src:     `"autogroup:tagged"`,
			dst:     `"odin@"`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name:    "tag and that user",
			src:     `"tag:server", "odin@"`,
			dst:     `"odin@"`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name:    "one of two user dsts",
			src:     `"odin@"`,
			dst:     `"odin@", "thor@"`,
			wantErr: `[ssh] users in dst are only allowed from the same user`,
		},
		{
			name:    "autogroup:tagged to self",
			src:     `"autogroup:tagged"`,
			dst:     `"autogroup:self"`,
			wantErr: `[ssh] "autogroup:tagged" is not allowed in src for autogroup:self`,
		},
		{
			name:    "autogroup:member and autogroup:tagged to self",
			src:     `"autogroup:member", "autogroup:tagged"`,
			dst:     `"autogroup:self"`,
			wantErr: `[ssh] "autogroup:tagged" is not allowed in src for autogroup:self`,
		},
		{
			name:    "tag to self",
			src:     `"group:odin", "tag:server"`,
			dst:     `"autogroup:self"`,
			wantErr: `[ssh] "tag:server" is not allowed in src for autogroup:self`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := unmarshalPolicy([]byte(`{
				"tagOwners": {"tag:server": ["odin@"]},
				"groups": {"group:odin": ["odin@"], "group:both": ["odin@", "thor@"]},
				"ssh": [{"action": "accept", "src": [` + tt.src + `], "dst": [` + tt.dst + `], "users": ["root"]}]
			}`))
			if tt.wantErr == "" {
				require.NoError(t, err)

				return
			}

			require.EqualError(t, err, tt.wantErr)
		})
	}
}

// TestSSHActionInvalidUnmarshal verifies the SaaS-aligned wording for
// non-empty unknown actions surfaces at JSON parse time.
func TestSSHActionInvalidUnmarshal(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantValue SSHAction
		wantErr   error
		wantMsg   string
	}{
		{
			name:      "exact match accept",
			input:     `"accept"`,
			wantValue: SSHActionAccept,
		},
		{
			name:      "exact match check",
			input:     `"check"`,
			wantValue: SSHActionCheck,
		},
		{
			name:      "whitespace trimmed to accept",
			input:     `" accept "`,
			wantValue: SSHActionAccept,
		},
		{
			name:    "uppercase rejected",
			input:   `"ACCEPT"`,
			wantErr: ErrSSHActionInvalid,
			wantMsg: `"ACCEPT" is not a valid action`,
		},
		{
			name:    "mixedcase rejected",
			input:   `"Accept"`,
			wantErr: ErrSSHActionInvalid,
			wantMsg: `"Accept" is not a valid action`,
		},
		{
			name:    "whitespace trimmed then mixedcase rejected",
			input:   `" Accept"`,
			wantErr: ErrSSHActionInvalid,
			wantMsg: `"Accept" is not a valid action`,
		},
		{
			name:    "unknown action rejected",
			input:   `"deny"`,
			wantErr: ErrSSHActionInvalid,
			wantMsg: `"deny" is not a valid action`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var a SSHAction

			err := json.Unmarshal([]byte(tt.input), &a)
			if tt.wantErr != nil {
				require.Error(t, err)
				require.ErrorIs(t, err, tt.wantErr)
				require.Contains(t, err.Error(), tt.wantMsg)

				return
			}

			require.NoError(t, err)
			require.Equal(t, tt.wantValue, a)
		})
	}
}

// TestSSHUserUnmarshalTrim verifies per-element whitespace trimming so
// that the compiled `sshUsers` map matches SaaS exactly. A
// whitespace-only entry collapses to "" and is left for the per-rule
// validate() pass to reject via ErrSSHUserInvalid.
func TestSSHUserUnmarshalTrim(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  SSHUser
	}{
		{
			name:  "leading whitespace trimmed",
			input: `" root"`,
			want:  SSHUser("root"),
		},
		{
			name:  "trailing whitespace trimmed",
			input: `"root "`,
			want:  SSHUser("root"),
		},
		{
			name:  "whitespace-only collapses to empty",
			input: `"  "`,
			want:  SSHUser(""),
		},
		{
			name:  "no trim needed",
			input: `"root"`,
			want:  SSHUser("root"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var u SSHUser

			err := json.Unmarshal([]byte(tt.input), &u)
			require.NoError(t, err)
			require.Equal(t, tt.want, u)
		})
	}
}

// TestSSHUserTrimEndToEnd verifies that a policy with `[" root"]`
// parses cleanly and that the policy validate() pass treats `[" "]`
// as the empty-user case (per-element trim happens at unmarshal time).
func TestSSHUserTrimEndToEnd(t *testing.T) {
	t.Run("leading whitespace user accepted and trimmed", func(t *testing.T) {
		policy := `
{
	"tagOwners": {"tag:server": ["odin@example.com"]},
	"ssh": [{
		"action": "accept",
		"src":    ["autogroup:member"],
		"dst":    ["tag:server"],
		"users":  [" root"]
	}]
}`
		pol, err := unmarshalPolicy([]byte(policy))
		require.NoError(t, err)
		require.Len(t, pol.SSHs, 1)
		require.Equal(t, SSHUsers{SSHUser("root")}, pol.SSHs[0].Users)
	})

	t.Run("whitespace-only user rejected as empty", func(t *testing.T) {
		policy := `
{
	"tagOwners": {"tag:server": ["odin@example.com"]},
	"ssh": [{
		"action": "accept",
		"src":    ["autogroup:member"],
		"dst":    ["tag:server"],
		"users":  [" "]
	}]
}`
		_, err := unmarshalPolicy([]byte(policy))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrSSHUserInvalid)
		require.Contains(t, err.Error(), `user "" is not valid`)
	})
}

// TestAliasEncUnmarshalTrim verifies that src/dst entries get
// trimmed before alias dispatch so `"tag:server "` resolves to the
// same Tag alias SaaS uses and `" odin@example.com"` resolves to the
// same Username alias. Covers tag, group, user, and autogroup entries
// on both the leading- and trailing-whitespace edges.
func TestAliasEncUnmarshalTrim(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  Alias
	}{
		{
			name:  "tag trailing whitespace",
			input: `"tag:server "`,
			want:  new(Tag("tag:server")),
		},
		{
			name:  "tag leading whitespace",
			input: `" tag:server"`,
			want:  new(Tag("tag:server")),
		},
		{
			name:  "group leading whitespace",
			input: `" group:admins"`,
			want:  new(Group("group:admins")),
		},
		{
			name:  "user trailing whitespace",
			input: `"odin@example.com "`,
			want:  new(Username("odin@example.com")),
		},
		{
			name:  "autogroup trailing whitespace",
			input: `"autogroup:member "`,
			want:  new(AutoGroup("autogroup:member")),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var a AliasEnc

			err := json.Unmarshal([]byte(tt.input), &a)
			require.NoError(t, err)
			require.Equal(t, tt.want, a.Alias)
		})
	}
}

// TestTagValidateFirstCharLetter exercises the SaaS rule that the
// first character after `tag:` must be an ASCII letter. Digits,
// punctuation, and non-ASCII Unicode letters are rejected with the
// same body SaaS produces. Subsequent characters are unconstrained.
func TestTagValidateFirstCharLetter(t *testing.T) {
	tests := []struct {
		name    string
		tag     Tag
		wantErr error
	}{
		{
			name: "ascii lowercase letter",
			tag:  Tag("tag:server"),
		},
		{
			name: "ascii uppercase letter",
			tag:  Tag("tag:Server"),
		},
		{
			name: "ascii letter then digit",
			tag:  Tag("tag:a1"),
		},
		{
			name:    "leading digit rejected",
			tag:     Tag("tag:1server"),
			wantErr: ErrTagNameMustStartWithLetter,
		},
		{
			name:    "leading hyphen rejected",
			tag:     Tag("tag:-server"),
			wantErr: ErrTagNameMustStartWithLetter,
		},
		{
			name:    "cyrillic letter rejected",
			tag:     Tag("tag:сервер"),
			wantErr: ErrTagNameMustStartWithLetter,
		},
		{
			name:    "empty name rejected",
			tag:     Tag("tag:"),
			wantErr: ErrTagNameMustStartWithLetter,
		},
		{
			name:    "missing prefix rejected",
			tag:     Tag("server"),
			wantErr: ErrInvalidTagFormat,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.tag.Validate()
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
		})
	}
}

// TestUnmarshalPolicyCyrillicTagOwner verifies the full SaaS body
// (`tagOwners["tag:сервер"]: …`) surfaces when a non-ASCII tag
// appears as a tagOwners key.
func TestUnmarshalPolicyCyrillicTagOwner(t *testing.T) {
	policy := []byte(`{"tagOwners": {"tag:сервер": ["odin@example.com"]}}`)

	_, err := unmarshalPolicy(policy)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrTagNameMustStartWithLetter)
	require.Contains(
		t,
		err.Error(),
		`tagOwners["tag:сервер"]: tag names must start with a letter, after 'tag:'`,
	)
}

// TestSSHCheckPeriodInvalidDuration verifies the SaaS body for the
// malformed-duration case (`time: invalid duration "abc"`).
func TestSSHCheckPeriodInvalidDuration(t *testing.T) {
	var p SSHCheckPeriod

	err := json.Unmarshal([]byte(`"abc"`), &p)
	require.Error(t, err)
	require.Contains(t, err.Error(), `time: invalid duration "abc"`)
}

// TestSSHCheckPeriodNegativeMessage verifies the SaaS body for the
// negative-duration case (`checkPeriod -1m0s must be a positive duration`).
func TestSSHCheckPeriodNegativeMessage(t *testing.T) {
	p := SSHCheckPeriod{Duration: -time.Minute}

	err := p.Validate()
	require.Error(t, err)
	require.ErrorIs(t, err, ErrSSHCheckPeriodNegative)
	require.Contains(t, err.Error(), "checkPeriod -1m0s must be a positive duration")
}

func TestUnmarshalGrants(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    *Policy
		wantErr string
	}{
		{
			name: "valid-grant-with-ip-field",
			input: `
{
	"groups": {
		"group:eng": ["alice@example.com"]
	},
	"tagOwners": {
		"tag:server": ["group:eng"]
	},
	"grants": [
		{
			"src": ["group:eng"],
			"dst": ["tag:server"],
			"ip": ["tcp:443", "tcp:80"]
		}
	]
}
`,
			want: &Policy{
				Groups: Groups{
					Group("group:eng"): []Username{Username("alice@example.com")},
				},
				TagOwners: TagOwners{
					Tag("tag:server"): Owners{gp("group:eng")},
				},
				Grants: []Grant{
					{
						Sources: Aliases{
							gp("group:eng"),
						},
						Destinations: Aliases{
							tp("tag:server"),
						},
						InternetProtocols: []ProtocolPort{
							{
								Protocol: "tcp",
								Ports:    []tailcfg.PortRange{{First: 443, Last: 443}},
							},
							{
								Protocol: "tcp",
								Ports:    []tailcfg.PortRange{{First: 80, Last: 80}},
							},
						},
					},
				},
			},
		},
		{
			name: "valid-grant-with-app-field",
			input: `
{
	"groups": {
		"group:eng": ["alice@example.com"]
	},
	"tagOwners": {
		"tag:relay": ["group:eng"]
	},
	"grants": [
		{
			"src": ["group:eng"],
			"dst": ["tag:relay"],
			"app": {
				"tailscale.com/cap/relay": []
			}
		}
	]
}
`,
			want: &Policy{
				Groups: Groups{
					Group("group:eng"): []Username{Username("alice@example.com")},
				},
				TagOwners: TagOwners{
					Tag("tag:relay"): Owners{gp("group:eng")},
				},
				Grants: []Grant{
					{
						Sources: Aliases{
							gp("group:eng"),
						},
						Destinations: Aliases{
							tp("tag:relay"),
						},
						App: tailcfg.PeerCapMap{
							"tailscale.com/cap/relay": []tailcfg.RawMessage{},
						},
					},
				},
			},
		},
		{
			name: "valid-grant-with-via-tags",
			input: `
{
	"groups": {
		"group:eng": ["alice@example.com"]
	},
	"tagOwners": {
		"tag:server": ["group:eng"],
		"tag:router": ["group:eng"]
	},
	"grants": [
		{
			"src": ["group:eng"],
			"dst": ["autogroup:internet"],
			"ip": ["*"],
			"via": ["tag:router"]
		}
	]
}
`,
			want: &Policy{
				Groups: Groups{
					Group("group:eng"): []Username{Username("alice@example.com")},
				},
				TagOwners: TagOwners{
					Tag("tag:server"): Owners{gp("group:eng")},
					Tag("tag:router"): Owners{gp("group:eng")},
				},
				Grants: []Grant{
					{
						Sources: Aliases{
							gp("group:eng"),
						},
						Destinations: Aliases{
							agp("autogroup:internet"),
						},
						InternetProtocols: []ProtocolPort{
							{
								Protocol: "*",
								Ports:    []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
						Via: []Tag{Tag("tag:router")},
					},
				},
			},
		},
		{
			name: "valid-grant-with-wildcard",
			input: `
{
	"grants": [
		{
			"src": ["*"],
			"dst": ["*"],
			"ip": ["*"]
		}
	]
}
`,
			want: &Policy{
				Grants: []Grant{
					{
						Sources: Aliases{
							Wildcard,
						},
						Destinations: Aliases{
							Wildcard,
						},
						InternetProtocols: []ProtocolPort{
							{
								Protocol: "*",
								Ports:    []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "valid-grant-with-multiple-sources-destinations",
			input: `
{
	"groups": {
		"group:eng": ["alice@example.com"],
		"group:ops": ["bob@example.com"]
	},
	"tagOwners": {
		"tag:web": ["group:eng"],
		"tag:db": ["group:ops"]
	},
	"hosts": {
		"server1": "100.64.0.1"
	},
	"grants": [
		{
			"src": ["group:eng", "alice@example.com", "100.64.0.10"],
			"dst": ["tag:web", "tag:db", "server1"],
			"ip": ["tcp:443", "udp:53"]
		}
	]
}
`,
			want: &Policy{
				Groups: Groups{
					Group("group:eng"): []Username{Username("alice@example.com")},
					Group("group:ops"): []Username{Username("bob@example.com")},
				},
				TagOwners: TagOwners{
					Tag("tag:web"): Owners{gp("group:eng")},
					Tag("tag:db"):  Owners{gp("group:ops")},
				},
				Hosts: Hosts{
					"server1": Prefix(mp("100.64.0.1/32")),
				},
				Grants: []Grant{
					{
						Sources: Aliases{
							gp("group:eng"),
							up("alice@example.com"),
							func() *Prefix { p := Prefix(mp("100.64.0.10/32")); return &p }(),
						},
						Destinations: Aliases{
							tp("tag:web"),
							tp("tag:db"),
							hp("server1"),
						},
						InternetProtocols: []ProtocolPort{
							{
								Protocol: "tcp",
								Ports:    []tailcfg.PortRange{{First: 443, Last: 443}},
							},
							{
								Protocol: "udp",
								Ports:    []tailcfg.PortRange{{First: 53, Last: 53}},
							},
						},
					},
				},
			},
		},
		{
			name: "valid-grant-with-port-ranges",
			input: `
{
	"grants": [
		{
			"src": ["*"],
			"dst": ["*"],
			"ip": ["tcp:8000-9000", "80", "443"]
		}
	]
}
`,
			want: &Policy{
				Grants: []Grant{
					{
						Sources: Aliases{
							Wildcard,
						},
						Destinations: Aliases{
							Wildcard,
						},
						InternetProtocols: []ProtocolPort{
							{
								Protocol: "tcp",
								Ports:    []tailcfg.PortRange{{First: 8000, Last: 9000}},
							},
							{
								Protocol: "*",
								Ports:    []tailcfg.PortRange{{First: 80, Last: 80}},
							},
							{
								Protocol: "*",
								Ports:    []tailcfg.PortRange{{First: 443, Last: 443}},
							},
						},
					},
				},
			},
		},
		{
			name: "valid-grant-with-autogroups",
			input: `
{
	"grants": [
		{
			"src": ["autogroup:member"],
			"dst": ["autogroup:self"],
			"ip": ["*"]
		}
	]
}
`,
			want: &Policy{
				Grants: []Grant{
					{
						Sources: Aliases{
							agp("autogroup:member"),
						},
						Destinations: Aliases{
							agp("autogroup:self"),
						},
						InternetProtocols: []ProtocolPort{
							{
								Protocol: "*",
								Ports:    []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "valid-grant-both-ip-and-app",
			input: `
{
	"grants": [
		{
			"src": ["*"],
			"dst": ["*"],
			"ip": ["tcp:443"],
			"app": {
				"tailscale.com/cap/relay": []
			}
		}
	]
}
`,
			want: &Policy{
				Grants: []Grant{
					{
						Sources: Aliases{
							Wildcard,
						},
						Destinations: Aliases{
							Wildcard,
						},
						InternetProtocols: []ProtocolPort{
							{
								Protocol: "tcp",
								Ports:    []tailcfg.PortRange{{First: 443, Last: 443}},
							},
						},
						App: tailcfg.PeerCapMap{
							"tailscale.com/cap/relay": []tailcfg.RawMessage{},
						},
					},
				},
			},
		},
		{
			name: "invalid-grant-missing-ip-and-app",
			input: `
{
	"grants": [
		{
			"src": ["*"],
			"dst": ["*"]
		}
	]
}
`,
			wantErr: "ip and app can not both be empty",
		},
		{
			name: "invalid-grant-ip-port-list",
			input: `
{
	"grants": [
		{
			"src": ["*"],
			"dst": ["*"],
			"ip": ["tcp:80,443"]
		}
	]
}
`,
			wantErr: `only one port range allowed: "tcp:80,443"`,
		},
		{
			name: "invalid-grant-ip-bare-port-list",
			input: `
{
	"grants": [
		{
			"src": ["*"],
			"dst": ["*"],
			"ip": ["80-90,443"]
		}
	]
}
`,
			wantErr: `only one port range allowed: "80-90,443"`,
		},
		{
			name: "valid-grant-empty-sources",
			input: `
{
	"grants": [
		{
			"src": [],
			"dst": ["*"],
			"ip": ["*"]
		}
	]
}
`,
			want: &Policy{
				Grants: []Grant{
					{
						Sources:      Aliases{},
						Destinations: Aliases{Wildcard},
						InternetProtocols: []ProtocolPort{
							{
								Protocol: "*",
								Ports:    []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "valid-grant-empty-destinations",
			input: `
{
	"grants": [
		{
			"src": ["*"],
			"dst": [],
			"ip": ["*"]
		}
	]
}
`,
			want: &Policy{
				Grants: []Grant{
					{
						Sources:      Aliases{Wildcard},
						Destinations: Aliases{},
						InternetProtocols: []ProtocolPort{
							{
								Protocol: "*",
								Ports:    []tailcfg.PortRange{tailcfg.PortRangeAny},
							},
						},
					},
				},
			},
		},
		{
			name: "invalid-grant-undefined-via-tag",
			input: `
{
	"tagOwners": {
		"tag:server": ["alice@example.com"]
	},
	"grants": [
		{
			"src": ["*"],
			"dst": ["autogroup:internet"],
			"ip": ["*"],
			"via": ["tag:undefined-router"]
		}
	]
}
`,
			wantErr: `tag "tag:undefined-router" not found`,
		},
		{
			name: "invalid-grant-undefined-source-group",
			input: `
{
	"grants": [
		{
			"src": ["group:undefined"],
			"dst": ["*"],
			"ip": ["*"]
		}
	]
}
`,
			wantErr: "group not found",
		},
		{
			name: "invalid-grant-undefined-source-tag",
			input: `
{
	"grants": [
		{
			"src": ["tag:undefined"],
			"dst": ["*"],
			"ip": ["*"]
		}
	]
}
`,
			wantErr: "tag not found",
		},
		{
			name: "invalid-grant-undefined-destination-host",
			input: `
{
	"grants": [
		{
			"src": ["*"],
			"dst": ["host-undefined"],
			"ip": ["*"]
		}
	]
}
`,
			wantErr: "host not defined",
		},
		{
			name: "invalid-grant-autogroup-self-with-tag-source",
			input: `
{
	"tagOwners": {
		"tag:server": ["alice@example.com"]
	},
	"grants": [
		{
			"src": ["tag:server"],
			"dst": ["autogroup:self"],
			"ip": ["*"]
		}
	]
}
`,
			wantErr: "autogroup:self can only be used with users, groups, or supported autogroups",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy, err := unmarshalPolicy([]byte(tt.input))
			if tt.wantErr != "" {
				// Unmarshal succeeded, try validate
				if err == nil {
					err = policy.validate()
				}

				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErr)
				}

				requireSentences(t, []byte(tt.input), err)

				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf(
						"expected error containing %q, got %q",
						tt.wantErr,
						err.Error(),
					)
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			// Validate the policy
			err = policy.validate()
			if err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}

			if diff := cmp.Diff(
				tt.want,
				policy,
				cmpopts.IgnoreUnexported(Policy{}, Prefix{}),
			); diff != "" {
				t.Errorf("Policy unmarshal mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestACLToGrants(t *testing.T) {
	tests := []struct {
		name string
		acl  ACL
		want []Grant
	}{
		{
			name: "single-destination-tcp",
			acl: ACL{
				Action:   ActionAccept,
				Protocol: ProtocolNameTCP,
				Sources:  Aliases{gp("group:eng")},
				Destinations: []AliasWithPorts{
					{
						Alias: tp("tag:server"),
						Ports: []tailcfg.PortRange{{First: 443, Last: 443}},
					},
				},
			},
			want: []Grant{
				{
					Sources:      Aliases{gp("group:eng")},
					Destinations: Aliases{tp("tag:server")},
					InternetProtocols: []ProtocolPort{
						{
							Protocol: ProtocolNameTCP,
							Ports:    []tailcfg.PortRange{{First: 443, Last: 443}},
						},
					},
				},
			},
		},
		{
			name: "multiple-destinations-creates-multiple-grants",
			acl: ACL{
				Action:   ActionAccept,
				Protocol: ProtocolNameTCP,
				Sources:  Aliases{gp("group:eng")},
				Destinations: []AliasWithPorts{
					{
						Alias: tp("tag:web"),
						Ports: []tailcfg.PortRange{{First: 80, Last: 80}},
					},
					{
						Alias: tp("tag:db"),
						Ports: []tailcfg.PortRange{{First: 5432, Last: 5432}},
					},
				},
			},
			want: []Grant{
				{
					Sources:      Aliases{gp("group:eng")},
					Destinations: Aliases{tp("tag:web")},
					InternetProtocols: []ProtocolPort{
						{
							Protocol: ProtocolNameTCP,
							Ports:    []tailcfg.PortRange{{First: 80, Last: 80}},
						},
					},
				},
				{
					Sources:      Aliases{gp("group:eng")},
					Destinations: Aliases{tp("tag:db")},
					InternetProtocols: []ProtocolPort{
						{
							Protocol: ProtocolNameTCP,
							Ports:    []tailcfg.PortRange{{First: 5432, Last: 5432}},
						},
					},
				},
			},
		},
		{
			name: "wildcard-protocol",
			acl: ACL{
				Action:   ActionAccept,
				Protocol: ProtocolNameWildcard,
				Sources:  Aliases{gp("group:admin")},
				Destinations: []AliasWithPorts{
					{
						Alias: up("alice@example.com"),
						Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
					},
				},
			},
			want: []Grant{
				{
					Sources:      Aliases{gp("group:admin")},
					Destinations: Aliases{up("alice@example.com")},
					InternetProtocols: []ProtocolPort{
						{
							Protocol: ProtocolNameWildcard,
							Ports:    []tailcfg.PortRange{tailcfg.PortRangeAny},
						},
					},
				},
			},
		},
		{
			name: "udp-with-port-range",
			acl: ACL{
				Action:   ActionAccept,
				Protocol: ProtocolNameUDP,
				Sources:  Aliases{up("bob@example.com")},
				Destinations: []AliasWithPorts{
					{
						Alias: tp("tag:voip"),
						Ports: []tailcfg.PortRange{{First: 10000, Last: 20000}},
					},
				},
			},
			want: []Grant{
				{
					Sources:      Aliases{up("bob@example.com")},
					Destinations: Aliases{tp("tag:voip")},
					InternetProtocols: []ProtocolPort{
						{
							Protocol: ProtocolNameUDP,
							Ports:    []tailcfg.PortRange{{First: 10000, Last: 20000}},
						},
					},
				},
			},
		},
		{
			name: "icmp-protocol",
			acl: ACL{
				Action:   ActionAccept,
				Protocol: ProtocolNameICMP,
				Sources:  Aliases{gp("group:monitoring")},
				Destinations: []AliasWithPorts{
					{
						Alias: new(Asterix),
						Ports: []tailcfg.PortRange{tailcfg.PortRangeAny},
					},
				},
			},
			want: []Grant{
				{
					Sources:      Aliases{gp("group:monitoring")},
					Destinations: Aliases{new(Asterix)},
					InternetProtocols: []ProtocolPort{
						{
							Protocol: ProtocolNameICMP,
							Ports:    []tailcfg.PortRange{tailcfg.PortRangeAny},
						},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := aclToGrants(tt.acl)

			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("aclToGrants() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestGrantMarshalJSON(t *testing.T) {
	tests := []struct {
		name     string
		grant    Grant
		wantJSON string
	}{
		{
			name: "ip-based-grant-tcp-single-port",
			grant: Grant{
				Sources:      Aliases{gp("group:eng")},
				Destinations: Aliases{tp("tag:server")},
				InternetProtocols: []ProtocolPort{
					{
						Protocol: ProtocolNameTCP,
						Ports:    []tailcfg.PortRange{{First: 443, Last: 443}},
					},
				},
			},
			wantJSON: `{
				"src": ["group:eng"],
				"dst": ["tag:server"],
				"ip": ["tcp:443"]
			}`,
		},
		{
			name: "ip-based-grant-udp-port-range",
			grant: Grant{
				Sources:      Aliases{up("alice@example.com")},
				Destinations: Aliases{tp("tag:voip")},
				InternetProtocols: []ProtocolPort{
					{
						Protocol: ProtocolNameUDP,
						Ports:    []tailcfg.PortRange{{First: 10000, Last: 20000}},
					},
				},
			},
			wantJSON: `{
				"src": ["alice@example.com"],
				"dst": ["tag:voip"],
				"ip": ["udp:10000-20000"]
			}`,
		},
		{
			name: "ip-based-grant-wildcard-protocol",
			grant: Grant{
				Sources:      Aliases{gp("group:admin")},
				Destinations: Aliases{Asterix(0)},
				InternetProtocols: []ProtocolPort{
					{
						Protocol: ProtocolNameWildcard,
						Ports:    []tailcfg.PortRange{tailcfg.PortRangeAny},
					},
				},
			},
			wantJSON: `{
				"src": ["group:admin"],
				"dst": ["*"],
				"ip": ["*"]
			}`,
		},
		{
			name: "ip-based-grant-icmp",
			grant: Grant{
				Sources:      Aliases{gp("group:monitoring")},
				Destinations: Aliases{tp("tag:servers")},
				InternetProtocols: []ProtocolPort{
					{
						Protocol: ProtocolNameICMP,
						Ports:    []tailcfg.PortRange{tailcfg.PortRangeAny},
					},
				},
			},
			wantJSON: `{
				"src": ["group:monitoring"],
				"dst": ["tag:servers"],
				"ip": ["icmp:0-65535"]
			}`,
		},
		{
			name: "ip-based-grant-multiple-protocols",
			grant: Grant{
				Sources:      Aliases{gp("group:web")},
				Destinations: Aliases{tp("tag:lb")},
				InternetProtocols: []ProtocolPort{
					{
						Protocol: ProtocolNameTCP,
						Ports:    []tailcfg.PortRange{{First: 80, Last: 80}},
					},
					{
						Protocol: ProtocolNameTCP,
						Ports:    []tailcfg.PortRange{{First: 443, Last: 443}},
					},
				},
			},
			wantJSON: `{
				"src": ["group:web"],
				"dst": ["tag:lb"],
				"ip": ["tcp:80", "tcp:443"]
			}`,
		},
		{
			name: "capability-based-grant",
			grant: Grant{
				Sources:      Aliases{gp("group:admins")},
				Destinations: Aliases{tp("tag:database")},
				App: tailcfg.PeerCapMap{
					"backup": []tailcfg.RawMessage{
						tailcfg.RawMessage(`{"action":"read"}`),
						tailcfg.RawMessage(`{"action":"write"}`),
					},
				},
			},
			wantJSON: `{
				"src": ["group:admins"],
				"dst": ["tag:database"],
				"app": {
					"backup": [
						{"action":"read"},
						{"action":"write"}
					]
				}
			}`,
		},
		{
			name: "grant-with-both-ip-and-app",
			grant: Grant{
				Sources:      Aliases{up("bob@example.com")},
				Destinations: Aliases{tp("tag:app-server")},
				InternetProtocols: []ProtocolPort{
					{
						Protocol: ProtocolNameTCP,
						Ports:    []tailcfg.PortRange{{First: 8080, Last: 8080}},
					},
				},
				App: tailcfg.PeerCapMap{
					"admin": []tailcfg.RawMessage{
						tailcfg.RawMessage(`{"level":"superuser"}`),
					},
				},
			},
			wantJSON: `{
				"src": ["bob@example.com"],
				"dst": ["tag:app-server"],
				"ip": ["tcp:8080"],
				"app": {
					"admin": [{"level":"superuser"}]
				}
			}`,
		},
		{
			name: "grant-with-via",
			grant: Grant{
				Sources:      Aliases{gp("group:remote-workers")},
				Destinations: Aliases{tp("tag:internal")},
				InternetProtocols: []ProtocolPort{
					{
						Protocol: ProtocolNameTCP,
						Ports:    []tailcfg.PortRange{tailcfg.PortRangeAny},
					},
				},
				Via: []Tag{
					*tp("tag:gateway1"),
					*tp("tag:gateway2"),
				},
			},
			wantJSON: `{
				"src": ["group:remote-workers"],
				"dst": ["tag:internal"],
				"ip": ["tcp:0-65535"],
				"via": ["tag:gateway1", "tag:gateway2"]
			}`,
		},
		{
			name: "grant-omitzero-app-field",
			grant: Grant{
				Sources:      Aliases{gp("group:users")},
				Destinations: Aliases{tp("tag:web")},
				InternetProtocols: []ProtocolPort{
					{
						Protocol: ProtocolNameTCP,
						Ports:    []tailcfg.PortRange{{First: 80, Last: 80}},
					},
				},
				App: nil,
			},
			wantJSON: `{
				"src": ["group:users"],
				"dst": ["tag:web"],
				"ip": ["tcp:80"]
			}`,
		},
		{
			name: "grant-omitzero-via-field",
			grant: Grant{
				Sources:      Aliases{gp("group:users")},
				Destinations: Aliases{tp("tag:api")},
				InternetProtocols: []ProtocolPort{
					{
						Protocol: ProtocolNameTCP,
						Ports:    []tailcfg.PortRange{{First: 443, Last: 443}},
					},
				},
				Via: nil,
			},
			wantJSON: `{
				"src": ["group:users"],
				"dst": ["tag:api"],
				"ip": ["tcp:443"]
			}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Marshal the Grant to JSON
			gotJSON, err := json.Marshal(tt.grant)
			if err != nil {
				t.Fatalf("failed to marshal Grant: %v", err)
			}

			// Compact the expected JSON to remove whitespace for comparison
			var wantCompact bytes.Buffer

			err = json.Compact(&wantCompact, []byte(tt.wantJSON))
			if err != nil {
				t.Fatalf("failed to compact expected JSON: %v", err)
			}

			// Compare JSON strings
			if string(gotJSON) != wantCompact.String() {
				t.Errorf(
					"Grant.MarshalJSON() mismatch:\ngot:  %s\nwant: %s",
					string(gotJSON),
					wantCompact.String(),
				)
			}

			// Test round-trip: unmarshal and compare with original
			var unmarshaled Grant

			err = json.Unmarshal(gotJSON, &unmarshaled)
			if err != nil {
				t.Fatalf("failed to unmarshal JSON: %v", err)
			}

			if diff := cmp.Diff(tt.grant, unmarshaled); diff != "" {
				t.Errorf("Grant round-trip mismatch (-original +unmarshaled):\n%s", diff)
			}
		})
	}
}

// TestUnmarshalPolicyEmptyArrays locks in the JSON unmarshal contract
// the FilterAllowAll guards depend on: an absent "acls" or "grants"
// field produces a nil slice, while an explicit empty array produces
// a non-nil empty slice. The compileFilterRules guard distinguishes
// these to differentiate "no policy → allow all" from "explicit
// empty rule set → deny all" (matching Tailscale SaaS).
func TestUnmarshalPolicyEmptyArrays(t *testing.T) {
	cases := []struct {
		name        string
		input       string
		aclsIsNil   bool
		grantsIsNil bool
	}{
		{
			name:        "empty-object",
			input:       "{}",
			aclsIsNil:   true,
			grantsIsNil: true,
		},
		{
			name:        "empty-acls",
			input:       `{"acls": []}`,
			aclsIsNil:   false,
			grantsIsNil: true,
		},
		{
			name:        "empty-grants",
			input:       `{"grants": []}`,
			aclsIsNil:   true,
			grantsIsNil: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pol, err := unmarshalPolicy([]byte(tc.input))
			require.NoError(t, err)
			require.NotNil(t, pol)
			require.Equal(t, tc.aclsIsNil, pol.ACLs == nil, "ACLs nil-ness")
			require.Equal(t, tc.grantsIsNil, pol.Grants == nil, "Grants nil-ness")
		})
	}
}

// TestUnmarshalPolicySSHTests covers the parse-time shape rules for the
// sshTests block. Positive rows confirm the SSHPolicyTest struct fields
// round-trip through JSON. Rejection rows pin each parse-time sentinel
// against a representative malformed input. SaaS evaluation-time failures
// (empty assertions, empty user strings) are deliberately accepted at
// parse — they share the "test(s) failed" body with true failures and
// land with the engine.
func TestUnmarshalPolicySSHTests(t *testing.T) {
	cases := []struct {
		name           string
		input          string
		wantErr        error   // sentinel for errors.Is; nil means parse must succeed
		extraSentinels []error // additional sentinels reachable via errors.Is
		check          func(t *testing.T, pol *Policy)
	}{
		{
			name: "valid-minimal-shape",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "thor@example.org", "dst": ["tag:server"], "accept": ["root"]}
  ]
}
`,
			check: func(t *testing.T, pol *Policy) {
				t.Helper()
				require.Len(t, pol.SSHTests, 1)
				got := pol.SSHTests[0]
				require.IsType(t, (*Username)(nil), got.Src)
				require.Equal(t, "thor@example.org", got.Src.String())
				require.Len(t, got.Dst, 1)
				require.IsType(t, (*Tag)(nil), got.Dst[0])
				require.Equal(t, "tag:server", got.Dst[0].String())
				require.Equal(t, []SSHUser{"root"}, got.Accept)
				require.Empty(t, got.Deny)
				require.Empty(t, got.Check)
			},
		},
		{
			name: "valid-all-three-action-arrays",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {
      "src": "thor@example.org",
      "dst": ["tag:server"],
      "accept": ["root"],
      "deny":   ["nobody"],
      "check":  ["alice"]
    }
  ]
}
`,
			check: func(t *testing.T, pol *Policy) {
				t.Helper()
				require.Len(t, pol.SSHTests, 1)
				got := pol.SSHTests[0]
				require.Equal(t, []SSHUser{"root"}, got.Accept)
				require.Equal(t, []SSHUser{"nobody"}, got.Deny)
				require.Equal(t, []SSHUser{"alice"}, got.Check) //nolint:goconst
			},
		},
		{
			// Empty accept+deny+check is rejected by SaaS at evaluation,
			// not at parse — the captured body is the same "test(s) failed"
			// that true evaluation failures emit. The parse layer must let
			// this through so the engine reports it consistently.
			name: "valid-empty-arrays-engine-deferred",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "thor@example.org", "dst": ["tag:server"]}
  ]
}
`,
			check: func(t *testing.T, pol *Policy) {
				t.Helper()
				require.Len(t, pol.SSHTests, 1)
				got := pol.SSHTests[0]
				require.Empty(t, got.Accept)
				require.Empty(t, got.Deny)
				require.Empty(t, got.Check)
			},
		},
		{
			// `tag:server:22` parses as a Tag because isTag only checks
			// the `tag:` prefix; the colon-port suffix is retained in the
			// tag string and the tagOwners lookup misses. SaaS reports
			// this as an unknown tag with the bad value quoted.
			name: "dst-with-port",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "thor@example.org", "dst": ["tag:server:22"], "accept": ["root"]}
  ]
}
`,
			wantErr: ErrSSHTestDstUnknownTag,
		},
		{
			name: "dst-cidr",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "thor@example.org", "dst": ["10.0.0.0/8"], "accept": ["root"]}
  ]
}
`,
			wantErr: ErrSSHTestDstDisallowedElement,
		},
		{
			// SaaS accepts a bare IPv4 literal as a host address. The
			// Prefix parser turns it into a /32 so validateSSHTestDestination
			// must match Bits() against Addr().BitLen() rather than reject
			// the whole *Prefix branch.
			name: "dst-bare-ipv4-accepted",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "thor@example.org", "dst": ["100.64.0.16"], "accept": ["root"]}
  ]
}
`,
			check: func(t *testing.T, pol *Policy) {
				t.Helper()
				require.Len(t, pol.SSHTests, 1)
				got := pol.SSHTests[0]
				require.Len(t, got.Dst, 1)
				pref, ok := got.Dst[0].(*Prefix)
				require.True(t, ok, "want *Prefix, got %T", got.Dst[0])
				require.Equal(t, "100.64.0.16/32", pref.String())
			},
		},
		{
			// IPv6 mirror of the IPv4 case: bare `fd7a::10` parses to
			// /128 and must pass the parse-time shape check.
			name: "dst-bare-ipv6-accepted",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "thor@example.org", "dst": ["fd7a:115c:a1e0::10"], "accept": ["root"]}
  ]
}
`,
			check: func(t *testing.T, pol *Policy) {
				t.Helper()
				require.Len(t, pol.SSHTests, 1)
				got := pol.SSHTests[0]
				require.Len(t, got.Dst, 1)
				pref, ok := got.Dst[0].(*Prefix)
				require.True(t, ok, "want *Prefix, got %T", got.Dst[0])
				require.Equal(t, "fd7a:115c:a1e0::10/128", pref.String())
			},
		},
		{
			name: "src-cidr",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "100.64.0.0/24", "dst": ["tag:server"], "deny": ["root"]}
  ]
}
`,
			wantErr: ErrSSHTestSrcDisallowedElement,
		},
		{
			name: "src-hosts-cidr",
			input: `
{
  "hosts": {"lan": "192.168.1.0/24"},
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "lan", "dst": ["tag:server"], "deny": ["root"]}
  ]
}
`,
			wantErr: ErrSSHTestSrcDisallowedElement,
		},
		{
			name: "src-bare-ip-accepted",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "100.64.0.30", "dst": ["tag:server"], "accept": ["root"]}
  ]
}
`,
		},
		{
			name: "dst-autogroup-internet",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "thor@example.org", "dst": ["autogroup:internet"], "accept": ["root"]}
  ]
}
`,
			wantErr: ErrSSHTestDstDisallowedElement,
		},
		{
			name: "dst-autogroup-member",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "thor@example.org", "dst": ["autogroup:member"], "accept": ["root"]}
  ]
}
`,
			wantErr: ErrSSHTestDstDisallowedElement,
		},
		{
			name: "dst-unknown-tag",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "thor@example.org", "dst": ["tag:not-in-tagOwners"], "accept": ["root"]}
  ]
}
`,
			wantErr: ErrSSHTestDstUnknownTag,
		},
		{
			name: "empty-src",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "", "dst": ["tag:server"], "accept": ["root"]}
  ]
}
`,
			wantErr: ErrSSHTestEmptySrc,
		},
		{
			name: "empty-dst",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "thor@example.org", "dst": [], "accept": ["root"]}
  ]
}
`,
			wantErr: ErrSSHTestEmptyDst,
		},
		{
			// Multiple shape failures in one entry must aggregate through
			// multierr.New under errSSHPolicyTestsFailed so the surfaced
			// body matches the SaaS body byte-for-byte and every
			// individual sentinel remains reachable via errors.Is.
			name: "multierr-wrap",
			input: `
{
  "tagOwners": {"tag:server": ["admin@example.org"]},
  "sshTests": [
    {"src": "", "dst": ["10.0.0.0/8", "autogroup:internet"], "accept": ["root"]}
  ]
}
`,
			wantErr:        ErrSSHTestEmptySrc,
			extraSentinels: []error{ErrSSHTestDstDisallowedElement},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pol, err := unmarshalPolicy([]byte(tc.input))

			if tc.wantErr == nil {
				require.NoError(t, err)
				require.NotNil(t, pol)

				if tc.check != nil {
					tc.check(t, pol)
				}

				return
			}

			require.Error(t, err)
			requireSentences(t, []byte(tc.input), err)
			require.ErrorIs(
				t,
				err,
				tc.wantErr,
				"want errors.Is(err, %v); got %v",
				tc.wantErr,
				err,
			)
			require.Contains(
				t,
				err.Error(),
				"test(s) failed",
				`want err to contain "test(s) failed"; got %q`,
				err.Error(),
			)

			for _, sentinel := range tc.extraSentinels {
				require.ErrorIs(
					t,
					err,
					sentinel,
					"want errors.Is(err, %v); got %v",
					sentinel,
					err,
				)
			}
		})
	}
}

func TestValidateCapabilityName(t *testing.T) {
	tests := []struct {
		name    string
		cap     string
		wantErr error
	}{
		{
			name:    "custom domain allowed",
			cap:     "example.com/cap/foo",
			wantErr: nil,
		},
		{
			name:    "allowlisted tailscale cap",
			cap:     "tailscale.com/cap/drive",
			wantErr: nil,
		},
		{
			name:    "setec secrets cap allowed",
			cap:     "tailscale.com/cap/secrets",
			wantErr: nil,
		},
		{
			name:    "tailsql cap allowed",
			cap:     "tailscale.com/cap/tailsql",
			wantErr: nil,
		},
		{
			name:    "non-allowlisted tailscale cap rejected",
			cap:     "tailscale.com/cap/nope",
			wantErr: ErrCapNameTailscaleDomain,
		},
		{
			name:    "url scheme rejected",
			cap:     "https://tailscale.com/cap/drive",
			wantErr: ErrCapNameInvalidForm,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateCapabilityName(tt.cap)
			if tt.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}
		})
	}
}

// TestPolicyMetadataFields covers https://github.com/juanfont/headscale/issues/3479:
// the '#'-prefixed metadata escape hatch added for headscale-admin lives in
// [ACL.UnmarshalJSON] only, so every other policy object still hits
// RejectUnknownMembers and rejects the same metadata.
func TestPolicyMetadataFields(t *testing.T) {
	tests := []struct {
		name    string
		policy  string
		wantErr string
		check   func(t *testing.T, pol *Policy)
	}{
		{
			name: "acl",
			policy: `{
				"acls": [{
					"#ha-meta": {"name": "web"},
					"action": "accept",
					"src": ["*"],
					"dst": ["*:80"]
				}]
			}`,
		},
		{
			name: "grant",
			policy: `{
				"grants": [{
					"#ha-meta": {"name": "web"},
					"src": ["*"],
					"dst": ["*"],
					"ip": ["tcp:80"]
				}]
			}`,
		},
		{
			name: "ssh",
			policy: `{
				"ssh": [{
					"#ha-meta": {"name": "admins"},
					"action": "accept",
					"src": ["user1@headscale.net"],
					"dst": ["autogroup:self"],
					"users": ["root"]
				}]
			}`,
		},
		{
			name: "nodeattr",
			policy: `{
				"nodeAttrs": [{
					"#ha-meta": {"name": "all"},
					"target": ["*"],
					"attr": ["randomize-client-port"]
				}]
			}`,
		},
		{
			name: "toplevel",
			policy: `{
				"#ha-meta": {"version": 1},
				"acls": [{"action": "accept", "src": ["*"], "dst": ["*:80"]}]
			}`,
		},
		{
			name: "metadata as last member, after a comment",
			policy: `{
				// a HuJSON comment
				"acls": [{
					"action": "accept",
					"src": ["*"],
					"dst": ["*:80"],
					"#ha-meta": {"name": "web"}
				}],
				"#ha-meta": {"version": 1}
			}`,
		},
		{
			name: "unknown field is still rejected",
			policy: `{
				"acls": [{"action": "accept", "src": ["*"], "dst": ["*:80"], "protocol": "tcp"}]
			}`,
			wantErr: `unknown field: "protocol"`,
		},
		{
			name: "app capability payload is left alone",
			policy: `{
				"grants": [{
					"#ha-meta": {"name": "web"},
					"src": ["*"],
					"dst": ["*"],
					"app": {"example.com/cap/web": [{"#note": "kept", "domain": ["example.com"]}]}
				}]
			}`,
			check: func(t *testing.T, pol *Policy) {
				t.Helper()

				require.Len(t, pol.Grants, 1)
				payload := pol.Grants[0].App["example.com/cap/web"]
				require.Len(t, payload, 1)
				assert.JSONEq(
					t,
					`{"#note": "kept", "domain": ["example.com"]}`,
					string(payload[0]),
				)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pol, err := unmarshalPolicy([]byte(tt.policy))

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				requireSentences(t, []byte(tt.policy), err)

				return
			}

			require.NoError(t, err)

			if tt.check != nil {
				tt.check(t, pol)
			}
		})
	}
}

// TestUnmarshalPolicyMaxDstPorts checks that the size limit counts what the
// filter holds an entry for, the combinations of destination prefix and port
// range, and not the length of either list.
func TestUnmarshalPolicyMaxDstPorts(t *testing.T) {
	list := func(item string, n int) string {
		return strings.TrimSuffix(strings.Repeat(item+",", n), ",")
	}
	grant := func(extra, dst string, dsts int, ip string) string {
		return fmt.Sprintf(
			`{"src": ["*"], %s "dst": [%s], "ip": [%s]}`,
			extra,
			list(`"`+dst+`"`, dsts),
			ip,
		)
	}
	// One range per ip entry; repeats still count.
	ports := func(n int) string {
		return list(`"443"`, n)
	}

	tests := []struct {
		name    string
		policy  string
		wantErr bool
	}{
		{
			name:   "grant with many ports",
			policy: `{"grants": [` + grant("", "*", 1, ports(50_000)) + `]}`,
		},
		{
			name:   "grant with many destinations",
			policy: `{"grants": [` + grant("", "*", 50_000, ports(1)) + `]}`,
		},
		{
			name: "many destinations and many ports in different grants",
			policy: `{"grants": [` + grant("", "*", 50_000, ports(1)) + `,` +
				grant("", "*", 1, ports(50_000)) + `]}`,
		},
		{
			name:   "grant at the limit",
			policy: `{"grants": [` + grant("", "*", 100, ports(1000)) + `]}`,
		},
		{
			name:    "grant with many destinations and many ports",
			policy:  `{"grants": [` + grant("", "*", 1000, ports(1000)) + `]}`,
			wantErr: true,
		},
		{
			name: "via grant",
			policy: `{"tagOwners": {"tag:router": []}, "grants": [` +
				grant(`"via": ["tag:router"],`, "10.0.0.0/24", 1000, ports(1000)) +
				`]}`,
			wantErr: true,
		},
		{
			name:    "grants that add up",
			policy:  `{"grants": [` + list(grant("", "*", 100, ports(100)), 11) + `]}`,
			wantErr: true,
		},
		{
			name: "autogroup:internet counts as its address ranges",
			policy: `{"grants": [` +
				grant("", "autogroup:internet", 150, ports(100)) + `]}`,
			wantErr: true,
		},
		{
			name: "acl with many ports",
			policy: `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:` +
				list("443", 50_000) + `"]}]}`,
		},
		{
			name: "acl with many ports on autogroup:internet",
			policy: `{"acls": [{"action": "accept", "src": ["*"], ` +
				`"dst": ["autogroup:internet:` + list("443", 50_000) + `"]}]}`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := unmarshalPolicy([]byte(tt.policy))

			if tt.wantErr {
				require.ErrorIs(t, err, ErrTooManyDstPorts)
				requireSentences(t, []byte(tt.policy), err)

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestResolveUserPrecedence(t *testing.T) {
	const (
		address    = "alice@example.com"
		providerID = "https://idp.example/alice"
	)

	owner := types.User{ID: 1, Name: "alice", Email: address}
	oidcName := types.User{ID: 2, Name: address, Provider: "oidc"}
	localName := types.User{ID: 3, Name: address}
	both := types.User{ID: 4, Name: address, Email: address}
	provider := types.User{
		ID:                 5,
		Name:               "provider-user",
		ProviderIdentifier: sql.NullString{String: providerID, Valid: true},
	}

	tests := []struct {
		name    string
		token   Username
		users   types.Users
		want    types.User
		wantErr error
	}{
		{
			name:  "email owner beats OIDC username",
			token: Username(address),
			users: types.Users{owner, oidcName},
			want:  owner,
		},
		{
			name:  "email owner beats local username",
			token: Username(address),
			users: types.Users{owner, localName},
			want:  owner,
		},
		{
			name:  "address-shaped username without email owner",
			token: Username(address),
			users: types.Users{
				oidcName,
				{ID: 6, Name: "other", Email: "other@example.com"},
			},
			want: oidcName,
		},
		{
			name:  "email and username on the same user count once",
			token: Username(address),
			users: types.Users{both, oidcName},
			want:  both,
		},
		{
			name:    "duplicate usernames remain ambiguous",
			token:   Username(address),
			users:   types.Users{oidcName, localName},
			wantErr: ErrMultipleUsersFound,
		},
		{
			name:  "duplicate emails remain ambiguous despite a unique username",
			token: Username(address),
			users: types.Users{
				owner,
				{ID: 7, Name: "second-owner", Email: address},
				oidcName,
			},
			wantErr: ErrMultipleUsersFound,
		},
		{
			name:  "provider identifier wins",
			token: Username(providerID + "@"),
			users: types.Users{provider, {ID: 8, Name: providerID}},
			want:  provider,
		},
		{
			name:    "unknown user",
			token:   "missing@",
			users:   types.Users{owner, oidcName, localName},
			wantErr: ErrUserNotFound,
		},
	}

	for _, tt := range tests {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reverse=%t", tt.name, reverse), func(t *testing.T) {
				users := slices.Clone(tt.users)
				if reverse {
					slices.Reverse(users)
				}

				got, err := tt.token.resolveUser(users)
				if tt.wantErr != nil {
					require.ErrorIs(t, err, tt.wantErr)

					return
				}

				require.NoError(t, err)
				require.Equal(t, tt.want, got)
			})
		}
	}
}

func TestBareAtTokenMatchesNobody(t *testing.T) {
	users := types.Users{
		{ID: 1, Name: "first-private-user"},
		{ID: 2, Name: "second-private-user"},
	}

	for count := range 3 {
		t.Run(fmt.Sprintf("users=%d", count), func(t *testing.T) {
			token := Username("@")
			_, err := token.resolveUser(users[:count])
			require.ErrorIs(t, err, ErrUserNotFound)

			for _, user := range users {
				require.NotContains(t, err.Error(), user.Name)
			}

			pm, err := NewPolicyManager(
				[]byte(`{
				"grants": [{"src":["@"], "dst":["*"], "ip":["*"]}]
			}`),
				users[:count],
				types.Nodes{}.ViewSlice(),
			)
			require.NoError(t, err, "stored policies with a bare @ must still load")

			filter, _ := pm.Filter()
			require.Empty(t, filter)
		})
	}
}

func TestSetPolicyBareAtToken(t *testing.T) {
	users := types.Users{
		{ID: 1, Name: "first-private-user"},
		{ID: 2, Name: "second-private-user"},
	}

	nodes := types.Nodes{node("first-node", "100.64.0.1", "fd7a:115c:a1e0::1", users[0])}
	nodes[0].ID = 1

	const allowAll = `"acls": [{"action":"accept", "src":["*"], "dst":["*:*"]}]`

	for _, count := range []int{1, 2} {
		for _, tt := range []struct {
			name string
			src  string
			dst  string
		}{
			{name: "source", src: "@", dst: "100.64.0.1:22"},
			{name: "destination", src: "100.64.0.1", dst: "@:22"},
		} {
			t.Run(fmt.Sprintf("%s/users=%d", tt.name, count), func(t *testing.T) {
				pm, err := NewPolicyManager(
					[]byte(`{`+allowAll+`}`),
					users[:count],
					nodes.ViewSlice(),
				)
				require.NoError(t, err)

				candidate := fmt.Sprintf(
					`{%s, "tests":[{"src":%q, "accept":[%q]}]}`,
					allowAll,
					tt.src,
					tt.dst,
				)
				_, err = pm.SetPolicy([]byte(candidate))
				require.ErrorIs(t, err, errPolicyTestsFailed)

				for _, user := range users {
					require.NotContains(t, err.Error(), user.Name)
				}
			})
		}
	}
}

func TestParsePolicy(t *testing.T) {
	pol, err := ParsePolicy(
		[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`),
	)
	require.NoError(t, err)
	require.NotNil(t, pol)

	_, err = ParsePolicy(
		[]byte(`{"acls":[{"action":"accept","src":["group:missing"],"dst":["*:*"]}]}`),
	)
	require.ErrorIs(t, err, ErrGroupNotDefined)

	pol, err = ParsePolicy([]byte(""))
	require.NoError(t, err)
	require.Nil(t, pol)
}

func TestMemberTagOwner(t *testing.T) {
	t.Parallel()

	const policy = `{"tagOwners":{"tag:service":["autogroup:member"]}}`

	users := types.Users{{ID: 1, Name: "alice"}, {ID: 2, Name: "bob"}}
	nodes := types.Nodes{
		{
			IPv4:   ap("100.64.0.1"),
			User:   &users[0],
			UserID: &users[0].ID,
		},
		{
			IPv4:            ap("100.64.0.2"),
			Tags:            []string{"tag:other"},
			User:            &users[0],
			CreatedByUserID: &users[0].ID,
		},
	}

	pm, err := NewPolicyManager([]byte(policy), users[:1], nodes.ViewSlice())
	require.NoError(t, err)

	require.True(t, pm.NodeCanHaveTag(nodes[0].View(), "tag:service"))
	require.False(t, pm.NodeCanHaveTag(nodes[1].View(), "tag:service"))

	// First registration has no IP in the resolved owner set.
	joining := &types.Node{User: &users[1], UserID: &users[1].ID}
	require.False(t, pm.NodeCanHaveTag(joining.View(), "tag:service"))
	_, _, err = pm.SetUsers(users)
	require.NoError(t, err)
	require.True(t, pm.NodeCanHaveTag(joining.View(), "tag:service"))
	require.True(t, pm.UserCanHaveTag(users[1].View(), "tag:service"))
	require.False(t, pm.UserCanHaveTag(types.TaggedDevices.View(), "tag:service"))
	require.False(t, pm.TagOwnedByTags("tag:service", []string{"tag:other"}))

	_, _, err = pm.SetUsers(users[1:])
	require.NoError(t, err)
	require.False(t, pm.NodeCanHaveTag(nodes[0].View(), "tag:service"))
	_, _, err = pm.SetUsers(users)
	require.NoError(t, err)

	_, err = pm.SetPolicy([]byte(`{"tagOwners":{"tag:service":["alice@"]}}`))
	require.NoError(t, err)
	require.False(t, pm.UserCanHaveTag(users[1].View(), "tag:service"))
	require.False(t, pm.NodeCanHaveTag(joining.View(), "tag:service"))
}

func TestTaggedTagOwner(t *testing.T) {
	t.Parallel()

	const policy = `{"tagOwners":{
		"tag:base": [],
		"tag:service": ["autogroup:tagged"],
		"tag:child": ["tag:service"]
	}}`

	users := types.Users{{ID: 1, Name: "alice"}}
	personal := &types.Node{User: &users[0], UserID: &users[0].ID}
	tagged := &types.Node{Tags: []string{"tag:base"}}
	pm, err := NewPolicyManager(
		[]byte(policy),
		users,
		types.Nodes{personal, tagged}.ViewSlice(),
	)
	require.NoError(t, err)

	require.True(t, pm.NodeCanHaveTag(tagged.View(), "tag:service"))
	require.False(t, pm.NodeCanHaveTag(personal.View(), "tag:service"))
	require.False(t, pm.UserCanHaveTag(users[0].View(), "tag:service"))

	require.Empty(t, pm.TagsOwnedByTags(nil))
	require.Equal(t, []string{"tag:base", "tag:service"}, pm.TagsOwnedByTags(tagged.Tags))
	require.False(t, pm.TagOwnedByTags("tag:child", tagged.Tags))
}

func TestRejectOtherAutogroupTagOwners(t *testing.T) {
	t.Parallel()

	for _, owner := range []string{"autogroup:nonroot", "autogroup:self", "autogroup:internet", "autogroup:danger-all", "autogroup:admin", "autogroup:members"} {
		_, err := parseOwner(owner)
		require.ErrorIs(t, err, ErrInvalidOwner, owner)
	}
}
