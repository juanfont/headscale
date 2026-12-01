package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"

	clientv1 "github.com/juanfont/headscale/gen/client/v1"
	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/policy"
	"github.com/spf13/cobra"
)

const (
	bypassFlag = "bypass-server-and-access-database-directly" //nolint:gosec // not a credential
)

var errAborted = errors.New("command aborted by user")

// bypassDatabase opens the database directly, bypassing the running server.
// The caller must close the returned handle.
func bypassDatabase() (*db.HSDatabase, error) {
	// Validated here: the server, which would, is not started.
	cfg := serverConfig()

	err := config.Validate(cfg)
	logWarnings(config.Warnings(cfg))

	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}

	d, err := db.NewHeadscaleDatabase(cfg)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	return d, nil
}

// validateLocalPolicy checks policyBytes against the database's users and
// nodes as a server-side policy write would.
func validateLocalPolicy(d *db.HSDatabase, policyBytes []byte) error {
	users, err := d.ListUsers(nil)
	if err != nil {
		return fmt.Errorf("loading users for policy validation: %w", err)
	}

	nodes, err := d.ListNodes()
	if err != nil {
		return fmt.Errorf("loading nodes for policy validation: %w", err)
	}

	return policy.ValidatePolicy(policyBytes, users, nodes.ViewSlice())
}

// openBypassDB confirms the destructive bypass action and opens the database
// directly. The caller is responsible for closing the returned handle.
//
// Only the mutating policy set guards against a running server; check and
// get read the database directly against a live server by design — the
// integration harness runs policy check --bypass --force non-interactively
// against a running headscale.
func openBypassDB(cmd *cobra.Command, refuseRunning bool) (*db.HSDatabase, error) {
	if !confirmAction(cmd, "This command opens the headscale database directly, bypassing the API. Only policy set refuses unless the configured unix socket shows no headscale runs; continue?") {
		return nil, errAborted
	}

	// Probed after the prompt, so a server started while it waited is seen.
	// A server started after the probe still races; closing that needs a lock
	// shared with server startup.
	if refuseRunning {
		err := refuseWhileServerRuns()
		if err != nil {
			return nil, err
		}
	}

	return bypassDatabase()
}

// errBypassServerRunning is the refusal's wrapped static base: the probe
// answers only this one question, so the refusal never invents a new error.
var errBypassServerRunning = errors.New("headscale appears to be running")

// refuseWhileServerRuns reports whether the mutating bypass must refuse: it
// would race a live instance for the database. The probe fails closed: only
// a configured socket that is gone, or that nothing is bound to, shows no
// server answers on it; any other dial failure, such as a permission error
// or a timeout, may front a live one. A config without a unix socket cannot
// run a server at all (startup fails to listen), so there is nothing to
// probe.
func refuseWhileServerRuns() error {
	loaded, err := loadConfig("")
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	cfg := loaded.Config

	err = config.Validate(cfg)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	if cfg.UnixSocket == "" {
		return nil
	}

	dialer := net.Dialer{Timeout: time.Second}

	conn, err := dialer.DialContext(context.Background(), "unix", cfg.UnixSocket)
	if err == nil {
		conn.Close()

		return fmt.Errorf("%w (unix socket %s answered); stop it before using %s", errBypassServerRunning, cfg.UnixSocket, bypassFlag)
	}

	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil
	}

	return fmt.Errorf("%w (unix socket %s: %w); stop it before using %s", errBypassServerRunning, cfg.UnixSocket, err, bypassFlag)
}

func init() {
	rootCmd.AddCommand(policyCmd)

	getPolicy.Flags().BoolP(bypassFlag, "", false, "Uses the headscale config to directly access the database, bypassing the API and does not require the server to be running. Allowed while a server runs; only policy set refuses then.")
	policyCmd.AddCommand(getPolicy)

	setPolicy.Flags().StringP("file", "f", "", "Path to a policy file in HuJSON format")
	setPolicy.Flags().BoolP(bypassFlag, "", false, "Stores the policy after validating it against the persisted users and nodes; evaluates its tests and sshTests, and refuses unless the configured unix socket shows no headscale runs")
	mustMarkRequired(setPolicy, "file")
	policyCmd.AddCommand(setPolicy)

	checkPolicy.Flags().StringP("file", "f", "", "Path to a policy file in HuJSON format")
	checkPolicy.Flags().BoolP(bypassFlag, "", false, "Check against persisted users and nodes instead of the live server; both modes evaluate tests and sshTests. Allowed while a server runs; only policy set refuses then.")
	mustMarkRequired(checkPolicy, "file")
	policyCmd.AddCommand(checkPolicy)
}

var policyCmd = &cobra.Command{
	Use:   "policy",
	Short: "Manage the Headscale ACL Policy",
}

var getPolicy = &cobra.Command{
	Use:     "get",
	Short:   "Print the current ACL Policy",
	Aliases: []string{cmdShow, "view", "fetch"},
	RunE: func(cmd *cobra.Command, args []string) error {
		var policyData string

		if bypass, _ := cmd.Flags().GetBool(bypassFlag); bypass {
			d, err := openBypassDB(cmd, false)
			if err != nil {
				return err
			}
			defer d.Close()

			pol, err := d.GetPolicy()
			if err != nil {
				return fmt.Errorf("loading policy from database: %w", err)
			}

			policyData = pol.Data
		} else {
			err := withClient(func(ctx context.Context, client *clientv1.ClientWithResponses) error {
				resp, err := client.GetPolicyWithResponse(ctx)
				if err != nil {
					return fmt.Errorf("loading ACL policy: %w", err)
				}

				if resp.StatusCode() != http.StatusOK {
					return apiError(resp.StatusCode(), resp.JSONDefault)
				}

				policyData = resp.JSON200.Policy

				return nil
			})
			if err != nil {
				return err
			}
		}

		// This does not pass output format as we don't support yaml, json or
		// json-line output for this command. It is HuJSON already.
		fmt.Println(policyData)

		return nil
	},
}

var setPolicy = &cobra.Command{
	Use:     "set",
	Short:   "Updates the ACL Policy",
	Aliases: []string{"put", "update"},
	Long: `
	Updates the existing ACL Policy with the provided policy. The policy must be a valid HuJSON object.
	This command stores the policy in the database. The policy's tests and sshTests are evaluated against
	the persisted users and nodes before it is stored, and the bypass refuses unless the configured unix
	socket shows no headscale runs. Updates through the running server require policy.mode to be set to "database".`,
	RunE: func(cmd *cobra.Command, args []string) error {
		policyPath, _ := cmd.Flags().GetString("file")

		policyBytes, err := os.ReadFile(policyPath)
		if err != nil {
			return fmt.Errorf("reading policy file: %w", err)
		}

		if bypass, _ := cmd.Flags().GetBool(bypassFlag); bypass {
			// The write would race a live instance for the database and
			// leave its in-memory policy stale. --force skips the prompt,
			// never this guard.
			d, err := openBypassDB(cmd, true)
			if err != nil {
				return err
			}
			defer d.Close()

			err = validateLocalPolicy(d, policyBytes)
			if err != nil {
				return fmt.Errorf("evaluating policy tests: %w", err)
			}

			_, err = d.SetPolicy(string(policyBytes))
			if err != nil {
				return fmt.Errorf("setting ACL policy: %w", err)
			}
		} else {
			policyStr := string(policyBytes)

			err := withClient(func(ctx context.Context, client *clientv1.ClientWithResponses) error {
				resp, err := client.SetPolicyWithResponse(ctx, clientv1.SetPolicyJSONRequestBody{
					Policy: &policyStr,
				})
				if err != nil {
					return fmt.Errorf("setting ACL policy: %w", err)
				}

				if resp.StatusCode() != http.StatusOK {
					return apiError(resp.StatusCode(), resp.JSONDefault)
				}

				return nil
			})
			if err != nil {
				return err
			}
		}

		fmt.Println("Policy updated.")

		return nil
	},
}

var checkPolicy = &cobra.Command{
	Use:   "check",
	Short: "Check the Policy file for errors",
	Long: `
	Check validates the policy against the server's live users and nodes,
	running any "tests" or "sshTests" block. By default the command calls a
	running headscale over its API; pass --` + bypassFlag + ` to
	open the database directly; allowed while a server runs, only policy
	set refuses then.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		policyPath, _ := cmd.Flags().GetString("file")

		policyBytes, err := os.ReadFile(policyPath)
		if err != nil {
			return fmt.Errorf("reading policy file: %w", err)
		}

		if bypass, _ := cmd.Flags().GetBool(bypassFlag); bypass {
			d, err := openBypassDB(cmd, false)
			if err != nil {
				return err
			}
			defer d.Close()

			err = validateLocalPolicy(d, policyBytes)
			if err != nil {
				return err
			}

			fmt.Println("Policy is valid")

			return nil
		}

		policyStr := string(policyBytes)

		err = withClient(func(ctx context.Context, client *clientv1.ClientWithResponses) error {
			resp, err := client.CheckPolicyWithResponse(ctx, clientv1.CheckPolicyJSONRequestBody{
				Policy: &policyStr,
			})
			if err != nil {
				return err
			}

			if resp.StatusCode() != http.StatusOK {
				return apiError(resp.StatusCode(), resp.JSONDefault)
			}

			return nil
		})
		if err != nil {
			return err
		}

		fmt.Println("Policy is valid")

		return nil
	},
}
