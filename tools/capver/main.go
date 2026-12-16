package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cenkalti/backoff/v5"
	"tailscale.com/tailcfg"
	"tailscale.com/util/cmpver"
)

const (
	//nolint:gosec
	ghcrTokenURL                = "https://ghcr.io/token?service=ghcr.io&scope=repository:tailscale/tailscale:pull"
	ghcrTagsURL                 = "https://ghcr.io/v2/tailscale/tailscale/tags/list?n=10000"
	rawFileURL                  = "https://raw.githubusercontent.com/tailscale/tailscale/refs/tags/%s/tailcfg/tailcfg.go"
	outputFile                  = "../../hscontrol/capver/capver_generated.go"
	testFile                    = "../../hscontrol/capver/capver_test_data.go"
	fallbackCapVer              = 90
	maxTestCases                = 4
	supportedMajorMinorVersions = 10
	filePermissions             = 0o600
	semverMatchGroups           = 4
	latest3Count                = 3
	latest2Count                = 2
)

var (
	errUnexpectedStatusCode = errors.New("unexpected status code")
	errNotFound             = errors.New("not found")
)

const fetchTries = 5

// fetchBackOff is a var so tests can retry without sleeping.
var fetchBackOff = func() backoff.BackOff { return backoff.NewExponentialBackOff() }

// GHCRTokenResponse represents the response from GHCR token endpoint.
type GHCRTokenResponse struct {
	Token string `json:"token"`
}

// GHCRTagsResponse represents the response from GHCR tags list endpoint.
type GHCRTagsResponse struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

// fetch GETs url, retrying 5xx, 429 and network errors. A transient failure
// must fail the run: skipping it would silently drop a version from the table.
// A 404 is returned at once as errNotFound.
func fetch(ctx context.Context, url, bearer string) ([]byte, error) {
	return backoff.Retry(ctx, func() ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, backoff.Permanent(err)
		}

		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		switch {
		case resp.StatusCode == http.StatusOK:
			return io.ReadAll(resp.Body)
		case resp.StatusCode == http.StatusNotFound:
			return nil, backoff.Permanent(fmt.Errorf("%s: %w", url, errNotFound))
		case resp.StatusCode == http.StatusTooManyRequests,
			resp.StatusCode >= http.StatusInternalServerError:
			return nil, fmt.Errorf(
				"%s: %w: %d",
				url,
				errUnexpectedStatusCode,
				resp.StatusCode,
			)
		default:
			return nil, backoff.Permanent(
				fmt.Errorf("%s: %w: %d", url, errUnexpectedStatusCode, resp.StatusCode),
			)
		}
	},
		backoff.WithBackOff(fetchBackOff()),
		backoff.WithMaxTries(fetchTries),
		backoff.WithNotify(func(err error, d time.Duration) {
			log.Printf("Retrying in %s: %v", d, err)
		}),
	)
}

// getGHCRToken fetches an anonymous token from GHCR for accessing public container images.
func getGHCRToken(ctx context.Context) (string, error) {
	body, err := fetch(ctx, ghcrTokenURL, "")
	if err != nil {
		return "", fmt.Errorf("error fetching GHCR token: %w", err)
	}

	var tokenResp GHCRTokenResponse

	err = json.Unmarshal(body, &tokenResp)
	if err != nil {
		return "", fmt.Errorf("error parsing token response: %w", err)
	}

	return tokenResp.Token, nil
}

// getGHCRTags fetches all available tags from GHCR for tailscale/tailscale.
func getGHCRTags(ctx context.Context) ([]string, error) {
	token, err := getGHCRToken(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get GHCR token: %w", err)
	}

	body, err := fetch(ctx, ghcrTagsURL, token)
	if err != nil {
		return nil, fmt.Errorf("error fetching tags: %w", err)
	}

	var tagsResp GHCRTagsResponse

	err = json.Unmarshal(body, &tagsResp)
	if err != nil {
		return nil, fmt.Errorf("error parsing tags response: %w", err)
	}

	return tagsResp.Tags, nil
}

// semverRegex matches semantic version tags like v1.90.0 or v1.90.1.
var semverRegex = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)

// parseSemver extracts major, minor, patch from a semver tag.
// Returns -1 for all values if not a valid semver.
func parseSemver(tag string) (int, int, int) {
	matches := semverRegex.FindStringSubmatch(tag)
	if len(matches) != semverMatchGroups {
		return -1, -1, -1
	}

	major, _ := strconv.Atoi(matches[1])
	minor, _ := strconv.Atoi(matches[2])
	patch, _ := strconv.Atoi(matches[3])

	return major, minor, patch
}

// getMinorVersionsFromTags processes container tags and returns a map of minor versions
// to the first available patch version for each minor.
// For example: {"v1.90": "v1.90.0", "v1.92": "v1.92.0"}.
func getMinorVersionsFromTags(tags []string) map[string]string {
	// Map minor version (e.g., "v1.90") to lowest patch version available
	minorToLowestPatch := make(map[string]struct {
		patch   int
		fullVer string
	})

	for _, tag := range tags {
		major, minor, patch := parseSemver(tag)
		if major < 0 {
			continue // Not a semver tag
		}

		minorKey := fmt.Sprintf("v%d.%d", major, minor)

		existing, exists := minorToLowestPatch[minorKey]
		if !exists || patch < existing.patch {
			minorToLowestPatch[minorKey] = struct {
				patch   int
				fullVer string
			}{
				patch:   patch,
				fullVer: tag,
			}
		}
	}

	// Convert to simple map
	result := make(map[string]string)
	for minorVer, info := range minorToLowestPatch {
		result[minorVer] = info.fullVer
	}

	return result
}

// getCapabilityVersions fetches container tags from GHCR, identifies minor versions,
// and fetches the capability version for each from the Tailscale source.
func getCapabilityVersions(
	ctx context.Context,
) (map[string]tailcfg.CapabilityVersion, error) {
	// Fetch container tags from GHCR
	tags, err := getGHCRTags(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get container tags: %w", err)
	}

	log.Printf("Found %d container tags", len(tags))

	// Get minor versions with their representative patch versions
	minorVersions := getMinorVersionsFromTags(tags)
	log.Printf("Found %d minor versions", len(minorVersions))

	// Regular expression to find the [tailcfg.CurrentCapabilityVersion] line
	re := regexp.MustCompile(`const CurrentCapabilityVersion CapabilityVersion = (\d+)`)

	versions := make(map[string]tailcfg.CapabilityVersion)

	for minorVer, patchVer := range minorVersions {
		body, err := fetch(ctx, fmt.Sprintf(rawFileURL, patchVer), "")
		if errors.Is(err, errNotFound) {
			log.Printf("Warning: skipping %s: %v", patchVer, err)
			continue
		}

		if err != nil {
			return nil, fmt.Errorf("fetching tailcfg.go for %s: %w", patchVer, err)
		}

		// Find the [tailcfg.CurrentCapabilityVersion]
		matches := re.FindStringSubmatch(string(body))
		if len(matches) > 1 {
			capabilityVersionStr := matches[1]
			capabilityVersion, _ := strconv.Atoi(capabilityVersionStr)
			versions[minorVer] = tailcfg.CapabilityVersion(capabilityVersion)
			log.Printf("  %s (from %s): capVer %d", minorVer, patchVer, capabilityVersion)
		}
	}

	return versions, nil
}

// sortedMinorVersions returns the minor versions ordered numerically. cmpver
// puts v1.98 before v1.102, a lexicographic sort does not.
func sortedMinorVersions(versions map[string]tailcfg.CapabilityVersion) []string {
	return slices.SortedFunc(maps.Keys(versions), cmpver.Compare)
}

func calculateMinSupportedCapabilityVersion(
	versions map[string]tailcfg.CapabilityVersion,
) tailcfg.CapabilityVersion {
	// Since we now store minor versions directly, just sort and take the oldest of the latest N
	minorVersions := sortedMinorVersions(versions)

	supportedCount := min(len(minorVersions), supportedMajorMinorVersions)

	if supportedCount == 0 {
		return fallbackCapVer
	}

	// The minimum supported version is the oldest of the latest 10
	oldestSupportedMinor := minorVersions[len(minorVersions)-supportedCount]

	return versions[oldestSupportedMinor]
}

// firstTailscaleVerPerCapVer inverts versions into a map from each capability
// version to the first (lowest-sorted) Tailscale minor version reporting it.
func firstTailscaleVerPerCapVer(
	versions map[string]tailcfg.CapabilityVersion,
) map[tailcfg.CapabilityVersion]string {
	sortedVersions := sortedMinorVersions(versions)

	capVerToTailscaleVer := make(map[tailcfg.CapabilityVersion]string)

	for _, v := range sortedVersions {
		capabilityVersion := versions[v]
		if _, ok := capVerToTailscaleVer[capabilityVersion]; !ok {
			capVerToTailscaleVer[capabilityVersion] = v
		}
	}

	return capVerToTailscaleVer
}

func writeCapabilityVersionsToFile(
	versions map[string]tailcfg.CapabilityVersion,
	minSupportedCapVer tailcfg.CapabilityVersion,
) error {
	// Generate the Go code as a string
	var content strings.Builder
	content.WriteString("package capver\n\n")
	content.WriteString("// Generated DO NOT EDIT\n\n")
	content.WriteString(`import "tailscale.com/tailcfg"`)
	content.WriteString("\n\n")
	content.WriteString("var tailscaleToCapVer = map[string]tailcfg.CapabilityVersion{\n")

	sortedVersions := sortedMinorVersions(versions)

	for _, version := range sortedVersions {
		fmt.Fprintf(&content, "\t\"%s\": %d,\n", version, versions[version])
	}

	content.WriteString("}\n")

	content.WriteString(
		"\n\n",
	)
	content.WriteString(
		"var capVerToTailscaleVer = map[tailcfg.CapabilityVersion]string{\n",
	)

	capVerToTailscaleVer := firstTailscaleVerPerCapVer(versions)

	capsSorted := slices.Sorted(maps.Keys(capVerToTailscaleVer))

	for _, capVer := range capsSorted {
		fmt.Fprintf(&content, "\t%d:\t\t\"%s\",\n", capVer, capVerToTailscaleVer[capVer])
	}

	content.WriteString("}\n\n")

	// Add the [capver.SupportedMajorMinorVersions] constant
	content.WriteString(
		"// SupportedMajorMinorVersions is the number of major.minor Tailscale versions supported.\n",
	)
	fmt.Fprintf(
		&content,
		"const SupportedMajorMinorVersions = %d\n\n",
		supportedMajorMinorVersions,
	)

	// Add the [capver.MinSupportedCapabilityVersion] constant
	content.WriteString(
		"// MinSupportedCapabilityVersion represents the minimum capability version\n",
	)
	content.WriteString(
		"// supported by this Headscale instance (latest 10 minor versions)\n",
	)
	fmt.Fprintf(
		&content,
		"const MinSupportedCapabilityVersion tailcfg.CapabilityVersion = %d\n",
		minSupportedCapVer,
	)

	// Format the generated code
	formatted, err := format.Source([]byte(content.String()))
	if err != nil {
		return fmt.Errorf("error formatting Go code: %w", err)
	}

	// Write to file
	err = os.WriteFile(outputFile, formatted, filePermissions)
	if err != nil {
		return fmt.Errorf("error writing file: %w", err)
	}

	return nil
}

func writeTestDataFile(
	versions map[string]tailcfg.CapabilityVersion,
	minSupportedCapVer tailcfg.CapabilityVersion,
) error {
	// Sort minor versions
	minorVersions := sortedMinorVersions(versions)

	// Take latest N
	supportedCount := min(len(minorVersions), supportedMajorMinorVersions)

	latest10 := minorVersions[len(minorVersions)-supportedCount:]
	latest3 := minorVersions[len(minorVersions)-min(latest3Count, len(minorVersions)):]
	latest2 := minorVersions[len(minorVersions)-min(latest2Count, len(minorVersions)):]

	// Generate test data file content
	var content strings.Builder
	content.WriteString("package capver\n\n")
	content.WriteString("// Generated DO NOT EDIT\n\n")
	content.WriteString("import \"tailscale.com/tailcfg\"\n\n")

	// Generate complete test struct for [capver.TailscaleLatestMajorMinor]
	content.WriteString("var tailscaleLatestMajorMinorTests = []struct {\n")
	content.WriteString("\tn        int\n")
	content.WriteString("\tstripV   bool\n")
	content.WriteString("\texpected []string\n")
	content.WriteString("}{\n")

	// Latest 3 with v prefix
	content.WriteString("\t{3, false, []string{")

	for i, version := range latest3 {
		fmt.Fprintf(&content, "\"%s\"", version)

		if i < len(latest3)-1 {
			content.WriteString(", ")
		}
	}

	content.WriteString("}},\n")

	// Latest 2 without v prefix
	content.WriteString("\t{2, true, []string{")

	for i, version := range latest2 {
		// Strip v prefix for this test case
		verNoV := strings.TrimPrefix(version, "v")
		fmt.Fprintf(&content, "\"%s\"", verNoV)

		if i < len(latest2)-1 {
			content.WriteString(", ")
		}
	}

	content.WriteString("}},\n")

	// Latest N without v prefix (all supported)
	fmt.Fprintf(&content, "\t{%d, true, []string{\n", supportedMajorMinorVersions)

	for _, version := range latest10 {
		verNoV := strings.TrimPrefix(version, "v")
		fmt.Fprintf(&content, "\t\t\"%s\",\n", verNoV)
	}

	content.WriteString("\t}},\n")

	// Empty case
	content.WriteString("\t{0, false, nil},\n")
	content.WriteString("}\n\n")

	// Build capVerToTailscaleVer for test data
	capVerToTailscaleVer := firstTailscaleVerPerCapVer(versions)

	// Generate complete test struct for [capver.CapVerMinimumTailscaleVersion]
	content.WriteString("var capVerMinimumTailscaleVersionTests = []struct {\n")
	content.WriteString("\tinput    tailcfg.CapabilityVersion\n")
	content.WriteString("\texpected string\n")
	content.WriteString("}{\n")

	// Add minimum supported version
	minVersionString := capVerToTailscaleVer[minSupportedCapVer]
	fmt.Fprintf(&content, "\t{%d, \"%s\"},\n", minSupportedCapVer, minVersionString)

	// Add a few more test cases
	capsSorted := slices.Sorted(maps.Keys(capVerToTailscaleVer))

	testCount := 0
	for _, capVer := range capsSorted {
		if testCount >= maxTestCases {
			break
		}

		if capVer != minSupportedCapVer { // Don't duplicate the min version test
			version := capVerToTailscaleVer[capVer]
			fmt.Fprintf(&content, "\t{%d, \"%s\"},\n", capVer, version)

			testCount++
		}
	}

	// Edge cases
	content.WriteString(
		"\t{9001, \"\"}, // Test case for a version higher than any in the map\n",
	)
	content.WriteString(
		"\t{60, \"\"},   // Test case for a version lower than any in the map\n",
	)
	content.WriteString(
		"}\n",
	)

	// Format the generated code
	formatted, err := format.Source([]byte(content.String()))
	if err != nil {
		return fmt.Errorf("error formatting test data Go code: %w", err)
	}

	// Write to file
	err = os.WriteFile(testFile, formatted, filePermissions)
	if err != nil {
		return fmt.Errorf("error writing test data file: %w", err)
	}

	return nil
}

func main() {
	ctx := context.Background()

	versions, err := getCapabilityVersions(ctx)
	if err != nil {
		// Fatal, not a soft return: leaving the generated files untouched is
		// indistinguishable from "no drift", so check-generated would pass on
		// stale output and an automated bump could not tell the two apart.
		log.Fatalln("Error:", err)
	}

	// Calculate the minimum supported capability version
	minSupportedCapVer := calculateMinSupportedCapabilityVersion(versions)

	err = writeCapabilityVersionsToFile(versions, minSupportedCapVer)
	if err != nil {
		log.Fatalln("Error writing to file:", err)
	}

	err = writeTestDataFile(versions, minSupportedCapVer)
	if err != nil {
		log.Fatalln("Error writing test data file:", err)
	}

	log.Println("Capability versions written to", outputFile)
}
