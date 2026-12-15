package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"regexp"

	"golang.org/x/mod/semver"
)

const (
	// androidRepoURL is the index sdkmanager itself reads.
	androidRepoURL    = "https://dl.google.com/android/repository/repository2-3.xml"
	androidArchiveURL = "https://dl.google.com/android/repository/"
	androidStable     = "channel-0"
	androidDockerfile = "Dockerfile.android-integration"

	tailscaleAPKURL = "https://pkgs.tailscale.com/"
	androidWorkflow = ".github/workflows/integration-android-template.yml"
)

var (
	cmdlineToolsRef = regexp.MustCompile(`(?m)^(ARG ANDROID_CMDLINE_TOOLS_VERSION=)(\d+)$`)
	buildToolsRef   = regexp.MustCompile(`(?m)^(ARG ANDROID_BUILD_TOOLS=)(\S+)$`)

	cmdlineToolsArchive = regexp.MustCompile(`^commandlinetools-linux-(\d+)_latest\.zip$`)
	stableBuildTools    = regexp.MustCompile(`^build-tools;(\d+\.\d+\.\d+)$`)

	universalAPK = regexp.MustCompile(`^tailscale-android-universal-(\d+\.\d+\.\d+)\.apk$`)
)

type androidRepo struct {
	Packages []struct {
		Path    string `xml:"path,attr"`
		Channel struct {
			Ref string `xml:"ref,attr"`
		} `xml:"channelRef"`
		Archives []struct {
			URL    string `xml:"complete>url"`
			HostOS string `xml:"host-os"`
		} `xml:"archives>archive"`
	} `xml:"remotePackage"`
}

// androidSDK is what the stable channel of the SDK index currently offers.
type androidSDK struct {
	// CmdlineTools is the build number in the Linux command-line tools
	// archive name, which is how the Dockerfile downloads them.
	CmdlineTools string
	BuildTools   string
	// Listed holds every stable build-tools release in the index.
	Listed map[string]bool
}

func parseAndroidRepo(body []byte) (androidSDK, error) {
	var repo androidRepo

	err := xml.Unmarshal(body, &repo)
	if err != nil {
		return androidSDK{}, fmt.Errorf("decoding Android SDK index: %w", err)
	}

	sdk := androidSDK{Listed: map[string]bool{}}

	for _, p := range repo.Packages {
		if p.Channel.Ref != androidStable {
			continue
		}

		if p.Path == "cmdline-tools;latest" {
			for _, a := range p.Archives {
				m := cmdlineToolsArchive.FindStringSubmatch(a.URL)
				if a.HostOS == "linux" && m != nil {
					sdk.CmdlineTools = m[1]
				}
			}
		}

		// Release candidates share the stable channel; only X.Y.Z is a release.
		m := stableBuildTools.FindStringSubmatch(p.Path)
		if m == nil {
			continue
		}

		sdk.Listed[m[1]] = true

		if sdk.BuildTools == "" || semver.Compare("v"+m[1], "v"+sdk.BuildTools) > 0 {
			sdk.BuildTools = m[1]
		}
	}

	if sdk.CmdlineTools == "" || sdk.BuildTools == "" {
		return androidSDK{}, fmt.Errorf("%w: Android SDK index lacks stable cmdline-tools or build-tools", errNoMatchingTag)
	}

	return sdk, nil
}

func latestAndroidSDK(ctx context.Context) (androidSDK, error) {
	body, err := fetch(ctx, androidRepoURL)
	if err != nil {
		return androidSDK{}, err
	}

	return parseAndroidRepo(body)
}

// published asks the download server for a file CI would fetch, so a bump
// cannot point at a missing one.
func published(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return fmt.Errorf("building request for %s: %w", url, err)
	}

	client := &http.Client{Timeout: proxyTimeout}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("HEAD %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s (%s)", errTagMissing, url, resp.Status)
	}

	return nil
}

// apkName is the file pkgs.tailscale.com serves a universal APK under.
func apkName(version string) string {
	return "tailscale-android-universal-" + version + ".apk"
}

// parseAPKIndex reads the universal APK version from a track's JSON index.
// The index's own Version field is the newest build of any platform, not the
// APK's, so the file name is what counts.
func parseAPKIndex(body []byte) (string, error) {
	var index struct {
		APKs struct {
			Universal string `json:"universal"`
		} `json:"APKs"`
	}

	err := json.Unmarshal(body, &index)
	if err != nil {
		return "", fmt.Errorf("decoding Tailscale package index: %w", err)
	}

	m := universalAPK.FindStringSubmatch(index.APKs.Universal)
	if m == nil {
		return "", fmt.Errorf("%w: universal APK %q", errNoMatchingTag, index.APKs.Universal)
	}

	return m[1], nil
}

// apkBump pins one release track of the Tailscale Android app under test.
func apkBump(track, variable string) imageBump {
	return imageBump{
		Name:   "tailscale-android-" + track,
		Prefix: ".github",
		Files:  []string{androidWorkflow},
		Ref:    regexp.MustCompile(`(?m)^(\s+` + variable + `: )(\S+)$`),
		Resolve: func(ctx context.Context, _ string) (string, error) {
			body, err := fetch(ctx, tailscaleAPKURL+track+"/?mode=json")
			if err != nil {
				return "", err
			}

			return parseAPKIndex(body)
		},
		Verify: func(ctx context.Context, want string) error {
			return published(ctx, tailscaleAPKURL+track+"/"+apkName(want))
		},
	}
}

// androidBumps are the Android SDK pins of the emulator image and the
// Tailscale app releases under test. They reuse the image machinery: a value
// captured in a file, resolved and verified. The API
// level is not among them; it is the Android release under test, picked on
// purpose.
func androidBumps() []imageBump {
	return []imageBump{
		{
			Name:   "cmdline-tools",
			Prefix: androidDockerfile,
			Files:  []string{androidDockerfile},
			Ref:    cmdlineToolsRef,
			Resolve: func(ctx context.Context, _ string) (string, error) {
				sdk, err := latestAndroidSDK(ctx)

				return sdk.CmdlineTools, err
			},
			Verify: func(ctx context.Context, want string) error {
				return published(ctx, androidArchiveURL+"commandlinetools-linux-"+want+"_latest.zip")
			},
		},
		{
			Name:   "build-tools",
			Prefix: androidDockerfile,
			Files:  []string{androidDockerfile},
			Ref:    buildToolsRef,
			Resolve: func(ctx context.Context, _ string) (string, error) {
				sdk, err := latestAndroidSDK(ctx)

				return sdk.BuildTools, err
			},
			// sdkmanager installs build tools by name from the same index,
			// so being listed there is being published.
			Verify: func(ctx context.Context, want string) error {
				sdk, err := latestAndroidSDK(ctx)
				if err != nil {
					return err
				}

				if !sdk.Listed[want] {
					return fmt.Errorf("%w: build-tools %s", errTagMissing, want)
				}

				return nil
			},
		},
		apkBump("stable", "TAILSCALE_ANDROID_STABLE"),
		apkBump("unstable", "TAILSCALE_ANDROID_UNSTABLE"),
	}
}

func androidAreas() []area {
	defs := androidBumps()
	areas := make([]area, 0, len(defs))

	for _, def := range defs {
		areas = append(areas, area{
			Name:    "android:" + def.Name,
			Apply:   applyImage(def),
			Gate:    gateImage(def),
			Message: func(c change) string { return def.Prefix + ": bump " + c.Summary },
		})
	}

	return areas
}
