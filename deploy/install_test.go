package deploy

import (
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// Every documented installation selects its release through "nullbin
// install", run from a fresh clone of main: it checks that the tag is on
// main, published and signed by the Release workflow before anything from
// the tag runs as root. Checking out "refs/tags/$VERSION" straight from the
// GitHub API's answer trusted any tag anyone could push. CI runs
// the command itself (the deploy job); this checks what the guides and
// cloud-init tell people to run.
func TestInstallsCheckTheReleaseFirst(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	readme := read("../README.md")
	var server, website int
	for _, block := range regexp.MustCompile("(?ms)^```(?:bash|sh)\\n(.*?)\\n```[ \\t]*$").FindAllStringSubmatch(readme, -1) {
		code := block[1]
		if strings.Contains(code, "refs/tags/") {
			t.Errorf("a README command checks out a tag by name, without the release checks:\n%s", code)
		}
		if !strings.Contains(code, "git clone ") {
			continue
		}
		switch {
		case strings.Contains(code, "sudo ./nullbin install"):
			server++
			clone := strings.Index(code, "git clone https://github.com/Nulliance/nullbin-server.git nullbin")
			enter := strings.Index(code, "cd nullbin/deploy")
			install := strings.Index(code, "sudo ./nullbin install")
			if clone < 0 || enter < clone || install < enter || strings.Contains(code, "--no-checkout") || strings.Contains(code, "checkout --detach") {
				t.Errorf("a server install must clone main, enter deploy/ and run install, and check out nothing itself:\n%s", code)
			}
		case strings.Contains(code, "git checkout --detach"):
			website++
			if !regexp.MustCompile(`(?m)^git checkout --detach [0-9a-f]{40}$`).MatchString(code) || !strings.Contains(code, "git describe --tags --exact-match") {
				t.Errorf("the website build must check out the full commit the server checked, then show its version:\n%s", code)
			}
		}
	}
	if server != 2 || website != 1 {
		t.Fatalf("expected the two server installs and the website build, got %d and %d", server, website)
	}

	cloud := read("cloud-init.yaml")
	if strings.Contains(cloud, "refs/tags/") || strings.Contains(cloud, "releases/latest") {
		t.Fatal("cloud-init must leave choosing and checking the release to nullbin install")
	}
	block := regexp.MustCompile(`(?ms)^  - \|\n    set -eu\n(.*?)(?:\n  [-#]|\z)`).FindAllStringSubmatch(cloud, -1)
	found := false
	for _, b := range block {
		code := b[1]
		clone := strings.Index(code, "git clone https://github.com/Nulliance/nullbin-server.git /opt/nullbin")
		install := strings.Index(code, "/opt/nullbin/deploy/nullbin install")
		start := strings.Index(code, "/opt/nullbin/deploy/nullbin start")
		if clone >= 0 && install > clone && start > install {
			found = true
		}
	}
	if !found {
		t.Fatal("cloud-init must clone, install and start in one set -eu block, so a failed check stops it")
	}

	script := read("nullbin")
	for _, cmd := range []string{"    install)\n", "    update)\n"} {
		at := strings.Index(script, cmd)
		if at < 0 {
			t.Fatalf("nullbin has no %q command", strings.TrimSpace(cmd))
		}
		body := script[at:]
		body = body[:strings.Index(body, "\n      ;;\n")]
		check := strings.Index(body, `check_release "$target"`)
		checkout := strings.Index(body, `checkout --quiet --detach "$release_commit"`)
		gate := strings.Index(body, "check_version_change ")
		if gate < 0 || gate > check {
			t.Errorf("nullbin %s must check the version policy before verifying the release", strings.TrimSpace(cmd))
		}
		if check < 0 || checkout < 0 || check > checkout {
			t.Errorf("nullbin %s must check the release before checking it out", strings.TrimSpace(strings.TrimSuffix(cmd, ")\n")))
		}
	}
	for _, step := range []string{"merge-base --is-ancestor", "release_status", "verify_release_tag"} {
		fn := script[strings.Index(script, "  check_release() {"):]
		fn = fn[:strings.Index(fn, "\n  }\n")]
		if !strings.Contains(fn, step) {
			t.Errorf("check_release lost its %s step", step)
		}
	}
}

// Exercise the helper's decision in isolation: no Git, Docker, network or root.
func TestVersionChangePolicy(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the server helper targets Linux")
	}
	b, err := os.ReadFile("nullbin")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.ReplaceAll(string(b), "\r\n", "\n")
	start, end := strings.Index(code, "  stable_version() {"), strings.Index(code, "  check_release() {")
	if start < 0 || end <= start {
		t.Fatal("release policy not found")
	}
	policy := "set -euo pipefail\ndie() { exit 2; }\n" + code[start:end] + `check_version_change "$@"`
	for _, tc := range []struct {
		current, target, mode string
		allow                 bool
	}{
		{"", "v0.5.5", "install", true},
		{"", "v0.5.4", "install", false},
		{"v0.8.2", "v0.10.0", "update", true},
		{"v0.8.2", "v0.8.2", "update", true},
		{"v0.8.2", "v0.8.1", "update", false},
		{"v0.8.2", "v0.8.1", "--rollback", true},
		{"v0.8.2", "v0.8.1", "--rollback-unsigned", false},
		{"v0.8.2", "v0.5.4", "update", false},
		{"v0.8.2", "v0.5.4", "--rollback", false},
		{"v0.8.2", "v0.5.4", "--rollback-unsigned", true},
		{"v0.5.3", "v0.5.4", "update", false},
		{"v0.5.3", "v0.8.2", "update", true},
		{"unknown", "v0.8.2", "update", false},
		{"v0.8.2", "v0.9.0", "--rollback", false},
		{"v0.8.2", "v0.08.1", "update", false},
	} {
		cmd := exec.Command("bash", "-c", policy, "policy", tc.current, tc.target, tc.mode)
		out, err := cmd.CombinedOutput()
		if (err == nil) != tc.allow || (err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2)) {
			t.Errorf("%s %s -> %s: expected allow=%v, got %v: %s", tc.mode, tc.current, tc.target, tc.allow, err, out)
		}
	}
}

// Exercise a normal annotated release, from outside the checkout as in
// cloud-init. Substitute only the signature verifier, never contact GitHub.
func TestReleaseVerificationUsesCheckout(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the server helper targets Linux")
	}
	b, err := os.ReadFile("nullbin")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.ReplaceAll(string(b), "\r\n", "\n")
	start, end := strings.Index(code, "  verify_release_tag() {"), strings.Index(code, "  stable_version() {")
	if start < 0 || end <= start {
		t.Fatal("tag verification not found")
	}
	setup := `set -euo pipefail
repo="$PWD/release checkout"
owner=$(id -un)
as_owner() { "$@"; }
g() { git -C "$repo" "$@"; }
die() { echo "$*" >&2; exit 1; }
repo_slug() { echo "example/nullbin-server"; }
gitsign_verifier() { echo "$repo/verifier"; }
git init --quiet "$repo"
g -c user.name=test -c user.email=test@example.invalid commit -q --allow-empty -m release
g -c user.name=test -c user.email=test@example.invalid tag -a v1.2.3 -m release
export EXPECTED_CHECKOUT="$repo"
cat >"$repo/verifier" <<'END'
#!/usr/bin/env bash
[[ "$PWD" == "$EXPECTED_CHECKOUT" && $1 == verify-tag && ${!#} == v1.2.3 ]]
END
chmod +x "$repo/verifier"
`
	cmd := exec.Command("bash", "-c", setup+code[start:end]+`verify_release_tag v1.2.3 "$(g rev-parse HEAD)"`)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("verify release: %v: %s", err, output)
	}
}
