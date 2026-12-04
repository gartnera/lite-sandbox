package dockerproxy

import (
	"regexp"
	"sync"
)

// The Docker CLI/SDK prefixes every API path with an optional version segment
// (e.g. /v1.43/containers/json). versionPrefix matches that optional prefix so
// the allowlist patterns below stay version-agnostic.
const versionPrefix = `^(/v[0-9]+\.[0-9]+)?`

// imageName matches the {name} path segment of the image endpoints. Unlike a
// container ID (a single opaque token), a Docker image reference is not a single
// path component: it can carry a registry host and a slash-separated repository
// path plus a tag or digest (e.g. ko.local/go-repeater:<sha>), so it must be
// matched with a slash-permitting pattern. Each image rule still anchors a fixed
// operation suffix (/json, /tag, ...) after the name, so widening the name does
// not admit any additional verb.
const imageName = `.+`

// allowRule pairs an HTTP method with a path pattern. A request is permitted
// when its method matches and its path matches the (anchored) pattern.
type allowRule struct {
	method string
	path   *regexp.Regexp
}

func rule(method, pathPattern string) allowRule {
	return allowRule{method: method, path: regexp.MustCompile(versionPrefix + pathPattern + `$`)}
}

// allowRules is the default API allowlist. It covers daemon introspection, the
// read-only inspect/list surface, and the container/image lifecycle needed to
// actually build and run containers. Anything not listed here is rejected with
// HTTP 403. This table is the single place to widen or narrow the policy.
//
// The patterns are compiled on first use rather than at package init: this
// package is linked into the lite-sandbox binary that also serves as the
// per-tool-call PreToolUse hook, and compiling ~80 regexes at init added about
// 2ms to every hook invocation that never touches the Docker proxy.
//
// Container creation (POST .../containers/create) is allowed here but is
// additionally body-inspected in inspect.go to enforce the privileged and
// bind-mount-path rules.
var allowRules = sync.OnceValue(func() []allowRule {
	return []allowRule{
		// Daemon introspection
		rule("HEAD", `/_ping`),
		rule("GET", `/_ping`),
		rule("GET", `/version`),
		rule("GET", `/info`),
		rule("GET", `/events`),
		rule("GET", `/system/df`),
		rule("GET", `/auth`),

		// Containers — read
		rule("GET", `/containers/json`),
		rule("GET", `/containers/[^/]+/json`),
		rule("GET", `/containers/[^/]+/logs`),
		rule("GET", `/containers/[^/]+/top`),
		rule("GET", `/containers/[^/]+/changes`),
		rule("GET", `/containers/[^/]+/stats`),
		rule("GET", `/containers/[^/]+/export`),
		rule("GET", `/containers/[^/]+/attach/ws`),
		rule("HEAD", `/containers/[^/]+/archive`),
		rule("GET", `/containers/[^/]+/archive`),

		// Containers — lifecycle
		rule("POST", `/containers/create`),
		rule("POST", `/containers/[^/]+/start`),
		rule("POST", `/containers/[^/]+/stop`),
		rule("POST", `/containers/[^/]+/restart`),
		rule("POST", `/containers/[^/]+/kill`),
		rule("POST", `/containers/[^/]+/pause`),
		rule("POST", `/containers/[^/]+/unpause`),
		rule("POST", `/containers/[^/]+/wait`),
		rule("POST", `/containers/[^/]+/rename`),
		rule("POST", `/containers/[^/]+/resize`),
		rule("POST", `/containers/[^/]+/attach`),
		rule("PUT", `/containers/[^/]+/archive`),
		rule("DELETE", `/containers/[^/]+`),
		rule("POST", `/containers/prune`),

		// Exec — note: exec create does not introduce host binds, so it is not
		// body-inspected.
		rule("POST", `/containers/[^/]+/exec`),
		rule("POST", `/exec/[^/]+/start`),
		rule("POST", `/exec/[^/]+/resize`),
		rule("GET", `/exec/[^/]+/json`),

		// Images
		rule("GET", `/images/json`),
		rule("GET", `/images/`+imageName+`/json`),
		rule("GET", `/images/`+imageName+`/history`),
		rule("GET", `/images/search`),
		rule("GET", `/images/get`),
		rule("POST", `/images/create`),
		rule("POST", `/images/`+imageName+`/push`),
		rule("POST", `/images/`+imageName+`/tag`),
		rule("POST", `/images/load`),
		rule("POST", `/build`),
		rule("POST", `/build/prune`),

		// BuildKit (the default `docker build` backend) tunnels its control protocol
		// over these hijacked endpoints: /session carries the gRPC session (build
		// context FileSync, secrets, auth) and /grpc is the buildx "docker" driver's
		// controller. They are opaque bidirectional streams, so unlike /containers/create
		// their contents cannot be body-inspected; build-time mounts synced over the
		// session are therefore not subject to the bind-path policy (they can only
		// ingest files the sandboxed client itself can already read).
		rule("POST", `/session`),
		rule("POST", `/grpc`),
		rule("DELETE", `/images/`+imageName),
		rule("POST", `/images/prune`),

		// Networks
		rule("GET", `/networks`),
		rule("GET", `/networks/[^/]+`),
		rule("POST", `/networks/create`),
		rule("POST", `/networks/[^/]+/connect`),
		rule("POST", `/networks/[^/]+/disconnect`),
		rule("DELETE", `/networks/[^/]+`),
		rule("POST", `/networks/prune`),

		// Volumes
		rule("GET", `/volumes`),
		rule("GET", `/volumes/[^/]+`),
		rule("POST", `/volumes/create`),
		rule("DELETE", `/volumes/[^/]+`),
		rule("POST", `/volumes/prune`),
	}
})

// isAllowed reports whether the given HTTP method and path are permitted by the
// allowlist.
func isAllowed(method, path string) bool {
	for _, r := range allowRules() {
		if r.method == method && r.path.MatchString(path) {
			return true
		}
	}
	return false
}

// The following matchers identify endpoints whose request must receive extra
// scrutiny beyond the allowlist (body inspection or query checks). Keeping them
// as POST + anchored-pattern pairs mirrors the allowlist so the "is this
// allowed" and "how is it validated" decisions stay in lockstep.
var (
	containerCreatePattern = lazyPattern(`/containers/create$`)
	execCreatePattern      = lazyPattern(`/containers/[^/]+/exec$`)
	volumeCreatePattern    = lazyPattern(`/volumes/create$`)
	buildPattern           = lazyPattern(`/build$`)
)

// lazyPattern compiles versionPrefix+pattern on first use (see allowRules).
func lazyPattern(pattern string) func() *regexp.Regexp {
	return sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(versionPrefix + pattern) })
}

// isContainerCreate reports whether the request targets the container-create
// endpoint, which must be body-inspected for privileged/bind-mount policy.
func isContainerCreate(method, path string) bool {
	return method == "POST" && containerCreatePattern().MatchString(path)
}

// isExecCreate reports whether the request creates an exec instance, whose body
// must be inspected for the Privileged flag.
func isExecCreate(method, path string) bool {
	return method == "POST" && execCreatePattern().MatchString(path)
}

// isVolumeCreate reports whether the request creates a volume, whose body must
// be inspected for a local-driver host bind ("device" option).
func isVolumeCreate(method, path string) bool {
	return method == "POST" && volumeCreatePattern().MatchString(path)
}

// isBuild reports whether the request is an image build, whose namespace mode
// arrives as a query parameter rather than a JSON body.
func isBuild(method, path string) bool {
	return method == "POST" && buildPattern().MatchString(path)
}
