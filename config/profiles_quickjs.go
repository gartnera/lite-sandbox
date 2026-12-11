//go:build quickjs

package config

// QuickJSProfile is the profile that turns on `js`, the JavaScript/TypeScript
// runtime embedded in lite-sandbox. It exists only in a binary built with the
// quickjs tag, and is off by default even there.
const QuickJSProfile = "quickjs"

func init() {
	builtinProfiles = append(builtinProfiles, Profile{
		Name:        QuickJSProfile,
		Description: "js, a JavaScript/TypeScript runtime embedded in lite-sandbox whose only host access is running sandboxed bash commands through sh()",
		Commands:    whitelist("js"),
	})
}
