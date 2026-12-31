// Package implant embeds the beacon payload source so the C2 manager can
// compile a native implant (pe/elf/dll/macho) from any deployment — including
// a Docker image that only ships the server binary and has no repo tree.
package implant

import _ "embed"

// Source is the standalone main.go of the beacon (package main, stdlib only).
//
//go:embed payload/main.go
var Source string
