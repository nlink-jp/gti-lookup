package mcp

import (
	"strings"
	"testing"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/gti-lookup/internal/engine"
	"github.com/nlink-jp/gti-lookup/internal/gti"
)

// The manual is what an agent reads before its first call, so it has a
// section for every tool and names every argument the schemas declare — read
// from the tool list, not from a second list that would drift.
func TestUsageNamesEveryToolAndArgument(t *testing.T) {
	doc := UsageDoc()
	defs := toolDefinitions()
	if len(defs) == 0 {
		t.Fatal("no tools; the test proves nothing")
	}
	for _, def := range defs {
		name, _ := def["name"].(string)
		if !strings.Contains(doc, "### "+name) && !strings.Contains(doc, "/ "+name) {
			t.Errorf("usage.md never names the tool %q", name)
		}
		schema, _ := def["inputSchema"].(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		for arg := range props {
			// Named as `arg` or in an example such as `arg: true`.
			if !strings.Contains(doc, "`"+arg+"`") && !strings.Contains(doc, "`"+arg+":") {
				t.Errorf("usage.md never names %s's argument %q", name, arg)
			}
		}
	}
}

// Every code a tool can fail with has a row in the recovery table, matched
// with its closing backtick so invalid_argument would not pass for
// invalid_arguments; and none for the retired invalid_argument.
func TestUsageHasARowForEveryCode(t *testing.T) {
	doc := UsageDoc()
	for _, c := range []string{
		mcptool.CodeInvalidArguments, mcptool.CodeMissingArgument, mcptool.CodeInternal,
		engine.CodeMissingKey,
		gti.CodeAuth, gti.CodeForbid, gti.CodeNotFound, gti.CodeBadReq, gti.CodeQuota,
		gti.CodeUpstream, gti.CodeNetwork, gti.CodeDecode,
	} {
		if !strings.Contains(doc, "| `"+c+"` |") {
			t.Errorf("usage.md's recovery table has no row for %q", c)
		}
	}
	if strings.Contains(doc, "`invalid_argument`") {
		t.Error("usage.md still names invalid_argument, which no tool answers with")
	}
}
