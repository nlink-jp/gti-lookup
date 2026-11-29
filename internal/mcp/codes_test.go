package mcp

import (
	"errors"
	"strings"
	"testing"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/gti-lookup/internal/engine"
	"github.com/nlink-jp/gti-lookup/internal/gti"
)

// every call that reaches the engine, with arguments that pass decoding.
var engineCalls = []struct{ tool, args string }{
	{ToolSearchThreats, `{"query":"x"}`},
	{ToolSearchIOCs, `{"query":"x"}`},
	{ToolGetThreat, `{"id":"report--x"}`},
	{ToolGetThreatRelated, `{"id":"report--x","relationship":"attack_techniques"}`},
	{ToolGetThreatMitreTree, `{"id":"report--x"}`},
	{ToolLookupIOC, `{"value":"example.com"}`},
	{ToolGetIOCRelated, `{"value":"example.com","relationship":"collections"}`},
	{ToolGetFileBehaviour, `{"value":"` + strings.Repeat("a", 64) + `"}`},
	{ToolListHuntingRules, `{}`},
	{ToolGetHuntingRuleset, `{"id":"123"}`},
}

// An engine refusal names its argument as invalid_arguments, with the
// engine's message whole; the engine's and GTI's other codes stay, on every
// tool; anything else is internal_error, not an argument error.
func TestEveryEngineErrorKeepsItsMeaning(t *testing.T) {
	for _, c := range []struct {
		err       error
		code, arg string
	}{
		{&engine.Error{Code: engine.CodeInvalidArgument, Arg: "limit", Message: "limit must be between 1 and 40 (got 99)"}, mcptool.CodeInvalidArguments, "limit"},
		{&engine.Error{Code: engine.CodeMissingKey, Message: "no GTI licence key is configured"}, engine.CodeMissingKey, ""},
		{&gti.Error{Code: gti.CodeAuth, Message: "the key was refused"}, gti.CodeAuth, ""},
		{&gti.Error{Code: gti.CodeForbid, Message: "not in this licence"}, gti.CodeForbid, ""},
		{&gti.Error{Code: gti.CodeNotFound, Message: "no such object"}, gti.CodeNotFound, ""},
		{&gti.Error{Code: gti.CodeBadReq, Message: "query rejected"}, gti.CodeBadReq, ""},
		{&gti.Error{Code: gti.CodeQuota, Message: "quota <&> spent"}, gti.CodeQuota, ""},
		{&gti.Error{Code: gti.CodeUpstream, Message: "HTTP 503"}, gti.CodeUpstream, ""},
		{&gti.Error{Code: gti.CodeNetwork, Message: "exchange failed"}, gti.CodeNetwork, ""},
		{&gti.Error{Code: gti.CodeDecode, Message: "not JSON"}, gti.CodeDecode, ""},
		{errors.New("something else"), mcptool.CodeInternal, ""},
	} {
		for _, call := range engineCalls {
			s := testServerWith(t, &fakeEngine{err: c.err})
			te := toolErr(t, openWith(t, s, client.Options{}), call.tool, call.args)
			var arg any
			if c.arg != "" {
				arg = c.arg
			}
			if te.Code != c.code || te.Details["argument"] != arg || te.Message != c.err.Error() {
				t.Errorf("%s on %v: %+v, want %s naming %v", call.tool, c.err, te, c.code, arg)
			}
		}
	}
}

// A required argument left out is mcptool's missing_argument naming it.
func TestARequiredArgumentLeftOutIsNamed(t *testing.T) {
	cl := openWith(t, testServer(t), client.Options{})
	for _, def := range toolDefinitions() {
		name, _ := def["name"].(string)
		schema, _ := def["inputSchema"].(map[string]any)
		req, _ := schema["required"].([]string)
		for _, field := range req {
			te := toolErr(t, cl, name, `{}`)
			if te.Code != mcptool.CodeMissingArgument || te.Details["argument"] != field || te.Message != `missing required argument "`+field+`"` {
				t.Errorf("%s with no %s: %+v", name, field, te)
			}
		}
	}
}

// get_usage is the manual as plain text.
func TestGetUsageIsTheManual(t *testing.T) {
	if text, isErr := callText(t, openWith(t, testServer(t), client.Options{}), ToolGetUsage, `{}`); isErr || text != UsageDoc() {
		t.Error("get_usage is not the manual as plain text")
	}
}
