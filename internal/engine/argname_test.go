package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"testing"
)

// Every refusal of an argument names it (Error.Arg), which the MCP tools
// put in details.argument: a wrong name sends the caller to fix the wrong
// argument. One case per refusal site.
func TestEveryRefusalNamesItsArgument(t *testing.T) {
	ctx := context.Background()
	summary := func(string, url.Values) (json.RawMessage, error) { return json.RawMessage(`{"processes":[]}`), nil }
	for _, c := range []struct {
		name string
		call func(e *Engine) error
		arg  string
	}{
		{"search without query or type", func(e *Engine) error { _, err := e.SearchThreats(ctx, "", SearchOptions{}); return err }, "query"},
		{"unknown collection_type", func(e *Engine) error {
			_, err := e.SearchThreats(ctx, "x", SearchOptions{CollectionType: "bogus"})
			return err
		}, "collection_type"},
		{"bad threat order_by", func(e *Engine) error {
			_, err := e.SearchThreats(ctx, "x", SearchOptions{OrderBy: "not an order"})
			return err
		}, "order_by"},
		{"threat search limit", func(e *Engine) error { _, err := e.SearchThreats(ctx, "x", SearchOptions{Limit: 99}); return err }, "limit"},
		{"threat id", func(e *Engine) error { _, err := e.Threat(ctx, "../x", ThreatOptions{}); return err }, "id"},
		{"related threat id", func(e *Engine) error { _, err := e.ThreatRelated(ctx, "../x", RelatedOptions{}); return err }, "id"},
		{"relationship required", func(e *Engine) error { _, err := e.ThreatRelated(ctx, "report--x", RelatedOptions{}); return err }, "relationship"},
		{"relationship and relationship_other", func(e *Engine) error {
			_, err := e.ThreatRelated(ctx, "report--x", RelatedOptions{Relationship: "attack_techniques", RelationshipOther: "x"})
			return err
		}, "relationship_other"},
		{"bad relationship_other", func(e *Engine) error {
			_, err := e.ThreatRelated(ctx, "report--x", RelatedOptions{RelationshipOther: "Not A Name"})
			return err
		}, "relationship_other"},
		{"uncurated relationship", func(e *Engine) error {
			_, err := e.ThreatRelated(ctx, "report--x", RelatedOptions{Relationship: "no_such_relationship"})
			return err
		}, "relationship"},
		{"related limit", func(e *Engine) error {
			_, err := e.ThreatRelated(ctx, "report--x", RelatedOptions{Relationship: "attack_techniques", Limit: 99})
			return err
		}, "limit"},
		{"mitre id", func(e *Engine) error { _, err := e.ThreatMitreTree(ctx, "../x", ThreatOptions{}); return err }, "id"},
		{"ioc value", func(e *Engine) error { _, err := e.LookupIOC(ctx, "not an ioc", IOCOptions{}); return err }, "value"},
		{"ioc limit", func(e *Engine) error { _, err := e.LookupIOC(ctx, "example.com", IOCOptions{Limit: 99}); return err }, "limit"},
		{"related ioc value", func(e *Engine) error { _, err := e.IOCRelated(ctx, "not an ioc", RelatedOptions{}); return err }, "value"},
		{"ioc search without query", func(e *Engine) error { _, err := e.SearchIOCs(ctx, "", IOCSearchOptions{}); return err }, "query"},
		{"bad ioc order_by", func(e *Engine) error {
			_, err := e.SearchIOCs(ctx, "x", IOCSearchOptions{OrderBy: "not an order"})
			return err
		}, "order_by"},
		{"ioc search limit", func(e *Engine) error { _, err := e.SearchIOCs(ctx, "x", IOCSearchOptions{Limit: 99}); return err }, "limit"},
		{"behaviour value", func(e *Engine) error { _, err := e.FileBehaviour(ctx, "not an ioc", BehaviourOptions{}); return err }, "value"},
		{"behaviour of a domain", func(e *Engine) error { _, err := e.FileBehaviour(ctx, "example.com", BehaviourOptions{}); return err }, "value"},
		{"negative offset", func(e *Engine) error {
			_, err := e.FileBehaviour(ctx, hash40, BehaviourOptions{Offset: -1})
			return err
		}, "offset"},
		{"unknown section", func(e *Engine) error {
			_, err := e.FileBehaviour(ctx, hash40, BehaviourOptions{Section: "no_such_section"})
			return err
		}, "section"},
		{"ruleset id", func(e *Engine) error { _, err := e.HuntingRuleset(ctx, "../x"); return err }, "id"},
		{"ruleset list limit", func(e *Engine) error { _, err := e.HuntingRulesets(ctx, 99); return err }, "limit"},
	} {
		e := testEngine(t, &fakeClient{dataFn: summary})
		err := c.call(e)
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != CodeInvalidArgument {
			t.Errorf("%s: %v, want an invalid_argument", c.name, err)
			continue
		}
		if ee.Arg != c.arg {
			t.Errorf("%s: Arg = %q, want %q (%v)", c.name, ee.Arg, c.arg, err)
		}
	}
}
