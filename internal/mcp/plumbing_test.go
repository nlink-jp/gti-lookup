package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"

	"github.com/nlink-jp/gti-lookup/internal/engine"
)

// recordingEngine records each call's arguments; with wait set, every call
// waits for its ctx and reports how it ended.
type recordingEngine struct {
	mu        sync.Mutex
	calls     []string
	wait      bool
	cancelled chan error
}

func (r *recordingEngine) note(ctx context.Context, call string) error {
	r.mu.Lock()
	r.calls = append(r.calls, call)
	r.mu.Unlock()
	if !r.wait {
		return nil
	}
	select {
	case <-ctx.Done():
		r.cancelled <- ctx.Err()
		return ctx.Err()
	case <-time.After(5 * time.Second):
		r.cancelled <- nil
		return errors.New("not cancelled")
	}
}

func (r *recordingEngine) SearchThreats(ctx context.Context, q string, o engine.SearchOptions) (*engine.ThreatSearch, error) {
	return &engine.ThreatSearch{}, r.note(ctx, "SearchThreats "+q+" "+o.CollectionType+" "+o.OrderBy+" "+itoa(o.Limit)+" "+btoa(o.Refresh))
}
func (r *recordingEngine) SearchIOCs(ctx context.Context, q string, o engine.IOCSearchOptions) (*engine.IOCSearch, error) {
	return &engine.IOCSearch{}, r.note(ctx, "SearchIOCs "+q+" "+o.OrderBy+" "+itoa(o.Limit)+" "+btoa(o.Refresh))
}
func (r *recordingEngine) Threat(ctx context.Context, id string, o engine.ThreatOptions) (*engine.Threat, error) {
	return &engine.Threat{}, r.note(ctx, "Threat "+id+" "+btoa(o.Refresh))
}
func (r *recordingEngine) ThreatRelated(ctx context.Context, id string, o engine.RelatedOptions) (*engine.Related, error) {
	return &engine.Related{}, r.note(ctx, "ThreatRelated "+id+" "+o.Relationship+" "+o.RelationshipOther+" "+itoa(o.Limit)+" "+btoa(o.Refresh))
}
func (r *recordingEngine) ThreatMitreTree(ctx context.Context, id string, o engine.ThreatOptions) (*engine.MitreTree, error) {
	return &engine.MitreTree{}, r.note(ctx, "ThreatMitreTree "+id+" "+btoa(o.Refresh))
}
func (r *recordingEngine) LookupIOC(ctx context.Context, v string, o engine.IOCOptions) (*engine.IOC, error) {
	return &engine.IOC{}, r.note(ctx, "LookupIOC "+v+" "+btoa(o.Full)+" "+itoa(o.Limit)+" "+btoa(o.Refresh))
}
func (r *recordingEngine) IOCRelated(ctx context.Context, v string, o engine.RelatedOptions) (*engine.Related, error) {
	return &engine.Related{}, r.note(ctx, "IOCRelated "+v+" "+o.Relationship+" "+o.RelationshipOther+" "+itoa(o.Limit)+" "+btoa(o.Refresh))
}
func (r *recordingEngine) FileBehaviour(ctx context.Context, v string, o engine.BehaviourOptions) (*engine.Behaviour, error) {
	return &engine.Behaviour{}, r.note(ctx, "FileBehaviour "+v+" "+o.Section+" "+itoa(o.Offset)+" "+itoa(o.Limit)+" "+btoa(o.Refresh))
}
func (r *recordingEngine) HuntingRulesets(ctx context.Context, limit int) (*engine.HuntingRulesetList, error) {
	return &engine.HuntingRulesetList{}, r.note(ctx, "HuntingRulesets "+itoa(limit))
}
func (r *recordingEngine) HuntingRuleset(ctx context.Context, id string) (*engine.HuntingRuleset, error) {
	return &engine.HuntingRuleset{}, r.note(ctx, "HuntingRuleset "+id)
}

func itoa(n int) string { return strconv.Itoa(n) }

func jsonRaw(s string) json.RawMessage { return json.RawMessage(s) }
func btoa(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// Every argument of every tool reaches the engine as given.
func TestEveryArgumentReachesTheEngine(t *testing.T) {
	r := &recordingEngine{}
	cl := openWith(t, testServerWith(t, r), client.Options{})
	for _, c := range []struct{ tool, args, want string }{
		{ToolSearchThreats, `{"query":"q","collection_type":"malware-family","order_by":"relevance-","limit":7,"refresh":true}`, "SearchThreats q malware-family relevance- 7 true"},
		{ToolSearchIOCs, `{"query":"q","order_by":"first_submission_date-","limit":6,"refresh":true}`, "SearchIOCs q first_submission_date- 6 true"},
		{ToolGetThreat, `{"id":"report--x","refresh":true}`, "Threat report--x true"},
		{ToolGetThreatRelated, `{"id":"report--x","relationship_other":"rel_x","limit":5,"refresh":true}`, "ThreatRelated report--x  rel_x 5 true"},
		{ToolGetThreatRelated, `{"id":"report--x","relationship":"attack_techniques"}`, "ThreatRelated report--x attack_techniques  0 false"},
		{ToolGetThreatMitreTree, `{"id":"report--x","refresh":true}`, "ThreatMitreTree report--x true"},
		{ToolLookupIOC, `{"value":"example.com","full":true,"limit":4,"refresh":true}`, "LookupIOC example.com true 4 true"},
		{ToolGetIOCRelated, `{"value":"example.com","relationship":"collections","limit":3,"refresh":true}`, "IOCRelated example.com collections  3 true"},
		{ToolGetFileBehaviour, `{"value":"h","section":"processes","offset":2,"limit":9,"refresh":true}`, "FileBehaviour h processes 2 9 true"},
		{ToolListHuntingRules, `{"limit":8}`, "HuntingRulesets 8"},
		{ToolGetHuntingRuleset, `{"id":"123"}`, "HuntingRuleset 123"},
	} {
		before := len(r.calls)
		if _, isErr := callText(t, cl, c.tool, c.args); isErr {
			t.Errorf("%s failed", c.tool)
			continue
		}
		if len(r.calls) != before+1 || r.calls[before] != c.want {
			t.Errorf("%s: engine saw %v, want %q", c.tool, r.calls[before:], c.want)
		}
	}
}

// A cancelled call cancels the engine on every tool: the request to GTI is
// not left running after the caller has gone.
func TestEveryCancelledCallCancelsTheEngine(t *testing.T) {
	for _, call := range engineCalls {
		r := &recordingEngine{wait: true, cancelled: make(chan error, 1)}
		cl := openWith(t, testServerWith(t, r), client.Options{CancelNotice: true})
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		_, err := cl.CallTool(ctx, call.tool, jsonRaw(call.args), nil)
		cancel()
		if err == nil {
			t.Errorf("%s: the cancelled call returned a result", call.tool)
		}
		select {
		case got := <-r.cancelled:
			if !errors.Is(got, context.Canceled) {
				t.Errorf("%s: the engine's ctx ended with %v, want context.Canceled", call.tool, got)
			}
		case <-time.After(6 * time.Second):
			t.Fatalf("%s: the engine never returned", call.tool)
		}
	}
}

// The tools are listed in toolDefinitions' order, which a client shows them in.
func TestTheToolOrderIsPinned(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	list, err := openWith(t, testServer(t), client.Options{}).ListTools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got, want []string
	for _, tl := range list.Tools {
		got = append(got, tl.Name)
	}
	for _, def := range toolDefinitions() {
		want = append(want, def["name"].(string))
	}
	if strings.Join(got, ",") != strings.Join(want, ",") || len(want) != 12 {
		t.Errorf("tools = %v, want %v", got, want)
	}
}
