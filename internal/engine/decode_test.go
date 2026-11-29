package engine

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/nlink-jp/gti-lookup/internal/gti"
)

// A behaviour summary or a MITRE tree that is not a JSON document is
// upstream's failure, decode_error — not the caller's invalid_argument, which
// told the CLI to exit as if the operator had typed something wrong.
func TestADocumentThatDoesNotDecodeIsUpstreamsFailure(t *testing.T) {
	notADocument := func(string, url.Values) (json.RawMessage, error) { return json.RawMessage(`[1,2]`), nil }
	e := testEngine(t, &fakeClient{dataFn: notADocument})
	if _, err := e.FileBehaviour(context.Background(), hash40, BehaviourOptions{}); Code(err) != gti.CodeDecode {
		t.Errorf("behaviour summary: %v (code %q), want %s", err, Code(err), gti.CodeDecode)
	}
	e = testEngine(t, &fakeClient{dataFn: notADocument})
	if _, err := e.ThreatMitreTree(context.Background(), "vulnerability--cve-2024-3400", ThreatOptions{}); Code(err) != gti.CodeDecode {
		t.Errorf("mitre tree: %v (code %q), want %s", err, Code(err), gti.CodeDecode)
	}
}
