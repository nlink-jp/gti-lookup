package engine

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/nlink-jp/gti-lookup/internal/gti"
)

// A cancellation that lands at the associations step is not a failed lookup:
// no incomplete answer is built for a caller that abandoned the call
// (server-migration §5).
func TestACancellationAtTheAssociationsStopsTheLookup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &fakeClient{listFn: func(string, url.Values) (*gti.ObjectList, error) {
		cancel()
		return nil, context.Canceled
	}}
	res, err := testEngine(t, f).LookupIOC(ctx, "example.com", IOCOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("LookupIOC = %+v, %v; want context.Canceled", res, err)
	}
}
