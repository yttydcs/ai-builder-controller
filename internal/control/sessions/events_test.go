package sessions

import (
	"testing"

	"github.com/ai-builder/controller/internal/contract"
)

func TestPrepareEventsStripsNULFromTextOnly(t *testing.T) {
	in := Ingest{Events: []contract.IncomingEvent{{EventID: "evt", Type: "assistant_message", Text: "a\x00b\n\r\tc"}}}
	got, err := prepareEvents(in)
	if err != nil || len(got) != 1 || got[0].value.Text != "ab\n\r\tc" {
		t.Fatal(got, err)
	}
	in.Events[0].EventID = "ev\x00t"
	if _, err := prepareEvents(in); err == nil {
		t.Fatal("accepted NUL in event ID")
	}
}
