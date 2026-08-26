package models

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOutboxEmptyPayloadMarshals(t *testing.T) {
	entries := []ItemOutboxEntry{
		{ID: "1", ItemID: "item", Operation: "delete"},
		{ID: "2", ItemID: "folder", Operation: "folder.delete", Payload: json.RawMessage("")},
		{ID: "3", ItemID: "ok", Operation: "item.upsert", Payload: json.RawMessage(`{"id":"x"}`)},
	}
	b, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"payload":null`) {
		t.Fatalf("empty payload should become null: %s", s)
	}
	if !strings.Contains(s, `"id":"x"`) {
		t.Fatalf("valid payload kept: %s", s)
	}
}
