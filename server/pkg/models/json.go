package models

import (
	"bytes"
	"encoding/json"
)

// NormalizeRawJSON turns empty bytes into null so encoding/json (Go 1.27 jsontext)
// can marshal the field. Empty json.RawMessage is not valid JSON.
func NormalizeRawJSON(raw json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage("null")
	}
	return raw
}

func (e ItemOutboxEntry) MarshalJSON() ([]byte, error) {
	type alias ItemOutboxEntry
	a := alias(e)
	a.Payload = NormalizeRawJSON(e.Payload)
	return json.Marshal(a)
}
