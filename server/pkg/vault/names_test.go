package vault

import "testing"

func TestVaultNameCandidates(t *testing.T) {
	got := VaultNameCandidates(" #ARCNET_SSH ")
	if len(got) != 2 || got[0] != "#ARCNET_SSH" || got[1] != "ARCNET_SSH" {
		t.Fatalf("%v", got)
	}
	got = VaultNameCandidates("ARCNET_SSH")
	if len(got) != 2 || got[1] != "#ARCNET_SSH" {
		t.Fatalf("%v", got)
	}
}

func TestMatchHitExactAndHash(t *testing.T) {
	hits := []Hit{{ID: "1", Name: "ARCNET_SSH"}, {ID: "2", Name: "#ARCNET_USER"}}
	if h := matchHit(hits, "ARCNET_SSH"); h == nil || h.ID != "1" {
		t.Fatalf("%+v", h)
	}
	if h := matchHit(hits, "#ARCNET_SSH"); h == nil || h.ID != "1" {
		t.Fatalf("hash should match plain name %+v", h)
	}
	if h := matchHit(hits, "#ARCNET_USER"); h == nil || h.ID != "2" {
		t.Fatalf("%+v", h)
	}
	if h := matchHit(hits, "ARCNET_USER"); h == nil || h.ID != "2" {
		t.Fatalf("plain should match hash name %+v", h)
	}
}
