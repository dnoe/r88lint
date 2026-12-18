package isocodes

import (
	"encoding/json"
	"testing"
)

func TestLookupAndSearch(t *testing.T) {
	if len(All()) < 55 {
		t.Fatalf("expected >= 55 reason codes, got %d", len(All()))
	}
	info, ok := Lookup("am04")
	if !ok || info.Code != "AM04" || info.Category != "amount" || info.Severity != "soft_retry" {
		t.Fatalf("unexpected AM04 lookup: %+v ok=%v", info, ok)
	}
	sts, ok := LookupStatus("rjct")
	if !ok || sts.Code != "RJCT" || sts.Severity != "hard_reject" {
		t.Fatalf("unexpected RJCT status lookup: %+v ok=%v", sts, ok)
	}
	if _, ok := Lookup("ZZZZ"); ok {
		t.Fatal("expected unknown code to return false")
	}
	res := Search("iban", "account")
	if len(res) == 0 {
		t.Fatal("expected Search('iban', 'account') to return matches")
	}

	// Status codes must be returned by Search("", "") and Search("", "status").
	statusItems := Search("", "status")
	wantStatuses := []string{"ACCP", "ACSC", "ACSP", "ACTC", "ACWC", "PART", "PDNG", "RCVD", "RJCT"}
	seen := make(map[string]bool, len(statusItems))
	for _, it := range statusItems {
		if it.Category != "status" {
			t.Fatalf("expected category=status, got %+v", it)
		}
		seen[it.Code] = true
	}
	for _, code := range wantStatuses {
		if !seen[code] {
			t.Fatalf("expected status code %s in Search(\"\", \"status\"), got %+v", code, statusItems)
		}
	}
	allItems := Search("", "")
	if len(allItems) != len(All())+len(AllStatuses()) {
		t.Fatalf("expected Search(\"\", \"\") len=%d, got %d", len(All())+len(AllStatuses()), len(allItems))
	}

	// Zero matches must return a non-nil empty slice that JSON-marshals as "[]".
	empty := Search("definitely-no-such-iso-code-xyz", "")
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}
	b, err := json.Marshal(empty)
	if err != nil || string(b) != "[]" {
		t.Fatalf("expected JSON [], got %q err=%v", string(b), err)
	}
}
