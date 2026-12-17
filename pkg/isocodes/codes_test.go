package isocodes

import "testing"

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
}
