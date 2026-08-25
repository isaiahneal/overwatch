package enrichment

import (
	"strings"
	"testing"
)

const ouiFixture = `Registry,Assignment,Organization Name,Organization Address
MA-L,001122,Fixture Networks,Example
MA-M,0011223,Fixture Specific,Example
MA-S,0011223AB,Fixture Most Specific,Example
MA-L,AABBCC,Other Networks,Example
`

func TestOUIParserLookupAndLongestPrefix(t *testing.T) {
	database, err := ParseOUI(strings.NewReader(ouiFixture), 10)
	if err != nil || database.Len() != 4 {
		t.Fatalf("database=%#v err=%v", database, err)
	}
	specific, err := database.Lookup("00:11:22:3f:00:01")
	if err != nil || !specific.Found || specific.Organization != "Fixture Specific" || specific.PrefixBits != 28 {
		t.Fatalf("specific=%+v err=%v", specific, err)
	}
	broad, err := database.Lookup("00:11:22:af:00:01")
	if err != nil || !broad.Found || broad.Organization != "Fixture Networks" || broad.PrefixBits != 24 {
		t.Fatalf("broad=%+v err=%v", broad, err)
	}
	mostSpecific, err := database.Lookup("00:11:22:3a:b0:01")
	if err != nil || !mostSpecific.Found || mostSpecific.Organization != "Fixture Most Specific" || mostSpecific.PrefixBits != 36 {
		t.Fatalf("mostSpecific=%+v err=%v", mostSpecific, err)
	}
}

func TestOUILookupFlagsLocalRandomizedAndMulticastAddresses(t *testing.T) {
	database, _ := ParseOUI(strings.NewReader(ouiFixture), 10)
	local, err := database.Lookup("02:11:22:3f:00:01")
	if err != nil || local.Found || !local.LocallyAdministered || !local.PotentiallyRandomized || local.Multicast {
		t.Fatalf("local=%+v err=%v", local, err)
	}
	multicast, err := database.Lookup("01:00:5e:00:00:01")
	if err != nil || multicast.Found || !multicast.Multicast || multicast.PotentiallyRandomized {
		t.Fatalf("multicast=%+v err=%v", multicast, err)
	}
}

func TestOUIParserIsBoundedAndRejectsConflicts(t *testing.T) {
	if _, err := ParseOUI(strings.NewReader(ouiFixture), 2); err == nil {
		t.Fatal("entry limit was not enforced")
	}
	conflict := "Assignment,Organization Name\n001122,One\n001122,Two\n"
	if _, err := ParseOUI(strings.NewReader(conflict), 10); err == nil {
		t.Fatal("conflicting prefix was accepted")
	}
	if _, err := ParseOUI(strings.NewReader("bad,header\n"), 10); err == nil {
		t.Fatal("missing required columns were accepted")
	}
	if _, err := ParseOUI(strings.NewReader("Assignment,Organization Name\n00112233,Invalid Prefix\n"), 10); err == nil {
		t.Fatal("non-IEEE prefix length was accepted")
	}
}
