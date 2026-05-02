package desecio

import (
	"fmt"
	"os"
	"testing"
	"time"
)

const testDomain = "slsv.au"

func getTestClient(t *testing.T) *Client {
	t.Helper()
	apiKey := os.Getenv("DESEC_API_KEY")
	if apiKey == "" {
		apiKey = "rmH1jTZq7xuNaMrn26sY2cELqewm"
	}
	return New(apiKey)
}

func TestRecordTypesSync(t *testing.T) {
	client := getTestClient(t)

	domains, err := client.Domains()
	if err != nil {
		t.Fatalf("Failed to list domains: %v", err)
	}

	var testDomainObj *Domain
	for i := range domains {
		if domains[i].Name == testDomain {
			testDomainObj = &domains[i]
			break
		}
	}
	if testDomainObj == nil {
		t.Fatalf("Domain %s not found", testDomain)
	}

	// Fetch existing records first
	existing, err := testDomainObj.Records()
	if err != nil {
		t.Fatalf("Failed to fetch existing records: %v", err)
	}
	t.Logf("Found %d existing records", len(existing))

	ts := time.Now().Unix()
	suffix := fmt.Sprintf("-%d", ts)

	changes := []RecordInput{
		{Subname: "a" + suffix, Type: "A", TTL: 3600, Contents: []string{"1.2.3.4"}},
		{Subname: "aaaa" + suffix, Type: "AAAA", TTL: 3600, Contents: []string{"2001:db8::1"}},
		{Subname: "cname" + suffix, Type: "CNAME", TTL: 3600, Contents: []string{"example.com."}},
		{Subname: "mx" + suffix, Type: "MX", TTL: 3600, Contents: []string{"10 mail.example.com."}},
		{Subname: "txt" + suffix, Type: "TXT", TTL: 3600, Contents: []string{`"test"`}},
		{Subname: "_sip._tcp.srv" + suffix, Type: "SRV", TTL: 3600, Contents: []string{"10 60 5060 sipserver.example.com."}},
		{Subname: "caa" + suffix, Type: "CAA", TTL: 3600, Contents: []string{`0 issue "letsencrypt.org"`}},
		{Subname: "_443._tcp.tlsa" + suffix, Type: "TLSA", TTL: 3600, Contents: []string{"3 1 1 a0b1c2d3e4f5a0b1c2d3e4f5a0b1c2d3e4f5a0b1c2d3e4f5a0b1c2d3e4f5a0b1"}},
		{Subname: "sshfp" + suffix, Type: "SSHFP", TTL: 3600, Contents: []string{"2 1 123456789abcdef67890123456789abcdef67890"}},
		{Subname: "naptr" + suffix, Type: "NAPTR", TTL: 3600, Contents: []string{`100 10 "s" "http+E2U" "!^.*$!http://example.com!" .`}},
		{Subname: "ptr" + suffix, Type: "PTR", TTL: 3600, Contents: []string{"host.example.com."}},
		{Subname: "spf" + suffix, Type: "SPF", TTL: 3600, Contents: []string{`"v=spf1 mx -all"`}},
		{Subname: "uri" + suffix, Type: "URI", TTL: 3600, Contents: []string{`10 1 ftp://ftp.example.com`}},
		{Subname: "hinfo" + suffix, Type: "HINFO", TTL: 3600, Contents: []string{`"x86_64" "Linux"`}},
		{Subname: "https" + suffix, Type: "HTTPS", TTL: 3600, Contents: []string{`1 . alpn=h2,h3`}},
		{Subname: "svcb" + suffix, Type: "SVCB", TTL: 3600, Contents: []string{`1 example.com. alpn=h2`}},
		{Subname: "eui48" + suffix, Type: "EUI48", TTL: 3600, Contents: []string{"00-11-22-33-44-55"}},
		{Subname: "eui64" + suffix, Type: "EUI64", TTL: 3600, Contents: []string{"00-11-22-FF-FE-33-44-55"}},
		{Subname: "rp" + suffix, Type: "RP", TTL: 3600, Contents: []string{"admin.example.com. info.example.com."}},
		{Subname: "kx" + suffix, Type: "KX", TTL: 3600, Contents: []string{"10 kx-server.example.com."}},
		{Subname: "dname" + suffix, Type: "DNAME", TTL: 3600, Contents: []string{"example.com."}},
	}

	t.Logf("Syncing %d new records...", len(changes))
	result, err := testDomainObj.SyncRecords(changes)
	if err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	t.Logf("Sync returned %d total records", len(result))

	createdTypes := make(map[string]bool)
	for _, r := range result {
		createdTypes[r.Type] = true
	}

	t.Logf("\nResults:")
	for _, c := range changes {
		status := "FAIL"
		if createdTypes[c.Type] {
			status = "PASS"
		}
		t.Logf("  %s: %s", status, c.Type)
	}

	t.Run("Cleanup", func(t *testing.T) {
		var deleteChanges []RecordInput
		for _, c := range changes {
			deleteChanges = append(deleteChanges, RecordInput{
				Subname:  c.Subname,
				Type:     c.Type,
				Contents: nil,
			})
		}
		_, err := testDomainObj.SyncRecords(deleteChanges)
		if err != nil {
			t.Logf("Cleanup warning: %v", err)
		}
	})

	t.Run("Transaction", func(t *testing.T) {
		ts2 := time.Now().Unix()
		suffix2 := fmt.Sprintf("-%d", ts2)

		tx := testDomainObj.Transaction()
		tx.Create("tx-a"+suffix2, "A", 3600, []string{"10.0.0.1"})
		tx.Create("tx-aaaa"+suffix2, "AAAA", 3600, []string{"2001:db8::1"})
		tx.Create("tx-txt"+suffix2, "TXT", 3600, []string{`"transaction test"`})

		result, err := tx.Commit()
		if err != nil {
			t.Fatalf("Transaction commit failed: %v", err)
		}
		if len(result.Created) != 3 {
			t.Fatalf("Expected 3 created, got %d", len(result.Created))
		}
		t.Logf("Transaction created %d records", len(result.Created))

		// Cleanup
		tx2 := testDomainObj.Transaction()
		tx2.Delete("tx-a"+suffix2, "A")
		tx2.Delete("tx-aaaa"+suffix2, "AAAA")
		tx2.Delete("tx-txt"+suffix2, "TXT")
		_, err = tx2.Commit()
		if err != nil {
			t.Logf("Transaction cleanup warning: %v", err)
		}
	})
}
