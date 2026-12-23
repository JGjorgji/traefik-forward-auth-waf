package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"testing"
)

// ASN fixture handling. The public MaxMind ASN test fixture is small
// (GeoLite2-ASN-Test.mmdb) and pins the record-present/record-absent
// distinction that a Country database cannot demonstrate. It is fetched on
// demand (never committed); TEST_ASN_DB points at a local copy for offline
// runs. Tests skip when neither is available.

const asnFixtureURL = "https://github.com/maxmind/MaxMind-DB/raw/main/test-data/GeoLite2-ASN-Test.mmdb"

var (
	asnFixtureOnce sync.Once
	asnFixturePath string
	asnFixtureErr  error
)

// asnFixture resolves the public MaxMind ASN test database, downloading it
// once per test binary run.
func asnFixture(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("TEST_ASN_DB"); p != "" {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("TEST_ASN_DB=%s is not readable: %v", p, err)
		}
		return p
	}
	asnFixtureOnce.Do(func() {
		resp, err := http.Get(asnFixtureURL)
		if err != nil {
			asnFixtureErr = err
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			asnFixtureErr = fmt.Errorf("fixture download returned %s", resp.Status)
			return
		}
		dir, err := os.MkdirTemp("", "asn-fixture-*")
		if err != nil {
			asnFixtureErr = err
			return
		}
		p := path.Join(dir, "GeoLite2-ASN-Test.mmdb")
		f, err := os.Create(p)
		if err != nil {
			asnFixtureErr = err
			return
		}
		_, err = io.Copy(f, resp.Body)
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			asnFixtureErr = err
			return
		}
		asnFixturePath = p
	})
	if asnFixtureErr != nil {
		t.Skipf("ASN fixture unavailable (set TEST_ASN_DB to run): %v", asnFixtureErr)
	}
	return asnFixturePath
}

// geoCountryPath returns the local Country database used by the fixture
// tests, skipping when GEOIP_DB is unset.
func geoCountryPath(t *testing.T) string {
	t.Helper()
	p := os.Getenv("GEOIP_DB")
	if p == "" {
		t.Skip("GEOIP_DB not set")
	}
	return p
}

// TestGeoIPASNKnownAndAbsent pins the core ASN distinction: a record
// supplies its number (including for 1.0.0.1 = AS15169 in the public
// fixture), and an IP without a record stays missing instead of being
// reported as ASN 0.
func TestGeoIPASNKnownAndAbsent(t *testing.T) {
	country := geoCountryPath(t)
	geo, err := OpenGeoIP(country, asnFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	defer geo.Close()
	if !geo.HasASNDatabase() {
		t.Fatal("ASN database not registered")
	}

	known := geo.Lookup(net.ParseIP("1.0.0.1"), true)
	if known.ASNErr != nil {
		t.Fatalf("known ASN lookup failed: %v", known.ASNErr)
	}
	if !known.HasASN || known.AsNum != 15169 {
		t.Fatalf("1.0.0.1 ASN = %d (present=%v), want 15169", known.AsNum, known.HasASN)
	}
	ctx := NewContext()
	geo.SetVariables(ctx, known, "XX")
	if ctx.Variables[IpSrcAsNum] != "15169" || ctx.Variables[IpGeoipAsNum] != "15169" {
		t.Fatalf("ASN aliases not written: %v", ctx.Variables)
	}

	// 192.0.2.1 and 127.0.0.1 have no record in the fixture: missing, not 0.
	for _, ip := range []string{"192.0.2.1", "127.0.0.1", "8.8.8.8"} {
		absent := geo.Lookup(net.ParseIP(ip), true)
		if absent.ASNErr != nil {
			t.Fatalf("%s ASN lookup failed: %v", ip, absent.ASNErr)
		}
		if absent.HasASN {
			t.Fatalf("%s reported present with ASN %d; the record is absent", ip, absent.AsNum)
		}
		ctx2 := NewContext()
		geo.SetVariables(ctx2, absent, "XX")
		if _, ok := ctx2.Variables[IpSrcAsNum]; ok {
			t.Fatalf("%s fabricated ASN field %q", ip, ctx2.Variables[IpSrcAsNum])
		}
	}

	// wantASN=false skips the read even when a database is configured.
	skipped := geo.Lookup(net.ParseIP("1.0.0.1"), false)
	if skipped.HasASN {
		t.Fatal("ASN read performed despite wantASN=false")
	}
}

// TestGeoIPASNWrongType pins the startup role validation: a Country
// database in the ASN slot and an ASN database in the country slot are
// clear startup errors (the review found the country database silently
// accepted in the ASN slot).
func TestGeoIPASNWrongType(t *testing.T) {
	country := geoCountryPath(t)
	if _, err := OpenGeoIP(country, country); err == nil {
		t.Fatal("country database accepted in the ASN slot")
	} else if !strings.Contains(err.Error(), "ASN database") {
		t.Fatalf("wrong-type error not actionable: %v", err)
	}
	if _, err := OpenGeoIP(asnFixture(t), ""); err == nil {
		t.Fatal("ASN database accepted in the country slot")
	} else if !strings.Contains(err.Error(), "country database") {
		t.Fatalf("wrong-type error not actionable: %v", err)
	}
}

// TestGeoIPASNUnconfiguredAndFailed covers the unconfigured database and a
// failed lookup: both leave the ASN missing or surfaced as an error, never
// fabricated.
func TestGeoIPASNUnconfiguredAndFailed(t *testing.T) {
	country := geoCountryPath(t)
	geo, err := OpenGeoIP(country, "")
	if err != nil {
		t.Fatal(err)
	}
	defer geo.Close()
	if geo.HasASNDatabase() {
		t.Fatal("HasASNDatabase true without configuration")
	}
	data := geo.Lookup(net.ParseIP("1.0.0.1"), true)
	if data.HasASN || data.ASNErr != nil {
		t.Fatalf("unconfigured ASN branch: present=%v err=%v", data.HasASN, data.ASNErr)
	}
	// A nil IP fails both lookups with errors instead of panicking.
	if data := geo.Lookup(nil, true); data.CountryErr == nil {
		t.Fatal("nil IP country lookup did not error")
	}
	// With an ASN database configured, the failed lookup surfaces ASNErr.
	geoASN, err := OpenGeoIP(country, asnFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	defer geoASN.Close()
	if data := geoASN.Lookup(nil, true); data.ASNErr == nil {
		t.Fatal("nil IP ASN lookup did not error")
	}
}

// TestASNMissingSemantics pins the engine contract for a missing ASN: the
// nil comparison table applies and coalesce() can supply a fallback.
func TestASNMissingSemantics(t *testing.T) {
	ctx := NewContext()
	ctx.Variables[HttpHost] = "example.com"
	// ip.src.asnum is absent from Variables: missing integer.
	cases := []struct {
		rule string
		want bool
	}{
		{`ip.src.asnum eq 0`, false},
		{`ip.src.asnum ne 0`, true},
		{`ip.src.asnum in {0}`, false},
		{`ip.geoip.asnum eq 15169`, false},
		{`ip.src.asnum lt 100`, false},
		{`coalesce(ip.src.asnum, 0) eq 0`, true},
		{`coalesce(ip.geoip.asnum, ip.src.asnum, 64512) gt 64511`, true},
		{`not ip.src.asnum eq 0`, true},
		{`ip.src.asnum eq 0 or true`, true},
		{`ip.src.asnum eq 0 or false`, false},
		{`ip.src.asnum eq 0 and false`, false},
	}
	for _, tc := range cases {
		if got := evalRule(t, tc.rule, ctx); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.rule, got, tc.want)
		}
	}
	// With the ASN present the same expressions behave classically.
	ctx.Variables[IpSrcAsNum] = "15169"
	if !evalRule(t, `ip.src.asnum eq 15169`, ctx) {
		t.Error("present ASN not matched")
	}
	if evalRule(t, `ip.src.asnum eq 0`, ctx) {
		t.Error("present ASN matched the fallback")
	}
}
