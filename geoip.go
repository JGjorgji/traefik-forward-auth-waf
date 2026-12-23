package main

import (
	"fmt"
	"net"
	"strconv"

	"github.com/oschwald/geoip2-golang"
	"github.com/oschwald/maxminddb-golang"
)

// GeoIP resolves country, continent and ASN data from MaxMind databases.
//
// The Country database answers both country and continent from a single
// lookup record. ASN data requires a separate GeoLite2/GeoIP2 ASN (or ISP)
// database. Both databases are type-checked at startup so a database that
// cannot serve its assigned role fails loudly instead of silently degrading.
//
// An IP without an ASN record yields a missing value (HasASN=false), never
// a fabricated ASN 0: the lookup distinguishes "record absent" from
// "record read successfully". This app never infers network identity
// information that the configured databases do not contain.
type GeoIP struct {
	countryDB *geoip2.Reader
	asnDB     *maxminddb.Reader
}

// asnDBRecord is the ASN record shape consumed from the database.
type asnDBRecord struct {
	AutonomousSystemNumber uint `maxminddb:"autonomous_system_number"`
}

// countryDatabaseTypes lists the MaxMind database types whose Country()
// lookup returns country and continent records (mirrors the types the
// geoip2 library accepts for country/city lookups).
var countryDatabaseTypes = map[string]bool{
	"DBIP-City-Lite":                        true,
	"DBIP-Country-Lite":                     true,
	"DBIP-Country":                          true,
	"DBIP-Location (compat=City)":           true,
	"GeoLite2-City":                         true,
	"GeoIP2-City":                           true,
	"GeoIP2-City-Africa":                    true,
	"GeoIP2-City-Asia-Pacific":              true,
	"GeoIP2-City-Europe":                    true,
	"GeoIP2-City-North-America":             true,
	"GeoIP2-City-South-America":             true,
	"GeoIP2-Precision-City":                 true,
	"GeoLite2-Country":                      true,
	"GeoIP2-Country":                        true,
	"DBIP-ISP (compat=Enterprise)":          true,
	"DBIP-Location-ISP (compat=Enterprise)": true,
	"GeoIP2-Enterprise":                     true,
}

// asnDatabaseTypes lists the MaxMind database types that serve ASN lookups.
var asnDatabaseTypes = map[string]bool{
	"DBIP-ASN-Lite (compat=GeoLite2-ASN)": true,
	"GeoLite2-ASN":                        true,
	"GeoIP2-ISP":                          true,
	"GeoIP2-Precision-ISP":                true,
}

// GeoData is the result of one client-IP lookup.
type GeoData struct {
	Country    string
	Continent  string
	HasCountry bool
	AsNum      int64
	HasASN     bool
	CountryErr error
	ASNErr     error
}

// OpenGeoIP opens the Country database (required) and, optionally, the ASN
// database. Both are validated against the role they are assigned: a
// Country/City database in the country slot and an ASN/ISP database in the
// ASN slot. Mismatched databases are a startup error.
func OpenGeoIP(countryPath, asnPath string) (*GeoIP, error) {
	if countryPath == "" {
		return nil, fmt.Errorf("country database path is required")
	}
	countryDB, err := geoip2.Open(countryPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open country database: %w", err)
	}
	if dbType := countryDB.Metadata().DatabaseType; !countryDatabaseTypes[dbType] {
		countryDB.Close()
		return nil, fmt.Errorf("country database %q has database type %q; expected a GeoIP2/GeoLite2 Country or City database", countryPath, dbType)
	}
	g := &GeoIP{countryDB: countryDB}
	if asnPath != "" {
		// The ASN database is read with the raw MaxMind DB reader: its
		// LookupNetwork distinguishes an absent record (ok=false) from a
		// successful read, which the geoip2 ASN() helper cannot.
		asnDB, err := maxminddb.Open(asnPath)
		if err != nil {
			countryDB.Close()
			return nil, fmt.Errorf("failed to open ASN database: %w", err)
		}
		if dbType := asnDB.Metadata.DatabaseType; !asnDatabaseTypes[dbType] {
			asnDB.Close()
			countryDB.Close()
			return nil, fmt.Errorf("ASN database %q has database type %q; expected a GeoIP2/GeoLite2 ASN or ISP database", asnPath, dbType)
		}
		g.asnDB = asnDB
	}
	return g, nil
}

func (g *GeoIP) Close() error {
	err := g.countryDB.Close()
	if g.asnDB != nil {
		if err2 := g.asnDB.Close(); err == nil {
			err = err2
		}
	}
	return err
}

// HasASNDatabase reports whether an ASN database is configured.
func (g *GeoIP) HasASNDatabase() bool { return g.asnDB != nil }

// Lookup performs at most one record read per database. Country and
// continent come from the same Country record; ASN comes from the ASN
// database only when configured and wanted. wantASN=false skips the ASN
// read entirely, which the server uses when no compiled rule references an
// ASN field.
func (g *GeoIP) Lookup(ip net.IP, wantASN bool) GeoData {
	var data GeoData
	record, err := g.countryDB.Country(ip)
	if err != nil {
		data.CountryErr = err
	} else {
		data.Country = record.Country.IsoCode
		data.Continent = record.Continent.Code
		data.HasCountry = data.Country != "" || data.Continent != ""
	}
	if wantASN && g.asnDB != nil {
		var asn asnDBRecord
		_, found, err := g.asnDB.LookupNetwork(ip, &asn)
		switch {
		case err != nil:
			data.ASNErr = err
		case !found:
			// No record for this IP: the ASN stays missing rather than
			// being reported as ASN 0.
		default:
			data.AsNum = int64(asn.AutonomousSystemNumber)
			data.HasASN = true
		}
	}
	return data
}

// SetVariables writes the resolved values into the evaluation context.
// Unknown country/continent data falls back to unknownCode ("XX") when
// configured; a missing ASN database, a skipped ASN lookup or a failed ASN
// lookup leaves ip.src.asnum unset so rules observe a missing value with
// Cloudflare's nil semantics.
func (g *GeoIP) SetVariables(ctx *Context, data GeoData, unknownCode string) {
	if data.Country != "" {
		ctx.Variables[IpSrcCountry] = data.Country
		ctx.Variables[IpGeoipCountry] = data.Country
	} else if unknownCode != "" {
		ctx.Variables[IpSrcCountry] = unknownCode
		ctx.Variables[IpGeoipCountry] = unknownCode
	}
	if data.Continent != "" {
		ctx.Variables[IpSrcContinent] = data.Continent
		ctx.Variables[IpGeopipContinent] = data.Continent
	} else if unknownCode != "" {
		ctx.Variables[IpSrcContinent] = unknownCode
		ctx.Variables[IpGeopipContinent] = unknownCode
	}
	if data.HasASN {
		asNum := strconv.FormatInt(data.AsNum, 10)
		ctx.Variables[IpSrcAsNum] = asNum
		ctx.Variables[IpGeoipAsNum] = asNum
	}
}
