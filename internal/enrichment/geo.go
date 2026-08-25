package enrichment

import (
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/isaiahneal/overwatch/pkg/contracts"
	maxminddb "github.com/oschwald/maxminddb-golang/v2"
)

type GeoResolver struct {
	reader *maxminddb.Reader
	source string
}

func OpenGeoResolver(path, source string) (*GeoResolver, error) {
	resolver := &GeoResolver{source: strings.TrimSpace(source)}
	if resolver.source == "" {
		resolver.source = "Local GeoIP database"
	}
	if strings.TrimSpace(path) == "" {
		return resolver, nil
	}
	reader, err := maxminddb.Open(path)
	if os.IsNotExist(err) {
		return resolver, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open GeoIP database: %w", err)
	}
	resolver.reader = reader
	return resolver, nil
}

func (resolver *GeoResolver) Close() error {
	if resolver == nil || resolver.reader == nil {
		return nil
	}
	return resolver.reader.Close()
}

func (resolver *GeoResolver) Resolve(raw string) contracts.GeoLocation {
	address, err := netip.ParseAddr(raw)
	if err != nil {
		return contracts.GeoLocation{Scope: "unknown"}
	}
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() {
		return contracts.GeoLocation{Scope: "local", DatabaseAvailable: resolver != nil && resolver.reader != nil}
	}
	if address.IsMulticast() || address.IsUnspecified() {
		return contracts.GeoLocation{Scope: "special", DatabaseAvailable: resolver != nil && resolver.reader != nil}
	}
	location := contracts.GeoLocation{Scope: "external", Approximate: true, DatabaseAvailable: resolver != nil && resolver.reader != nil}
	if resolver == nil || resolver.reader == nil {
		return location
	}
	var record struct {
		City struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"city"`
		Subdivisions []struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"subdivisions"`
		Country struct {
			ISOCode string            `maxminddb:"iso_code"`
			Names   map[string]string `maxminddb:"names"`
		} `maxminddb:"country"`
		Continent struct {
			Code string `maxminddb:"code"`
		} `maxminddb:"continent"`
		Location struct {
			Latitude  float64 `maxminddb:"latitude"`
			Longitude float64 `maxminddb:"longitude"`
		} `maxminddb:"location"`
	}
	if err := resolver.reader.Lookup(address).Decode(&record); err != nil {
		return location
	}
	location.Source = resolver.source
	location.City = record.City.Names["en"]
	if len(record.Subdivisions) > 0 {
		location.Region = record.Subdivisions[0].Names["en"]
	}
	location.Country = record.Country.Names["en"]
	location.CountryCode = record.Country.ISOCode
	location.ContinentCode = record.Continent.Code
	location.Latitude = record.Location.Latitude
	location.Longitude = record.Location.Longitude
	return location
}
