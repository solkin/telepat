package pool

import (
	"math"
	"strings"
)

const (
	// GeoScoreSameCountry is awarded when a candidate is in the exact same country as the target.
	// Gap above max neighbor score (260) is 100, exceeding max health/load bonuses (80), so
	// an available same-country backup always beats a peer in another country.
	GeoScoreSameCountry = 360
	// GeoScoreStandbyUpgradeDelta is the minimum geographic score gain required to replace
	// an existing distant hot standby with a closer regional peer.
	GeoScoreStandbyUpgradeDelta = 100
)

type countryGeo struct {
	lat    float64
	lon    float64
	region string
}

// countryTable stores approximate geographic centroids and macro-regions for ISO-3166-1 alpha-2 codes
// so failover prefers the exact same country first, then immediate neighbors, then the same region.
var countryTable = map[string]countryGeo{
	// Western & Northern Europe
	"DE": {51.16, 10.45, "EU"},
	"NL": {52.13, 5.29, "EU"},
	"BE": {50.85, 4.35, "EU"},
	"LU": {49.61, 6.13, "EU"},
	"FR": {46.60, 2.21, "EU"},
	"GB": {53.50, -2.20, "EU"},
	"IE": {53.35, -7.80, "EU"},
	"ES": {40.42, -3.70, "EU"},
	"PT": {39.40, -8.22, "EU"},
	"IT": {42.83, 12.83, "EU"},
	"CH": {46.82, 8.23, "EU"},
	"AT": {47.52, 14.55, "EU"},
	"DK": {56.00, 9.50, "EU"},
	"NO": {61.50, 8.50, "EU"},
	"SE": {61.00, 15.50, "EU"},
	"FI": {62.50, 25.75, "EU"},
	"IS": {64.96, -19.02, "EU"},
	"MT": {35.94, 14.38, "EU"},
	// Central & Eastern Europe
	"PL": {52.00, 19.14, "EU"},
	"CZ": {49.82, 15.47, "EU"},
	"SK": {48.67, 19.70, "EU"},
	"HU": {47.16, 19.50, "EU"},
	"RO": {45.94, 24.97, "EU"},
	"BG": {42.73, 25.49, "EU"},
	"GR": {39.07, 21.82, "EU"},
	"CY": {35.13, 33.43, "EU"},
	"HR": {45.10, 15.20, "EU"},
	"SI": {46.15, 14.99, "EU"},
	"RS": {44.02, 21.01, "EU"},
	"ME": {42.71, 19.37, "EU"},
	"BA": {43.92, 17.68, "EU"},
	"AL": {41.15, 20.17, "EU"},
	"MK": {41.61, 21.75, "EU"},
	"EE": {58.60, 25.01, "EU"},
	"LV": {56.88, 24.60, "EU"},
	"LT": {55.17, 23.88, "EU"},
	"UA": {49.00, 31.17, "EU"},
	"BY": {53.71, 27.95, "EU"},
	"MD": {47.41, 28.37, "EU"},
	"RU": {55.75, 37.62, "EU"},
	// Caucasus, Middle East, Central Asia
	"TR": {39.00, 35.24, "ME"},
	"GE": {42.32, 43.36, "CA"},
	"AM": {40.07, 45.04, "CA"},
	"AZ": {40.14, 47.58, "CA"},
	"KZ": {48.02, 66.92, "CA"},
	"UZ": {41.38, 64.59, "CA"},
	"KG": {41.20, 74.77, "CA"},
	"TJ": {38.86, 71.28, "CA"},
	"IL": {31.50, 34.85, "ME"},
	"AE": {24.45, 54.38, "ME"},
	"SA": {24.71, 46.68, "ME"},
	"QA": {25.35, 51.18, "ME"},
	"KW": {29.31, 47.48, "ME"},
	"OM": {21.47, 55.98, "ME"},
	"BH": {26.07, 50.56, "ME"},
	"JO": {30.59, 36.24, "ME"},
	// Asia-Pacific
	"IN": {21.15, 79.09, "AP"},
	"PK": {30.38, 69.35, "AP"},
	"BD": {23.68, 90.36, "AP"},
	"LK": {7.87, 80.77, "AP"},
	"TH": {15.87, 100.99, "AP"},
	"VN": {15.90, 107.80, "AP"},
	"MY": {4.21, 101.98, "AP"},
	"SG": {1.35, 103.82, "AP"},
	"ID": {-6.20, 106.85, "AP"},
	"PH": {12.88, 121.77, "AP"},
	"HK": {22.32, 114.17, "AP"},
	"TW": {23.70, 121.00, "AP"},
	"CN": {35.86, 104.20, "AP"},
	"KR": {36.50, 127.80, "AP"},
	"JP": {36.20, 138.25, "AP"},
	"AU": {-25.27, 133.78, "OC"},
	"NZ": {-41.29, 174.78, "OC"},
	// Americas
	"US": {39.50, -98.35, "NA"},
	"CA": {56.13, -106.35, "NA"},
	"MX": {23.63, -102.55, "NA"},
	"CR": {9.75, -83.75, "NA"},
	"PA": {8.54, -80.78, "NA"},
	"BR": {-14.24, -51.93, "SA"},
	"AR": {-34.60, -58.38, "SA"},
	"CL": {-33.45, -70.67, "SA"},
	"CO": {4.57, -74.30, "SA"},
	"PE": {-9.19, -75.02, "SA"},
	"UY": {-32.52, -55.77, "SA"},
	"EC": {-1.83, -78.18, "SA"},
	// Africa
	"EG": {26.82, 30.80, "AF"},
	"MA": {31.79, -7.09, "AF"},
	"TN": {33.89, 9.54, "AF"},
	"ZA": {-30.56, 22.94, "AF"},
	"KE": {-1.29, 36.82, "AF"},
	"NG": {9.08, 8.68, "AF"},
}

// NormalizeCountry normalizes an ISO-3166-1 alpha-2 country code.
// Returns "" for empty, invalid, or unknown ("ZZ") codes.
func NormalizeCountry(code string) string {
	c := strings.ToUpper(strings.TrimSpace(code))
	if len(c) != 2 || c == "ZZ" || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
		return ""
	}
	return c
}

// DistanceKm returns the great-circle Haversine distance in km between two country centroids.
func DistanceKm(codeA, codeB string) (float64, bool) {
	a := NormalizeCountry(codeA)
	b := NormalizeCountry(codeB)
	if a == "" || b == "" {
		return 0, false
	}
	if a == b {
		return 0, true
	}
	ga, okA := countryTable[a]
	gb, okB := countryTable[b]
	if !okA || !okB {
		return 0, false
	}
	return haversineKm(ga.lat, ga.lon, gb.lat, gb.lon), true
}

// RegionProximityScore returns a geographic affinity score in [0..300]:
//   - 300: exact same country
//   - 160..260: immediate neighbor / same sub-region (<= 1000 km)
//   - 70..180: wider region (1000..3000 km)
//   - 0..90: distant / intercontinental fallback (ordered by distance)
func RegionProximityScore(targetCountry, candidateCountry string) int {
	target := NormalizeCountry(targetCountry)
	cand := NormalizeCountry(candidateCountry)
	if target == "" || cand == "" {
		return 0
	}
	if target == cand {
		return GeoScoreSameCountry
	}
	gt, okT := countryTable[target]
	gc, okC := countryTable[cand]
	if !okT || !okC {
		return 0
	}

	km := haversineKm(gt.lat, gt.lon, gc.lat, gc.lon)
	var score int
	switch {
	case km <= 1000:
		score = 240 - int(km*80.0/1000.0)
	case km <= 3000:
		score = 160 - int((km-1000.0)*90.0/2000.0)
	case km <= 12000:
		score = 70 - int((km-3000.0)*70.0/9000.0)
	default:
		score = 0
	}
	if gt.region == gc.region {
		score += 20
	}
	if score < 0 {
		return 0
	}
	if score >= GeoScoreSameCountry {
		return GeoScoreSameCountry - 1
	}
	return score
}

func haversineKm(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusKm = 6371.0
	const rad = math.Pi / 180.0
	dLat := (lat2 - lat1) * rad
	dLon := (lon2 - lon1) * rad
	rLat1 := lat1 * rad
	rLat2 := lat2 * rad
	sinDLat := math.Sin(dLat / 2)
	sinDLon := math.Sin(dLon / 2)
	a := sinDLat*sinDLat + math.Cos(rLat1)*math.Cos(rLat2)*sinDLon*sinDLon
	if a > 1 {
		a = 1
	}
	return 2 * earthRadiusKm * math.Asin(math.Sqrt(a))
}
