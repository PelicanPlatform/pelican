/***************************************************************
 *
 * Copyright (C) 2025, Pelican Project, Morgridge Institute for Research
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you
 * may not use this file except in compliance with the License.  You may
 * obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ***************************************************************/

package server_structs

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/errors"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/utils"
	"github.com/pelicanplatform/pelican/version"
)

type (
	TokenIssuer struct {
		BasePaths       []string `json:"base-paths"`
		RestrictedPaths []string `json:"restricted-paths"`
		IssuerUrl       url.URL  `json:"issuer"`
	}

	TokenGen struct {
		Strategy         StrategyType `json:"strategy"`
		VaultServer      string       `json:"vault-server"`
		MaxScopeDepth    uint         `json:"max-scope-depth"`
		CredentialIssuer url.URL      `json:"issuer"`
	}

	// Note that the json are kept in uppercase for backward compatibility
	Capabilities struct {
		PublicReads bool `json:"PublicRead"`
		Reads       bool `json:"Read"`
		Writes      bool `json:"Write"`
		Listings    bool `json:"Listing"`
		DirectReads bool `json:"FallBackRead"`
		Copies      bool `json:"Copies"`
	}

	NamespaceAd struct {
		Caps         Capabilities  // Namespace capabilities should be considered independently of the origin’s capabilities.
		Path         string        `json:"path"`
		Generation   []TokenGen    `json:"token-generation"`
		Issuer       []TokenIssuer `json:"token-issuer"`
		FromTopology bool          `json:"from-topology"`
		FromRegistry bool          `json:"from-registry"`
	}

	// Downtime represents a server downtime event
	Class    string
	Severity string
	Downtime struct {
		UUID        string   `json:"id" gorm:"primaryKey"`
		ServerName  string   `json:"serverName" gorm:"index"`            // Empty in Origin/Cache; not empty in Registry
		ServerID    string   `json:"serverId" gorm:"type:text;not null"` // Server ID may be empty if the downtime is set before v7.21
		CreatedBy   string   `json:"createdBy" gorm:"not null"`          // Person who created this downtime
		UpdatedBy   string   `json:"updatedBy" gorm:"not null"`          // Person who last updated this downtime
		Source      string   `json:"source" gorm:"not null"`             // Pelican service that set this downtime
		Class       Class    `json:"class" gorm:"not null"`              // SCHEDULED or UNSCHEDULED
		Description string   `json:"description" gorm:"type:text"`
		Severity    Severity `json:"severity" gorm:"type:varchar(80);not null"`
		StartTime   int64    `json:"startTime" gorm:"not null;index"` // Epoch UTC
		EndTime     int64    `json:"endTime" gorm:"not null;index"`   // Epoch UTC
		CreatedAt   int64    `json:"createdAt" gorm:"autoCreateTime:milli"`
		UpdatedAt   int64    `json:"updatedAt" gorm:"autoUpdateTime:milli"`
		DeletedAt   *int64   `json:"deletedAt"`
	}

	// Common attributes necessary for all server ads
	ServerBaseAd struct {
		Name         string    `json:"name"`
		StartTime    int64     `json:"startTime"`    // The start time of the server ad.  Unix timestamp
		InstanceID   string    `json:"instanceID"`   // The instance ID of the server ad (hex-encoded UUID).
		GenerationID uint64    `json:"generationID"` // A monotonically-increasing counter that's incremented every time a new server ad is generated.  Will always be nonzero if known
		Version      string    `json:"version"`      // Version of Pelican that produced the ad
		Expiration   time.Time `json:"expiry"`       // Expiration time of the ad
	}

	// An interface for dealing with server ads
	ServerBaseAdInterface interface {
		GetName() string          // The name of the server ad
		GetStartTime() int64      // The start time, in seconds, of the server ad.  Unix timestamp
		GetInstanceID() string    // The instance ID of the server ad (currently a hex-encoded UUID; may change).
		GetGenerationID() uint64  // The generation ID (monotonic counter) of the server ad; incremented every time a process generates a new ad.
		GetVersion() string       // The version of the server base ad
		GetExpiration() time.Time // Time at which the ad will expire
	}

	// A representation of a known director endpoint.
	//
	// Intended for building an in-memory table of known directors
	// so services can advertise to all directors in a federation
	DirectorAd struct {
		ServerBaseAd
		AdvertiseUrl string `json:"advertise_url"` // The URL / endpoint where the director expects ads to be POST'd
	}

	// ** BE WARNED **
	// This struct needs to be kept in sync with BOTH the director/director_ui.go:listServerResponse and the director/director_ui.go:serverResponse
	// and the functions responsible for generating these structs on-demand.
	ServerAd struct {
		ServerBaseAd
		ServerID               string            `json:"serverId"`       // The server's ID
		RegistryPrefix         string            `json:"registryPrefix"` // The server's prefix recorded in the registry
		StorageType            OriginStorageType `json:"storageType"`    // Always POSIX for caches
		DisableDirectorTest    bool              `json:"directorTest"`
		AuthURL                url.URL           `json:"auth_url"`
		BrokerURL              url.URL           `json:"broker_url"` // The URL of the broker service to use for this host.
		URL                    url.URL           `json:"url"`        // This is server's XRootD URL for file transfer
		WebURL                 url.URL           `json:"web_url"`    // This is server's Web interface and API
		Type                   string            `json:"type"`
		Latitude               float64           `json:"latitude"`  // Should be replaced by Coordinate
		Longitude              float64           `json:"longitude"` // Should be replaced by Coordinate
		Coordinate             Coordinate        `json:"coordinate"`
		Caps                   Capabilities      `json:"capabilities"`
		FromTopology           bool              `json:"from_topology"`
		IOLoad                 float64           `json:"io_load"`
		StatusWeight           float64           `json:"statusWeight"`           // The current EWMA-derived weight for this server's status, populated by the Director
		StatusWeightLastUpdate int64             `json:"statusWeightLastUpdate"` // The last time the status weight was updated, in epoch seconds
		Downtimes              []Downtime        `json:"downtimes"`              // Would be an empty slice if no downtime
		RequiredFeatures       []string          `json:"requiredFeatures"`       // A list of feature names required by this server
		Status                 string            `json:"status"`
	}

	// The struct holding a server's advertisement (including ServerAd and NamespaceAd)
	Advertisement struct {
		sync.RWMutex
		ServerAd
		NamespaceAds []NamespaceAd
	}

	StrategyType string
	SortType     string

	// OriginAdvertise is the struct used to advertise BOTH Origin and Cache server to the director
	OriginAdvertise struct {
		ServerBaseAd
		ServerID string `json:"serverId"`
		// The namespace prefix to register/look up the server in the registry.
		// The value is /caches/{Xrootd.Sitename} for cache servers and /origins/{Xrootd.Sitename} for the origin servers
		RegistryPrefix string `json:"registry-prefix"`
		BrokerURL      string `json:"broker-url,omitempty"`
		DataURL        string `json:"data-url" binding:"required"`
		WebURL         string `json:"web-url,omitempty"`
		// Coordinate allows a server to declare its own geolocation, which takes
		// highest priority over GeoIP overrides and MaxMind lookups on the director.
		// Set this via the GeoLocation config parameter ("lat,lon" string).
		Coordinate *Coordinate `json:"coordinate,omitempty"`
		// TODO: Deprecate top level "Origin" caps -- each namespace should have its own caps that
		// express what the origin is willing to do on the namespace's behalf. This helps us work
		// around the lack of a concept for "globally-defined" namespaces.
		Caps                Capabilities      `json:"capabilities"`
		Namespaces          []NamespaceAd     `json:"namespaces"`
		Issuer              []TokenIssuer     `json:"token-issuer"`
		StorageType         OriginStorageType `json:"storageType"`
		DisableDirectorTest bool              `json:"directorTest"` // Use negative attribute (disable instead of enable) to be BC with legacy servers where they don't have this field
		Downtimes           []Downtime        `json:"downtimes"`    // Would be an empty slice if no downtime
		RequiredFeatures    []string          `json:"requiredFeatures"`
		Now                 time.Time         `json:"now"`    // Populated when ad is sent to the director; otherwise, may be zero.  Used to detect time skews between client and server
		Status              string            `json:"status"` // The status of the server ad. This is a human-readable string that describes the server's status.
	}

	DirectorTestResult struct {
		Status    string `json:"status"`
		Message   string `json:"message"`
		Timestamp int64  `json:"timestamp"` // Unix time, the number of seconds elapsed since January 1, 1970 UTC.
	}
	GetPrefixByPathRes struct {
		Prefix string `json:"prefix"`
	}

	OpenIdDiscoveryResponse struct {
		Issuer                string   `json:"issuer"`
		JwksUri               string   `json:"jwks_uri"`
		TokenEndpoint         string   `json:"token_endpoint,omitempty"`
		UserInfoEndpoint      string   `json:"userinfo_endpoint,omitempty"`
		RevocationEndpoint    string   `json:"revocation_endpoint,omitempty"`
		GrantTypesSupported   []string `json:"grant_types_supported,omitempty"`
		ScopesSupported       []string `json:"scopes_supported,omitempty"`
		TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported,omitempty"`
		RegistrationEndpoint  string   `json:"registration_endpoint,omitempty"`
		DeviceEndpoint        string   `json:"device_authorization_endpoint,omitempty"`
		AuthorizationEndpoint string   `json:"authorization_endpoint,omitempty"`
	}

	XPelHeaderName string
	XPelHeader     interface {
		GetName() string
		ParseRawHeader(*http.Header) error
	}

	// A coordinate override supplied by Clients in the X-Pelican-Coordinate header.
	// This is used when Clients want to provide their own geolocation information to the Director
	// (e.g. for testing, or if they have more accurate information than MaxMind).
	XPelCoordinate struct {
		Coordinate Coordinate
	}

	// XPelClientLocation is where a request asks the Director to sort servers
	// for, sent in the X-Pelican-Client-Location header. A caller asking on
	// behalf of another host (e.g. an access point choosing caches for an
	// execution point) sends that host's address or coordinates. The Director
	// uses it only to order servers; it does not change the client address used
	// for anything else. Exactly one of Addr and Coordinate is set.
	XPelClientLocation struct {
		// Addr is an address whose GeoIP location the sort uses.
		Addr netip.Addr
		// Coordinate is a location the sort uses without any GeoIP lookup.
		Coordinate *Coordinate
	}

	XPelAuth struct {
		Issuers []*url.URL
	}

	XPelNs struct {
		Namespace      string // Federation Prefix path
		RequireToken   bool   // Whether or not a token is required for read operations
		CollectionsUrl *url.URL
	}

	XPelTokGen struct {
		Issuers       []*url.URL
		MaxScopeDepth uint
		Strategy      StrategyType
		BasePaths     []string
		VaultServer   *url.URL
	}

	CoordinateSource string // For indicating where we got a coordinate from, e.g. maxmind, override, random assignment, etc.

	Coordinate struct {
		Lat            float64          `mapstructure:"lat"`
		Long           float64          `mapstructure:"long"`
		AccuracyRadius uint16           `mapstructure:"accuracyRadius"`
		Source         CoordinateSource `mapstructure:"source"`
		FromTTLCache   bool             `mapstructure:"fromTtlCache"` // only used for random assignments when we're grabbing from the cache
	}

	ClientRedirectInfo struct {
		Coordinate Coordinate
		IpAddr     string `json:"ipAddr"`
		// LocationHint is the X-Pelican-Client-Location value the sort used in
		// place of IpAddr's location, if any. IpAddr stays the address the
		// request came from.
		LocationHint string `json:"locationHint,omitempty"`
	}

	RedirectWeights struct {
		DistanceWeight     float64 `json:"distanceWeight"`
		IOLoadWeight       float64 `json:"ioLoadWeight"`
		StatusWeight       float64 `json:"statusWeight"`
		AvailabilityWeight float64 `json:"availabilityWeight"`
	}

	ServerRedirectInfo struct {
		Coordinate      Coordinate
		RedirectWeights RedirectWeights
	}

	RedirectInfo struct {
		ClientInfo         ClientRedirectInfo             `json:"clientInfo"`
		ServersInfo        map[string]*ServerRedirectInfo `json:"serversInfo"`
		DirectorSortMethod string                         `json:"directorSortMethod"`
	}

	DirectorResponse struct {
		ObjectServers []*url.URL // List of servers provided in Link header
		Location      *url.URL   // URL content of the location header
		XPelAuthHdr   XPelAuth
		XPelNsHdr     XPelNs
		XPelTokGenHdr XPelTokGen
		RedirectInfo  *RedirectInfo // Director's decision information (populated when X-Pelican-Debug is set)
	}

	AdAfter int // Ternary logic for the `Ad.After` function

	/////////////////////////
	// Director UI structs //
	/////////////////////////
	TokenIssuerResponse struct {
		BasePaths       []string `json:"basePaths"`
		RestrictedPaths []string `json:"restrictedPaths"`
		IssuerUrl       string   `json:"issuer"`
	}

	// TokenGenResponse creates a response struct for TokenGen
	TokenGenResponse struct {
		Strategy         StrategyType `json:"strategy"`
		VaultServer      string       `json:"vaultServer"`
		MaxScopeDepth    uint         `json:"maxScopeDepth"`
		CredentialIssuer string       `json:"issuer"`
	}

	// NamespaceAdResponse creates a response struct for NamespaceAd
	NamespaceAdResponse struct {
		Path         string                `json:"path"`
		Caps         Capabilities          `json:"capabilities"`
		Generation   []TokenGenResponse    `json:"tokenGeneration"`
		Issuer       []TokenIssuerResponse `json:"tokenIssuer"`
		FromTopology bool                  `json:"fromTopology"`
		FromRegistry bool                  `json:"fromRegistry"`
	}

	// NamespaceAdMappedResponse creates a response struct for NamespaceAd with mapped origins and caches
	NamespaceAdMappedResponse struct {
		Path         string                `json:"path"`
		Caps         Capabilities          `json:"capabilities"`
		Generation   []TokenGenResponse    `json:"tokenGeneration"`
		Issuer       []TokenIssuerResponse `json:"tokenIssuer"`
		FromTopology bool                  `json:"fromTopology"`
		FromRegistry bool                  `json:"fromRegistry"`
		Origins      []string              `json:"origins"`
		Caches       []string              `json:"caches"`
	}
)

var (
	// Instance ID and "startup" time.
	// Both of these can be reset by unit tests so the startup
	// time might not be the actual process launch time.
	instanceOnce sync.Once
	instanceID   string
	startTime    int64

	// Counter for the current server ad generation ID
	generationID atomic.Uint64
)

const (
	CoordinateSourceOverride = "override"
	CoordinateSourceRandom   = "random"
	CoordinateSourceMaxMind  = "maxmind"
	CoordinateSourceDeclared = "declared"
)

const (
	SCHEDULED   Class = "SCHEDULED"
	UNSCHEDULED Class = "UNSCHEDULED"
)

const (
	Outage                      Severity = "Outage (completely inaccessible)"
	Severe                      Severity = "Severe (most services down)"
	IntermittentOutage          Severity = "Intermittent Outage (may be up for some of the time)"
	NoSignificantOutageExpected Severity = "No Significant Outage Expected (you shouldn't notice)"
)

// Indicate the downtime is ongoing indefinitely.
// We chose -1 to avoid the default value (0) of the int64 type
const IndefiniteEndTime int64 = -1

const (
	XPelicanCoordinateHeaderName      XPelHeaderName = "X-Pelican-Coordinate"
	XPelicanClientLocationHeaderName  XPelHeaderName = "X-Pelican-Client-Location"
	XPelicanNamespaceHeaderName       XPelHeaderName = "X-Pelican-Namespace"
	XPelicanAuthHeaderName            XPelHeaderName = "X-Pelican-Authorization"
	XPelicanTokenGenerationHeaderName XPelHeaderName = "X-Pelican-Token-Generation"
)

// XPelicanClientLocationAppliedHeaderName is the response header in which the
// director echoes the X-Pelican-Client-Location hint its sort used.
const XPelicanClientLocationAppliedHeaderName XPelHeaderName = "X-Pelican-Client-Location-Applied"

func (x XPelCoordinate) GetName() string {
	return string(XPelicanCoordinateHeaderName)
}
func (x *XPelCoordinate) ParseRawHeader(header *http.Header) error {
	raw := header.Values(x.GetName())
	if len(raw) == 0 {
		return errors.Errorf("no %s header found.", x.GetName())
	}

	// Assume there's only one value here.
	keyDict := utils.HeaderParser(raw[0])

	latStr, exists := keyDict["lat"]
	if !exists {
		return errors.Errorf("no latitude found in %s header", x.GetName())
	}

	longStr, exists := keyDict["long"]
	if !exists {
		return errors.Errorf("no longitude found in %s header", x.GetName())
	}

	lat, err := strconv.ParseFloat(latStr, 64)
	if err != nil {
		return errors.Errorf("failed to parse latitude %s from %s header: %v", latStr, x.GetName(), err)
	}
	long, err := strconv.ParseFloat(longStr, 64)
	if err != nil {
		return errors.Errorf("failed to parse longitude %s from %s header: %v", longStr, x.GetName(), err)
	}

	if err := utils.ValidateLatLong(lat, long); err != nil {
		return errors.Errorf("invalid coordinates from %s header: %v", x.GetName(), err)
	}

	x.Coordinate.Lat = lat
	x.Coordinate.Long = long
	x.Coordinate.Source = CoordinateSourceDeclared
	// When the the client or server declares its own coordinate, we assume they've
	// provided exactly the coordinate they want.
	x.Coordinate.AccuracyRadius = 0

	return nil
}

func (x XPelClientLocation) GetName() string {
	return string(XPelicanClientLocationHeaderName)
}

// String renders the location in the header's syntax: "ip=<address>" or
// "lat=<degrees>,long=<degrees>". The zero value renders as "".
func (x XPelClientLocation) String() string {
	switch {
	case x.Coordinate != nil:
		return fmt.Sprintf("lat=%s,long=%s",
			strconv.FormatFloat(x.Coordinate.Lat, 'g', -1, 64),
			strconv.FormatFloat(x.Coordinate.Long, 'g', -1, 64))
	case x.Addr.IsValid():
		return "ip=" + x.Addr.String()
	default:
		return ""
	}
}

// ParseRawHeader reads the X-Pelican-Client-Location header. Its value is
// either "ip=<address>", an IPv4 or IPv6 address without a zone, or
// "lat=<degrees>,long=<degrees>" in decimal degrees. Keys are lowercase and
// appear once; any other key, a mix of the two forms, or more than one header
// value is an error, as is a missing header.
func (x *XPelClientLocation) ParseRawHeader(header *http.Header) error {
	raw := header.Values(x.GetName())
	if len(raw) == 0 {
		return errors.Errorf("no %s header found", x.GetName())
	}
	if len(raw) > 1 {
		return errors.Errorf("%s header given %d times; send it once", x.GetName(), len(raw))
	}
	loc, err := ParseClientLocation(raw[0])
	if err != nil {
		return errors.Wrapf(err, "invalid %s header", x.GetName())
	}
	*x = loc
	return nil
}

// ParseClientLocation parses the value of an X-Pelican-Client-Location header;
// see XPelClientLocation.ParseRawHeader for the syntax.
func ParseClientLocation(value string) (XPelClientLocation, error) {
	fields := map[string]string{}
	for _, pair := range strings.Split(value, ",") {
		key, val, ok := strings.Cut(strings.TrimSpace(pair), "=")
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		if !ok || key == "" || val == "" {
			return XPelClientLocation{}, errors.Errorf("%q is not a key=value pair (want \"ip=<address>\" or \"lat=<degrees>,long=<degrees>\")", strings.TrimSpace(pair))
		}
		switch key {
		case "ip", "lat", "long":
		default:
			return XPelClientLocation{}, errors.Errorf("unknown key %q (want \"ip\", or \"lat\" and \"long\")", key)
		}
		if _, dup := fields[key]; dup {
			return XPelClientLocation{}, errors.Errorf("key %q given more than once", key)
		}
		fields[key] = val
	}

	if ipStr, ok := fields["ip"]; ok {
		if len(fields) != 1 {
			return XPelClientLocation{}, errors.New("give either ip or lat and long, not both")
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return XPelClientLocation{}, errors.Errorf("%q is not an IP address", ipStr)
		}
		if addr.Zone() != "" {
			return XPelClientLocation{}, errors.Errorf("IP address %q must not carry a zone", ipStr)
		}
		if addr.IsUnspecified() {
			return XPelClientLocation{}, errors.Errorf("IP address %q is unspecified", ipStr)
		}
		return XPelClientLocation{Addr: addr.Unmap()}, nil
	}

	latStr, hasLat := fields["lat"]
	longStr, hasLong := fields["long"]
	if !hasLat || !hasLong {
		return XPelClientLocation{}, errors.New("coordinates need both lat and long")
	}
	lat, err := strconv.ParseFloat(latStr, 64)
	if err != nil {
		return XPelClientLocation{}, errors.Errorf("latitude %q is not a number", latStr)
	}
	long, err := strconv.ParseFloat(longStr, 64)
	if err != nil {
		return XPelClientLocation{}, errors.Errorf("longitude %q is not a number", longStr)
	}
	if math.IsNaN(lat) || math.IsNaN(long) {
		return XPelClientLocation{}, errors.New("coordinates must be numbers")
	}
	if err := utils.ValidateLatLong(lat, long); err != nil {
		return XPelClientLocation{}, err
	}
	return XPelClientLocation{Coordinate: &Coordinate{
		Lat:    lat,
		Long:   long,
		Source: CoordinateSourceDeclared,
	}}, nil
}

func (x XPelNs) GetName() string {
	return string(XPelicanNamespaceHeaderName)
}
func (x *XPelNs) ParseRawHeader(header *http.Header) error {
	raw := header.Values(x.GetName())
	if len(raw) == 0 {
		return errors.Errorf("no %s header found.", x.GetName())
	}
	keyDict := utils.HeaderParser(raw[0])
	x.Namespace = keyDict["namespace"]
	x.RequireToken, _ = strconv.ParseBool(keyDict["require-token"])
	if keyDict["collections-url"] != "" {
		x.CollectionsUrl, _ = url.Parse(keyDict["collections-url"])
	}
	return nil
}

func (x XPelAuth) GetName() string {
	return string(XPelicanAuthHeaderName)
}
func (x *XPelAuth) ParseRawHeader(header *http.Header) error {
	// If the director provides an auth header, raw will have an array of length 1.
	raw := header.Values(x.GetName())
	if len(raw) > 0 {
		x.Issuers = make([]*url.URL, 0)
		// clean up the string and split it by commas to fetch each issuer. Can't use
		// utils.HeaderParser, because we don't have unique keys here.
		cleaned := strings.ReplaceAll(raw[0], " ", "")
		issuers := strings.Split(cleaned, ",")
		for _, issuer := range issuers {
			issuerUrlStr := strings.TrimPrefix(issuer, "issuer=")
			issuerUrl, err := url.Parse(issuerUrlStr)
			if err != nil {
				return errors.Errorf("failed to parse issuer URL %s from Director's %s header: %v", issuerUrlStr, x.GetName(), err)
			}
			x.Issuers = append(x.Issuers, issuerUrl)
		}
	}
	return nil
}

func (x XPelTokGen) GetName() string {
	return string(XPelicanTokenGenerationHeaderName)
}
func (x *XPelTokGen) ParseRawHeader(header *http.Header) error {
	raw := header.Values(x.GetName())
	if len(raw) > 0 {
		// Parse issuer, for now assuming a single value but eventually may be multiple
		x.Issuers = make([]*url.URL, 0)
		keyDict := utils.HeaderParser(raw[0])
		issuerUrl, err := url.Parse(keyDict["issuer"])
		if err != nil {
			return errors.Errorf("Failed to parse issuer URL %s from Director's %s header: %v", keyDict["issuer"], x.GetName(), err)
		}
		x.Issuers = append(x.Issuers, issuerUrl)

		// Parse scope depth
		maxScopeDepth, err := strconv.ParseUint(keyDict["max-scope-depth"], 10, 32)
		if err != nil {
			return errors.Errorf("Failed to parse max-scope-depth %s from Director's %s header: %v", keyDict["max-scope-depth"], x.GetName(), err)
		}
		x.MaxScopeDepth = uint(maxScopeDepth)

		// Parse strategy
		strategy, exists := keyDict["strategy"]
		if !exists {
			return errors.Errorf("No credential generation strategy found in Director's %s header", x.GetName())
		}
		if !IsValidStrategy(strategy) {
			return errors.Errorf("Invalid strategy '%s' from Director's %s header", strategy, x.GetName())
		}
		x.Strategy = StrategyType(strategy)

		// Parse base path(s) -- Right now we assume a single value, although this may eventually change.
		basePath, exists := keyDict["base-path"]
		if exists {
			x.BasePaths = append(x.BasePaths, basePath)
		}

		// Handle potential for vault server in header
		vaultServer, exists := keyDict["vault-server"]
		if exists {
			vaultServerUrl, err := url.Parse(vaultServer)
			if err != nil {
				return errors.Errorf("Failed to parse vault server URL %s from Director's %s header: %v", vaultServer, x.GetName(), err)
			}
			x.VaultServer = vaultServerUrl
		}
	}
	return nil
}

// SetXAuthHeader sets the X-Pelican-Authorization header (when applicable) on hdr. This
// header informs the client of the issuer(s) that can be used to generate a token for the
// requested resource.  It is the "write" counterpart to XPelAuth.ParseRawHeader and is
// shared by every server that answers a client the way the director does.
func SetXAuthHeader(hdr http.Header, namespaceAd NamespaceAd) {
	if len(namespaceAd.Issuer) != 0 {
		issStrings := []string{}
		for _, tokIss := range namespaceAd.Issuer {
			issStrings = append(issStrings, "issuer="+tokIss.IssuerUrl.String())
		}
		hdr[XPelAuth{}.GetName()] = issStrings
	}
}

// SetXTokenGenHeader sets the X-Pelican-Token-Generation header (when applicable) on hdr,
// describing how a client may generate a token for the requested resource.
func SetXTokenGenHeader(hdr http.Header, namespaceAd NamespaceAd) {
	if len(namespaceAd.Generation) != 0 {
		tokenGen := ""
		first := true
		// TODO: At some point, the director stopped sending the `base-path` key in the token gen header. I'm unsure of the _proper_ way
		// to fix this because the token gen header uses the issuer URL from NamespaceAd.Generation.CredentialIssuer, whereas basepaths
		// come from NamespaceAd.Issuer.BasePaths. For now, connecting these two means checking if they have the same issuer URL. This
		// really needs to be cleaned up in the future, and maybe we need to give more thought to why we have these two structs in the
		// ad. See https://github.com/PelicanPlatform/pelican/issues/1540
		var basePath string
		for _, issuer := range namespaceAd.Issuer {
			if issuer.IssuerUrl.String() == namespaceAd.Generation[0].CredentialIssuer.String() {
				if len(issuer.BasePaths) > 0 {
					basePath = issuer.BasePaths[0]
				}
				break
			}
		}

		hdrVals := []string{namespaceAd.Generation[0].CredentialIssuer.String(), fmt.Sprint(namespaceAd.Generation[0].MaxScopeDepth),
			string(namespaceAd.Generation[0].Strategy), basePath}
		for idx, hdrKey := range []string{"issuer", "max-scope-depth", "strategy", "base-path"} {
			hdrVal := hdrVals[idx]
			if hdrVal == "" {
				continue
			} else if hdrKey == "max-scope-depth" && hdrVal == "0" {
				// don't send a 0 max-scope-depth because it's malformed and probably means there should be no token generation header
				continue
			}
			if !first {
				tokenGen += ", "
			}
			first = false
			tokenGen += hdrKey + "=" + hdrVal
		}

		if tokenGen != "" {
			hdr[XPelTokGen{}.GetName()] = []string{tokenGen}
		}
	}
}

// setXNamespaceHeader is the shared core that writes the X-Pelican-Namespace header
// given an already-resolved collections URL (which may be empty).
func setXNamespaceHeader(hdr http.Header, collUrl string, bestNSAd NamespaceAd) {
	xPelicanNamespace := fmt.Sprintf("namespace=%s, require-token=%v", bestNSAd.Path, !bestNSAd.Caps.PublicReads)
	if collUrl != "" {
		xPelicanNamespace += fmt.Sprintf(", collections-url=%s", collUrl)
	}
	hdr[XPelNs{}.GetName()] = []string{xPelicanNamespace}
}

// SetXNamespaceHeader sets the X-Pelican-Namespace header on hdr, including information about
// the namespace and whether token auth is required for reading from it.  oAds (origin ads) are
// only used to compute the optional collections-url; callers without origin ads may pass nil.
func SetXNamespaceHeader(hdr http.Header, oAds []ServerAd, bestNSAd NamespaceAd) {
	var collUrl string
	// If the namespace or the origin does not allow directory listings, then we should not advertise a collections-url.
	for _, oAd := range oAds {
		if oAd.Caps.Listings && bestNSAd.Caps.Listings {
			if !bestNSAd.Caps.PublicReads && oAd.AuthURL != (url.URL{}) {
				collUrl = oAd.AuthURL.String()
				break
			} else {
				collUrl = oAd.URL.String()
				break
			}
		}
	}
	setXNamespaceHeader(hdr, collUrl, bestNSAd)
}

// SetXNamespaceHeaderWithCollections sets the X-Pelican-Namespace header using an explicit
// collections URL rather than deriving one from origin ads.  Used by a server that is itself
// the collections endpoint for the namespace.  The collections URL is only advertised when
// the namespace permits listings.
func SetXNamespaceHeaderWithCollections(hdr http.Header, collUrl string, bestNSAd NamespaceAd) {
	if !bestNSAd.Caps.Listings {
		collUrl = ""
	}
	setXNamespaceHeader(hdr, collUrl, bestNSAd)
}

// nsPathCoversReq reports whether the namespace path nsBase covers the request
// path reqPath, comparing at "/" segment boundaries rather than as raw byte
// prefixes: /foo covers /foo and /foo/bar, but not /foobar.
//
// reqPath must carry a trailing "/", and nsBase must have had one trailing "/"
// removed -- which is not the same as nsBase having none, since a stored path
// written "/foo//" still ends in a slash after the trim.  That case stays
// correct: the boundary check below then demands a second "/" in reqPath,
// which is exactly what comparing against the concatenated "/foo//" asked for.
// LongestNSMatchIndex normalizes each side once, so that scanning a whole
// federation's worth of candidate ads adds no allocations of its own.
func nsPathCoversReq(reqPath, nsBase string) bool {
	// The "/" at the boundary is what separates a child path from a sibling
	// whose name merely starts the same.  The length test keeps that index in
	// range, and rejects most non-matches before the string comparison.
	return len(reqPath) > len(nsBase) &&
		reqPath[len(nsBase)] == '/' &&
		strings.HasPrefix(reqPath, nsBase)
}

// LongestNSMatchIndex returns the index into namespaceAds of the ad whose path
// is the longest logical prefix of reqPath, or -1 if no ad matches.  Ties go to
// the earliest ad in the slice, matching LongestNSMatch's long-standing
// behavior.
//
// The number of allocations does not grow with len(namespaceAds): the trailing
// "/" each path is compared with is accounted for by index arithmetic instead
// of being concatenated onto every candidate.  That matters because the
// director calls this once per advertised server on every redirect, so the
// per-candidate allocation the previous implementation made scaled with the
// size of the federation.
func LongestNSMatchIndex(reqPath string, namespaceAds []NamespaceAd) int {
	// Normalize incoming path if needed --> adding the trailing / makes
	// basic prefix matching safer.  The director's getAdsForPath has already
	// done this before its per-server loop, so the concatenation here does not
	// land on the hot path.
	if !strings.HasSuffix(reqPath, "/") {
		reqPath += "/"
	}

	best := -1
	bestLen := -1
	for i := range namespaceAds {
		// TrimSuffix returns a substring, so this costs nothing.
		nsBase := strings.TrimSuffix(namespaceAds[i].Path, "/")
		// Skip candidates that cannot beat the incumbent before comparing any
		// bytes.  Two equal-length prefixes of one reqPath are necessarily the
		// same string, so `<=` is what keeps the first ad of a tie.
		if len(nsBase) <= bestLen {
			continue
		}
		if !nsPathCoversReq(reqPath, nsBase) {
			continue
		}
		best, bestLen = i, len(nsBase)
	}
	return best
}

// LongestNSMatch returns the namespace ad whose path is the longest logical prefix of reqPath.
// For example, for path `/foo/bar/baz` and namespace ads `/foo` & `/foo/bar`, it returns the
// ad for `/foo/bar`.  Returns nil if no ad matches.
//
// The returned ad is a shallow copy: its top-level fields are detached from
// the input, but the embedded Generation and Issuer slices still alias the
// caller's slice -- on the director, live TTL-cache memory read concurrently
// by other goroutines.  Do not mutate through those slices; copy them first.
// Callers on a hot path that only need to read the winning ad should use
// LongestNSMatchIndex, which makes no copy at all.
func LongestNSMatch(reqPath string, namespaceAds []NamespaceAd) *NamespaceAd {
	idx := LongestNSMatchIndex(reqPath, namespaceAds)
	if idx < 0 {
		return nil
	}
	bestNamespace := namespaceAds[idx]
	return &bestNamespace
}

func NewRedirectInfoFromIP(ipAddr string) *RedirectInfo {
	return &RedirectInfo{
		ClientInfo: ClientRedirectInfo{
			IpAddr: ipAddr,
		},
		ServersInfo: map[string]*ServerRedirectInfo{},
	}
}

const (
	OAuthStrategy StrategyType = "OAuth2"
	VaultStrategy StrategyType = "Vault"
)

const (
	// SortType for server ad sorting algorithms
	DistanceType        SortType = "distance"
	DistanceAndLoadType SortType = "distanceAndLoad"
	RandomType          SortType = "random"
	AdaptiveType        SortType = "adaptive"

	AdAfterFalse   AdAfter = 0 // The ad was *not* generated after the compared one
	AdAfterTrue    AdAfter = 1 // The ad was generated after the compared one
	AdAfterUnknown AdAfter = 2 // One of the ads in the comparison is missing necessary attributes to determine when it was generated
)

func (st SortType) String() string {
	return string(st)
}

func IsValidStrategy(strategy string) bool {
	switch StrategyType(strategy) {
	case OAuthStrategy, VaultStrategy:
		return true
	default:
		return false
	}
}

// Return the version of the `ad`
//
// Getter for ServerAdBase to fulfill the ServerBaseAdInterface
func (ad ServerBaseAd) GetVersion() string {
	return ad.Version
}

// Return the instance ID of the `ad`
//
// Getter for ServerAdBase to fulfill the ServerBaseAdInterface
func (ad ServerBaseAd) GetInstanceID() string {
	return ad.InstanceID
}

// Return the generation ID of the `ad`
//
// Getter for ServerAdBase to fulfill the ServerBaseAdInterface
func (ad ServerBaseAd) GetGenerationID() uint64 {
	return ad.GenerationID
}

// Return the start time of the `ad`
//
// Getter for ServerAdBase to fulfill the ServerBaseAdInterface
func (ad ServerBaseAd) GetStartTime() int64 {
	return ad.StartTime
}

// Return the name of the `ad`
//
// Getter for ServerAdBase to fulfill the ServerBaseAdInterface
func (ad ServerBaseAd) GetName() string {
	return ad.Name
}

// Return the ad's expiration time
//
// Getter for ServerAdBase to fulfill the ServerBaseAdInterface
func (ad ServerBaseAd) GetExpiration() time.Time {
	return ad.Expiration
}

// Returns true if `ad` was generated after `other`,
func (ad *ServerBaseAd) After(other ServerBaseAdInterface) AdAfter {
	// An interface value is nil only if both the type and value are nil.
	// A typed-nil value (e.g. (*DirectorAd)(nil)) is not nil, and it will
	// cause a panic if we try to access its methods.
	// So we use reflection to check if the underlying value is nil.
	if other == nil || (reflect.ValueOf(other).Kind() == reflect.Pointer && reflect.ValueOf(other).IsNil()) {
		return AdAfterUnknown
	}

	// Handle the error condition -- the ad names must match.
	if ad.Name != other.GetName() {
		return AdAfterUnknown
	}

	// Next, see if there's any ad metadata missing or unset.
	if ad.StartTime == 0 || other.GetStartTime() == 0 {
		return AdAfterUnknown
	}
	if ad.InstanceID == "" || other.GetInstanceID() == "" {
		return AdAfterUnknown
	}
	if ad.GenerationID == 0 || other.GetGenerationID() == 0 {
		return AdAfterUnknown
	}

	// We've determined the two ads are from a server with the
	// same name.  However, if the server had restarted recently,
	// they might be from distinct instances of that server (e.g.,
	// different PIDs on the same host).  Detect that by looking at
	// the start time and the randomly-generated instance ID.
	if ad.StartTime > other.GetStartTime() {
		return AdAfterTrue
	} else if ad.StartTime < other.GetStartTime() {
		return AdAfterFalse
	} else if ad.InstanceID > other.GetInstanceID() {
		return AdAfterTrue
	} else if ad.InstanceID < other.GetInstanceID() {
		return AdAfterFalse
	}

	// The ads were generated by the same process; compare the monotonically
	// increasing counter!
	if ad.GenerationID > other.GetGenerationID() {
		return AdAfterTrue
	}
	return AdAfterFalse
}

// Set the common defaults for the server ad
//
// Defaults include the generation and instance IDs, allowing
// remote services to determine "when" the ad was generated
func (ad *ServerBaseAd) Initialize(name string) {
	ad.Name = name
	instanceID, startTime := getInstanceID()
	ad.InstanceID = instanceID
	ad.StartTime = startTime
	ad.GenerationID = generationID.Add(1) + 1
	adLifetime := param.Server_AdLifetime.GetDuration()
	// Not all unit tests initialize the config, meaning adLifetime
	// may be 0.
	if adLifetime == 0 {
		adLifetime = 15 * time.Minute
	}
	ad.Expiration = time.Now().Add(adLifetime)
	ad.Version = version.GetVersion()
}

// Copy the base attributes from a given `other` ad to `ad`
func (ad *ServerBaseAd) CopyFrom(other ServerBaseAdInterface) {
	ad.Name = other.GetName()
	ad.InstanceID = other.GetInstanceID()
	ad.StartTime = other.GetStartTime()
	ad.GenerationID = other.GetGenerationID()
	ad.Version = other.GetVersion()
	ad.Expiration = other.GetExpiration()
}

// Various getters

func (ad *ServerAd) MarshalJSON() ([]byte, error) {
	type Alias ServerAd
	return json.Marshal(&struct {
		AuthURL   string `json:"auth_url"`
		BrokerURL string `json:"broker_url"`
		URL       string `json:"url"`
		WebURL    string `json:"web_url"`
		*Alias
	}{
		AuthURL:   ad.AuthURL.String(),
		BrokerURL: ad.BrokerURL.String(),
		URL:       ad.URL.String(),
		WebURL:    ad.WebURL.String(),
		Alias:     (*Alias)(ad),
	})
}

func (ad *Advertisement) SetIOLoad(load float64) {
	ad.Lock()
	defer ad.Unlock()
	ad.IOLoad = load
}

func (ad *Advertisement) GetIOLoad() float64 {
	ad.RLock()
	defer ad.RUnlock()
	return ad.IOLoad
}

func ServerAdsToServerNameURL(ads []ServerAd) (output string) {
	for _, ad := range ads {
		output += ad.Name + ":" + ad.URL.String() + "\n"
	}
	return
}

// Reset the state of the server ad tracking for the process
//
// Will cause newly-generated server ads to appear to be from a new process.
// Intended for unit tests; is not thread-safe
func Reset() {
	instanceOnce = sync.Once{}
}

// Get the "instance ID" of the running process
//
// The instance ID is a randomly-generated UUID, hex-encoded, identifying
// the currently-running process.  The intent is external entities (i.e.,
// the director), can differentiate between different server instances with
// the same name by seeing if they claim to have different instance IDs.
func getInstanceID() (string, int64) {
	instanceOnce.Do(func() {
		instanceID = uuid.New().String()
		startTime = time.Now().Unix()
	})

	return instanceID, startTime
}
