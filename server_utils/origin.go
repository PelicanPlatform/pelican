/***************************************************************
*
* Copyright (C) 2024, Pelican Project, Morgridge Institute for Research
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

package server_utils

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/mitchellh/mapstructure"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/viper"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/utils"
)

var originExports []OriginExport

type (
	// TODO: pull storage-specific fields into a separate struct and mixin
	OriginExport struct {
		StoragePrefix    string   `json:"storagePrefix"`
		FederationPrefix string   `json:"federationPrefix"`
		IssuerUrls       []string `json:"issuerUrls"`

		// Export fields specific to S3 backend. Other things like
		// S3ServiceUrl, S3Region, etc are kept top-level in the config
		S3Bucket        string `json:"s3Bucket,omitempty"`
		S3AccessKeyfile string `json:"s3AccessKeyfile,omitempty"`
		S3SecretKeyfile string `json:"s3SecretKeyfile,omitempty"`

		// Export fields specific to Globus backend
		GlobusCollectionID   string `json:"globusCollectionID,omitempty"`
		GlobusCollectionName string `json:"globusCollectionName,omitempty"`

		// Capabilities for the export
		Capabilities     server_structs.Capabilities `json:"capabilities"`
		SentinelLocation string                      `json:"sentinelLocation"`

		// AuthorizationTemplates are per-export authorization rules.
		// When set, these override the global Issuer.AuthorizationTemplates
		// for this export's namespace.
		AuthorizationTemplates []interface{} `json:"authorizationTemplates,omitempty" mapstructure:"authorizationtemplates" yaml:"AuthorizationTemplates"`

		// IssuerJwks is an optional path to a JWKS file whose public keys
		// are merged into the per-namespace JWKS endpoint alongside the
		// server's exported public key set.
		IssuerJwks string `json:"issuerJwks,omitempty" mapstructure:"issuerjwks" yaml:"IssuerJwks"`

		// Metadata holds per-export overrides for the object-commit publisher.
		// When unset, the origin-wide Origin.Metadata.* settings apply.
		Metadata *OriginExportMetadata `json:"metadata,omitempty" mapstructure:"metadata" yaml:"Metadata"`

		// Archive, when set, declares that the export's storage holds objects
		// whose data may be nearline: present, but needing to be recalled
		// from an archive tier before it can be read.
		Archive *OriginExportArchive `json:"archive,omitempty" mapstructure:"archive" yaml:"Archive"`
	}

	// OriginExportArchive configures an export backed by archival storage.
	// Its presence turns on locality reporting and the staging API; see
	// docs/archival-storage-design.md.  Zero values take the defaults the
	// archive service documents; a zero MaxPinned* quota means no limit.
	OriginExportArchive struct {
		// DefaultPinLifetime is how long a staged object stays pinned
		// online when the request does not say.
		DefaultPinLifetime time.Duration `json:"defaultPinLifetime,omitempty" mapstructure:"defaultpinlifetime" yaml:"DefaultPinLifetime"`
		// MaxPinLifetime caps the pin lifetime a request may ask for.
		MaxPinLifetime time.Duration `json:"maxPinLifetime,omitempty" mapstructure:"maxpinlifetime" yaml:"MaxPinLifetime"`
		// MaxFilesPerRequest caps the files in one stage request.
		MaxFilesPerRequest int `json:"maxFilesPerRequest,omitempty" mapstructure:"maxfilesperrequest" yaml:"MaxFilesPerRequest"`
		// MaxPinnedBytesPerUser caps the bytes one user may have
		// pinned or awaiting recall.
		MaxPinnedBytesPerUser ByteSize `json:"maxPinnedBytesPerUser,omitempty" mapstructure:"maxpinnedbytesperuser" yaml:"MaxPinnedBytesPerUser"`
		// MaxPinnedObjectsPerUser is the same limit, in objects.
		MaxPinnedObjectsPerUser int64 `json:"maxPinnedObjectsPerUser,omitempty" mapstructure:"maxpinnedobjectsperuser" yaml:"MaxPinnedObjectsPerUser"`
		// MaxPinnedBytes caps the bytes pinned by all users together,
		// counting an object several users pin once.
		MaxPinnedBytes ByteSize `json:"maxPinnedBytes,omitempty" mapstructure:"maxpinnedbytes" yaml:"MaxPinnedBytes"`
		// DisableRecallOnRead ignores a GET's request to recall its object.
		DisableRecallOnRead bool `json:"disableRecallOnRead,omitempty" mapstructure:"disablerecallonread" yaml:"DisableRecallOnRead"`
		// Hints are passed to the backend with every recall, beneath any
		// the request supplies.  The S3 backend acts only on
		// pelican.restoreTier and ignores the rest.
		Hints map[string]string `json:"hints,omitempty" mapstructure:"hints" yaml:"Hints"`
		// S3 holds settings for exports whose storage type is s3v2.
		S3 OriginExportArchiveS3 `json:"s3,omitempty" mapstructure:"s3" yaml:"S3"`
		// TapeREST, when set on an httpsv2 export, recalls objects through
		// the upstream server's own WLCG Tape REST API, so that the
		// upstream's online tier holds staged objects.  Without it, an
		// httpsv2 export's archive is origin-buffered.
		TapeREST *OriginExportArchiveTapeREST `json:"tapeREST,omitempty" mapstructure:"taperest" yaml:"TapeREST"`
	}

	// OriginExportArchiveTapeREST configures recalls through an upstream
	// tape system's WLCG Tape REST API, such as dCache's, EOS+CTA's or
	// StoRM's.
	OriginExportArchiveTapeREST struct {
		// DiscoveryUrl is the URL of the upstream's Tape REST discovery
		// document.  By default it is /.well-known/wlcg-tape-rest-api on the
		// host of Origin.HttpServiceUrl.
		DiscoveryUrl string `json:"discoveryUrl,omitempty" mapstructure:"discoveryurl" yaml:"DiscoveryUrl"`
		// PathPrefix is the path by which the upstream's Tape REST API knows
		// the export's StoragePrefix.  By default it is the path of the
		// export's objects in their URLs: the path of
		// Origin.HttpServiceUrl followed by the StoragePrefix.
		PathPrefix string `json:"pathPrefix,omitempty" mapstructure:"pathprefix" yaml:"PathPrefix"`
		// TokenFile, or the OAuth2 client of OAuth2ClientID, is the
		// origin's credential for the upstream's Tape REST API alone,
		// which must grant storage.stage.  When neither is set, the
		// export's read credential (Origin.HttpAuthTokenFile or
		// Origin.HttpAuthOAuth2ClientID) is used for both.  A separate
		// one lets reads use a credential that cannot stage, so that no
		// read can make the upstream stage an object.
		TokenFile string `json:"tokenFile,omitempty" mapstructure:"tokenfile" yaml:"TokenFile"`
		// OAuth2ClientID, OAuth2ClientSecretFile and OAuth2Issuer get the
		// staging credential from an OAuth2 issuer, with the client
		// credentials grant, as Origin.HttpAuthOAuth2* do for reads.
		OAuth2ClientID         string `json:"oauth2ClientID,omitempty" mapstructure:"oauth2clientid" yaml:"OAuth2ClientID"`
		OAuth2ClientSecretFile string `json:"oauth2ClientSecretFile,omitempty" mapstructure:"oauth2clientsecretfile" yaml:"OAuth2ClientSecretFile"`
		OAuth2Issuer           string `json:"oauth2Issuer,omitempty" mapstructure:"oauth2issuer" yaml:"OAuth2Issuer"`
	}

	// OriginExportArchiveS3 configures recalls from S3 archive storage
	// classes.
	OriginExportArchiveS3 struct {
		// RestoreTier is the restore tier used when a request names none:
		// Bulk, Standard or Expedited.
		RestoreTier string `json:"restoreTier,omitempty" mapstructure:"restoretier" yaml:"RestoreTier"`
		// AllowedRestoreTiers lists the tiers a request may name.  Faster
		// tiers cost more, so by default only RestoreTier is allowed.
		AllowedRestoreTiers []string `json:"allowedRestoreTiers,omitempty" mapstructure:"allowedrestoretiers" yaml:"AllowedRestoreTiers"`
	}

	// ByteSize is a number of bytes, written in configuration as an integer
	// or with a suffix such as "10GB"; see utils.ParseBytes.
	ByteSize uint64

	// OriginExportMetadata is the per-export override block for Origin.Metadata.*
	// settings that are namespace-scoped. Concurrency / rate-limit / batcher
	// knobs remain origin-wide because they describe shared resources
	// (worker pool, token bucket, write-behind goroutine).
	OriginExportMetadata struct {
		// Webhook publisher overrides.
		Enabled  *bool  `json:"enabled,omitempty" mapstructure:"enabled" yaml:"Enabled"`
		Endpoint string `json:"endpoint,omitempty" mapstructure:"endpoint" yaml:"Endpoint"`
		Mode     string `json:"mode,omitempty" mapstructure:"mode" yaml:"Mode"`

		// Local object-metadata tracking overrides. nil = inherit
		// the corresponding origin-wide default.
		TrackAccess          *bool `json:"trackAccess,omitempty" mapstructure:"trackaccess" yaml:"TrackAccess"`
		TrackExtra           *bool `json:"trackExtra,omitempty" mapstructure:"trackextra" yaml:"TrackExtra"`
		HistoryRetentionDays *int  `json:"historyRetentionDays,omitempty" mapstructure:"historyretentiondays" yaml:"HistoryRetentionDays"`
	}
)

var (
	ErrInvalidOriginConfig        = errors.New("invalid origin configuration")
	WarnExportVolumes      string = "Using ExportVolumes from the command line (-v), from env vars or in your config causes Pelican to ignore exports " +
		"configured via 'Origin.Exports' configuration. " +
		"However, namespaces exported this way will inherit the Origin.Enable* settings from your configuration file. " +
		"For finer-grained control of each export, please configure them in your pelican.yaml file via 'Origin.Exports'"
)

/*
A decoder hook we can pass to viper.Unmarshal to convert a list of strings to a struct
with boolean fields. In this case, we're converting a string slice (flow) from yaml:

	Exports:
	  Capabilities: ["PublicReads", "Writes"]

to a struct like:

	ExportCapabilities{
		PublicReads: true,
		Writes: true,
		Listings: false,
	}

Here's a helpful tutorial on how to write these:
https://sagikazarmark.hu/blog/decoding-custom-formats-with-viper/
*/
func StringListToCapsHookFunc() mapstructure.DecodeHookFuncType {
	return func(
		from reflect.Type,
		to reflect.Type,
		data any,
	) (any, error) {
		// Check that data is a slice of empty interfaces
		if from.Kind() != reflect.Slice || from.Elem().Kind() != reflect.Interface {
			return data, nil
		}

		// Check that we're decoding to the appropriate struct type
		if to != reflect.TypeOf(server_structs.Capabilities{}) {
			return data, nil
		}

		// Convert the slice of interfaces to a slice of strings
		interfaces := data.([]any)
		caps := make([]string, len(interfaces))
		for i, v := range interfaces {
			caps[i] = v.(string)
		}

		// Convert the string slice to ExportCapabilities struct
		exportCaps := server_structs.Capabilities{}
		for _, cap := range caps {
			switch cap {
			case "PublicReads":
				// If we set PublicReads to true, then we must also set Reads to true
				exportCaps.PublicReads = true
				exportCaps.Reads = true
			case "Writes":
				exportCaps.Writes = true
			case "Listings":
				exportCaps.Listings = true
			case "DirectReads":
				exportCaps.DirectReads = true
			case "Reads":
				exportCaps.Reads = true
			case "Copies":
				exportCaps.Copies = true
			default:
				return nil, errors.Errorf("unknown capability %v", cap)
			}
		}

		return exportCaps, nil
	}
}

// Decode the issuerUrls field in the Origin.Exports block
func IssuerUrlsHookFunc() mapstructure.DecodeHookFuncType {
	return func(
		from reflect.Type,
		to reflect.Type,
		data any,
	) (any, error) {
		if from.Kind() != reflect.Slice || from.Elem().Kind() != reflect.Interface {
			return data, nil
		}

		if to != reflect.TypeOf([]string{}) {
			return data, nil
		}

		interfaces := data.([]any)
		issuerUrls := make([]string, len(interfaces))
		for i, v := range interfaces {
			issuerUrl, ok := v.(string)
			if !ok {
				return nil, errors.Errorf("expected string but got %T", v)
			}
			issuerUrls[i] = issuerUrl
		}

		return issuerUrls, nil
	}
}

// A small convenience function for composing all the relevant decoder hooks
// needed to work with Origin.Exports config
func OriginExportsDecoderHook() mapstructure.DecodeHookFunc {
	return mapstructure.ComposeDecodeHookFunc(
		StringListToCapsHookFunc(),
		IssuerUrlsHookFunc(),
		mapstructure.StringToTimeDurationHookFunc(),
		ByteSizeHookFunc(),
	)
}

// ByteSizeHookFunc decodes a ByteSize from a string such as "10GB".
func ByteSizeHookFunc() mapstructure.DecodeHookFuncType {
	return func(from reflect.Type, to reflect.Type, data any) (any, error) {
		if to != reflect.TypeOf(ByteSize(0)) || from.Kind() != reflect.String {
			return data, nil
		}
		n, err := utils.ParseBytes(data.(string))
		if err != nil {
			return nil, errors.Wrapf(err, "invalid size %q", data)
		}
		return ByteSize(n), nil
	}
}

func logDetectedExportVolumes() {
	log.Infoln("Configuring exports from ExportVolumes passed via command line, via env vars, or via yaml")
	log.Warningln(WarnExportVolumes)
}

type exportVolume struct {
	storagePrefix    string
	federationPrefix string
}

type Origin interface {
	configureExports(Origin) ([]OriginExport, error)
	validateStoragePrefix(sPrefix string) error

	// handleVolumeMounts is primarily used for configuring exports from the -v flag
	handleVolumeMounts(Origin) error
	handleVolumeMountsExtra() error
	// handleExportsCfg is used for configuring exports from the Origin.Exports block
	handleExportsCfg(Origin) error
	handleExportsExtra() error
	// handleTopLevelCfg is used for configuring a single export from the top-level Origin.FederationPrefix and Origin.StoragePrefix
	handleTopLevelCfg(Origin) error
	handleTopLevelExtra() error
	// validateExports is used for validating the exports configured in the Origin.Exports block.
	// Whether or not the export is configured via the Origin.Exports block, we populate a list of OriginExports
	// internally
	validateExports(Origin) error
	// Validate Extra is passed the export and the number of exports so it can do things like
	// check if a certain field is required for a single export, whether an origin type supports
	// multiple exports.
	validateExtra(*OriginExport, int) error
	// If a single export is configured through non top-level means, we may be able to map some export-specific
	// fields to top-level config. This is useful for things like S3Bucket, S3AccessKeyfile, etc.
	mapSingleExtra()
	Type(Origin) server_structs.OriginStorageType
}

// Base origin struct that all other origin types will inherit from
type BaseOrigin struct {
	Exports []OriginExport
	oCaps   server_structs.Capabilities
}

func (b *BaseOrigin) Type(o Origin) server_structs.OriginStorageType {
	return o.Type(o)
}

// Populate the origin capabilities from the top-level config
// We may use these to define the capabilities of each export
// if they're not set at the export level
func (b *BaseOrigin) populateOriginCaps() {
	pubReads := param.Origin_EnablePublicReads.GetBool()
	b.oCaps = server_structs.Capabilities{
		PublicReads: pubReads,
		Writes:      param.Origin_EnableWrites.GetBool(),
		Listings:    param.Origin_EnableListings.GetBool(),
		Reads:       param.Origin_EnableReads.GetBool() || pubReads,
		DirectReads: param.Origin_EnableDirectReads.GetBool(),
		Copies:      !param.Origin_DisableCopies.GetBool() && param.Origin_EnableWrites.GetBool(),
	}

}

// Each origin may have different requirements for these functions. In the event they do,
// those functions should be overridden for the origin-specific struct in the corresponding origin file.
//
// If a particular doesn't override these, the base origin def will run and return nil.
// See interface methods for more info.
func (b *BaseOrigin) validateStoragePrefix(prefix string) error {
	return nil
}
func (b *BaseOrigin) handleVolumeMountsExtra() error {
	return nil
}
func (b *BaseOrigin) handleExportsExtra() error {
	return nil
}
func (b *BaseOrigin) handleTopLevelExtra() error {
	return nil
}
func (b *BaseOrigin) validateExtra(*OriginExport, int) error {
	return nil
}
func (b *BaseOrigin) mapSingleExtra() {}

// Remove the trailing '/' in the prefix, if it exists.
// If the prefix is '/', leave it alone.
func RemoveTrailingSlash(prefix string) string {
	result := prefix
	if prefix != "/" {
		result = strings.TrimSuffix(prefix, "/")
	}
	if result != prefix {
		// We log this as a warning because it may be a sign of a misconfiguration
		log.Warningf("Stripped trailing '/' from prefix '%s' before export", result)
	}
	return result
}

// validatePathLikePrefix validates basic structural requirements for any prefix that gets treated
// like a POSIX filepath -- it must be non-empty, start with '/', and not contain characters that
// carry special meaning in POSIX filepaths or URLs. This is shared between federation prefix and
// storage prefix validation, while the former adds reserved-namespace restrictions on top of it.
func validatePathLikePrefix(prefix string) error {
	if len(prefix) == 0 {
		return errors.Errorf("prefix '%s' is empty", prefix)
	}

	if !strings.HasPrefix(prefix, "/") {
		return errors.Wrapf(ErrInvalidOriginConfig, "prefix %s must begin with '/'", prefix)
	}

	// We're cautious about characters that carry meaning in POSIX filepaths or in URLs
	illegalChars := []string{"//", "./", "..", "~", "$", "*", `\`, "?", "#", "%"}
	for _, char := range illegalChars {
		if strings.Contains(prefix, char) {
			return errors.Wrapf(ErrInvalidOriginConfig, "prefix %s contains invalid character %s", prefix, char)
		}
	}

	return nil
}

// Since Federation Prefixes get treated like POSIX filepaths by XRootD and other services, we need to
// validate them to ensure funky things don't ensue.
// Note that this isn't a part of the origin interface because it's not meant to be overridden -- _every_ origin
// should validate federation prefixes the same way because this is a property of the federation.
func validateFederationPrefix(prefix string) error {
	if err := validatePathLikePrefix(prefix); err != nil {
		return err
	}

	if server_structs.IsCacheNS(prefix) || server_structs.IsOriginNS(prefix) {
		return errors.Wrapf(ErrInvalidOriginConfig, "prefix %s is a reserved prefix for cache/origin server registration", prefix)
	}

	illegalPrefixes := []string{"/pelican", "/view", "/api", "/.well-known"}
	for _, illegalPrefix := range illegalPrefixes {
		if prefix == illegalPrefix || strings.HasPrefix(prefix, illegalPrefix+"/") {
			return errors.Wrapf(ErrInvalidOriginConfig, "prefix '%s' is a reserved prefix and cannot be registered to your Origin", prefix)
		}
	}

	return nil
}

// handleIssuersIfNeeded checks if the export has any issuer URLs configured. If not, it attempts to
// configure one using the server's issuer URL (which may also be the server's external web URL -- see
// config.GetServerIssuerURL()). Not all exports require an issuer, so we skip configuration if the
// origin doesn't require one (e.g. public reads or no writes).
//
// When the embedded OIDC issuer is enabled (Origin.EnableIssuer=true, IssuerMode=embedded),
// each export receives a per-namespace issuer URL of the form:
//
//	<externalWebUrl>/api/v1.0/issuer/ns/<federationPrefix>
//
// This ensures that each namespace has its own OIDC issuer with isolated clients and tokens.
func handleIssuersIfNeeded(exports []OriginExport) error {
	embeddedIssuer := EmbeddedIssuerEnabled()

	for i, export := range exports {
		// If the export doesn't have any issuers in its list, attempt to configure one using the default
		// server issuer. Generally we shouldn't _require_ an issuer as some exports may be truly public
		// and not require any auth
		if len(export.IssuerUrls) == 0 && ((export.Capabilities.Reads && !export.Capabilities.PublicReads) || export.Capabilities.Writes) {
			if embeddedIssuer {
				// Per-namespace issuer URLs are always rooted at Server_ExternalWebUrl,
				// not GetServerIssuerURL(). In co-located mode (origin + director in
				// one process) GetServerIssuerURL() returns a sub-path like
				// <externalWebUrl>/api/v1.0/origin, but the embedded issuer serves
				// OIDC discovery at <externalWebUrl>/api/v1.0/issuer/ns/<prefix>.
				nsIssuerUrl := embeddedIssuerURL(export.FederationPrefix)
				log.Infof("The export for '%s' has no configured Issuer URLs. Using per-namespace issuer URL '%s'.",
					export.FederationPrefix, nsIssuerUrl)
				exports[i].IssuerUrls = append(exports[i].IssuerUrls, nsIssuerUrl)
			} else {
				serverIssuerUrl, err := config.GetServerIssuerURL()
				if err != nil {
					return errors.Wrap(err, "failed to deduce server's issuer URL while assigning default issuer URL to exports")
				}
				if serverIssuerUrl == "" {
					return errors.Errorf("failed to deduce server's issuer URL while assigning default issuer URL to exports. Is '%s' set?", param.Server_IssuerUrl.GetName())
				}
				log.Warningf("The export for '%s' has no configured Issuer URLs. Using the server's issuer URL '%s' as the default.",
					export.FederationPrefix, serverIssuerUrl)
				exports[i].IssuerUrls = append(exports[i].IssuerUrls, serverIssuerUrl)
			}
		}
	}

	return nil
}

// Handle volume mounts passed via -v. These types of exports take precedence over
// any configured via Origin.Exports or Origin.FederationPrefix/Origin.StoragePrefix
func (b *BaseOrigin) handleVolumeMounts(o Origin) (err error) {
	// Nothing to do here if there are no configured volume mounts
	if len(param.Origin_ExportVolumes.GetStringSlice()) == 0 {
		return
	}

	logDetectedExportVolumes()
	volumes := getVolumes()
	if len(volumes) == 0 {
		return
	}

	tmpExports := make([]OriginExport, len(volumes))
	for idx, v := range volumes {
		// Volume mounts don't have a way to set individual capabilities,
		// so we'll use the top-level configs
		tmpExports[idx] = OriginExport{
			StoragePrefix:    v.storagePrefix,
			FederationPrefix: v.federationPrefix,
			Capabilities:     b.oCaps,
		}
	}
	b.Exports = append(b.Exports, tmpExports...)

	// invoke the incoming origin's handleVolumeMountsExtra method
	return o.handleVolumeMountsExtra()
}

// Handle exports configured directly via Origin.FederationPrefix and Origin.StoragePrefix (and others)
// This takes lowest precedence of the configuration mechanisms
func (b *BaseOrigin) handleTopLevelCfg(o Origin) (err error) {
	// If we find an Origin.Exports block or Origin.ExportVolumes, we'll ignore the top-level Origin.FederationPrefix and
	// Origin.StoragePrefix. In fact, these values may be overridden (if set) in the event len(Origin.Exports) == 1
	if param.Origin_Exports.IsSet() || len(param.Origin_ExportVolumes.GetStringSlice()) > 0 {
		return nil
	}

	log.Infoln("Configuring single-export origin using top-level config from Origin.FederationPrefix and Origin.StoragePrefix")

	sPrefix := param.Origin_StoragePrefix.GetString()
	fPrefix := param.Origin_FederationPrefix.GetString()
	e := OriginExport{
		FederationPrefix: fPrefix,
		StoragePrefix:    sPrefix,
		Capabilities:     b.oCaps,
	}

	b.Exports = append(b.Exports, e)

	// invoke the incoming origin's handleTopLevelExtra methods
	return o.handleTopLevelExtra()
}

// Handle exports from the Origin.Exports block. This is the preferred way to do it, and hopefully
// we can get rid of the others someday!
func (b *BaseOrigin) handleExportsCfg(o Origin) error {
	if !param.Origin_Exports.IsSet() || len(param.Origin_ExportVolumes.GetStringSlice()) > 0 {
		return nil
	}

	log.Infoln("Configuring multi-exports from Origin.Exports block in config file")
	var tmpExports []OriginExport
	if err := viper.UnmarshalKey(param.Origin_Exports.GetName(), &tmpExports, viper.DecodeHook(OriginExportsDecoderHook())); err != nil {
		return errors.Wrap(err, "unable to parse the Origin.Exports configuration")
	}
	if len(tmpExports) == 0 {
		return errors.New("Origin.Exports is defined, but no exports were found")
	}

	b.Exports = append(b.Exports, tmpExports...)

	// invoke the incoming origin's handleExportsExtra method
	return o.handleExportsExtra()
}

// Validate the exports in the constructed []OriginExport slice. This is the last step before we
// return the exports to the caller.
func (b *BaseOrigin) validateExports(o Origin) (err error) {
	if len(b.Exports) == 0 {
		return errors.New("no exports configured")
	}

	// An XRootD-backed Globus origin represents a single collection, though it may
	// export several paths within it.
	if o.Type(o) == server_structs.OriginStorageGlobus {
		for _, e := range b.Exports[1:] {
			if e.GlobusCollectionID != b.Exports[0].GlobusCollectionID {
				return errors.Errorf("all exports of a globus origin must use the same GlobusCollectionID, but '%s' uses '%s' and '%s' uses '%s'",
					b.Exports[0].FederationPrefix, b.Exports[0].GlobusCollectionID, e.FederationPrefix, e.GlobusCollectionID)
			}
		}
	}

	if err = handleIssuersIfNeeded(b.Exports); err != nil {
		return errors.Wrap(err, "failed to validate export issuer URLs")
	}

	publicReadsFound := false
	privateReadsFound := false

	// Note that we assume we've already populated the origin export list
	for i := range b.Exports { // validateExtra may update some parts of the export, so we need the index.
		e := &b.Exports[i]

		// strip the trailing '/' so that "/prefix" and "/prefix/" are treated identically
		e.FederationPrefix = RemoveTrailingSlash(e.FederationPrefix)

		// all fed prefixes are validated the same way -- no way to override this one!
		if err = validateFederationPrefix(e.FederationPrefix); err != nil {
			return
		}
		// validateStoragePrefix may be overridden by each origin type
		if err = o.validateStoragePrefix(e.StoragePrefix); err != nil {
			return
		}

		// Validate the extra fields for the origin type
		err = o.validateExtra(e, len(b.Exports))
		if err != nil {
			return
		}

		if err = validateArchive(e, o.Type(o)); err != nil {
			return
		}

		// Auto-enable the Copies capability for exports that support Writes,
		// unless the administrator has explicitly disabled this behavior.
		if e.Capabilities.Writes && !e.Capabilities.Copies && !param.Origin_DisableCopies.GetBool() {
			e.Capabilities.Copies = true
		}

		if e.Capabilities.PublicReads {
			publicReadsFound = true
		} else if e.Capabilities.Reads {
			privateReadsFound = true
		}

		if param.Origin_DisableDirectClients.GetBool() {
			// If the Origin specifies it does not allow direct client access, we require that the exports
			// all have the same read capabilities, either public or private, but not both.
			if publicReadsFound && privateReadsFound {
				return errors.Errorf("config param '%s' is set to true, the exports have both 'PublicReads' and 'Reads' capabilities. These are incompatible",
					param.Origin_DisableDirectClients.GetName())
			}
			// If the Origin specifies it does not allow direct client access, we require that no export
			// sets Capabilities.DirectReads to true. This is a safeguard against misconfiguration.
			if e.Capabilities.DirectReads {
				return errors.Errorf("config param '%s' is set to true, but one or more exports include the 'DirectReads' capability. These are incompatible",
					param.Origin_DisableDirectClients.GetName())
			}

			if e.Capabilities.Writes {
				return errors.Errorf("config param '%s' is set to true, but one or more exports include the 'Writes' capability. These are incompatible",
					param.Origin_DisableDirectClients.GetName())
			}

			if e.Capabilities.Listings {
				return errors.Errorf("config param '%s' is set to true, but one or more exports include the 'Listings' capability. These are incompatible",
					param.Origin_DisableDirectClients.GetName())
			}
		}
	}

	return nil
}

// If we have one export, we may need to set top-level configs (which are mostly deprecated or headed that way), e.g.
// S3Bucket, S3AccessKeyfile, etc.
func (b *BaseOrigin) mapSingleExportIfNeeded(o Origin) {
	if len(b.Exports) != 1 {
		return
	}

	export := b.Exports[0]

	// Map prefixes
	if err := param.Origin_FederationPrefix.Set(export.FederationPrefix); err != nil {
		log.Warningf("Failed to set %s: %v", param.Origin_FederationPrefix.GetName(), err)
	}
	if err := param.Origin_StoragePrefix.Set(export.StoragePrefix); err != nil {
		log.Warningf("Failed to set %s: %v", param.Origin_StoragePrefix.GetName(), err)
	}

	// Map capabilities
	if err := param.Origin_EnablePublicReads.Set(export.Capabilities.PublicReads); err != nil {
		log.Warningf("Failed to set %s: %v", param.Origin_EnablePublicReads.GetName(), err)
	}
	if err := param.Origin_EnableReads.Set(export.Capabilities.Reads || export.Capabilities.PublicReads); err != nil {
		log.Warningf("Failed to set %s: %v", param.Origin_EnableReads.GetName(), err)
	}
	if err := param.Origin_EnableWrites.Set(export.Capabilities.Writes); err != nil {
		log.Warningf("Failed to set %s: %v", param.Origin_EnableWrites.GetName(), err)
	}
	if err := param.Origin_EnableListings.Set(export.Capabilities.Listings); err != nil {
		log.Warningf("Failed to set %s: %v", param.Origin_EnableListings.GetName(), err)
	}
	if err := param.Origin_EnableDirectReads.Set(export.Capabilities.DirectReads); err != nil {
		log.Warningf("Failed to set %s: %v", param.Origin_EnableDirectReads.GetName(), err)
	}
	if err := param.Origin_DisableCopies.Set(!export.Capabilities.Copies); err != nil {
		log.Warningf("Failed to set %s: %v", param.Origin_DisableCopies.GetName(), err)
	}

	// invoke the incoming origin's mapSingleExtra method
	o.mapSingleExtra()
}

// configureExports is the main driver for setting up exports for all different origin types.
// It defines the overall flow and steps required for configuring exports.
func (b *BaseOrigin) configureExports(o Origin) ([]OriginExport, error) {
	// Get the top-level origin caps
	b.populateOriginCaps()

	// Handle any volume mounts passed via -v
	if err := b.handleVolumeMounts(o); err != nil {
		return nil, err
	}

	// Handle anything set top-level in the Origin.XXX config
	if err := b.handleTopLevelCfg(o); err != nil {
		return nil, err
	}

	// Handle exports configured via Origin.Exports
	if err := b.handleExportsCfg(o); err != nil {
		return nil, err
	}

	if err := b.validateExports(o); err != nil {
		return nil, err
	}

	if len(b.Exports) == 0 {
		return nil, errors.New("no exports configured")
	}

	b.mapSingleExportIfNeeded(o)

	return b.Exports, nil
}

// EmbeddedIssuerEnabled reports whether the origin runs its built-in token
// issuer, which the web object browser signs in to.
func EmbeddedIssuerEnabled() bool {
	mode := param.Origin_IssuerMode.GetString()
	return param.Origin_EnableIssuer.GetBool() && (mode == "embedded" || mode == "")
}

// embeddedIssuerURL returns the URL the origin's built-in token issuer has for
// the namespace.
func embeddedIssuerURL(federationPrefix string) string {
	return param.Server_ExternalWebUrl.GetString() + "/api/v1.0/issuer/ns" + federationPrefix
}

// TrustsEmbeddedIssuer reports whether the export accepts tokens from the
// origin's built-in issuer. It does not when the issuer is off, when the export
// names only other issuers, or when it needs none because it allows nothing
// but public reads.
func (e OriginExport) TrustsEmbeddedIssuer() bool {
	return EmbeddedIssuerEnabled() && slices.Contains(e.IssuerUrls, embeddedIssuerURL(e.FederationPrefix))
}

// HasPublicReadExport reports whether any of the origin's exports allows
// public reads, i.e. whether an anonymous caller has anything to browse in the
// web object browser. An error reading the exports counts as "no".
func HasPublicReadExport() bool {
	exports, err := GetOriginExports()
	if err != nil {
		return false
	}
	for _, e := range exports {
		if e.Capabilities.PublicReads {
			return true
		}
	}
	return false
}

// GetOriginExports is the one-stop shop for parsing/configuring origin exports. It should only touch
// the yaml the first time it's called, and then return the in-memory value on subsequent calls.
func GetOriginExports() ([]OriginExport, error) {
	if originExports != nil {
		return originExports, nil
	}

	// This default also set in config.go, but duplicating it here makes testing a bit easier.
	viper.SetDefault("Origin.StorageType", "posix")
	storageType, err := server_structs.ParseOriginStorageType(param.Origin_StorageType.GetString())
	if err != nil {
		return originExports, err
	}

	// Determine origin type and instantiate the appropriate origin struct
	var origin Origin
	switch storageType {
	case server_structs.OriginStoragePosix:
		origin = &PosixOrigin{}
	case server_structs.OriginStoragePosixv2:
		origin = &Posixv2Origin{}
	case server_structs.OriginStorageSSH:
		origin = &SSHOrigin{}
	case server_structs.OriginStorageHTTPS:
		origin = &HTTPSOrigin{}
	case server_structs.OriginStorageS3:
		origin = &S3Origin{}
	case server_structs.OriginStorageGlobus:
		origin = &GlobusOrigin{}
	case server_structs.OriginStorageS3v2:
		origin = &S3v2Origin{}
	case server_structs.OriginStorageHTTPSv2:
		origin = &HTTPSv2Origin{}
	case server_structs.OriginStorageGlobusv2:
		origin = &Globusv2Origin{}
	case server_structs.OriginStoragePStore:
		origin = &PStoreOrigin{}
	case server_structs.OriginStoragePlugin:
		origin = &PluginOrigin{}
	case server_structs.OriginStorageXRoot:
		origin = &XRootOrigin{}
	default:
		return nil, errors.New("unsupported storage type")
	}

	// Configure the exports for the deduced origin type
	originExports, err = origin.configureExports(origin)
	if err != nil {
		return nil, errors.Wrap(ErrInvalidOriginConfig, err.Error())
	}

	return originExports, nil
}

// Parse the volumes passed via -v flag
func getVolumes() []exportVolume {
	volumes := param.Origin_ExportVolumes.GetStringSlice()
	exportVolumes := make([]exportVolume, len(volumes))
	for idx, volume := range volumes {
		// Perform validation of the namespace
		storagePrefix, federationPrefix := server_structs.ParseExportVolume(volume)

		exportVolumes[idx] = exportVolume{
			storagePrefix:    storagePrefix,
			federationPrefix: federationPrefix,
		}
	}
	return exportVolumes
}

// Given a parameter and a file path, validate the file. If the file does not exist
// or can't be read, return an error.
func validateFile(fPath string) error {
	// Check if the file exists
	info, err := os.Stat(fPath)
	if os.IsNotExist(err) {
		return errors.New("file does not exist")
	}

	// Check if the file is a regular file
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}

	// Check if the file is readable
	file, err := os.Open(fPath)
	if err != nil {
		return errors.Wrap(err, "unable to open file")
	}
	defer file.Close()

	return nil
}

// Generate a minimally scoped auth token that allows the origin
// to query itself for its sentinel file
func generateSentinelReadToken(resourceScope string) (string, error) {
	issuerUrl := param.Server_ExternalWebUrl.GetString()
	if issuerUrl == "" { // if both are empty, then error
		return "", errors.New("failed to create a sentinel check auth token because required configuration 'Server.ExternalWebUrl' is empty")
	}
	fTestTokenCfg := token.NewWLCGToken()
	fTestTokenCfg.Lifetime = time.Minute
	fTestTokenCfg.Issuer = issuerUrl
	fTestTokenCfg.Subject = "origin"
	fTestTokenCfg.Claims = map[string]string{"scope": fmt.Sprintf("storage.read:/%v", resourceScope)}
	// For self-tests, the audience is the server itself
	fTestTokenCfg.AddAudienceAny()

	// CreateToken also handles validation for us
	tok, err := fTestTokenCfg.CreateToken()
	if err != nil {
		return "", errors.Wrap(err, "failed to create sentinel check auth token")
	}

	return tok, nil
}

// Check the sentinel files from Origin.Exports
func CheckOriginSentinelLocations(exports []OriginExport) (ok bool, err error) {
	for _, export := range exports {
		if export.SentinelLocation != "" {
			log.Infof("Checking that sentinel object %v is present for federation prefix %s", export.SentinelLocation, export.FederationPrefix)
			sentinelPath := path.Clean(export.SentinelLocation)
			if path.Base(sentinelPath) != sentinelPath {
				return false, errors.Errorf("invalid SentinelLocation path for federation prefix %s, path must not contain a directory. Got %s", export.FederationPrefix, export.SentinelLocation)
			}

			fullPath := filepath.Join(export.FederationPrefix, sentinelPath)
			tkn, err := generateSentinelReadToken(sentinelPath)
			if err != nil {
				return false, errors.Wrap(err, "failed to generate self-auth token for sentinel object check")
			}

			sentinelUrl, err := url.JoinPath(param.Origin_Url.GetString(), fullPath)
			if err != nil {
				return false, errors.Wrapf(err, "unable fo form sentinel URL for Origin.Url %v, sentinel path %v", param.Origin_Url.GetString(), fullPath)
			}
			req, err := http.NewRequest(http.MethodGet, sentinelUrl, nil)
			if err != nil {
				return false, errors.Wrap(err, "failed to create GET request for sentinel object check")
			}
			req.Header.Set("Authorization", "Bearer "+tkn)

			client := http.Client{Transport: config.GetTransport()}
			resp, err := client.Do(req)
			if err != nil {
				return false, errors.Wrapf(err, "fail to open sentinel object %s for federation prefix %s.", export.SentinelLocation, export.FederationPrefix)
			}

			if resp.StatusCode != 200 {
				return false, errors.New(fmt.Sprintf("got non-200 response code %v when checking sentinel object %s for federation prefix %s", resp.StatusCode, export.SentinelLocation, export.FederationPrefix))
			}
		}
	}
	return true, nil
}

func ResetOriginExports() {
	originExports = nil
}

// NamespaceAdsFromExports converts an origin's exports into the namespace ads
// that describe them to the rest of the federation.
//
// Two callers depend on these being identical: the origin's advertisement to
// the director, and the X-Pelican-* token hints a standalone origin returns on
// its own responses (origin_serve.SetTokenHintHeaders), which are all a client
// has to go on when there is no director to ask. Keeping the construction in
// one place is what stops a standalone origin from describing its own
// namespaces differently than a federated one would.
func NamespaceAdsFromExports(exports []OriginExport) ([]server_structs.NamespaceAd, error) {
	nsAds := make([]server_structs.NamespaceAd, 0, len(exports))
	for _, export := range exports {
		// PublicReads implies reads
		reads := export.Capabilities.PublicReads || export.Capabilities.Reads

		// Set up issuer URLs for the namespace. Note that this uses a single
		// base path (the fed prefix) per issuer per export even if a single issuer
		// at the origin is configured for multiple prefixes. This is because we have
		// no global concept of issuers at the Director and we store this issuer info
		// per namespace. It doesn't currently make much sense to construct the full list
		// of potential base paths in this context.
		issuerUrls := make([]server_structs.TokenIssuer, len(export.IssuerUrls))
		for i, issUrlStr := range export.IssuerUrls {
			issUrl, err := url.Parse(issUrlStr)
			if err != nil {
				return nil, errors.Wrap(err, "unable to parse issuer url")
			}
			issuerUrls[i] = server_structs.TokenIssuer{
				IssuerUrl: *issUrl,
				BasePaths: []string{export.FederationPrefix},
			}
		}

		// Populate the struct for the namespace's "token generation" field
		// TODO: It's not clear what the intended difference/abstraction between the
		// "Generation" and the "Issuer" fields is... We should define these eventually
		var tokGen server_structs.TokenGen
		if len(issuerUrls) > 0 {
			tokGen.Strategy = server_structs.OAuthStrategy
			tokGen.MaxScopeDepth = 3
			tokGen.CredentialIssuer = issuerUrls[0].IssuerUrl
		}

		nsAds = append(nsAds, server_structs.NamespaceAd{
			Caps: server_structs.Capabilities{
				PublicReads: export.Capabilities.PublicReads,
				Reads:       reads,
				Writes:      export.Capabilities.Writes,
				Listings:    export.Capabilities.Listings,
				DirectReads: export.Capabilities.DirectReads,
				Copies:      export.Capabilities.Copies,
			},
			Path:       export.FederationPrefix,
			Generation: []server_structs.TokenGen{tokGen},
			Issuer:     issuerUrls,
		})
	}
	return nsAds, nil
}

// archiveStorageTypes are the storage types that can serve an export with an
// Archive block: those whose backend can tell an online object from a
// nearline one, and those the origin's storage cache can buffer.
//
// A storage plugin may or may not front an archive; whether it does is known
// only once it answers, so the origin checks its declaration when it starts
// (see docs/storage-plugin-design.md).
var archiveStorageTypes = []server_structs.OriginStorageType{
	server_structs.OriginStorageS3v2,
	server_structs.OriginStorageHTTPSv2,
	server_structs.OriginStorageGlobusv2,
	server_structs.OriginStoragePosixv2,
	server_structs.OriginStorageSSH,
	server_structs.OriginStoragePlugin,
}

// ArchiveIsOriginBuffered reports whether an export of the storage type with
// the given Archive block keeps its online copies itself, in the origin's
// storage cache, rather than relying on its storage's own online tier.  Such
// a source can always produce an object's bytes, but slowly, distantly or at
// a cost -- a remote server, a file system reached over SSH, or a network
// file system mounted on the origin -- so the origin copies an object only
// when it is staged.  An httpsv2 export whose archive is reached through the
// upstream's Tape REST API is not: the upstream's own online tier holds what
// it stages.
func ArchiveIsOriginBuffered(storageType server_structs.OriginStorageType, a *OriginExportArchive) bool {
	if a == nil || a.TapeREST != nil {
		return false
	}
	switch storageType {
	case server_structs.OriginStorageHTTPSv2, server_structs.OriginStorageGlobusv2,
		server_structs.OriginStoragePosixv2, server_structs.OriginStorageSSH:
		return true
	default:
		return false
	}
}

// prefixHolds reports whether the federation prefix prefix holds the path p.
func prefixHolds(prefix, p string) bool {
	prefix = strings.TrimSuffix(prefix, "/")
	return prefix == "" || p == prefix || strings.HasPrefix(p, prefix+"/")
}

// ArchiveUsesTapeREST reports whether an export of the storage type with the
// given Archive block recalls objects through its upstream's Tape REST API.
func ArchiveUsesTapeREST(storageType server_structs.OriginStorageType, a *OriginExportArchive) bool {
	return a != nil && a.TapeREST != nil && storageType == server_structs.OriginStorageHTTPSv2
}

// TapeRESTDiscoveryURL returns the URL of the Tape REST discovery document of
// an httpsv2 export's upstream: the configured one, or else the well-known
// one on the host of Origin.HttpServiceUrl.
func TapeRESTDiscoveryURL(t *OriginExportArchiveTapeREST) (string, error) {
	if t != nil && t.DiscoveryUrl != "" {
		u, err := url.Parse(t.DiscoveryUrl)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return "", errors.Errorf("Archive.TapeREST.DiscoveryUrl %q is not an http or https URL", t.DiscoveryUrl)
		}
		return u.String(), nil
	}
	u, err := url.Parse(param.Origin_HttpServiceUrl.GetString())
	if err != nil || u.Host == "" {
		return "", errors.Errorf("Origin.HttpServiceUrl %q is not a URL, so it names no host to find the Tape REST API on", param.Origin_HttpServiceUrl.GetString())
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/.well-known/wlcg-tape-rest-api"}).String(), nil
}

// HasStagingCredential reports whether the export has a credential for the
// upstream's Tape REST API apart from its read credential.
func (t *OriginExportArchiveTapeREST) HasStagingCredential() bool {
	return t != nil && (t.TokenFile != "" || t.OAuth2ClientID != "")
}

// TapeRESTPathPrefix returns the path by which an httpsv2 export's upstream
// knows its StoragePrefix; see OriginExportArchiveTapeREST.PathPrefix.
func TapeRESTPathPrefix(e *OriginExport) string {
	if e.Archive != nil && e.Archive.TapeREST != nil && e.Archive.TapeREST.PathPrefix != "" {
		return path.Clean("/" + e.Archive.TapeREST.PathPrefix)
	}
	base := ""
	if u, err := url.Parse(param.Origin_HttpServiceUrl.GetString()); err == nil {
		base = u.Path
	}
	return path.Join("/", base, e.StoragePrefix)
}

// validateArchive rejects an Archive block on an export whose storage cannot
// report where an object's data is.  Silently ignoring the block would leave
// an administrator believing nearline objects were being reported when they
// were not.
func validateArchive(e *OriginExport, storageType server_structs.OriginStorageType) error {
	if e.Archive == nil {
		return nil
	}
	if !slices.Contains(archiveStorageTypes, storageType) {
		return errors.Wrapf(ErrInvalidOriginConfig,
			"export %s has an Archive block, but storage type %q does not support archival storage (supported: %v)",
			e.FederationPrefix, storageType, archiveStorageTypes)
	}
	// The director tests an origin by writing an object under
	// MonitoringBaseNs and reading it straight back.  In an archive, that
	// object is nearline once written, and every test would send one more
	// to the archive.
	if storageType.SupportsSelfTest() && param.Origin_DirectorTest.GetBool() && prefixHolds(e.FederationPrefix, MonitoringBaseNs) {
		return errors.Wrapf(ErrInvalidOriginConfig,
			"export %s has an Archive block and holds %s, where the director writes its test objects; export a narrower prefix or set %s to false",
			e.FederationPrefix, MonitoringBaseNs, param.Origin_DirectorTest.GetName())
	}
	if e.Archive.TapeREST != nil {
		return validateArchiveTapeREST(e, storageType)
	}
	if ArchiveIsOriginBuffered(storageType, e.Archive) {
		// The storage cache is the online tier, and it must have room for
		// everything pinned.
		// The size's default, 0, sizes the cache to its filesystem, which
		// cannot be checked against the pins.
		size, err := utils.ParseBytes(param.Origin_StorageCacheSize.GetString())
		if param.Origin_StorageCacheLocation.GetString() == "" || err != nil || size == 0 {
			return errors.Wrapf(ErrInvalidOriginConfig,
				"export %s has an Archive block, so its storage type %q needs the origin storage cache as its online tier; set Origin.StorageCacheLocation and a non-zero Origin.StorageCacheSize",
				e.FederationPrefix, storageType)
		}
		if e.Archive.MaxPinnedBytes == 0 {
			return errors.Wrapf(ErrInvalidOriginConfig,
				"export %s has an Archive block with storage type %q, which needs Archive.MaxPinnedBytes, so that its pins cannot fill the storage cache",
				e.FederationPrefix, storageType)
		}
		return nil
	}
	// An s3v2 origin can also reach Google Cloud Storage and Azure through
	// Origin.ObjectProviderURL; only S3 archive classes are recognized.
	if provider := param.Origin_ObjectProviderURL.GetString(); provider != "" {
		if u, err := url.Parse(provider); err != nil || u.Scheme != "s3" {
			return errors.Wrapf(ErrInvalidOriginConfig,
				"export %s has an Archive block, but archival storage is supported only for S3, not for an object provider URL of scheme %q",
				e.FederationPrefix, providerScheme(provider))
		} else if q := u.Query(); q.Has("prefix") || q.Has("key") {
			return errors.Wrapf(ErrInvalidOriginConfig,
				"export %s has an Archive block, which does not work with the prefix or key parameter of an object provider URL; use the export's StoragePrefix instead",
				e.FederationPrefix)
		}
	}
	// The storage cache answers reads from its own copies and fills them
	// from the bucket without asking where an object's data is, so through
	// it a nearline object would be neither reported nor refused.
	if param.Origin_StorageCacheLocation.GetString() != "" {
		return errors.Wrapf(ErrInvalidOriginConfig,
			"export %s has an Archive block, which storage type %q does not yet support together with the origin storage cache; unset Origin.StorageCacheLocation",
			e.FederationPrefix, storageType)
	}
	return nil
}

// validateArchiveTapeREST checks an export whose archive is reached through
// its upstream's Tape REST API.  The origin stages with its own credential,
// never a client's, so it must have one.
func validateArchiveTapeREST(e *OriginExport, storageType server_structs.OriginStorageType) error {
	if storageType == server_structs.OriginStoragePlugin {
		// The plugin's own Tape REST API, on its socket, is used
		// without any credential: nothing here applies.
		return errors.Wrapf(ErrInvalidOriginConfig,
			"export %s has an Archive.TapeREST block, but a storage plugin that fronts an archive serves its own Tape REST API "+
				"on its socket and needs no discovery URL, path prefix or staging credential; remove the Archive.TapeREST block",
			e.FederationPrefix)
	}
	if storageType != server_structs.OriginStorageHTTPSv2 {
		return errors.Wrapf(ErrInvalidOriginConfig,
			"export %s has an Archive.TapeREST block, which only the httpsv2 storage type supports, not %q",
			e.FederationPrefix, storageType)
	}
	if param.Origin_HttpAuthTokenPassthrough.GetBool() {
		return errors.Wrapf(ErrInvalidOriginConfig,
			"export %s has an Archive.TapeREST block, which stages with the origin's own credential, but Origin.HttpAuthTokenPassthrough sends clients' tokens instead; use Origin.HttpAuthTokenFile or an OAuth2 client",
			e.FederationPrefix)
	}
	t := e.Archive.TapeREST
	switch {
	case t.TokenFile != "" && t.OAuth2ClientID != "":
		return errors.Wrapf(ErrInvalidOriginConfig,
			"export %s sets both Archive.TapeREST.TokenFile and Archive.TapeREST.OAuth2ClientID; set one", e.FederationPrefix)
	case t.TokenFile != "":
		if err := validateFile(filepath.Clean(t.TokenFile)); err != nil {
			return errors.Wrapf(ErrInvalidOriginConfig, "export %s: Archive.TapeREST.TokenFile %q: %v", e.FederationPrefix, t.TokenFile, err)
		}
	case t.OAuth2ClientID != "":
		if t.OAuth2ClientSecretFile == "" || t.OAuth2Issuer == "" {
			return errors.Wrapf(ErrInvalidOriginConfig,
				"export %s sets Archive.TapeREST.OAuth2ClientID, which needs Archive.TapeREST.OAuth2ClientSecretFile and Archive.TapeREST.OAuth2Issuer too",
				e.FederationPrefix)
		}
		if err := validateFile(filepath.Clean(t.OAuth2ClientSecretFile)); err != nil {
			return errors.Wrapf(ErrInvalidOriginConfig, "export %s: Archive.TapeREST.OAuth2ClientSecretFile %q: %v", e.FederationPrefix, t.OAuth2ClientSecretFile, err)
		}
	case param.Origin_HttpAuthTokenFile.GetString() == "" && param.Origin_HttpAuthOAuth2ClientID.GetString() == "":
		return errors.Wrapf(ErrInvalidOriginConfig,
			"export %s has an Archive.TapeREST block, which needs the origin's own credential for the upstream, with the storage.stage scope; set Archive.TapeREST.TokenFile, or Origin.HttpAuthTokenFile or Origin.HttpAuthOAuth2ClientID to use the read credential for staging too",
			e.FederationPrefix)
	}
	if _, err := TapeRESTDiscoveryURL(e.Archive.TapeREST); err != nil {
		return errors.Wrapf(ErrInvalidOriginConfig, "export %s: %v", e.FederationPrefix, err)
	}
	return nil
}

// providerScheme names the scheme of an object provider URL for an error
// message, without quoting the rest, which may carry credentials.
func providerScheme(provider string) string {
	scheme, _, found := strings.Cut(provider, "://")
	if !found {
		return ""
	}
	return scheme
}
