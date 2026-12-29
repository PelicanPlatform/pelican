package origin

import (
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/web_ui"
)

type (
	exportsRes struct {
		Type              string        `json:"type"`              // Origin.StorageType verbatim; any server_structs.OriginStorageType
		Status            regStatusEnum `json:"status"`            // Origin registration status
		StatusDescription string        `json:"statusDescription"` // Description of the status
		EditUrl           string        `json:"editUrl"`           // URL to edit the origin registration

		// For S3 backend
		S3Region     string `json:"s3Region,omitempty"`
		S3ServiceUrl string `json:"s3ServiceUrl,omitempty"`
		S3UrlStyle   string `json:"s3UrlStyle,omitempty"`

		// For https backend
		HttpServiceUrl string `json:"httpServiceUrl,omitempty"`

		Exports []exportWithStatus `json:"exports"`
	}
)

// exportPrefixesRes is the public-info slice of the origin's exports:
// only what the origin already advertises to the director (prefixes,
// public-read flag, data URL) and whether it runs its built-in issuer. No
// storage paths, S3 credentials, Globus IDs, or registry edit-URL tokens.
type (
	publicExportInfo struct {
		FederationPrefix string `json:"federationPrefix"`
		PublicRead       bool   `json:"publicRead"`
	}

	exportPrefixesRes struct {
		// Prefixes is the FederationPrefix of each export, in declaration
		// order. Kept alongside Exports for existing callers.
		Prefixes []string           `json:"prefixes"`
		Exports  []publicExportInfo `json:"exports"`
		// OriginUrl is the origin's data endpoint (Origin.Url).
		OriginUrl string `json:"originUrl"`
		// EmbeddedIssuer reports whether the origin runs its built-in token
		// issuer. Without it the web object browser can only show exports that
		// allow public reads.
		EmbeddedIssuer bool `json:"embeddedIssuer"`
	}
)

// buildExportPrefixesRes assembles the public-info slice of exports.
// With publicOnly set it keeps only the exports that allow public
// reads, which is all an anonymous caller can browse.
func buildExportPrefixesRes(exports []server_utils.OriginExport, publicOnly bool) exportPrefixesRes {
	res := exportPrefixesRes{
		Prefixes:       make([]string, 0, len(exports)),
		Exports:        make([]publicExportInfo, 0, len(exports)),
		OriginUrl:      param.Origin_Url.GetString(),
		EmbeddedIssuer: server_utils.EmbeddedIssuerEnabled(),
	}
	for _, e := range exports {
		if publicOnly && !e.Capabilities.PublicReads {
			continue
		}
		res.Prefixes = append(res.Prefixes, e.FederationPrefix)
		res.Exports = append(res.Exports, publicExportInfo{
			FederationPrefix: e.FederationPrefix,
			PublicRead:       e.Capabilities.PublicReads,
		})
	}
	return res
}

// handleExportPrefixes returns the public-info slice of the origin's
// exports (see exportPrefixesRes). It drives the collection-onboarding
// form's prefix dropdown and the web object browser.
//
// Everything in it is already advertised to the federation, so it is
// not admin-gated, and it does not require a login either: an
// anonymous caller gets only the exports that allow public reads, so
// the object browser works without signing in on an origin that
// serves public data. When there are none, an anonymous caller gets
// 401, which tells the UI to send them to the login page.
func handleExportPrefixes(ctx *gin.Context) {
	exports, err := server_utils.GetOriginExports()
	if err != nil {
		log.Errorf("Failed to get the origin exports: %v", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Server encountered error when getting the origin exports: " + err.Error(),
		})
		return
	}
	anonymous := !web_ui.IsAuthenticatedCaller(ctx)
	res := buildExportPrefixesRes(exports, anonymous)
	if anonymous && len(res.Exports) == 0 {
		ctx.JSON(http.StatusUnauthorized, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Authentication required: this origin has no publicly readable exports",
		})
		return
	}
	ctx.JSON(http.StatusOK, res)
}

func handleExports(ctx *gin.Context) {
	st := param.Origin_StorageType.GetString()
	storageType, err := server_structs.ParseOriginStorageType(st)
	if err != nil {
		log.Errorf("Failed to parse origin storage type: %v", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Server encountered error when parsing the storage type of the origin: " + err.Error()})
		return
	}

	res := exportsRes{Type: string(storageType)}

	standalone := config.IsStandaloneOrigin()
	if standalone {
		res.Status = RegStandalone
		res.StatusDescription = standaloneStatusDescription
	} else {
		extUrlStr := param.Server_ExternalWebUrl.GetString()
		extUrl, _ := url.Parse(extUrlStr)
		// Only use hostname:port
		originPrefix := server_structs.GetOriginNs(extUrl.Host)
		if !registrationsStatus.Has(originPrefix) {
			if err := FetchAndSetRegStatus(originPrefix); err != nil {
				log.Errorf("Failed to fetch registration status from the registry: %v", err)
				ctx.JSON(http.StatusInternalServerError,
					server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Failed to fetch registration status from the registry"})
				return
			}
		}
		if rs := registrationsStatus.Get(originPrefix); rs == nil {
			log.Error("Failed to fetch registration status from the registry: can't find registration status after querying registry")
			ctx.JSON(http.StatusInternalServerError,
				server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Failed to fetch registration status from the registry"})
			return
		} else {
			// rs is not nil
			res.Status = rs.Value().Status
			res.StatusDescription = rs.Value().Msg
			res.EditUrl = rs.Value().EditUrl
		}
	}

	exports, err := server_utils.GetOriginExports()
	if err != nil {
		log.Errorf("Failed to get the origin exports: %v", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Server encountered error when getting the origin exports: " + err.Error()})
		return
	}
	wrappedExports, err := wrapExportsByStatus(exports)
	if err != nil {
		log.Errorf("Failed to get the registration status of the exported prefixes: %v", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Server encountered error when getting the registration status for the exported prefixes: " + err.Error()})
		return
	}
	// Create token for accessing registry edit page. A standalone origin has no
	// registry, hence no edit URLs to decorate and no audience to mint against.
	if !standalone {
		token, err := MintRegistrationEditToken(ctx)
		if err != nil {
			log.Errorf("Failed to create access token for editing registration %v", err)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "Server encountered error when creating token for access registry edit page " + err.Error()})
			return
		}

		if res.EditUrl != "" {
			res.EditUrl += "&access_token=" + token
		}

		for idx, export := range wrappedExports {
			if export.EditUrl != "" {
				parsed, err := url.Parse(export.EditUrl)
				if err != nil {
					// current editUrl ends with "/?id=<x>"
					wrappedExports[idx].EditUrl += "&access_token=" + token
					continue
				}
				exQuery := parsed.Query()
				exQuery.Add("access_token", token)
				parsed.RawQuery = exQuery.Encode()
				wrappedExports[idx].EditUrl = parsed.String()
			}
		}
	}

	res.Exports = wrappedExports

	switch storageType {
	case server_structs.OriginStorageS3:
		res.S3Region = param.Origin_S3Region.GetString()
		res.S3ServiceUrl = param.Origin_S3ServiceUrl.GetString()
		res.S3UrlStyle = param.Origin_S3UrlStyle.GetString()
	case server_structs.OriginStorageHTTPS:
		res.HttpServiceUrl = param.Origin_HttpServiceUrl.GetString()
	}
	ctx.JSON(http.StatusOK, res)
}
