/***************************************************************
 *
 * Copyright (C) 2026, Pelican Project, Morgridge Institute for Research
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

// Package registry handles namespace registration in Pelican ecosystem.
//
//   - It handles the logic to spin up a "registry" server for namespace management,
//     including a web UI for interactive namespace registration, approval, and browsing.
//   - It provides a CLI tool `./pelican namespace <command> <args>` to list, register, and delete a namespace
//
// To register a namespace, first spin up registry server by `./pelican-server registry serve -p <your-port-number>`, and then use either
// the CLI tool or go to registry web UI at `https://localhost:<your-port-number>/view/`, and follow instructions for next steps.
package registry

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/oauth2"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/utils"
)

var OIDC struct {
	ClientID           string
	ClientSecret       string
	Scope              string
	DeviceAuthEndpoint string
	TokenEndpoint      string
	UserInfoEndpoint   string
	GrantType          string
}

var (
	// Loading of public/private keys for signing challenges
	serverCredsLoad    sync.Once
	serverCredsPrivKey *ecdsa.PrivateKey
	serverCredsErr     error
)

type Response struct {
	VerificationURLComplete string `json:"verification_uri_complete"`
	DeviceCode              string `json:"device_code"`
}

// Various auxiliary functions used for client-server security handshakes
type NamespaceConfig struct {
	JwksUri string `json:"jwks_uri" doc:"The URL of the namespace's JWK Set"`
}

/*
Various auxiliary functions used for client-server security handshakes
*/
type registrationData struct {
	ClientNonce     string `json:"client_nonce" doc:"The client's nonce for the key-sign challenge"`
	ClientPayload   string `json:"client_payload" doc:"The hex-encoded payload the client signed (client nonce followed by server nonce)"`
	ClientSignature string `json:"client_signature" doc:"The hex-encoded signature of the client payload, made with the key being registered"`

	ServerNonce     string `json:"server_nonce" doc:"The server nonce returned by the challenge's first step"`
	ServerPayload   string `json:"server_payload" doc:"The hex-encoded server payload returned by the challenge's first step"`
	ServerSignature string `json:"server_signature" doc:"The hex-encoded server signature returned by the challenge's first step"`

	Pubkey           json.RawMessage `json:"pubkey" doc:"The public key(s) to register, as a JWK Set"`
	Prefix           string          `json:"prefix" doc:"The prefix to register"`
	ServerID         string          `json:"server_id" doc:"For a server (origin or cache) registration, the server's ID"` // For server registrations, the server should provide its own ID; For namespace registrations, this is empty
	SiteName         string          `json:"site_name" doc:"For a server registration, the server's name"`
	AccessToken      string          `json:"access_token" doc:"With identity_required, the OIDC access token returned by the device flow's last step"`
	Identity         string          `json:"identity" doc:"Ignored; the registry fills it from the OIDC user info"`
	IdentityRequired string          `json:"identity_required" doc:"\"true\" to register with an OIDC identity through the device authorization flow; empty or \"false\" otherwise"`
	DeviceCode       string          `json:"device_code" doc:"With identity_required, the device code returned by the device flow's first step"`
}

// namespaceRegistrationResponse is the success body of
// POST /api/v1.0/registry. Which keys are present depends on the step of the
// registration flow. It replaces maps, so the fields are in JSON key order
// and a field is present exactly when the map had the key.
type namespaceRegistrationResponse struct {
	AccessToken     *string `json:"access_token,omitempty" doc:"Device flow, token exchange: the OIDC access token, when status is APPROVED"`
	ClientNonce     *string `json:"client_nonce,omitempty" doc:"Key-sign challenge, first step: the client nonce, echoed back"`
	DeviceCode      *string `json:"device_code,omitempty" doc:"Device flow, first step: the device code"`
	Message         *string `json:"message,omitempty" doc:"Key-sign challenge, second step: the outcome of the registration"`
	ServerNonce     *string `json:"server_nonce,omitempty" doc:"Key-sign challenge, first step: the server nonce"`
	ServerPayload   *string `json:"server_payload,omitempty" doc:"Key-sign challenge, first step: the hex-encoded server payload"`
	ServerSignature *string `json:"server_signature,omitempty" doc:"Key-sign challenge, first step: the hex-encoded signature of the server payload"`
	Status          *string `json:"status,omitempty" doc:"Device flow, token exchange: PENDING while the user has not yet approved, then APPROVED"`
	VerificationURL *string `json:"verification_url,omitempty" doc:"Device flow, first step: the URL where the user approves the request"`
}

// newNamespaceRegistrationResponse converts a key-sign challenge result, whose
// values are all strings, to the documented response type.
func newNamespaceRegistrationResponse(m map[string]interface{}) *namespaceRegistrationResponse {
	if m == nil {
		return nil
	}
	str := func(key string) *string {
		v, ok := m[key]
		if !ok {
			return nil
		}
		s := v.(string)
		return &s
	}
	return &namespaceRegistrationResponse{
		AccessToken:     str("access_token"),
		ClientNonce:     str("client_nonce"),
		DeviceCode:      str("device_code"),
		Message:         str("message"),
		ServerNonce:     str("server_nonce"),
		ServerPayload:   str("server_payload"),
		ServerSignature: str("server_signature"),
		Status:          str("status"),
		VerificationURL: str("verification_url"),
	}
}

type permissionDeniedError struct {
	Message string
}

type badRequestError struct {
	Message string
}

type duplicateServerIdError struct {
	Message string
}

func (e permissionDeniedError) Error() string {
	return e.Message
}

func (e badRequestError) Error() string {
	return e.Message
}

func (e *duplicateServerIdError) Error() string {
	return e.Message
}

// Check whether any key in the input JWK matches any key already registered to an input namespace prefix
func matchKeys(incomingKey jwk.Key, registeredNamespaces []string) (bool, error) {
	// If this is the case, we want to make sure that at least one of the superspaces has the
	// same registration key as the incoming. This guarantees the owner of the superspace is
	// permitting the action (assuming their keys haven't been stolen!)
	foundMatch := false
	for _, ns := range registeredNamespaces {
		keyset, _, err := getRegistrationJwksByPrefix(ns)
		if err != nil {
			return false, errors.Wrapf(err, "Cannot get keyset for %s from the database", ns)
		}

		// A super inelegant way to compare keys, but for whatever reason the keyset.Index(key) method
		// doesn't seem to actually recognize when a key is in the keyset, even if that key decodes to
		// the exact same JSON as a key in the set...
		for it := (keyset).Keys(context.Background()); it.Next(context.Background()); {
			pair := it.Pair()
			registeredKey := pair.Value.(jwk.Key)

			log.Debugf("Matching key for namespace %s: Registry DB key: %s, Incoming request key: %s", ns, registeredKey.KeyID(), incomingKey.KeyID())
			// Use jwk.Equal for reliable key comparison
			if jwk.Equal(registeredKey, incomingKey) {
				foundMatch = true
				break
			}
		}
		if foundMatch {
			break
		}
	}

	return foundMatch, nil
}

func loadServerKeys() (*ecdsa.PrivateKey, error) {
	// Note: go 1.21 introduces `OnceValues` which automates this procedure.
	// TODO: Reimplement the function once we switch to a minimum of 1.21
	serverCredsLoad.Do(func() {
		var privateKey jwk.Key
		privateKey, serverCredsErr = config.GetIssuerPrivateJWK()
		if serverCredsErr != nil {
			return
		}

		// Extract the underlying ECDSA private key
		var rawKey interface{}
		if err := privateKey.Raw(&rawKey); err != nil {
			serverCredsErr = errors.Errorf("failed to extract raw key: %v", err)
			return
		}

		ecdsaKey, ok := rawKey.(*ecdsa.PrivateKey)
		if !ok {
			serverCredsErr = errors.Errorf("unsupported key type for server issuer key: %T", rawKey)
			return
		}

		serverCredsPrivKey = ecdsaKey
	})

	return serverCredsPrivKey, serverCredsErr
}

// When a request wants to register a new service (Origin/Cache) on an existing server,
// we need to verify they are allowed to do so by checking if the signature they present can be verified by the existing server's keyset
func verifyServerOwnership(existingServer *server_structs.ServerRegistration, data *registrationData) (bool, error) {
	if existingServer == nil || len(existingServer.Registration) == 0 {
		return false, errors.New("no existing registrations to verify against")
	}

	// Parse existing server's public key
	// When one server has multiple services, they all share the same public key(s), so we just need to check the first registration
	existingKeySet, err := jwk.ParseString(existingServer.Registration[0].Pubkey)
	if err != nil {
		return false, err
	}

	// If the signature in the request could be verified by any of the keys in the existing server's keyset,
	// then we consider whoever send this request is the owner of the existing server
	clientPayload := []byte(data.ClientNonce + data.ServerNonce)
	clientSignature, err := hex.DecodeString(data.ClientSignature)
	if err != nil {
		return false, err
	}

	// Iterate through all keys in the server's keyset recorded in Registry to find one that can verify the client signature
	for i := 0; i < existingKeySet.Len(); i++ {
		key, exists := existingKeySet.Key(i)
		if !exists {
			continue
		}
		var rawkey interface{}
		if err := key.Raw(&rawkey); err != nil {
			return false, err
		}
		ecdsaKey, ok := rawkey.(*ecdsa.PublicKey)
		if !ok {
			continue
		}

		verified := utils.VerifySignature(clientPayload, clientSignature, ecdsaKey)

		if verified {
			return true, nil // Stop iteration
		}
	}
	return false, nil
}

// Generate server nonce for key-sign challenge
func keySignChallengeInit(data *registrationData) (map[string]interface{}, error) {
	serverNonce, err := utils.GenerateNonce()
	if err != nil {
		return nil, errors.Wrap(err, "Failed to generate nonce for key-sign challenge")
	}

	serverPayload := []byte(data.ClientNonce + data.ServerNonce)

	privateKey, err := loadServerKeys()
	if err != nil {
		return nil, errors.Wrap(err, "Server is unable to generate a key sign challenge: Failed to load the server's private key")
	}

	serverSignature, err := utils.SignPayload(serverPayload, privateKey)
	if err != nil {
		return nil, errors.Wrap(err, "Failed to sign payload for key-sign challenge")
	}

	res := map[string]interface{}{
		"server_nonce":     serverNonce,
		"client_nonce":     data.ClientNonce,
		"server_payload":   hex.EncodeToString(serverPayload),
		"server_signature": hex.EncodeToString(serverSignature),
	}
	return res, nil
}

// Add namespace prefix if the request passed client and server verification for nonce.
// It returns whether registration is created, the response data, and an error if any
func keySignChallengeCommit(ctx *gin.Context, data *registrationData) (bool, map[string]interface{}, error) {
	// Validate the client's jwks as a set here
	key, err := validateJwks(string(data.Pubkey))
	if err != nil {
		return false, nil, badRequestError{Message: err.Error()}
	}
	fedInfo, err := config.GetFederation(ctx)
	if err != nil {
		return false, nil, err
	}
	registryUrl := fedInfo.RegistryEndpoint

	var rawkey interface{} // This is the raw key, like *rsa.PrivateKey or *ecdsa.PrivateKey
	if err := key.Raw(&rawkey); err != nil {
		return false, nil, errors.Wrap(err, "failed to generate raw pubkey from jwks")
	}

	clientPayload := []byte(data.ClientNonce + data.ServerNonce)
	clientSignature, err := hex.DecodeString(data.ClientSignature)
	if err != nil {
		return false, nil, errors.Wrap(err, "Failed to decode the client's signature")
	}
	clientVerified := utils.VerifySignature(clientPayload, clientSignature, (rawkey).(*ecdsa.PublicKey))
	serverPayload, err := hex.DecodeString(data.ServerPayload)
	if err != nil {
		return false, nil, errors.Wrap(err, "Failed to decode the server's payload")
	}

	serverSignature, err := hex.DecodeString(data.ServerSignature)
	if err != nil {
		return false, nil, errors.Wrap(err, "Failed to decode the server's signature")
	}

	serverPrivateKey, err := loadServerKeys()
	if err != nil {
		return false, nil, errors.Wrap(err, "Failed to decode the server's private key")
	}
	serverPubkey := serverPrivateKey.PublicKey
	serverVerified := utils.VerifySignature(serverPayload, serverSignature, &serverPubkey)

	if !(clientVerified && serverVerified) {
		return false, nil, errors.Errorf("Unable to verify the client's public key, or an encountered an error with its own: "+
			"server verified:%t, client verified:%t", serverVerified, clientVerified)
	}

	// Ensure the user input prefix doesn't contain any invalid characters.
	// Also remove the trailing slash if it exists.
	reqPrefix, err := validatePrefix(data.Prefix)
	if err != nil {
		err = errors.Wrapf(err, "requested namespace %s failed validation", data.Prefix)
		log.Errorln(err)
		return false, nil, badRequestError{Message: err.Error()}
	}
	data.Prefix = reqPrefix

	log.Debug("Registering namespace ", data.Prefix)

	// Check if prefix exists before doing anything else
	exists, err := registrationExistsByPrefix(data.Prefix)
	if err != nil {
		log.Errorf("Failed to check if namespace already exists: %v", err)
		return false, nil, errors.Wrap(err, "Server encountered an error checking if namespace already exists")
	}
	if exists {
		returnMsg := map[string]interface{}{
			"message": fmt.Sprintf("The prefix %s is already registered -- nothing else to do!", data.Prefix),
		}
		log.Infof("Skipping registration of prefix %s because it's already registered.", data.Prefix)
		return false, returnMsg, nil
	}

	// For a server registration attempt, check if the site name is duplicated
	isOrigin := strings.HasPrefix(data.Prefix, server_structs.OriginPrefix.String())
	isCache := strings.HasPrefix(data.Prefix, server_structs.CachePrefix.String())
	if isOrigin || isCache {
		existingServer, err := getServerByName(strings.TrimSpace(data.SiteName))
		if err != nil {
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return false, nil, errors.Wrapf(err, "failed to check for existing server %q", data.SiteName)
			}
			// Record not found, continue with registration
		} else if existingServer != nil && existingServer.ID != "" {
			// Server exists, verify ownership
			// Verify the request sender has the ownership of the server name it claims
			verified, err := verifyServerOwnership(existingServer, data)
			if err != nil {
				return false, nil, errors.Wrapf(err, "failed to verify server ownership for %s", data.SiteName)
			}
			if !verified {
				return false, nil, permissionDeniedError{Message: fmt.Sprintf("unable to verify you own the registered server %q", data.SiteName)}
			}
		}
	}

	inTopo, topoNss, valErr, sysErr := validateKeyChaining(data.Prefix, key)
	if valErr != nil {
		log.Errorln(err)
		return false, nil, permissionDeniedError{Message: valErr.Error()}
	}
	if sysErr != nil {
		log.Errorln(err)
		return false, nil, sysErr
	}

	var ns server_structs.Registration
	ns.Prefix = data.Prefix

	pubkeyData, err := json.Marshal(data.Pubkey)
	if err != nil {
		return false, nil, errors.Wrapf(err, "Failed to convert public key from json to string format for the prefix %s", ns.Prefix)
	}
	ns.Pubkey = string(pubkeyData)
	ns.Identity = data.Identity
	ns.AdminMetadata.SiteName = data.SiteName

	if data.Identity != "" {
		idMap := map[string]interface{}{}
		err := json.Unmarshal([]byte(data.Identity), &idMap)
		if err != nil {
			log.Errorln("Failed to decode non-empty Identity field:", err)
			return false, nil, err
		}
		// The owner column holds Pelican user IDs only, not the raw OIDC
		// subject; map the presented identity onto the matching Pelican
		// account when one exists, and otherwise leave the registration
		// unowned so the regular claim flow applies.
		sub, _ := idMap["sub"].(string)
		iss, _ := idMap["iss"].(string)
		ns.AdminMetadata.UserID = ownerIdFromOidcIdentity(sub, iss)
		if inTopo {
			topoNssStr := GetTopoPrefixString(topoNss)
			ns.AdminMetadata.Description = fmt.Sprintf("[ Attention: A superspace or subspace of this prefix exists in OSDF topology: %s ] ", topoNssStr)
		}
		userName, ok := idMap["name"]
		if ok {
			val, ok := userName.(string)
			if ok {
				ns.AdminMetadata.Description += "User name: " + val + " "
			}
		}
		email, ok := idMap["email"]
		if ok {
			val, ok := email.(string)
			if ok {
				ns.AdminMetadata.Description += "User email: " + val + " This is a namespace registration from Pelican CLI with OIDC authentication. Certain fields may not be populated"
			}
		}
	} else {
		// This is either a registration from CLI without --with-identity flag or
		// an automated registration from origin or cache
		ns.AdminMetadata.Description = "This is a namespace registration from Pelican CLI or an automated registration. Certain fields may not be populated"

		// If the namespace is in the topology, we require identity information to register a Pelican namespace
		// for verification purpose
		if inTopo {
			return false,
				nil,
				permissionDeniedError{Message: fmt.Sprintf("A superspace or subspace of this namespace %s already exists in the OSDF topology: %s. "+
					"To register a Pelican equivalence, you need to present your identity. "+
					"If you are registering through Pelican CLI, try again with the flag '--with-identity' enabled. "+
					"If this is an auto-registration from a Pelican origin or cache server, "+
					"register your namespace or server through the Pelican registry website at %s instead.",
					ns.Prefix,
					GetTopoPrefixString(topoNss),
					registryUrl)}
		}
	}

	// Registrations coming through the automated flow/CLI carry only the basic info;
	// the additional fields (institution, etc.) hasn't been filled in yet, so they
	// start as Incomplete. Submitting the web form promotes them to Pending.
	ns.AdminMetadata.Status = server_structs.RegIncomplete

	if server_structs.IsServerPrefix(data.Prefix) {
		if ns.CustomFields == nil {
			ns.CustomFields = make(map[string]interface{})
		}
		ns.CustomFields["server_id"] = data.ServerID // Pass the server ID to the CustomFields map, to fit in the registration workflow
	}

	err = AddRegistration(&ns)
	if err != nil {
		// Check if it's a server ID conflict error
		var conflictErr *duplicateServerIdError
		if errors.As(err, &conflictErr) {
			return false, nil, &duplicateServerIdError{Message: conflictErr.Message}
		}
		return false, nil, errors.Wrapf(err, "Failed to add the prefix %q to the database", ns.Prefix)
	} else {
		msg := fmt.Sprintf("Prefix %s successfully registered", ns.Prefix)
		if inTopo {
			msg = fmt.Sprintf("Prefix %s successfully registered. Note that there is an existing superspace or subspace of the namespace in the OSDF topology: %s. The registry admin will review your request and approve your namespace if this is expected.", ns.Prefix, GetTopoPrefixString(topoNss))
		}
		return true, map[string]interface{}{
			"message": msg,
		}, nil
	}

}

// Handle the namespace registration with nonce generation and verification, regardless of
// using OIDC Authorization or not
func keySignChallenge(ctx *gin.Context, data *registrationData) (bool, map[string]interface{}, error) {
	if data.ClientNonce != "" && data.ClientPayload != "" && data.ClientSignature != "" &&
		data.ServerNonce != "" && data.ServerPayload != "" && data.ServerSignature != "" {
		created, res, err := keySignChallengeCommit(ctx, data)
		if err != nil {
			return false, nil, err
		} else {
			return created, res, nil
		}
	} else if data.ClientNonce != "" {
		res, err := keySignChallengeInit(data)
		if err != nil {
			return false, nil, err
		} else {
			return false, res, nil
		}
	} else {
		return false, nil, badRequestError{Message: "Key sign challenge is missing parameters"}
	}
}

// Gin handler for Pelican CLI/automatic namespace registration. If request asks for OIDC authorization,
// it will initiate OIDC device authorization flow and handles all next steps in the single endpoint.
// The CLI client is expected to hit this endpoint multiple times for OIDC authorization flow with
// the device code returned.
//
// If not with authorization, it will check nonce of the request and register the namespace
var registryRegisterNamespaceRoute = httpapi.Define[struct{}, httpapi.StatusResponse[*namespaceRegistrationResponse]](huma.Operation{
	OperationID: "registryRegisterNamespace",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/registry",
	Tags:        []string{httpapi.TagRegistry},
	Summary:     "Register a namespace or server prefix",
	Description: "Used by the Pelican CLI and by origins and caches to register a prefix and its public key. The client calls it several times:\n\n" +
		"Without `identity_required`, a key-sign challenge proves possession of the key: a request with only `client_nonce` (and the other fields) " +
		"returns `client_nonce`, `server_nonce`, `server_payload` and `server_signature`; " +
		"a second request with the client and server nonces, payloads and signatures registers the prefix and returns `message`, with 201, " +
		"or 200 if the prefix was already registered.\n\n" +
		"With `identity_required: \"true\"`, the registry runs an OIDC device authorization flow on the client's behalf: " +
		"a request without `device_code` returns `device_code` and `verification_url`; " +
		"a request with `device_code` returns `status` PENDING until the user approves, then APPROVED with `access_token`; " +
		"a request with `access_token` runs the key-sign challenge above, recording the user's identity with the registration.\n\n" +
		"New registrations start as `Incomplete`, until the remaining fields are filled in through the web UI.",
}, httpapi.RequestBody[registrationData](true),
	httpapi.ResponseBody[*namespaceRegistrationResponse](http.StatusCreated, "The prefix was registered"),
	httpapi.Errors(http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError))

// registrationResult converts a key-sign challenge result to a response.
func registrationResult(created bool, res map[string]interface{}) *httpapi.StatusResponse[*namespaceRegistrationResponse] {
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return &httpapi.StatusResponse[*namespaceRegistrationResponse]{Status: status, Body: newNamespaceRegistrationResponse(res)}
}

func cliRegisterNamespace(reqCtx context.Context, _ *struct{}) (*httpapi.StatusResponse[*namespaceRegistrationResponse], error) {
	ctx := httpapi.GinContext(reqCtx)

	var reqData registrationData
	if err := ctx.BindJSON(&reqData); err != nil {
		log.Errorln("Bad request: ", err)
		// BindJSON has already sent the 400 status, so this is written
		// through Gin to keep the response exactly as it was.
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprint("Bad Request: ", err.Error())})
		return nil, nil
	}

	client := http.Client{Transport: config.GetTransport()}

	// For no-auth registration, it calls keySignChallenge to verify nonce and register the namespace
	if reqData.IdentityRequired == "false" || reqData.IdentityRequired == "" {
		created, res, err := keySignChallenge(ctx, &reqData)
		if err != nil {
			if errors.As(err, &permissionDeniedError{}) {
				return nil, httpapi.Error(http.StatusForbidden, fmt.Sprintf("You don't have permission to register the prefix: %v", err))
			} else if errors.As(err, &badRequestError{}) {
				return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Bad request for key-sign challenge: %v", err))
			} else {
				log.Warningf("Failed to complete key sign challenge without identity requirement: %v", err)
				return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Server encountered an error during key-sign challenge: %v", err))
			}
		}
		return registrationResult(created, res), nil
	}

	// Load OIDC client for the following steps as they both require OIDC to set up
	oidcConfig, provider, err := oauth2.ServerOIDCClient()
	if err != nil {
		log.Errorf("Failed to load OIDC information for registration with identity: %v", err)
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("server has malformed OIDC configuration: %v", err))
	}
	if provider == config.Globus {
		log.Errorf("Failed to load OIDC, authentication server is Globus which is not supported by Pelican registry")
		return nil, httpapi.Error(http.StatusInternalServerError, "server has malformed OIDC configuration. It's using Globus as the authentication server which is not supported by Pelican registry")
	}

	// Last step in OIDC device authorization flow. Given the AccessToken
	// this server sent in previous step, and other request data (prefix, etc)
	// It will validate the request, verify nonce, and register the namespace prefix
	if reqData.AccessToken != "" {
		payload := url.Values{}
		payload.Set("access_token", reqData.AccessToken)

		resp, err := client.PostForm(oidcConfig.Endpoint.UserInfoURL, payload)
		if err != nil {
			log.Errorf("Failed to execute post form to user info endpoint %s: %v", oidcConfig.Endpoint.UserInfoURL, err)
			return nil, httpapi.Error(http.StatusInternalServerError, "server encountered an error making request to user info endpoint")
		}
		defer resp.Body.Close()

		// Check the status code
		if resp.StatusCode != 200 {
			log.Errorf("The user info endpoint %s responded with status code %d", oidcConfig.Endpoint.UserInfoURL, resp.StatusCode)
			return nil, httpapi.Error(http.StatusInternalServerError, "server received non-200 status from user info endpoint")
		}

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			log.Errorf("Failed to read body from user info endpoint %s: %v", oidcConfig.Endpoint.UserInfoURL, err)
			return nil, httpapi.Error(http.StatusInternalServerError, "Server encountered an error reading response from user info endpoint")
		}

		reqData.Identity = string(body)
		created, res, err := keySignChallenge(ctx, &reqData)
		if err != nil {
			if errors.As(err, &permissionDeniedError{}) {
				return nil, httpapi.Error(http.StatusForbidden, "You don't have permission to register the prefix: "+err.Error())
			} else if errors.As(err, &badRequestError{}) {
				return nil, httpapi.Error(http.StatusBadRequest, "Bad request for key-sign challenge: "+err.Error())
			} else {
				log.Warningf("Failed to complete key sign challenge with identity requirement: %v", err)
				return nil, httpapi.Error(http.StatusInternalServerError, "Server encountered an error during key-sign challenge: "+err.Error())
			}
		}
		return registrationResult(created, res), nil
	}

	// The first step in OIDC device authorization flow, where we ask for the
	// device code on the behalf of client user. In this case, the client is
	// Pelican CLI.
	if reqData.DeviceCode == "" {
		log.Debug("Getting Device Code")
		payload := url.Values{}
		payload.Set("client_id", oidcConfig.ClientID)
		payload.Set("client_secret", oidcConfig.ClientSecret)
		payload.Set("scope", strings.Join(oidcConfig.Scopes, " "))

		response, err := client.PostForm(oidcConfig.Endpoint.DeviceAuthURL, payload)
		if err != nil {
			log.Errorf("Failed to execute post form to device auth endpoint %s: %v", oidcConfig.Endpoint.DeviceAuthURL, err)
			return nil, httpapi.Error(http.StatusInternalServerError, "server encountered error requesting device code")
		}
		defer response.Body.Close()

		// Check the response code
		if response.StatusCode != 200 {
			log.Errorf("The device auth endpoint %s responded with status code %d", oidcConfig.Endpoint.DeviceAuthURL, response.StatusCode)
			return nil, httpapi.Error(http.StatusInternalServerError, "server received non-200 status code from OIDC device auth endpoint")
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			log.Errorf("Failed to read body from device auth endpoint %s: %v", oidcConfig.Endpoint.DeviceAuthURL, err)
			return nil, httpapi.Error(http.StatusInternalServerError, "server encountered error reading response from device auth endpoint")
		}
		var res Response
		err = json.Unmarshal(body, &res)
		if err != nil {
			log.Errorf("Failed to unmarshal body from device auth endpoint %s: %v", oidcConfig.Endpoint.DeviceAuthURL, err)
			return nil, httpapi.Error(http.StatusInternalServerError, "server could not parse response from device auth endpoint")
		}
		verificationURL := res.VerificationURLComplete
		deviceCode := res.DeviceCode
		return &httpapi.StatusResponse[*namespaceRegistrationResponse]{
			Status: http.StatusOK,
			Body: &namespaceRegistrationResponse{
				DeviceCode:      &deviceCode,
				VerificationURL: &verificationURL,
			},
		}, nil
	} else {
		// Second step in OIDC device authorization flow,
		// we exchange access token with the device token obtained in the previous step
		log.Debug("Verifying Device Code")
		payload := url.Values{}
		payload.Set("client_id", oidcConfig.ClientID)
		payload.Set("client_secret", oidcConfig.ClientSecret)
		payload.Set("device_code", reqData.DeviceCode)
		payload.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")

		response, err := client.PostForm(oidcConfig.Endpoint.TokenURL, payload)
		if err != nil {
			log.Errorf("Failed to execute post form to token endpoint %s: %v", oidcConfig.Endpoint.TokenURL, err)
			return nil, httpapi.Error(http.StatusInternalServerError, "server encountered an error while making request to token endpoint")
		}
		defer response.Body.Close()

		// Check the status code
		// We accept either a 200, or a 400.
		if response.StatusCode != 200 && response.StatusCode != 400 {
			log.Errorf("The token endpoint %s responded with status code %d", oidcConfig.Endpoint.TokenURL, response.StatusCode)
			return nil, httpapi.Error(http.StatusInternalServerError, "server received bad status code from token endpoint")
		}

		body, err := io.ReadAll(response.Body)
		if err != nil {
			log.Errorf("Failed to read body from token endpoint %s: %v", oidcConfig.Endpoint.TokenURL, err)
			return nil, httpapi.Error(http.StatusInternalServerError, "server encountered an error reading response from token endpoint")
		}

		var tokenResponse server_structs.TokenResponse
		err = json.Unmarshal(body, &tokenResponse)
		if err != nil {
			log.Errorf("Failed to unmarshal body from token endpoint %s: %v", oidcConfig.Endpoint.TokenURL, err)
			return nil, httpapi.Error(http.StatusInternalServerError, "server could not parse error from token endpoint")
		}

		// Now we check the status code for a specific case. If it was 400, we check the error in the body
		// to make sure it's "authorization_pending"
		if tokenResponse.AccessToken == "" {
			if response.StatusCode == 400 && tokenResponse.Error == "authorization_pending" {
				pending := "PENDING"
				return &httpapi.StatusResponse[*namespaceRegistrationResponse]{
					Status: http.StatusOK,
					Body:   &namespaceRegistrationResponse{Status: &pending},
				}, nil
			} else {
				log.Errorf("Token endpoint did not provide a token, and responded with unknown error: %s", string(body))
				return nil, httpapi.Error(http.StatusInternalServerError, "server encountered unknown error waiting for token")
			}
		} else {
			approved := "APPROVED"
			return &httpapi.StatusResponse[*namespaceRegistrationResponse]{
				Status: http.StatusOK,
				Body: &namespaceRegistrationResponse{
					AccessToken: &tokenResponse.AccessToken,
					Status:      &approved,
				},
			}, nil
		}
	}
}

// registryPrefixInput is the path of the /api/v1.0/registry/{prefix} routes,
// served by Gin catch-all routes. The handlers read the prefix from the Gin
// "wildcard" parameter.
type registryPrefixInput struct {
	Prefix string `path:"prefix" doc:"The registered prefix, including its leading slash (e.g. /foo/bar or /origins/example.org)"`
}

var registryDeleteNamespaceByPrefixRoute = httpapi.Define[registryPrefixInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "registryDeleteNamespaceByPrefix",
	Method:      http.MethodDelete,
	Path:        "/api/v1.0/registry/{prefix}",
	Tags:        []string{httpapi.TagRegistry},
	Summary:     "Delete a registered prefix",
	Description: "Used by the Pelican CLI (`pelican namespace delete`). The `Authorization: Bearer` token must be signed by a key registered for the prefix " +
		"and carry the `pelican.namespace_delete` scope.\n\n" +
		"If the prefix does not exist, the 400 error body is followed in the same response by the body of the next failure (normally the 500 for loading its keys).",
}, httpapi.Errors(http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError))

func deleteNamespaceHandler(reqCtx context.Context, _ *registryPrefixInput) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	/*
		A weird feature of gin is that wildcards always
		add a preceding /. Since the URL parsing that happens
		upstream removes the prefixed / that gets sent, we
		can just leave the one that's added back by the wildcard
		because that reflects the path that's getting stored.
	*/
	prefix := ctx.Param("wildcard")
	log.Debug("Attempting to delete namespace prefix ", prefix)
	if prefix == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "prefix is required to delete")
	}

	// Check if prefix exists before trying to delete it
	exists, err := registrationExistsByPrefix(prefix)
	if err != nil {
		log.Errorf("Failed to check if the namespace already exists: %v", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "server encountered an error checking if namespace already exists")
	}
	if !exists {
		// There is no return here, so the handler goes on and writes a
		// second body after this one. Kept as is.
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "the prefix does not exist so it cannot be deleted"})
		log.Errorln("prefix could not be deleted because it does not exist")
	}

	/*
	*  Need to check that we were provided a token and that it's valid for the origin
	*  TODO: Should we also investigate checking for the token in the url, in case we
	*		 need that option at a later point?
	 */
	authHeader := ctx.GetHeader("Authorization")
	delTokenStr := strings.TrimPrefix(authHeader, "Bearer ")

	// Have the token, now we need to load the JWKS for the prefix
	originJwks, _, err := getRegistrationJwksByPrefix(prefix)
	if err != nil {
		log.Errorf("Failed to get prefix's stored jwks: %v", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "server encountered an error loading the prefix's stored jwks")
	}

	// Use the JWKS to verify the token's signature, timestamps, and scope.
	scopeValidator := token_scopes.CreateScopeValidator([]token_scopes.TokenScope{token_scopes.Pelican_NamespaceDelete}, true)
	if _, err = token.VerifyWithKeyset(delTokenStr, originJwks, jwt.WithValidator(scopeValidator)); err != nil {
		log.Errorf("Failed to verify deletion token for prefix %q: %v", prefix, err)
		return nil, httpapi.Error(http.StatusForbidden, "server could not verify the provided deletion token")
	}

	// If we get to this point in the code, we've passed all the security checks and we're ready to delete
	err = deleteRegistrationByPrefix(prefix)
	if err != nil {
		log.Errorf("Failed to delete namespace from database: %v", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "server encountered an error deleting namespace from database")
	}

	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "success",
	}), nil
}

/**
 * Commenting out until we're ready to use it.  -BB
func cliListNamespaces(c *gin.Context) {
	prefix := c.Param("prefix")
	log.Debugf("Trying to get namespace data for prefix %s", prefix)
	ns, err := getNamespace(prefix)
	if err != nil {
		c.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			 Msg: err.Error()})
		return
	}

	c.JSON(http.StatusOK, ns)
}
*/

var registryListAllNamespacesRoute = httpapi.Define[struct{}, httpapi.Response[[]*server_structs.Registration]](huma.Operation{
	OperationID: "registryListAllNamespaces",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry",
	Tags:        []string{httpapi.TagRegistry},
	Summary:     "List all registrations",
	Description: "Returns every registration in the registry, whatever its approval status, including public keys. Used by `pelican namespace list`.",
}, httpapi.Errors(http.StatusInternalServerError))

func getAllNamespacesHandler(context.Context, *struct{}) (*httpapi.Response[[]*server_structs.Registration], error) {
	nss, err := getAllRegistrations()
	if err != nil {
		log.Errorln("Failed to get all namespaces: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "server encountered an error trying to list all namespaces")
	}
	return httpapi.OK(nss), nil
}

// jwksDocument documents a JWK Set (RFC 7517 section 5), which handlers
// write through server_utils.WriteJWKS rather than as a Go value.
type jwksDocument struct {
	Keys []map[string]any `json:"keys" doc:"The keys, each a JWK"`
}

// The GET /api/v1.0/registry/* dispatcher serves these documentation-only
// routes inline.
var (
	_ = httpapi.Define[registryPrefixInput, httpapi.Response[jwksDocument]](huma.Operation{
		OperationID: "registryGetNamespaceJWKS",
		Method:      http.MethodGet,
		Path:        "/api/v1.0/registry/{prefix}/.well-known/issuer.jwks",
		Tags:        []string{httpapi.TagRegistry},
		Summary:     "Get the public keys of a registered prefix",
		Description: "Returns the prefix's public keys as a JWK Set. Servers and the director use it to verify tokens signed by the prefix's keys. " +
			"If the registration is not approved and the registry requires approval for its kind " +
			"(`Registry.RequireCacheApproval` for caches, `Registry.RequireOriginApproval` for origins and namespaces), the response is a 403. " +
			"Stored keys that cannot be published are skipped; if none can, the response is a 500.",
	}, httpapi.Errors(http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

	_ = httpapi.Define[registryPrefixInput, httpapi.Response[NamespaceConfig]](huma.Operation{
		OperationID: "registryGetNamespaceOpenIDConfiguration",
		Method:      http.MethodGet,
		Path:        "/api/v1.0/registry/{prefix}/.well-known/openid-configuration",
		Tags:        []string{httpapi.TagRegistry},
		Summary:     "Get the OpenID configuration of a registered prefix",
		Description: "Returns the location of the prefix's JWK Set. " +
			"If `Server.ExternalWebUrl` cannot be parsed or the URL cannot be built, the response is a 200 with an empty body.",
	}, httpapi.Errors(http.StatusNotFound, http.StatusInternalServerError))

	serveGetNamespaceByPrefix       = registryGetNamespaceByPrefixRoute.GinHandler(getNamespaceHandler)
	serveGetServerByPrefix          = registryGetServerByPrefixRoute.GinHandler(getServerByPrefixHandler)
	serveGetAllowedPrefixesForCache = registryGetAllowedPrefixesForCachesRoute.GinHandler(getAllowedPrefixesForCachesHandler)
)

// Gin requires no wildcard match and exact match fall under the same
// parent path, so we need to handle all routing under "/" route ourselves.
//
// See https://github.com/PelicanPlatform/pelican/issues/566
func wildcardHandler(ctx *gin.Context) {
	// A weird feature of gin is that wildcards always
	// add a preceding /. Since the prefix / was trimmed
	// out during the url parsing, we can just leave the
	// new / here!
	path := ctx.Param("wildcard")

	// Get the prefix's JWKS
	// Avoid using filepath.Base for path matching, as filepath format depends on OS
	// while HTTP path is always slash (/)
	if strings.HasSuffix(path, "/.well-known/issuer.jwks") {
		prefix := strings.TrimSuffix(path, "/.well-known/issuer.jwks")
		found, err := registrationExistsByPrefix(prefix)
		if err != nil {
			log.Error("Error checking if prefix ", prefix, " exists: ", err)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "server encountered an error trying to check if the namespace exists"})
			return
		}
		if !found {
			ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("namespace prefix '%s', was not found", prefix)})
			return
		}

		jwks, adminMetadata, err := getRegistrationJwksByPrefix(prefix)
		if err != nil {
			log.Errorf("Failed to load jwks for prefix %s: %v", prefix, err)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "server encountered an error trying to get jwks for prefix"})
			return
		}
		if adminMetadata != nil && adminMetadata.Status != server_structs.RegApproved {
			if server_structs.IsCacheNS(prefix) { // Caches
				if param.Registry_RequireCacheApproval.GetBool() {
					// Use 403 to distinguish between server error
					ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    "The cache has not been approved by federation administrator"})
					return
				}
			} else { // Origins, including both /origins prefix and namespace prefixes
				if param.Registry_RequireOriginApproval.GetBool() {
					if server_structs.IsOriginNS(prefix) { // Origin prefix
						// Use 403 to distinguish between server error
						ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
							Status: server_structs.RespFailed,
							Msg:    "The origin has not been approved by a federation administrator"})
						return
					} else { // Namespace prefixes
						ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
							Status: server_structs.RespFailed,
							Msg:    "The namespace has not been approved by a federation administrator"})
						return
					}
				}
			}
		}
		// Registry-stored keys should already be public, but sanitize
		// best-effort so a single malformed stored key is skipped rather
		// than turning this federation-critical endpoint into a 500. Serve
		// inline: the consumers here are machines, not browsers. If every
		// stored key is unpublishable, fail loudly rather than serve an empty
		// JWKS that would silently break token verification.
		pub, err := publicJWKSForServing(jwks)
		if err != nil {
			log.Errorf("Refusing to serve JWKS for prefix %s: %v", prefix, err)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "server has no publishable keys for this namespace"})
			return
		}
		server_utils.WriteJWKS(ctx, pub)
		return
	} else if strings.HasSuffix(path, "/.well-known/openid-configuration") {
		// Check that the namespace exists before constructing config JSON
		prefix := strings.TrimSuffix(path, "/.well-known/openid-configuration")
		exists, err := registrationExistsByPrefix(prefix)
		if err != nil {
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Server encountered an error while checking if the prefix exists"})
			log.Errorf("Error while checking for existence of prefix %s: %v", prefix, err)
			return
		}
		if !exists {
			ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("The requested prefix %s does not exist in the registry's database", prefix)})
			return
		}
		// Construct the openid-configuration JSON and return to the requester
		// For a given namespace "foo", the jwks should be located at <registry url>/api/v1.0/registry/foo/.well-known/issuer.jwks
		configUrl, err := url.Parse(param.Server_ExternalWebUrl.GetString())
		if err != nil {
			log.Errorf("Failed to parse configured external web URL while constructing namespace jwks location: %v", err)
			return
		}

		path := strings.TrimSuffix(path, "/openid-configuration")
		configUrl.Path, err = url.JoinPath("api", "v1.0", "registry", path, "issuer.jwks")
		if err != nil {
			log.Errorf("Failed to construct namespace jwks URL: %v", err)
			return
		}

		nsCfg := NamespaceConfig{
			JwksUri: configUrl.String(),
		}

		ctx.JSON(http.StatusOK, nsCfg)
		return
	} else if strings.HasSuffix(path, "/caches/allowedPrefixes") {
		serveGetAllowedPrefixesForCache(ctx)
		return
	} else if strings.HasPrefix(path, "/server/") {
		// Extract the prefix after "/server"
		prefix := strings.TrimPrefix(path, "/server")
		ctx.Set("prefix", prefix)
		serveGetServerByPrefix(ctx)
		return
	} else {
		// Default to get the namespace by its prefix
		serveGetNamespaceByPrefix(ctx)
		return
	}
}

var registryGetNamespaceByPrefixRoute = httpapi.Define[registryPrefixInput, httpapi.Response[*server_structs.Registration]](huma.Operation{
	OperationID: "registryGetNamespaceByPrefix",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry/{prefix}",
	Tags:        []string{httpapi.TagRegistry},
	Summary:     "Get the registration of a prefix",
	Description: "The prefix is cleaned (as with `path.Clean`) before it is looked up. " +
		"This is the fallback of the `GET /api/v1.0/registry/*` dispatcher: paths ending in `/.well-known/issuer.jwks`, " +
		"`/.well-known/openid-configuration` or `/caches/allowedPrefixes`, and paths starting with `/server/`, are served by the endpoints documented for them.",
}, httpapi.Errors(http.StatusNotFound, http.StatusInternalServerError))

func getNamespaceHandler(reqCtx context.Context, _ *registryPrefixInput) (*httpapi.Response[*server_structs.Registration], error) {
	ctx := httpapi.GinContext(reqCtx)
	param := ctx.Param("wildcard")
	prefix := path.Clean(param)
	exists, err := registrationExistsByPrefix(prefix)
	if err != nil {
		log.Error("Error checking if prefix ", prefix, " exists: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "server encountered an error when checking if the namespace exists")
	}
	if !exists {
		return nil, httpapi.Error(http.StatusNotFound, fmt.Sprintf("namespace prefix '%s', was not found", prefix))
	}
	ns, err := getRegistrationByPrefix(prefix)
	if err != nil {
		log.Errorf("Failed to load namespace for prefix %s: %v", prefix, err)
		return nil, httpapi.Error(http.StatusInternalServerError, "server encountered an error trying to get the namespace registration for the prefix "+prefix)
	}
	return httpapi.OK(ns), nil
}

// Check if a namespace prefix exists and its public key matches the registry record
var registryCheckNamespaceExistsRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.CheckNamespaceExistsRes]](huma.Operation{
	OperationID: "registryCheckNamespaceExists",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/registry/checkNamespaceExists",
	Tags:        []string{httpapi.TagRegistry},
	Summary:     "Check whether a prefix is registered and its key matches",
	Description: "`pubkey` must be a JWK Set with exactly one key. The response is a 200 even when the prefix is not registered (`prefix_exists: false`), " +
		"so that a 404 means the registry does not have this endpoint. " +
		"The body may be JSON or a form, according to its Content-Type.",
}, httpapi.RequestBody[server_structs.CheckNamespaceExistsReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusInternalServerError))

func checkNamespaceExistsHandler(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.CheckNamespaceExistsRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	req := server_structs.CheckNamespaceExistsReq{}
	if err := ctx.ShouldBind(&req); err != nil {
		log.Debug("Failed to parse request body for namespace exits check: ", err)
		return nil, httpapi.Error(http.StatusBadRequest, "Failed to parse request body")
	}
	if req.Prefix == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "prefix is required")
	}
	if req.PubKey == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "pubkey is required")
	}
	jwksReq, err := jwk.ParseString(req.PubKey)
	if err != nil {
		log.Debug("pubkey is not a valid JWK string:", req.PubKey, err)
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("pubkey is not a valid JWK string: %s", req.PubKey))
	}
	if jwksReq.Len() != 1 {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("pubkey is a jwks with multiple or zero key: %s", req.PubKey))
	}
	jwkReq, exists := jwksReq.Key(0)
	if !exists {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("the first key from the pubkey does not exist: %s", req.PubKey))
	}

	found, err := registrationExistsByPrefix(req.Prefix)
	if err != nil {
		log.Debugln("Failed to check if namespace exists by prefix", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to check if the namespace exists")
	}
	if !found {
		// We return 200 even with prefix not found so that 404 can be used to check if the route exists (OSDF)
		// and fallback to OSDF way of checking if we do get 404
		res := server_structs.CheckNamespaceExistsRes{PrefixExists: false, Message: "Prefix was not found in database"}
		return httpapi.OK(res), nil
	}
	// Just to check if the key matches. We don't care about approval status
	jwksDb, _, err := getRegistrationJwksByPrefix(req.Prefix)
	if err != nil {
		log.Errorf("Error in getRegistrationJwksByPrefix with prefix %s. %v", req.Prefix, err)
		return nil, httpapi.Error(http.StatusInternalServerError, err.Error())
	}

	registryKey, isPresent := jwksDb.LookupKeyID(jwkReq.KeyID())
	if !isPresent {
		res := server_structs.CheckNamespaceExistsRes{PrefixExists: true, KeyMatch: false, Message: "Given JWK is not present in the JWKS from database"}
		return httpapi.OK(res), nil
	} else if jwk.Equal(registryKey, jwkReq) {
		res := server_structs.CheckNamespaceExistsRes{PrefixExists: true, KeyMatch: true}
		return httpapi.OK(res), nil
	} else {
		res := server_structs.CheckNamespaceExistsRes{PrefixExists: true, KeyMatch: false, Message: "Given JWK does not equal to the JWK from database"}
		return httpapi.OK(res), nil
	}
}

// Check the approval status of namespace registration
const registryCheckApprovalDescription = "Approved is true when the registration is approved, or when the registry does not require approval for its kind " +
	"(`Registry.RequireCacheApproval`, `Registry.RequireOriginApproval`), or for a legacy registration without admin metadata. " +
	"A prefix that is not registered is a 400, not a 404, so that a 404 means the registry does not have this endpoint. " +
	"The body may be JSON or a form, according to its Content-Type."

var registryCheckNamespaceStatusRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.CheckNamespaceStatusRes]](huma.Operation{
	OperationID: "registryCheckNamespaceStatus",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/registry/checkNamespaceStatus",
	Tags:        []string{httpapi.TagRegistry},
	Summary:     "Check whether a registration is approved",
	Description: registryCheckApprovalDescription + " Deprecated: use `POST /api/v1.0/registry/namespaces/check/approval`.",
	Deprecated:  true,
}, httpapi.RequestBody[server_structs.CheckNamespaceStatusReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusInternalServerError))

var registryCheckNamespaceApprovalRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.CheckNamespaceStatusRes]](huma.Operation{
	OperationID: "registryCheckNamespaceApproval",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/registry/namespaces/check/approval",
	Tags:        []string{httpapi.TagRegistry},
	Summary:     "Check whether a registration is approved",
	Description: registryCheckApprovalDescription,
}, httpapi.RequestBody[server_structs.CheckNamespaceStatusReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusInternalServerError))

func checkApprovalHandler(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.CheckNamespaceStatusRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	req := server_structs.CheckNamespaceStatusReq{}
	if err := ctx.ShouldBind(&req); err != nil {
		log.Debug("Failed to parse request body for namespace status check: ", err)
		return nil, httpapi.Error(http.StatusBadRequest, "Failed to parse request body")
	}
	if req.Prefix == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "prefix is required")
	}
	exists, err := registrationExistsByPrefix(req.Prefix)
	if err != nil {
		log.Errorf("Error in registrationExistsByPrefix with prefix %s. %v", req.Prefix, err)
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Error checking if namespace %s already exists", req.Prefix))
	}
	// Return 400 if the namespace doesn't exist to spare 404 for the legacy OSDF registry endpoint, which doesn't have this route
	// and we relies on 404 to check for backward compatibility
	if !exists {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("The namespace %s does not exist in the registry", req.Prefix))
	}

	ns, err := getRegistrationByPrefix(req.Prefix)
	if err != nil || ns == nil {
		log.Errorf("Error in getRegistrationByPrefix with prefix %s. %v", req.Prefix, err)
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Error getting namespace %s: %s", req.Prefix, err.Error()))
	}
	emptyMetadata := server_structs.AdminMetadata{}
	// If Registry.RequireCacheApproval or Registry.RequireOriginApproval is false
	// we return Approved == true
	if ns.AdminMetadata != emptyMetadata {
		// Caches
		if server_structs.IsCacheNS(req.Prefix) && param.Registry_RequireCacheApproval.GetBool() {
			res := server_structs.CheckNamespaceStatusRes{Approved: ns.AdminMetadata.Status == server_structs.RegApproved}
			return httpapi.OK(res), nil
		} else if !param.Registry_RequireCacheApproval.GetBool() {
			res := server_structs.CheckNamespaceStatusRes{Approved: true}
			return httpapi.OK(res), nil
		} else {
			// Origins
			if param.Registry_RequireOriginApproval.GetBool() {
				res := server_structs.CheckNamespaceStatusRes{Approved: ns.AdminMetadata.Status == server_structs.RegApproved}
				return httpapi.OK(res), nil
			} else {
				res := server_structs.CheckNamespaceStatusRes{Approved: true}
				return httpapi.OK(res), nil
			}
		}
	} else {
		// For legacy Pelican (<=7.3.0) registry schema without Admin_Metadata
		res := server_structs.CheckNamespaceStatusRes{Approved: true}
		return httpapi.OK(res), nil
	}
}

// Check namespace registration completeness
var registryCheckNamespaceCompletenessRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.CheckNamespaceCompleteRes]](huma.Operation{
	OperationID: "registryCheckNamespaceCompleteness",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/registry/namespaces/check/status",
	Tags:        []string{httpapi.TagRegistry},
	Summary:     "Check whether registrations are complete",
	Description: "For each requested prefix, reports whether its registration has every required field, and the web UI URL to complete it. " +
		"Per-prefix failures are reported in that prefix's `msg`.\n\n" +
		"If the body cannot be parsed, the 400 error body is followed in the same response by a result with no entries; " +
		"if the federation information cannot be loaded, a 500 error body is written before the results.",
}, httpapi.RequestBody[server_structs.CheckNamespaceCompleteReq](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusInternalServerError))

func checkStatusHandler(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.CheckNamespaceCompleteRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	nssReq := server_structs.CheckNamespaceCompleteReq{}
	results := map[string]server_structs.NamespaceCompletenessResult{}

	err := ctx.BindJSON(&nssReq)
	if err != nil {
		// There is no return here, so the (empty) results below are written
		// after this body. Kept as is.
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: "failed to parse request body: " + err.Error()})
	}
	for _, prefix := range nssReq.Prefixes {
		complete := server_structs.NamespaceCompletenessResult{}
		exists, err := registrationExistsByPrefix(prefix)
		if err != nil {
			complete.Msg = fmt.Sprintf("Failed to check if %s exists: %v", prefix, err)
			results[prefix] = complete
			continue
		}
		if !exists {
			complete.Msg = fmt.Sprintf("Namespace %s does not exist", prefix)
			results[prefix] = complete
			continue
		}
		ns, err := getRegistrationByPrefix(prefix)
		if err != nil {
			complete.Msg = fmt.Sprintf("Failed to retrieve namespace %s: %v", prefix, err)
			results[prefix] = complete
			continue
		}
		fed, err := config.GetFederation(ctx)
		if err != nil {
			log.Error("checkNamespaceCompleteHandler: failed to get federaion:", err)
			// There is no return here; the handler goes on with an empty
			// federation and writes the results after this body. Kept as is.
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Server error when getting federation information: " + err.Error(),
			})
		}
		if ns.AdminMetadata.UserID == "" {
			// Unowned registrations go through the claim page first, which
			// binds the registration to the logged-in user before editing.
			complete.EditUrl = fmt.Sprintf("%s/view/registry/claim/?id=%d", fed.RegistryEndpoint, ns.ID)
		} else if server_structs.IsCacheNS(prefix) {
			complete.EditUrl = fmt.Sprintf("%s/view/registry/cache/edit/?id=%d", fed.RegistryEndpoint, ns.ID)
		} else if server_structs.IsOriginNS(prefix) {
			complete.EditUrl = fmt.Sprintf("%s/view/registry/origin/edit/?id=%d", fed.RegistryEndpoint, ns.ID)
		} else {
			complete.EditUrl = fmt.Sprintf("%s/view/registry/namespace/edit/?id=%d", fed.RegistryEndpoint, ns.ID)
		}
		err = config.GetValidate().Struct(ns)
		if err != nil {
			// translate validation error to human readable
			errs := err.(validator.ValidationErrors)
			complete.Msg = "Incomplete registration: "
			for _, err := range errs {
				complete.Msg += err.Translate(config.GetEnTranslator()) + "\n"
			}
			results[prefix] = complete
			continue
		} else {
			complete.Completed = true
			results[prefix] = complete
			continue
		}
	}
	return httpapi.OK(server_structs.CheckNamespaceCompleteRes{Results: results}), nil
}

// getAllowedPrefixesForCachesHandler is the handler function for the
// /caches/allowedPrefixes endpoint.
var registryGetAllowedPrefixesForCachesRoute = httpapi.Define[struct{}, httpapi.Response[map[string][]string]](huma.Operation{
	OperationID: "registryGetAllowedPrefixesForCaches",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry/caches/allowedPrefixes",
	Tags:        []string{httpapi.TagRegistry},
	Summary:     "Get the prefixes each cache is allowed to serve",
	Description: "Maps a cache hostname to the prefixes it is allowed to serve, from the `AllowedPrefixes` custom field of cache registrations. " +
		"A cache that is not listed may serve any prefix. Used by the director. " +
		"Served by the `GET /api/v1.0/registry/*` dispatcher for any path ending in `/caches/allowedPrefixes`.",
}, httpapi.Errors(http.StatusInternalServerError))

func getAllowedPrefixesForCachesHandler(context.Context, *struct{}) (*httpapi.Response[map[string][]string], error) {
	allowedPrefixesForCachesData, err := getAllowedPrefixesForCaches()

	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Error fetching allowed prefixes for caches data: %s", err.Error()))
	}

	return httpapi.OK(allowedPrefixesForCachesData), nil
}

// getServerByPrefixHandler returns server details for a given namespace prefix
var registryGetServerByPrefixRoute = httpapi.Define[registryPrefixInput, httpapi.Response[*server_structs.ServerRegistration]](huma.Operation{
	OperationID: "registryGetServerByPrefix",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry/server/{prefix}",
	Tags:        []string{httpapi.TagRegistry},
	Summary:     "Get the server registered under a prefix",
	Description: "Returns the server registration (origin or cache) for a server prefix such as `/origins/example.org`, " +
		"and records that the server was seen. Served by the `GET /api/v1.0/registry/*` dispatcher.",
}, httpapi.Errors(http.StatusBadRequest, http.StatusNotFound, http.StatusInternalServerError))

func getServerByPrefixHandler(reqCtx context.Context, _ *registryPrefixInput) (*httpapi.Response[*server_structs.ServerRegistration], error) {
	ctx := httpapi.GinContext(reqCtx)
	// Get prefix from context (set by wildcardHandler)
	prefixVal, exists := ctx.Get("prefix")
	if !exists {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid prefix. Prefix cannot be empty")
	}
	prefix, ok := prefixVal.(string)
	if !ok || prefix == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid prefix. Prefix cannot be empty")
	}

	server, err := getServerByPrefix(prefix)
	if err != nil {
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Failed to get server by prefix: %s", err.Error()))
	}

	// Check if server was found (empty ID indicates not found)
	if server.ID == "" {
		return nil, httpapi.Error(http.StatusNotFound, "Server not found for the given prefix")
	}

	// Refresh servers.last_seen so the cleanup goroutine knows this server is still active.
	if err := updateServerLastSeen(server.ID); err != nil {
		log.Warningf("Failed to update last_seen for server %q (prefix %q): %v", server.ID, prefix, err)
	}

	return httpapi.OK(server), nil
}

func RegisterRegistryAPI(router *gin.RouterGroup) {
	registryAPI := router.Group("/api/v1.0/registry")

	// DO NOT add any other GET route with path starts with "/" to registryAPI
	// It will cause duplicated route error. Use wildcardHandler to handle such
	// routing if needed.
	{
		registryRegisterNamespaceRoute.Mount(registryAPI, cliRegisterNamespace)
		registryListAllNamespacesRoute.Mount(registryAPI, getAllNamespacesHandler)

		// Handle everything under "/" route with GET method
		registryAPI.GET("/*wildcard", wildcardHandler)
		registryCheckNamespaceExistsRoute.Mount(registryAPI, checkNamespaceExistsHandler)
		registryCheckNamespaceStatusRoute.Mount(registryAPI, checkApprovalHandler)
		registryUpdateNamespacesPubKeyRoute.Mount(registryAPI, updateNamespacesPubKey)

		// The handler reads the prefix from the Gin "wildcard" parameter,
		// so this keeps the Gin route rather than mounting the documented
		// {prefix} path.
		registryAPI.DELETE("/*wildcard", registryDeleteNamespaceByPrefixRoute.GinHandler(deleteNamespaceHandler))
	}

	checkApis := registryAPI.Group("/namespaces/check")
	{
		// We should deprecate the above /checkNamespace* routes and replace them by the following
		// endpoints to comply to RESTful spec
		registryCheckNamespaceCompletenessRoute.Mount(checkApis, checkStatusHandler) // registration completeness status
		registryCheckNamespaceApprovalRoute.Mount(checkApis, checkApprovalHandler)   // approval status
	}
}
