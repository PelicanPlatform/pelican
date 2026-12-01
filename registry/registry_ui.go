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

package registry

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
	"github.com/jellydator/ttlcache/v3"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
	"github.com/pelicanplatform/pelican/utils"
	"github.com/pelicanplatform/pelican/web_ui"
)

type (
	registrationFieldType string

	registrationFieldOption struct {
		Name string `mapstructure:"name" json:"name" yaml:"name"`
		ID   string `mapstructure:"id" json:"id" yaml:"id"`
	}
	registrationField struct {
		Name          string                    `json:"name"`
		DisplayedName string                    `json:"displayed_name"`
		Type          registrationFieldType     `json:"type"`
		Required      bool                      `json:"required"`
		Options       []registrationFieldOption `json:"options"`
		Description   string                    `json:"description"`
		OptionsUrl    string                    `json:"-"` // Internal field to keep track of Urls
	}

	listNamespaceRequest struct {
		PrefixType string `form:"prefixType"`
		Status     string `form:"status"`
		Legacy     bool   `form:"legacy"`
	}

	listNamespacesForUserRequest struct {
		Status string `form:"status"`
	}
)

var registrationFields []registrationField // A list of available registration fields

const (
	String   registrationFieldType = "string"
	Int      registrationFieldType = "int"
	Boolean  registrationFieldType = "bool"
	Enum     registrationFieldType = "enum"
	DateTime registrationFieldType = "datetime"
)

func init() {
	registrationFields = make([]registrationField, 0)
	registrationFields = append(registrationFields, populateRegistrationFields("", server_structs.Registration{})...)

	token.RegisterServerJWKSResolver(func(ctx *gin.Context, serverID string) (jwk.Set, error) {
		server, err := getServerByID(serverID)
		if err != nil {
			return nil, err
		}
		if len(server.Registration) == 0 {
			return nil, errors.New("server registration not found")
		}
		return jwk.Parse([]byte(server.Registration[0].Pubkey))
	})
}

// Populate registrationFields array to provide available namespace registration fields
// for UI to render registration form
func populateRegistrationFields(prefix string, data interface{}) []registrationField {
	var fields []registrationField

	val := reflect.ValueOf(data)
	typ := val.Type()
	for i := 0; i < val.NumField(); i++ {
		field := typ.Field(i)

		// Check for the "post" tag, it can be "exclude" or "required"
		if tag := field.Tag.Get("post"); tag == "exclude" {
			continue
		}

		name := ""
		if prefix != "" {
			name += prefix + "."
		}
		// If the field has a json tag. Use the name from json tag
		tempName := field.Name
		jsonTag := field.Tag.Get("json")
		if jsonTag != "" {
			splitJson := strings.Split(jsonTag, ",")[0]
			if splitJson != "-" {
				tempName = splitJson
			} else {
				// `json:"-"` means this field should be removed from any marshaling
				continue
			}
		}
		description := ""
		descTag := field.Tag.Get("description")
		if descTag != "" {
			description = descTag
		}

		regField := registrationField{
			Name:          name + tempName,
			DisplayedName: utils.SnakeCaseToHumanReadable(tempName),
			Required:      strings.Contains(field.Tag.Get("validate"), "required"),
			Description:   description,
		}

		switch field.Type.Kind() {
		case reflect.Int:
			regField.Type = Int
			fields = append(fields, regField)
		case reflect.String:
			regField.Type = String

			// Institution is a special case
			if regField.Name == "admin_metadata.institution" {
				regField.Type = Enum
			}
			fields = append(fields, regField)
		case reflect.Struct:
			// Check if the struct is of type time.Time
			if field.Type == reflect.TypeOf(time.Time{}) {
				regField.Type = DateTime
				fields = append(fields, regField)
				break
			}
			// If it's AdminMetadata, add prefix and recursively call to parse fields
			if field.Type == reflect.TypeOf(server_structs.AdminMetadata{}) {
				existing_prefix := ""
				if prefix != "" {
					existing_prefix = prefix + "."
				}
				fields = append(fields, populateRegistrationFields(existing_prefix+"admin_metadata", server_structs.AdminMetadata{})...)
			}
		}

		if field.Type == reflect.TypeOf(server_structs.RegistrationStatus("")) {
			regField.Type = Enum
			options := make([]registrationFieldOption, 4)
			options[0] = registrationFieldOption{Name: server_structs.RegIncomplete.String(), ID: server_structs.RegIncomplete.LowerString()}
			options[1] = registrationFieldOption{Name: server_structs.RegPending.String(), ID: server_structs.RegPending.LowerString()}
			options[2] = registrationFieldOption{Name: server_structs.RegApproved.String(), ID: server_structs.RegApproved.LowerString()}
			options[3] = registrationFieldOption{Name: server_structs.RegDenied.String(), ID: server_structs.RegDenied.LowerString()}
			regField.Options = options
			fields = append(fields, regField)
		} else {
			// Skip the field if it's not in the types listed above
			continue
		}
	}
	return fields
}

// registryListNamespacesInput documents the query parameters of
// GET /namespaces; the handler binds them with ctx.ShouldBindQuery.
type registryListNamespacesInput struct {
	PrefixType string `query:"prefixType" doc:"The type of the prefix to filter the results: origin, cache, or namespace. For origin and cache, it filters origin/cache server registrations respectively; for namespace, it filters namespace prefixes"`
	Status     string `query:"status" doc:"The approval status of the registrations: Incomplete, Pending, Approved, Denied, or Unknown. Unknown matches registrations whose status is empty or unknown. For unauthenticated users, any status other than Approved results in a 403"`
	Legacy     string `query:"legacy" doc:"Filter for legacy registrations, which only have the prefix and pubkey fields set. Its presence alone enables the filter, so the value may be omitted; a value that is not a boolean is rejected with a 400"`
}

var registryListNamespacesRoute = httpapi.Define[registryListNamespacesInput, httpapi.Response[[]NamespaceWOPubkey]](huma.Operation{
	OperationID: "registryListNamespaces",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry_ui/namespaces",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Return a list of all namespaces in the registry",
	Description: "A public API to get all namespace registrations in the registry. Note that `pubkey` is not included in the return data.\n\n" +
		"For unauthenticated users, it only returns approved registrations. For authenticated users, it returns registrations with any approval status.",
}, httpapi.Errors(http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError))

// List all namespaces in the registry.
// For authenticated users, it returns all namespaces.
// For non-authenticated users, it returns namespaces with AdminMetadata.Status = Approved
//
// Query against server_type, status
//
// GET /namespaces
func listNamespaces(reqCtx context.Context, _ *registryListNamespacesInput) (*httpapi.Response[[]NamespaceWOPubkey], error) {
	ctx := httpapi.GinContext(reqCtx)
	// Directly call GetUser as we want this endpoint to also be able to serve unauthed users
	user, _, _, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		log.Error("Failed to check user login status: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to check user login status")
	}
	ctx.Set("User", user)
	isAuthed := user != ""
	queryParams := listNamespaceRequest{}
	if err := ctx.ShouldBindQuery(&queryParams); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid query parameters")
	}

	if _, ok := ctx.GetQuery("legacy"); ok {
		queryParams.Legacy = true
	} else {
		queryParams.Legacy = false
	}

	// For unauthed user with non-empty Status query != Approved, return 403
	if !isAuthed && queryParams.Status != "" && queryParams.Status != server_structs.RegApproved.String() {
		return nil, httpapi.Error(http.StatusForbidden, "You don't have permission to filter non-approved namespace registrations")
	}

	// Filter ns by server type
	if queryParams.PrefixType != "" &&
		queryParams.PrefixType != string(prefixForNamespace) &&
		queryParams.PrefixType != string(prefixForOrigin) &&
		queryParams.PrefixType != string(prefixForCache) {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid prefix type: %s", queryParams.PrefixType))
	}

	filterNs := server_structs.Registration{}

	// For authenticated users, it returns all namespaces.
	// For unauthenticated users, it returns namespaces with AdminMetadata.Status = Approved
	if isAuthed {
		if queryParams.Status != "" {
			if server_structs.IsValidRegStatus(queryParams.Status) {
				filterNs.AdminMetadata.Status = server_structs.RegistrationStatus(queryParams.Status)
			} else {
				// There is no return here, so the response below is written
				// after this one (same status, two bodies). Kept as is.
				ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
					Status: server_structs.RespFailed,
					Msg:    fmt.Sprintf("Invalid query parameters %s: status must be one of 'Incomplete', 'Pending', 'Approved', 'Denied', 'Unknown'", queryParams.Status)})
			}
		}
	} else {
		filterNs.AdminMetadata.Status = server_structs.RegApproved
	}

	namespaces, err := getRegistrationsByFilter(filterNs, prefixType(queryParams.PrefixType), queryParams.Legacy)
	if err != nil {
		log.Error("Failed to get namespaces by prefix type: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Server encountered an error trying to list namespaces")
	}
	nssWOPubkey := excludePubKey(namespaces)
	return httpapi.OK(nssWOPubkey), nil
}

// registryListUserNamespacesInput documents the query parameters of
// GET /namespaces/user; the handler binds them with ctx.ShouldBindQuery.
type registryListUserNamespacesInput struct {
	Status string `query:"status" doc:"The approval status of the registrations: Incomplete, Pending, Approved, Denied, or Unknown. Unknown matches registrations whose status is empty or unknown"`
}

var registryListUserNamespacesRoute = httpapi.Define[registryListUserNamespacesInput, httpapi.Response[[]server_structs.Registration]](huma.Operation{
	OperationID: "registryListUserNamespaces",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry_ui/namespaces/user",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Return a list of namespaces owned by the currently authenticated user",
	Description: "Returns the registrations whose owner is the caller's Pelican user ID (or, for a session without one, the caller's username). Unlike the public listing, `pubkey` is included.",
}, httpapi.AuthRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

// List namespaces for the currently authenticated user
//
// # Query against status
//
// GET /namespaces/user
func listNamespacesForUser(reqCtx context.Context, _ *registryListUserNamespacesInput) (*httpapi.Response[[]server_structs.Registration], error) {
	ctx := httpapi.GinContext(reqCtx)
	user := ctx.GetString("User")
	userId := ctx.GetString("UserId")
	if user == "" {
		return nil, httpapi.Error(http.StatusUnauthorized, "You need to login to perform this action")
	}
	queryParams := listNamespacesForUserRequest{}
	if err := ctx.ShouldBindQuery(&queryParams); err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid query parameters: %v", err))
	}

	filterNs := server_structs.Registration{AdminMetadata: server_structs.AdminMetadata{UserID: userId}}
	// A session without User ID (e.g. the CLI admin token) fallbacks to use "user" to build filter.
	if userId == "" {
		filterNs = server_structs.Registration{AdminMetadata: server_structs.AdminMetadata{UserID: user}}
	}

	if queryParams.Status != "" {
		if server_structs.IsValidRegStatus(queryParams.Status) {
			filterNs.AdminMetadata.Status = server_structs.RegistrationStatus(queryParams.Status)
		} else {
			// There is no return here, so the response below is written
			// after this one (same status, two bodies). Kept as is.
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Invalid query parameters %s: status must be one of 'Incomplete', 'Pending', 'Approved', 'Denied', 'Unknown'", queryParams.Status)})
		}
	}

	namespaces, err := getRegistrationsByFilter(filterNs, "", false)
	if err != nil {
		log.Error("Error getting namespaces for user ID ", userId)
		return nil, httpapi.Error(http.StatusInternalServerError, "Error getting namespaces by user ID")
	}
	return httpapi.OK(namespaces), nil
}

var registryGetRegistrationFieldsRoute = httpapi.Define[struct{}, httpapi.Response[[]registrationField]](huma.Operation{
	OperationID: "registryGetRegistrationFields",
	Method:      http.MethodOptions,
	Path:        "/api/v1.0/registry_ui/namespaces",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Return a list of fields available to register",
	Description: "Describes the fields of a registration, for the web UI to render the registration form.",
}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusInternalServerError))

func getNamespaceRegFields(context.Context, *struct{}) (*httpapi.Response[[]registrationField], error) {
	for idx, field := range registrationFields {
		if field.OptionsUrl != "" {
			options, err := getCachedOptions(field.OptionsUrl, ttlcache.DefaultTTL)
			if err != nil {
				log.Errorf("failed to get options from optionsUrl %s for key %s", field.OptionsUrl, field.Name)
				return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("failed to get options from optionsUrl %s for key %s", field.OptionsUrl, field.Name))
			}
			registrationFields[idx].Options = options
		}
	}
	return httpapi.OK(registrationFields), nil
}

// resolveRegistrationOwnership answers "does the caller user own this registration id?"
func resolveRegistrationOwnership(ctx *gin.Context, id int, userId string, isAdmin bool) (belongsTo bool, ok bool) {
	if isAdmin {
		return false, true
	}
	belongsTo, err := registrationBelongsToUser(id, userId)
	if err != nil {
		log.Error("Error checking if namespace belongs to the user: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error checking if namespace belongs to the user"})
		return false, false
	}
	return belongsTo, true
}

// applyOwnerEdits restricts owner-editable fields of an approved registration
func applyOwnerEdits(stored server_structs.Registration, edited server_structs.Registration) server_structs.Registration {
	stored.AdminMetadata.Description = edited.AdminMetadata.Description
	stored.AdminMetadata.Institution = edited.AdminMetadata.Institution
	stored.AdminMetadata.SecurityContactUserID = edited.AdminMetadata.SecurityContactUserID
	return stored
}

// Create a new namespace registration or update existing namespace registration.
//
// For update, an admin can change any field of any registration. The owner of an approved
// registration can change specific fields (see applyOwnerEdits).
//
// One caveat in updating is that if the namespace to update was a legacy registration, i.e. It doesn't have
// AdminMetaData populated, an update __will__ populate the AdminMetaData field and update
// AdminMetaData based on user input. However, internal fields are still preserved.
//
// POST /namespaces
// PUT /namespaces/:id
//
// It returns the success body for a create, nil for a successful update
// (which sends no body), or an error to send. When a helper already wrote
// the response through ctx, it returns (nil, nil) and ctx.Writer.Written()
// is true.
func createUpdateNamespace(ctx *gin.Context, isUpdate bool) (*server_structs.SimpleApiResp, error) {
	accessToken := ctx.Query("access_token")
	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		log.Error("Failed to get user groups: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user groups")
	}
	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := web_ui.CheckAdmin(identity)

	id := 0 // namespace ID when doing update, will be populated later
	if user == "" {
		return nil, httpapi.Error(http.StatusUnauthorized, "You need to login to perform this action")
	}
	var existingNs *server_structs.Registration
	if isUpdate {
		idStr := ctx.Param("id")
		var err error
		id, err = strconv.Atoi(idStr)
		if err != nil || id <= 0 {
			// Handle the error if id is not a valid integer
			return nil, httpapi.Error(http.StatusBadRequest, "Invalid ID format. ID must a positive integer")
		}
		existingNs, err = getRegistrationById(id)
		if errors.Is(err, errRegistrationNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "Can't update namespace: namespace not found")
		} else if err != nil {
			log.Error("Failed to get namespace by ID: ", err)
			return nil, httpapi.Error(http.StatusInternalServerError, "Error retrieving namespace")
		}
	}

	ns := server_structs.Registration{}
	if ctx.ShouldBindJSON(&ns) != nil {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid create or update namespace request")
	}
	if !isUpdate { // create
		ns.AdminMetadata.UserID = userId
	}
	// Assign ID from path param because the request data doesn't have ID set
	ns.ID = id

	// Allow the owner of an approved registration to change its descriptive fields only
	ownerEditOfApproved := isUpdate && !isAdmin &&
		existingNs.AdminMetadata.Status == server_structs.RegApproved
	if ownerEditOfApproved {
		ns = applyOwnerEdits(*existingNs, ns)
	}

	// Check that Prefix is a valid prefix
	updated_prefix, err := validatePrefix(ns.Prefix)
	if err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Validation for Prefix failed: %v", err))
	}
	ns.Prefix = updated_prefix

	if !isUpdate {
		// Check if prefix exists before doing anything else. Skip check if it's update operation
		exists, err := registrationExistsByPrefix(ns.Prefix)
		if err != nil {
			log.Errorf("Failed to check if namespace already exists: %v", err)
			return nil, httpapi.Error(http.StatusInternalServerError, "Server encountered an error checking if namespace already exists")
		}
		if exists {
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("The prefix %s is already registered", ns.Prefix))
		}
	}

	// Check if pubKey is a valid JWK
	pubkey, err := validateJwks(ns.Pubkey)
	if err != nil {
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Validation for Pubkey failed: %v", err))
	}

	// Check if the parent or child path along the prefix has been registered
	// Admin can waive this check and update any prefix's public key
	var inTopo bool
	var topoNss []Topology
	var valErr error
	var sysErr error
	if isUpdate && isAdmin {
		log.Debug("Skip key chaining validation when admin user is updating a namespace")
	} else {
		inTopo, topoNss, valErr, sysErr = validateKeyChaining(ns.Prefix, pubkey)
		if valErr != nil {
			log.Errorln("Bad prefix when validating key chaining", valErr)
			return nil, httpapi.Error(http.StatusBadRequest, valErr.Error())
		}
		if sysErr != nil {
			log.Errorln("Validation for key chaining failed", sysErr)
			return nil, httpapi.Error(http.StatusInternalServerError, sysErr.Error())
		}
	}

	validInst, err := validateInstitution(ns.AdminMetadata.Institution)

	if !validInst {
		if err != nil {
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Validation for Institution failed: %v", err))
		}
		return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Institution \"%s\" is not in the list of available institutions to register.", ns.AdminMetadata.Institution))
	}

	formatCustomFields(ns.CustomFields)

	if validCF, err := validateCustomFields(ns.CustomFields); !validCF {
		if !validCF && err != nil {
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Validation failed: %v", err))
		} else if !validCF {
			return nil, httpapi.Error(http.StatusBadRequest, "Invalid custom fields without a validation error returned")
		}
	}

	if !isUpdate { // Create
		// Overwrite status to Pending to filter malicious request
		ns.AdminMetadata.Status = server_structs.RegPending
		if inTopo {
			ns.AdminMetadata.Description = fmt.Sprintf("[ Attention: A superspace or subspace of this prefix exists in OSDF topology: %s ] ", GetTopoPrefixString(topoNss))
		}
		// Basic validation (type, required, etc)
		errs := config.GetValidate().Struct(ns)
		if errs != nil {
			validationErrs := errs.(validator.ValidationErrors)
			errMsg := "Validation failed: "
			for _, err := range validationErrs {
				errMsg += err.Translate(config.GetEnTranslator()) + "\n"
			}
			return nil, httpapi.Error(http.StatusBadRequest, errMsg)
		}
		if err := AddRegistration(&ns); err != nil {
			log.Errorf("Failed to insert namespace with id %d. %v", ns.ID, err)
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("New registration failed. %s", err.Error()))
		}
		if inTopo {
			return &server_structs.SimpleApiResp{
				Status: server_structs.RespOK,
				Msg:    fmt.Sprintf("Prefix %s successfully registered. Note that there is an existing superspace or subspace of the namespace in the OSDF topology: %s. The registry admin will review your request and approve your namespace if this is expected.", ns.Prefix, GetTopoPrefixString(topoNss)),
			}, nil
		} else {
			return &server_structs.SimpleApiResp{
				Status: server_structs.RespOK,
				Msg:    fmt.Sprintf("Prefix %s successfully registered", ns.Prefix),
			}, nil
		}
	} else { // Update
		existingStatus := existingNs.AdminMetadata.Status

		// Ownership is never set or changed through the request body, with two
		// exceptions, each written through database.SetRegistrationOwner rather
		// than the field update: a registry administrator may set or change the
		// owner of any registration, and the tokenized-claim leg below binds an
		// unowned registration to the key-holder.
		adminAssignedOwner := ""
		if isAdmin && ns.AdminMetadata.UserID != existingNs.AdminMetadata.UserID {
			adminAssignedOwner = ns.AdminMetadata.UserID
		}
		ns.AdminMetadata.UserID = existingNs.AdminMetadata.UserID
		// an empty adminAssignedOwner leaves the owner alone
		if adminAssignedOwner != "" {
			if err := validateRegistrationOwner(adminAssignedOwner); err != nil {
				if errors.Is(err, errUnknownRegistrationOwner) {
					return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Failed to assign the registration to a new owner: %v", err))
				}
				log.Errorf("Failed to assign new owner %q to registration %d: %v", adminAssignedOwner, ns.ID, err)
				return nil, httpapi.Error(http.StatusInternalServerError, "Failed to assign the registration to a new owner: new owner lookup failed")
			}
			// New owner is in memory by now. Next, the required-field validation below
			// sees the owner; the row is written once the rest of the request validates.
			ns.AdminMetadata.UserID = adminAssignedOwner
		}

		// Then check if the user has privilege to update
		belongsTo, ok := resolveRegistrationOwnership(ctx, ns.ID, userId, isAdmin)
		if !ok {
			return nil, nil
		}

		if !isAdmin { // Not admin, need to check if the namespace belongs to the user
			if !belongsTo {
				// If the user doesn't own the namespace, they can't edit it
				// but if they have an access token generated by the private key
				// that corresponds to the public key of the namespace they are trying to access,
				//  we allow them to do it so that admin can fill out the rest of the registration if the user_id is empty
				if accessToken == "" {
					log.Errorf("Access denied from user %s for namespace with id=%d", user, id)
					return nil, httpapi.Error(http.StatusForbidden, "You do not have permissions to access this namespace registration. Check the id or if you own the namespace")
				}
			}
			if existingNs.AdminMetadata.Status == server_structs.RegApproved {
				if !belongsTo {
					log.Errorf("User '%s' is trying to modify approved namespace registration with id=%d", user, ns.ID)
					return nil, httpapi.Error(http.StatusForbidden, "You don't have permission to modify an approved registration. Please contact your federation administrator")
				}
			}

			// If non-admin user accesses a namespace with user_id != user but with access_token
			if !isAdmin && !belongsTo && accessToken != "" {
				// This path allows the holder of a registration's key to claim an unowned
				// registration after origin/cache's initial auto-registration. A non-owner
				// can never edit a registration that already has an owner, even with a key/token.
				// Legitimate edit flows are preserved: owner via the belongsTo path,
				// federation admin via the isAdmin path.
				if existingNs.AdminMetadata.UserID != "" {
					log.Errorf("Access denied: user %q attempted to modify namespace %q owned by %q via access token", user, existingNs.Prefix, existingNs.AdminMetadata.UserID)
					return nil, httpapi.Error(http.StatusForbidden, "You do not have permission to modify a registration that already belongs to another user")
				}

				jwks, err := jwk.Parse([]byte(existingNs.Pubkey))
				if err != nil {
					log.Errorf("Error parsing the stored public key of the namespace %s with ID %d: %v", existingNs.Prefix, ns.ID, err)
					return nil, httpapi.Error(http.StatusInternalServerError, "Error parsing the stored public key of the registration")
				}

				scopeValidator := token_scopes.CreateScopeValidator([]token_scopes.TokenScope{token_scopes.Registry_EditRegistration}, false)
				if _, err := token.VerifyWithKeyset(accessToken, jwks, jwt.WithValidator(scopeValidator)); err != nil {
					log.Errorf("Failed to verify access token for namespace %q (ID %d) by user %q: %v", existingNs.Prefix, ns.ID, user, err)
					return nil, httpapi.Error(http.StatusForbidden, "Invalid access token")
				}

				// Proof of possession succeeded on an unowned registration: the
				// key-holder claims it. The request-body user_id is ignored.
				if userId == "" {
					return nil, httpapi.Error(http.StatusForbidden, "Claiming a registration requires a session with a Pelican user ID; log in through the web interface")
				}
				// Bind ownership through the guarded claim primitive claimRegistration() before
				// applying the field edits in updateRegistration(), because the latter deliberately
				// never writes ownership. Claim-first ordering keeps the failure mode benign: an
				// owned row with unsaved fields the caller can retry as owner, rather than an
				// unowned row with request-provided fields.
				if err := claimRegistration(ns.ID, userId); err != nil {
					if errors.Is(err, errRegistrationAlreadyOwned) {
						// Lost a race with a concurrent claim of the same registration
						log.Errorf("User %q (ID %q) lost a concurrent claim of namespace %q (ID %d)", user, userId, existingNs.Prefix, ns.ID)
						return nil, httpapi.Error(http.StatusForbidden, "You do not have permission to modify a registration that already belongs to another user")
					}
					log.Errorf("Failed to claim registration %d for user %q (ID %q): %v", ns.ID, user, userId, err)
					return nil, httpapi.Error(http.StatusInternalServerError, "Failed to claim the registration")
				}
				// In-memory only, so the required-field validation below sees
				// the owner claimRegistration just recorded.
				ns.AdminMetadata.UserID = userId
				// The claim advanced the row's UpdatedAt; re-read so the write
				// below checks against the row as it is now.
				existingNs, err = getRegistrationById(ns.ID)
				if err != nil {
					log.Errorf("Failed to re-read registration %d after claim: %v", ns.ID, err)
					return nil, httpapi.Error(http.StatusInternalServerError, "Error retrieving namespace")
				}
			}
		}

		// Basic validation (type, required, etc)
		errs := config.GetValidate().Struct(ns)
		if errs != nil {
			validationErrs := errs.(validator.ValidationErrors)
			errMsg := "Validation failed: "
			totalErr := 0
			for _, err := range validationErrs {
				// Registry admin can correct an unclaimed registration
				if err.Field() == "UserID" && err.Tag() == "required" && isAdmin {
					continue
				}
				errMsg += err.Translate(config.GetEnTranslator()) + "\n"
				totalErr += 1
			}
			if totalErr > 0 {
				return nil, httpapi.Error(http.StatusBadRequest, errMsg)
			}
		}

		if adminAssignedOwner != "" {
			// updateRegistration deliberately never writes ownership, so the
			// owner goes through its own primitive first.
			if err := assignRegistrationOwner(ns.ID, adminAssignedOwner); err != nil {
				log.Errorf("Failed to assign owner %q to registration %d: %v", adminAssignedOwner, ns.ID, err)
				return nil, httpapi.Error(http.StatusInternalServerError, "Failed to assign the registration owner")
			}
			// The owner write advanced the row's UpdatedAt; re-read so the
			// write below checks against the row as it is now.
			existingNs, err = getRegistrationById(ns.ID)
			if err != nil {
				log.Errorf("Failed to re-read registration %d after assigning its owner: %v", ns.ID, err)
				return nil, httpapi.Error(http.StatusInternalServerError, "Error retrieving namespace")
			}
		}

		// If the user has privilege to update, go ahead
		if err := updateRegistration(&ns, ownerEditOfApproved, existingNs.AdminMetadata.UpdatedAt); err != nil {
			if errors.Is(err, errRegistrationModified) {
				return nil, httpapi.Error(http.StatusConflict, "The registration changed while your request was being processed. Reload it and try again")
			}
			log.Errorf("Failed to update namespace with id %d. %v", ns.ID, err)
			return nil, httpapi.Error(http.StatusInternalServerError, "Fail to update namespace")
		}

		// A fully-valid submission moves an auto-registered (Incomplete)
		// registration into the admin review queue. The only way an update
		// reaches this point while still failing validation is the admin
		// UserID bypass above: an admin correcting an unowned registration
		// without naming its owner leaves it Incomplete until the operator
		// claims it or an admin assigns the owner. Denial is likewise not
		// final: editing a Denied registration (e.g. to fix the problem that
		// led to the denial) resubmits it as Pending for another round of review.
		if existingStatus == server_structs.RegIncomplete || existingStatus == server_structs.RegDenied {
			if verr := config.GetValidate().Struct(ns); verr == nil {
				if serr := updateRegistrationStatusById(ns.ID, server_structs.RegPending, ""); serr != nil {
					log.Errorf("Failed to promote registration %d from %s to Pending: %v", ns.ID, existingStatus, serr)
					return nil, httpapi.Error(http.StatusInternalServerError, "Registration was updated but could not be submitted for review")
				}
			}
		}
	}
	return nil, nil
}

// registryRegistrationIDInput is the path of the /namespaces/{id} routes.
type registryRegistrationIDInput struct {
	ID string `path:"id" doc:"The registration ID, a positive integer"`
}

// registryRegistrationAccessTokenInput adds the optional access token that
// lets the holder of a registration's key act on an unowned registration.
type registryRegistrationAccessTokenInput struct {
	ID          string `path:"id" doc:"The registration ID, a positive integer"`
	AccessToken string `query:"access_token" doc:"A token minted by the registered server, signed by the private key matching the registration's public key, with the registry.edit_registration scope. It lets a user who does not own the registration act on it"`
}

var registryCreateNamespaceRoute = httpapi.Define[struct{}, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "registryCreateNamespace",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/registry_ui/namespaces",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Create a new namespace registration",
	Description: "The new registration is owned by the caller and starts as `Pending`, whatever status the request carries. " +
		"If the registry runs in OSDF mode, `msg` notes an existing superspace or subspace of the prefix in the OSDF topology. " +
		"Requests must carry the `X-CSRF-Token` header obtained from `GET /api/v1.0/auth/whoami`.",
}, httpapi.AuthRequired(),
	httpapi.RequestBody[server_structs.Registration](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusInternalServerError))

func createNamespace(reqCtx context.Context, _ *struct{}) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	res, err := createUpdateNamespace(httpapi.GinContext(reqCtx), false)
	if err != nil || res == nil {
		return nil, err
	}
	return httpapi.OK(*res), nil
}

var registryUpdateNamespaceRoute = httpapi.Define[registryRegistrationAccessTokenInput, struct{}](huma.Operation{
	OperationID:   "registryUpdateNamespace",
	Method:        http.MethodPut,
	Path:          "/api/v1.0/registry_ui/namespaces/{id}",
	Tags:          []string{httpapi.TagRegistryUI},
	Summary:       "Update the namespace registration by `id`",
	DefaultStatus: http.StatusOK,
	Description: "A registry admin can update any field of any registration, and may set or change its owner (`admin_metadata.user_id`).\n\n" +
		"Non-admin users can update only registrations they own. For a registration with `admin_metadata.status == Approved`, " +
		"only `admin_metadata.description`, `admin_metadata.institution`, and `admin_metadata.security_contact_user_id` are updated; " +
		"the other fields keep their stored values.\n\n" +
		"A user who does not own an unowned registration may update it, and thereby claim it, by presenting an `access_token` signed by the registration's key.\n\n" +
		"A fully valid update of an `Incomplete` or `Denied` registration resubmits it as `Pending`. " +
		"A successful update sends an empty 200 response. " +
		"Requests must carry the `X-CSRF-Token` header obtained from `GET /api/v1.0/auth/whoami`.",
}, httpapi.AuthRequired(),
	httpapi.RequestBody[server_structs.Registration](true),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusInternalServerError))

func updateNamespace(reqCtx context.Context, _ *registryRegistrationAccessTokenInput) (*struct{}, error) {
	ctx := httpapi.GinContext(reqCtx)
	if _, err := createUpdateNamespace(ctx, true); err != nil {
		return nil, err
	}
	if ctx.Writer.Written() {
		return nil, nil
	}
	return &struct{}{}, nil
}

// Get one namespace by id.
// Admin can see any namespace detail while non-admin can only see his/her namespace
//
// GET /namesapces/:id
var registryGetNamespaceRoute = httpapi.Define[registryRegistrationAccessTokenInput, httpapi.Response[*server_structs.Registration]](huma.Operation{
	OperationID: "registryGetNamespace",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry_ui/namespaces/{id}",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Return the namespace registration by `id`",
	Description: "A registry admin can get any registration. Other users can get only registrations they own, " +
		"unless they present an `access_token` signed by the registration's key; otherwise the response is 403.",
}, httpapi.AuthRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

func getNamespace(reqCtx context.Context, _ *registryRegistrationAccessTokenInput) (*httpapi.Response[*server_structs.Registration], error) {
	ctx := httpapi.GinContext(reqCtx)
	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		log.Error("Failed to get user groups: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user groups")
	}
	idStr := ctx.Param("id")
	accessToken := ctx.Query("access_token")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		// Handle the error if id is not a valid integer
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid ID format. ID must a non-zero integer")
	}
	exists, err := registrationExistsById(id)
	if err != nil {
		log.Error("Error checking if namespace exists: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Error checking if namespace exists")
	}
	if !exists {
		log.Errorf("Namespace not found for id: %d", id)
		return nil, httpapi.Error(http.StatusNotFound, "Namespace not found")
	}

	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := web_ui.CheckAdmin(identity)
	belongsTo, ok := resolveRegistrationOwnership(ctx, id, userId, isAdmin)
	if !ok {
		return nil, nil
	}

	// A non-owner can't view the registration unless they present an access
	// token signed by the private key matching the registration's public key,
	// which lets the key holder fill out the rest of an unowned registration.
	if !isAdmin && !belongsTo && accessToken == "" {
		log.Errorf("Access denied from user %s for namespace with id=%d", user, id)
		return nil, httpapi.Error(http.StatusForbidden, "You do not have permissions to access this namespace registration. Check the id or if you own the namespace")
	}

	ns, err := getRegistrationById(id)
	if err != nil {
		log.Error("Error getting namespace: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Error getting namespace")
	}

	// If non-admin user accesses a namespace with user_id != user but with access_token
	if !isAdmin && !belongsTo && accessToken != "" {
		jwks, err := jwk.Parse([]byte(ns.Pubkey))
		if err != nil {
			log.Errorf("Error parsing the public key of the namespace %s with ID %d: %v", ns.Prefix, ns.ID, err)
			return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Error parsing the public key of the namespace %s with ID %d: %v", ns.Prefix, ns.ID, err))
		}

		scopeValidator := token_scopes.CreateScopeValidator([]token_scopes.TokenScope{token_scopes.Registry_EditRegistration}, false)
		if _, err := token.VerifyWithKeyset(accessToken, jwks, jwt.WithValidator(scopeValidator)); err != nil {
			log.Errorf("Failed to verify access token for namespace %q (ID %d) by user %q: %v", ns.Prefix, ns.ID, user, err)
			return nil, httpapi.Error(http.StatusForbidden, fmt.Sprint("Invalid access token: ", err))
		}
	}

	return httpapi.OK(ns), nil
}

// Claim an unowned registration: after verifying the access token minted by
// the registering server against the registration's public key, bind the
// registration to the logged-in user. The stable Pelican user ID is recorded
// as the owner; a session without one is refused (403). Re-claiming a
// registration the caller already owns succeeds idempotently.
//
// POST /namespaces/:id/claim?access_token=<token>
var registryClaimNamespaceRoute = httpapi.Define[registryRegistrationAccessTokenInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "registryClaimNamespace",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/registry_ui/namespaces/{id}/claim",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Claim an unowned namespace registration for the logged-in user",
	Description: "Binds an unowned (auto-registered) registration to the logged-in user. " +
		"The `access_token` query parameter is required: it must be minted by the registered server and is verified against " +
		"the registration's stored public key with scope `registry.edit_registration`; " +
		"possession of a token signed by the registration's private key proves the caller operates the registered server.\n\n" +
		"The recorded owner is the caller's stable Pelican user ID; a session without one " +
		"(e.g. the CLI admin token) cannot take ownership and receives 403.\n\n" +
		"Re-claiming a registration the caller already owns succeeds idempotently. A " +
		"registration owned by another user returns 409; ownership can then only be " +
		"transferred by the current owner or a federation administrator.",
}, httpapi.AuthRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusInternalServerError))

func claimNamespace(reqCtx context.Context, _ *registryRegistrationAccessTokenInput) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	accessToken := ctx.Query("access_token")
	user, userId, _, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		log.Error("Failed to get user groups: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user groups")
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusUnauthorized, "You need to login to perform this action")
	}
	// The owner is recorded as the immutable Pelican user ID; a session
	// without one (e.g. the CLI admin token) cannot take ownership.
	if userId == "" {
		return nil, httpapi.Error(http.StatusForbidden, "Claiming a registration requires a session with a Pelican user ID; log in through the web interface")
	}
	idStr := ctx.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid ID format. ID must a positive integer")
	}
	if accessToken == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "An access_token generated by the registered server is required to claim a registration")
	}
	ns, err := getRegistrationById(id)
	if err != nil {
		if errors.Is(err, errRegistrationNotFound) {
			return nil, httpapi.Error(http.StatusNotFound, "Namespace not found")
		}
		log.Error("Error getting namespace: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Error getting namespace")
	}
	if ns.AdminMetadata.UserID != "" {
		if ns.AdminMetadata.UserID == userId {
			// Idempotent: the caller already owns this registration
			return httpapi.OK(server_structs.SimpleApiResp{
				Status: server_structs.RespOK,
				Msg:    "success",
			}), nil
		}
		return nil, httpapi.Error(http.StatusConflict, "This registration has already been claimed. Contact the current owner or a federation administrator to transfer it")
	}

	// Possession of a token signed by the registration's private key is the
	// proof that the caller operates the registered server.
	jwks, err := jwk.Parse([]byte(ns.Pubkey))
	if err != nil {
		log.Errorf("Error parsing the public key of the namespace %s with ID %d: %v", ns.Prefix, ns.ID, err)
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprintf("Error parsing the public key of the namespace %s with ID %d: %v", ns.Prefix, ns.ID, err))
	}
	scopeValidator := token_scopes.CreateScopeValidator([]token_scopes.TokenScope{token_scopes.Registry_EditRegistration}, false)
	if _, err := token.VerifyWithKeyset(accessToken, jwks, jwt.WithValidator(scopeValidator)); err != nil {
		log.Errorf("Failed to verify access token to claim namespace %q (ID %d) by user %q: %v", ns.Prefix, ns.ID, user, err)
		return nil, httpapi.Error(http.StatusForbidden, fmt.Sprint("Invalid access token: ", err))
	}

	if err := claimRegistration(id, userId); err != nil {
		if errors.Is(err, errRegistrationAlreadyOwned) {
			// Lost a race with a concurrent claim between the pre-check
			// above and the guarded write.
			return nil, httpapi.Error(http.StatusConflict, "This registration has already been claimed. Contact the current owner or a federation administrator to transfer it")
		}
		log.Errorf("Failed to set the owner of registration %d to %s: %v", id, userId, err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to claim the registration")
	}
	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "success",
	}), nil
}

// createRegistrationOwnershipInviteReq is the body for
// POST /namespaces/:id/ownership-invites. ExpiresIn is a Go duration
// string; absent or empty defaults to 7 days. The link is always
// single-use — ownership transfer is a one-shot operation.
type createRegistrationOwnershipInviteReq struct {
	ExpiresIn string `json:"expiresIn,omitempty" doc:"How long the invite stays redeemable, as a Go duration string. Defaults to 168h (7 days); must be positive and at most 720h (30 days)" example:"168h"`
}

// createRegistrationOwnershipInviteRes mirrors the collection-ownership
// invite response shape so the frontend's link displayer can consume it
// without a kind-specific adapter.
type createRegistrationOwnershipInviteRes struct {
	ID          string    `json:"id" doc:"The invite link ID"`
	InviteToken string    `json:"inviteToken" doc:"The plaintext invite token. It is shown only in this response"`
	ExpiresAt   time.Time `json:"expiresAt" doc:"When the invite expires"`
	IsSingleUse bool      `json:"isSingleUse" doc:"Always true: an ownership transfer is a one-shot operation"`
}

// maxOwnershipInviteExpiry caps how long an ownership-transfer invite stays
// redeemable, keeping it from becoming effectively permanent.
const maxOwnershipInviteExpiry = 30 * 24 * time.Hour

// Mint a single-use invite that, when redeemed by an authenticated user,
// transfers ownership of the registration to that user. Only the current
// owner or a registry admin may mint one.
//
// POST /namespaces/:id/ownership-invites
var registryCreateOwnershipInviteRoute = httpapi.Define[registryRegistrationIDInput, httpapi.Response[createRegistrationOwnershipInviteRes]](huma.Operation{
	OperationID:   "registryCreateOwnershipInvite",
	Method:        http.MethodPost,
	Path:          "/api/v1.0/registry_ui/namespaces/{id}/ownership-invites",
	Tags:          []string{httpapi.TagRegistryUI},
	Summary:       "Mint a single-use ownership-transfer invite for a registration",
	DefaultStatus: http.StatusCreated,
	Description: "Mints a single-use invite link that, when redeemed by an authenticated user, transfers ownership of " +
		"the registration (the Pelican user ID recorded in its admin metadata) to the redeemer. Issued only to the registration's " +
		"current owner or to a registry admin; admins can mint these to rescue registrations whose stored owner is a legacy value " +
		"(CILogon sub URL, pre-7.28 login name) no session can match.\n\n" +
		"Single-use is forced server-side. Default expiration is 7 days; supply `expiresIn` to override. " +
		"Any change of the registration's owner (a claim or a redeemed transfer) revokes its other outstanding transfer invites. " +
		"The request body is optional; it is read only when the request has a non-zero Content-Length.",
}, httpapi.AuthRequired(),
	httpapi.RequestBody[createRegistrationOwnershipInviteReq](false),
	httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

func createRegistrationOwnershipInvite(reqCtx context.Context, _ *registryRegistrationIDInput) (*httpapi.Response[createRegistrationOwnershipInviteRes], error) {
	ctx := httpapi.GinContext(reqCtx)
	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		log.Error("Failed to get user groups: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get user groups")
	}
	if user == "" {
		return nil, httpapi.Error(http.StatusUnauthorized, "You need to login to perform this action")
	}
	idStr := ctx.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid ID format. ID must a positive integer")
	}
	exists, err := registrationExistsById(id)
	if err != nil {
		log.Error("Error checking if namespace exists: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Error checking if namespace exists")
	}
	if !exists {
		return nil, httpapi.Error(http.StatusNotFound, "Namespace not found")
	}

	identity := web_ui.UserIdentity{
		Username: user,
		ID:       userId,
		Groups:   groups,
		Sub:      ctx.GetString("OIDCSub"),
	}
	isAdmin, _ := web_ui.CheckAdmin(identity)
	belongsTo, ok := resolveRegistrationOwnership(ctx, id, userId, isAdmin)
	if !ok {
		return nil, nil
	}
	if !isAdmin && !belongsTo {
		return nil, httpapi.Error(http.StatusForbidden, "Only the owner of a registration or an admin can transfer its ownership")
	}

	req := createRegistrationOwnershipInviteReq{}
	if ctx.Request.ContentLength > 0 {
		if err := ctx.ShouldBindJSON(&req); err != nil {
			return nil, httpapi.Error(http.StatusBadRequest, "Invalid request body: "+err.Error())
		}
	}
	expiry := 7 * 24 * time.Hour
	if req.ExpiresIn != "" {
		d, parseErr := time.ParseDuration(req.ExpiresIn)
		if parseErr != nil {
			return nil, httpapi.Error(http.StatusBadRequest, fmt.Sprintf("Invalid expiresIn (Go duration): %v", parseErr))
		}
		if d <= 0 || d > maxOwnershipInviteExpiry {
			return nil, httpapi.Error(http.StatusBadRequest, "expiresIn must be positive and at most 720h (30 days)")
		}
		expiry = d
	}

	authMethod, authMethodID := web_ui.CaptureAuthMethod(ctx)
	creator := userId
	if creator == "" {
		creator = user
	}
	link, plaintext, err := database.CreateRegistrationOwnershipInviteLink(
		database.ServerDatabase, id, creator, time.Now().Add(expiry), authMethod, authMethodID,
	)
	if err != nil {
		log.Errorf("Failed to mint ownership invite for registration %d: %v", id, err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to mint ownership invite")
	}
	return httpapi.OK(createRegistrationOwnershipInviteRes{
		ID:          link.ID,
		InviteToken: plaintext,
		ExpiresAt:   link.ExpiresAt,
		IsSingleUse: link.IsSingleUse,
	}), nil
}

var registryApproveNamespaceRoute = httpapi.Define[registryRegistrationIDInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "registryApproveNamespace",
	Method:      http.MethodPatch,
	Path:        "/api/v1.0/registry_ui/namespaces/{id}/approve",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Update namespace registration status to `Approved`",
	Description: "Requests must carry the `X-CSRF-Token` header obtained from `GET /api/v1.0/auth/whoami`.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

func approveNamespace(reqCtx context.Context, _ *registryRegistrationIDInput) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	return updateNamespaceStatus(httpapi.GinContext(reqCtx), server_structs.RegApproved)
}

var registryDenyNamespaceRoute = httpapi.Define[registryRegistrationIDInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "registryDenyNamespace",
	Method:      http.MethodPatch,
	Path:        "/api/v1.0/registry_ui/namespaces/{id}/deny",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Update namespace registration status to `Denied`",
	Description: "Requests must carry the `X-CSRF-Token` header obtained from `GET /api/v1.0/auth/whoami`.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

func denyNamespace(reqCtx context.Context, _ *registryRegistrationIDInput) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	return updateNamespaceStatus(httpapi.GinContext(reqCtx), server_structs.RegDenied)
}

func updateNamespaceStatus(ctx *gin.Context, status server_structs.RegistrationStatus) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	user := ctx.GetString("User")
	idStr := ctx.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		// Handle the error if id is not a valid integer
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid ID format. ID must a non-zero integer")
	}
	exists, err := registrationExistsById(id)
	if err != nil {
		log.Error("Error checking if namespace exists: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Error checking if namespace exists")
	}
	if !exists {
		log.Errorf("Namespace not found for id: %d", id)
		return nil, httpapi.Error(http.StatusNotFound, "Namespace not found")
	}

	if err = updateRegistrationStatusById(id, status, user); err != nil {
		log.Error("Error updating namespace status by ID:", id, " to status:", status)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to update namespace")
	}
	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "success",
	}), nil
}

var registryGetNamespacePubkeyRoute = httpapi.Define[registryRegistrationIDInput, httpapi.Response[jwksDocument]](huma.Operation{
	OperationID: "registryGetNamespacePubkey",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry_ui/namespaces/{id}/pubkey",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Return the public key of the registration, in JWK Set format",
	Description: "Returns the registration's public keys as a downloadable JWK Set attachment " +
		"(`Content-Disposition: attachment; filename=public-key-server-<id>.jwks`). " +
		"Refer to https://datatracker.ietf.org/doc/html/rfc7517#section-5 for the format of a JWK Set. " +
		"Stored keys that cannot be published are skipped; if none can, the response is a 500.",
}, httpapi.Errors(http.StatusBadRequest, http.StatusNotFound, http.StatusInternalServerError))

func getNamespaceJWKS(reqCtx context.Context, _ *registryRegistrationIDInput) (*httpapi.Response[jwksDocument], error) {
	ctx := httpapi.GinContext(reqCtx)
	idStr := ctx.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		// Handle the error if id is not a valid integer
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid ID format. ID must a non-zero integer")
	}
	found, err := registrationExistsById(id)
	if err != nil {
		log.Errorf("Failed to check if namespace exists with id %d. %v", id, err)
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprint("Error checking id:", err))
	}
	if !found {
		return nil, httpapi.Error(http.StatusNotFound, "Namespace not found")
	}
	jwks, err := getRegistrationJwksById(id)
	if err != nil {
		log.Errorf("Failed to get namespace jwks by id %d. %v", id, err)
		return nil, httpapi.Error(http.StatusInternalServerError, fmt.Sprint("Error getting jwks by id:", err))
	}
	// This is a human-facing UI download, so name the attachment; sanitize
	// best-effort so one malformed stored key does not fail the download. If
	// every stored key is unpublishable, fail loudly rather than hand back an
	// empty key file that looks like a successful download.
	pub, err := publicJWKSForServing(jwks)
	if err != nil {
		log.Errorf("Refusing to serve JWKS for namespace id %d: %v", id, err)
		return nil, httpapi.Error(http.StatusInternalServerError, "server has no publishable keys for this namespace")
	}
	// The key set is written through Gin, with its attachment headers.
	server_utils.WriteJWKS(ctx, pub, fmt.Sprintf("public-key-server-%v.jwks", id))
	return nil, nil
}

var registryDeleteNamespaceRoute = httpapi.Define[registryRegistrationIDInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "registryDeleteNamespace",
	Method:      http.MethodDelete,
	Path:        "/api/v1.0/registry_ui/namespaces/{id}",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Delete a namespace registration by ID",
	Description: "Requests must carry the `X-CSRF-Token` header obtained from `GET /api/v1.0/auth/whoami`. " +
		"If the deletion fails, the 500 error body is followed in the same response by the success body.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError))

func deleteNamespace(reqCtx context.Context, _ *registryRegistrationIDInput) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	idStr := ctx.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		// Handle the error if id is not a valid integer
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid ID format. ID must a non-zero integer")
	}
	exists, err := registrationExistsById(id)
	if err != nil {
		log.Error("Error checking if namespace exists: ", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Error checking if namespace exists")
	}
	if !exists {
		log.Errorf("Namespace not found for id: %d", id)
		return nil, httpapi.Error(http.StatusNotFound, "Namespace not found")
	}
	err = deleteRegistrationByID(id)
	if err != nil {
		log.Errorf("Error deleting the namespace: %v", err)
		// There is no return here, so the success body below is written
		// after this one, with the 500 status. Kept as is.
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error deleting the namespace"})
	}
	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "success",
	}), nil
}

var registryListServersRoute = httpapi.Define[struct{}, httpapi.Response[[]server_structs.ServerRegistration]](huma.Operation{
	OperationID: "registryListServers",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry_ui/servers",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Return a list of all registered servers in the registry",
	Description: "Public API to get all registered servers (origins and caches) in the registry.",
}, httpapi.Errors(http.StatusInternalServerError))

func listServersHandler(context.Context, *struct{}) (*httpapi.Response[[]server_structs.ServerRegistration], error) {
	servers, err := listServers()
	if err != nil {
		log.Error(err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to list servers")
	}
	return httpapi.OK(servers), nil
}

// registryServerIDInput is the path of the /servers/{id} routes.
type registryServerIDInput struct {
	ID string `path:"id" doc:"The server ID"`
}

var registryGetServerRoute = httpapi.Define[registryServerIDInput, httpapi.Response[*server_structs.ServerRegistration]](huma.Operation{
	OperationID: "registryGetServer",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry_ui/servers/{id}",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Return a specific server by ID",
	Description: "Get detailed information about a specific registered server by its ID.",
}, httpapi.Errors(http.StatusBadRequest, http.StatusNotFound, http.StatusInternalServerError))

func getServerHandler(reqCtx context.Context, _ *registryServerIDInput) (*httpapi.Response[*server_structs.ServerRegistration], error) {
	ctx := httpapi.GinContext(reqCtx)
	serverID := ctx.Param("id")
	if serverID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid server ID. ID cannot be empty")
	}

	server, err := getServerByID(serverID)
	if err != nil {
		log.Error(err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get server")
	}

	// Check if server was found (empty ID indicates not found)
	if server.ID == "" {
		return nil, httpapi.Error(http.StatusNotFound, "Server not found")
	}

	return httpapi.OK(server), nil
}

var registryDeleteServerRoute = httpapi.Define[registryServerIDInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "registryDeleteServer",
	Method:      http.MethodDelete,
	Path:        "/api/v1.0/registry_ui/servers/{id}",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Delete a server registration by ID",
	Description: "Delete a specific server registration from the registry. " +
		"Requests must carry the `X-CSRF-Token` header obtained from `GET /api/v1.0/auth/whoami`.",
}, httpapi.AdminRequired(), httpapi.Errors(http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError))

func deleteServerHandler(reqCtx context.Context, _ *registryServerIDInput) (*httpapi.Response[server_structs.SimpleApiResp], error) {
	ctx := httpapi.GinContext(reqCtx)
	serverID := ctx.Param("id")
	if serverID == "" {
		return nil, httpapi.Error(http.StatusBadRequest, "Invalid server ID. ID cannot be empty")
	}

	err := deleteServerByID(serverID)
	if err != nil {
		log.Errorf("Error deleting the server: %v", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Error deleting the server: "+err.Error())
	}
	return httpapi.OK(server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "success",
	}), nil
}

var registryListInstitutionsRoute = httpapi.Define[struct{}, httpapi.Response[[]registrationFieldOption]](huma.Operation{
	OperationID: "registryListInstitutions",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry_ui/institutions",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Return the institutions available to select for a registration",
	Description: "Returns `Registry.Institutions` when it is configured, otherwise the (cached) list fetched from `Registry.InstitutionsUrl`. " +
		"If neither is configured, or reading them fails, the response is a 500.",
}, httpapi.AuthRequired(), httpapi.Errors(http.StatusUnauthorized, http.StatusInternalServerError))

func listInstitutions(context.Context, *struct{}) (*httpapi.Response[[]registrationFieldOption], error) {
	institutions := []registrationFieldOption{}
	if err := param.Registry_Institutions.Unmarshal(&institutions); err != nil {
		log.Error("Fail to read server configuration of institutions", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Fail to read server configuration of institutions")
	}

	if len(institutions) != 0 {
		return httpapi.OK(institutions), nil
	}

	instUrl := param.Registry_InstitutionsUrl.GetString()
	instUrlTTL := param.Registry_InstitutionsUrlReloadMinutes.GetDuration()

	if instUrl != "" {
		institutions, err := getCachedOptions(instUrl, instUrlTTL)
		if err != nil {
			log.Error(err)
			return nil, httpapi.Error(http.StatusInternalServerError, err.Error())
		}
		return httpapi.OK(institutions), nil
	} else {
		log.Error("Server didn't configure Registry.Institutions and Registry.InstitutionsUrl")
		return nil, httpapi.Error(http.StatusInternalServerError, "Server didn't configure Registry.Institutions and Registry.InstitutionsUrl")
	}
}

var registryListTopologyNamespacesRoute = httpapi.Define[struct{}, httpapi.Response[[]*Topology]](huma.Operation{
	OperationID: "registryListTopologyNamespaces",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/registry_ui/topology",
	Tags:        []string{httpapi.TagRegistryUI},
	Summary:     "Return the namespaces from the OSDF namespace topology",
	Description: "The list is only populated when the registry runs in OSDF mode; otherwise it is empty.",
}, httpapi.Errors(http.StatusInternalServerError))

func listTopologyNamespaces(context.Context, *struct{}) (*httpapi.Response[[]*Topology], error) {
	nss, err := getTopologyNamespaces()
	if err != nil {
		log.Errorf("failed to get all namespaces from the topology: %v", err)
		return nil, httpapi.Error(http.StatusInternalServerError, "Failed to get namespaces from topology")
	}
	return httpapi.OK(nss), nil
}

// Define Gin APIs for registry Web UI. All endpoints are user-facing
func RegisterRegistryWebAPI(router *gin.RouterGroup) error {
	registryWebAPI := router.Group("/api/v1.0/registry_ui")
	csrfHandler, err := config.GetCSRFHandler()
	if err != nil {
		return err
	}
	// Add CSRF middleware to all the routes below. CSRF middleware will look for
	// any update methods (post/delete/patch, etc) and automatically check if a
	// X-CSRF-Token header is present and the token matches
	registryWebAPI.Use(csrfHandler)
	// Follow RESTful schema
	{
		registryListNamespacesRoute.Mount(registryWebAPI, listNamespaces)
		registryGetRegistrationFieldsRoute.Mount(registryWebAPI, getNamespaceRegFields, web_ui.AuthHandler)
		registryCreateNamespaceRoute.Mount(registryWebAPI, createNamespace, web_ui.AuthHandler)

		registryListUserNamespacesRoute.Mount(registryWebAPI, listNamespacesForUser, web_ui.AuthHandler)

		registryGetNamespaceRoute.Mount(registryWebAPI, getNamespace, web_ui.AuthHandler)
		registryUpdateNamespaceRoute.Mount(registryWebAPI, updateNamespace, web_ui.AuthHandler)
		registryDeleteNamespaceRoute.Mount(registryWebAPI, deleteNamespace, web_ui.AuthHandler, web_ui.AdminAuthHandler)
		registryGetNamespacePubkeyRoute.Mount(registryWebAPI, getNamespaceJWKS)
		registryClaimNamespaceRoute.Mount(registryWebAPI, claimNamespace, web_ui.AuthHandler)
		registryCreateOwnershipInviteRoute.Mount(registryWebAPI, createRegistrationOwnershipInvite, web_ui.AuthHandler)
		registryApproveNamespaceRoute.Mount(registryWebAPI, approveNamespace, web_ui.AuthHandler, web_ui.AdminAuthHandler)
		registryDenyNamespaceRoute.Mount(registryWebAPI, denyNamespace, web_ui.AuthHandler, web_ui.AdminAuthHandler)
	}
	{
		registryListServersRoute.Mount(registryWebAPI, listServersHandler)
		registryGetServerRoute.Mount(registryWebAPI, getServerHandler)
		registryDeleteServerRoute.Mount(registryWebAPI, deleteServerHandler, web_ui.AuthHandler, web_ui.AdminAuthHandler)
		// If you want to CREATE/PUT a server, just use the namespaces endpoint
	}
	{
		registryListTopologyNamespacesRoute.Mount(registryWebAPI, listTopologyNamespaces)
	}
	{
		registryListInstitutionsRoute.Mount(registryWebAPI, listInstitutions, web_ui.AuthHandler)
	}
	return nil
}
