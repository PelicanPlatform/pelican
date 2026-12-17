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
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
	"github.com/jellydator/ttlcache/v3"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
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
	String    registrationFieldType = "string"
	Int       registrationFieldType = "int"
	Boolean   registrationFieldType = "bool"
	Enum      registrationFieldType = "enum"
	DateTime  registrationFieldType = "datetime"
	AuthState registrationFieldType = "auth_state"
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
		case reflect.Pointer:
			// The auth state is optional (nil means none) and is edited as one
			// structured field rather than being flattened like AdminMetadata
			if field.Type.Elem() == reflect.TypeOf(server_structs.NamespaceAuthState{}) {
				regField.Type = AuthState
				fields = append(fields, regField)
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

// List all namespaces in the registry.
// For authenticated users, it returns all namespaces.
// For non-authenticated users, it returns namespaces with AdminMetadata.Status = Approved
//
// Query against server_type, status
//
// GET /namespaces
func listNamespaces(ctx *gin.Context) {
	// Directly call GetUser as we want this endpoint to also be able to serve unauthed users
	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		log.Error("Failed to check user login status: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to check user login status"})
		return
	}
	ctx.Set("User", user)
	isAuthed := user != ""
	queryParams := listNamespaceRequest{}
	if err := ctx.ShouldBindQuery(&queryParams); err != nil {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid query parameters"})
		return
	}

	if _, ok := ctx.GetQuery("legacy"); ok {
		queryParams.Legacy = true
	} else {
		queryParams.Legacy = false
	}

	// For unauthed user with non-empty Status query != Approved, return 403
	if !isAuthed && queryParams.Status != "" && queryParams.Status != server_structs.RegApproved.String() {
		ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "You don't have permission to filter non-approved namespace registrations"})
		return
	}

	// Filter ns by server type
	if queryParams.PrefixType != "" &&
		queryParams.PrefixType != string(prefixForNamespace) &&
		queryParams.PrefixType != string(prefixForOrigin) &&
		queryParams.PrefixType != string(prefixForCache) {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Invalid prefix type: %s", queryParams.PrefixType)})
		return
	}

	filterNs := server_structs.Registration{}

	// For authenticated users, it returns all namespaces.
	// For unauthenticated users, it returns namespaces with AdminMetadata.Status = Approved
	if isAuthed {
		if queryParams.Status != "" {
			if server_structs.IsValidRegStatus(queryParams.Status) {
				filterNs.AdminMetadata.Status = server_structs.RegistrationStatus(queryParams.Status)
			} else {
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
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Server encountered an error trying to list namespaces"})
		return
	}
	nssWOPubkey := excludePubKey(namespaces)

	// Name the owner and approver of the registrations the caller owns, or of
	// every registration for a registry admin
	isAdmin := false
	if isAuthed {
		isAdmin, _ = web_ui.CheckAdmin(web_ui.UserIdentity{
			Username: user,
			ID:       userId,
			Groups:   groups,
			Sub:      ctx.GetString("OIDCSub"),
		})
	}
	nsAdminMetadata := make([]server_structs.AdminMetadata, len(nssWOPubkey))
	for idx, ns := range nssWOPubkey {
		nsAdminMetadata[idx] = ns.AdminMetadata
	}
	// The names only label the list, so list the registrations without them
	// rather than failing when they can't be looked up
	if users, err := lookupRegistrationUsers(nsAdminMetadata, userId, isAdmin); err != nil {
		log.Error("Failed to name the users of the listed registrations: ", err)
	} else {
		for idx := range nssWOPubkey {
			nssWOPubkey[idx].RegistrationUsers = users[idx]
		}
	}
	ctx.JSON(http.StatusOK, nssWOPubkey)
}

// List namespaces for the currently authenticated user
//
// # Query against status
//
// GET /namespaces/user
func listNamespacesForUser(ctx *gin.Context) {
	user := ctx.GetString("User")
	userId := ctx.GetString("UserId")
	if user == "" {
		ctx.JSON(http.StatusUnauthorized, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "You need to login to perform this action"})
		return
	}
	queryParams := listNamespacesForUserRequest{}
	if err := ctx.ShouldBindQuery(&queryParams); err != nil {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Invalid query parameters: %v", err)})
		return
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
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Invalid query parameters %s: status must be one of 'Incomplete', 'Pending', 'Approved', 'Denied', 'Unknown'", queryParams.Status)})
		}
	}

	namespaces, err := getRegistrationsByFilter(filterNs, "", false)
	if err != nil {
		log.Error("Error getting namespaces for user ID ", userId)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error getting namespaces by user ID"})
		return
	}
	ctx.JSON(http.StatusOK, namespaces)
}

func getNamespaceRegFields(ctx *gin.Context) {
	for idx, field := range registrationFields {
		if field.OptionsUrl != "" {
			options, err := getCachedOptions(field.OptionsUrl, ttlcache.DefaultTTL)
			if err != nil {
				log.Errorf("failed to get options from optionsUrl %s for key %s", field.OptionsUrl, field.Name)
				ctx.JSON(http.StatusInternalServerError,
					server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    fmt.Sprintf("failed to get options from optionsUrl %s for key %s", field.OptionsUrl, field.Name),
					})
				return
			}
			registrationFields[idx].Options = options
		}
	}
	ctx.JSON(http.StatusOK, registrationFields)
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
	stored.AuthState = edited.AuthState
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
func createUpdateNamespace(ctx *gin.Context, isUpdate bool) {
	accessToken := ctx.Query("access_token")
	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		log.Error("Failed to get user groups: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to get user groups"})
		return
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
		ctx.JSON(http.StatusUnauthorized, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "You need to login to perform this action"})
		return
	}
	var existingNs *server_structs.Registration
	if isUpdate {
		idStr := ctx.Param("id")
		var err error
		id, err = strconv.Atoi(idStr)
		if err != nil || id <= 0 {
			// Handle the error if id is not a valid integer
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Invalid ID format. ID must a positive integer"})
			return
		}
		existingNs, err = getRegistrationById(id)
		if errors.Is(err, errRegistrationNotFound) {
			ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Can't update namespace: namespace not found"})
			return
		} else if err != nil {
			log.Error("Failed to get namespace by ID: ", err)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Error retrieving namespace"})
			return
		}
	}

	ns := server_structs.Registration{}
	if ctx.ShouldBindJSON(&ns) != nil {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid create or update namespace request"})
		return
	}
	if !isUpdate { // create
		ns.AdminMetadata.UserID = userId
	}
	// Assign ID from path param because the request data doesn't have ID set
	ns.ID = id

	// Allow the owner of an approved registration to change its descriptive fields only (including auth state)
	ownerEditOfApproved := isUpdate && !isAdmin &&
		existingNs.AdminMetadata.Status == server_structs.RegApproved
	if ownerEditOfApproved {
		ns = applyOwnerEdits(*existingNs, ns)
	}

	// Check that Prefix is a valid prefix
	updated_prefix, err := validatePrefix(ns.Prefix)
	if err != nil {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Validation for Prefix failed: %v", err)})
		return
	}
	ns.Prefix = updated_prefix

	if !isUpdate {
		// Check if prefix exists before doing anything else. Skip check if it's update operation
		exists, err := registrationExistsByPrefix(ns.Prefix)
		if err != nil {
			log.Errorf("Failed to check if namespace already exists: %v", err)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Server encountered an error checking if namespace already exists"})
			return
		}
		if exists {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("The prefix %s is already registered", ns.Prefix)})
			return
		}
	}

	// Check if pubKey is a valid JWK
	pubkey, err := validateJwks(ns.Pubkey)
	if err != nil {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Validation for Pubkey failed: %v", err)})
		return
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
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    valErr.Error()})
			return
		}
		if sysErr != nil {
			log.Errorln("Validation for key chaining failed", sysErr)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    sysErr.Error()})
			return
		}
	}

	validInst, err := validateInstitution(ns.AdminMetadata.Institution)

	if !validInst {
		if err != nil {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Validation for Institution failed: %v", err)})
			return
		}
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Institution \"%s\" is not in the list of available institutions to register.", ns.AdminMetadata.Institution)})
		return
	}

	formatCustomFields(ns.CustomFields)

	if validCF, err := validateCustomFields(ns.CustomFields); !validCF {
		if !validCF && err != nil {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Validation failed: %v", err)})
			return
		} else if !validCF {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Invalid custom fields without a validation error returned"})
			return
		}
	}

	// The auth state is checked for create and update, admins and owners alike,
	// and normalized in place so the stored value is what the registry advertises
	if err := validateAuthState(ns.Prefix, ns.AuthState); err != nil {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Validation for auth state failed: %v", err)})
		return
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
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    errMsg,
			})
			return
		}
		// A registration that joins an existing server must come from the user who
		// owns that server, so the logged-in user's ID is passed for the check. A
		// registry admin can edit any registration.
		if isAdmin {
			err = AddRegistration(&ns)
		} else {
			err = AddRegistration(&ns, userId)
		}
		if err != nil {
			if errors.Is(err, errNotServerOwner) {
				log.Warningf("User %q may not add %q to the existing server %q: %v", user, ns.Prefix, ns.AdminMetadata.SiteName, err)
				ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
					Status: server_structs.RespFailed,
					Msg: fmt.Sprintf("A server with the name %q already exists and you do not own all of its registrations. "+
						"If it is your server, claim its unclaimed registrations with the registration link the server provides, "+
						"or ask a registry admin to add this one. Otherwise, choose a different server name.", ns.AdminMetadata.SiteName)})
				return
			}
			log.Errorf("Failed to insert namespace with id %d. %v", ns.ID, err)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("New registration failed. %s", err.Error())})
			return
		}
		if inTopo {
			ctx.JSON(http.StatusOK,
				server_structs.SimpleApiResp{
					Status: server_structs.RespOK,
					Msg:    fmt.Sprintf("Prefix %s successfully registered. Note that there is an existing superspace or subspace of the namespace in the OSDF topology: %s. The registry admin will review your request and approve your namespace if this is expected.", ns.Prefix, GetTopoPrefixString(topoNss)),
				})
		} else {
			ctx.JSON(http.StatusOK,
				server_structs.SimpleApiResp{
					Status: server_structs.RespOK,
					Msg:    fmt.Sprintf("Prefix %s successfully registered", ns.Prefix),
				})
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
					ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    fmt.Sprintf("Failed to assign the registration to a new owner: %v", err)})
					return
				}
				log.Errorf("Failed to assign new owner %q to registration %d: %v", adminAssignedOwner, ns.ID, err)
				ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
					Status: server_structs.RespFailed,
					Msg:    "Failed to assign the registration to a new owner: new owner lookup failed"})
				return
			}
			// New owner is in memory by now. Next, the required-field validation below
			// sees the owner; the row is written once the rest of the request validates.
			ns.AdminMetadata.UserID = adminAssignedOwner
		}

		// Then check if the user has privilege to update
		belongsTo, ok := resolveRegistrationOwnership(ctx, ns.ID, userId, isAdmin)
		if !ok {
			return
		}

		if !isAdmin { // Not admin, need to check if the namespace belongs to the user
			if !belongsTo {
				// If the user doesn't own the namespace, they can't edit it
				// but if they have an access token generated by the private key
				// that corresponds to the public key of the namespace they are trying to access,
				//  we allow them to do it so that admin can fill out the rest of the registration if the user_id is empty
				if accessToken == "" {
					log.Errorf("Access denied from user %s for namespace with id=%d", user, id)
					ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    "You do not have permissions to access this namespace registration. Check the id or if you own the namespace"})
					return
				}
			}
			if existingNs.AdminMetadata.Status == server_structs.RegApproved {
				if !belongsTo {
					log.Errorf("User '%s' is trying to modify approved namespace registration with id=%d", user, ns.ID)
					ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    "You don't have permission to modify an approved registration. Please contact your federation administrator"})
					return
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
					ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    "You do not have permission to modify a registration that already belongs to another user"})
					return
				}

				jwks, err := jwk.Parse([]byte(existingNs.Pubkey))
				if err != nil {
					log.Errorf("Error parsing the stored public key of the namespace %s with ID %d: %v", existingNs.Prefix, ns.ID, err)
					ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    "Error parsing the stored public key of the registration",
					})
					return
				}

				scopeValidator := token_scopes.CreateScopeValidator([]token_scopes.TokenScope{token_scopes.Registry_EditRegistration}, false)
				if _, err := token.VerifyWithKeyset(accessToken, jwks, jwt.WithValidator(scopeValidator)); err != nil {
					log.Errorf("Failed to verify access token for namespace %q (ID %d) by user %q: %v", existingNs.Prefix, ns.ID, user, err)
					ctx.JSON(http.StatusForbidden,
						server_structs.SimpleApiResp{
							Status: server_structs.RespFailed,
							Msg:    "Invalid access token",
						})
					return
				}

				// Proof of possession succeeded on an unowned registration: the
				// key-holder claims it. The request-body user_id is ignored.
				if userId == "" {
					ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    "Claiming a registration requires a session with a Pelican user ID; log in through the web interface"})
					return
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
						ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
							Status: server_structs.RespFailed,
							Msg:    "You do not have permission to modify a registration that already belongs to another user"})
						return
					}
					log.Errorf("Failed to claim registration %d for user %q (ID %q): %v", ns.ID, user, userId, err)
					ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    "Failed to claim the registration"})
					return
				}
				// In-memory only, so the required-field validation below sees
				// the owner claimRegistration just recorded.
				ns.AdminMetadata.UserID = userId
				// The claim advanced the row's UpdatedAt; re-read so the write
				// below checks against the row as it is now.
				existingNs, err = getRegistrationById(ns.ID)
				if err != nil {
					log.Errorf("Failed to re-read registration %d after claim: %v", ns.ID, err)
					ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    "Error retrieving namespace"})
					return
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
				ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
					Status: server_structs.RespFailed,
					Msg:    errMsg,
				})
				return
			}
		}

		if adminAssignedOwner != "" {
			// updateRegistration deliberately never writes ownership, so the
			// owner goes through its own primitive first.
			if err := assignRegistrationOwner(ns.ID, adminAssignedOwner); err != nil {
				log.Errorf("Failed to assign owner %q to registration %d: %v", adminAssignedOwner, ns.ID, err)
				ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
					Status: server_structs.RespFailed,
					Msg:    "Failed to assign the registration owner"})
				return
			}
			// The owner write advanced the row's UpdatedAt; re-read so the
			// write below checks against the row as it is now.
			existingNs, err = getRegistrationById(ns.ID)
			if err != nil {
				log.Errorf("Failed to re-read registration %d after assigning its owner: %v", ns.ID, err)
				ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
					Status: server_structs.RespFailed,
					Msg:    "Error retrieving namespace"})
				return
			}
		}

		// If the user has privilege to update, go ahead
		if err := updateRegistration(&ns, ownerEditOfApproved, existingNs.AdminMetadata.UpdatedAt); err != nil {
			if errors.Is(err, errRegistrationModified) {
				ctx.JSON(http.StatusConflict, server_structs.SimpleApiResp{
					Status: server_structs.RespFailed,
					Msg:    "The registration changed while your request was being processed. Reload it and try again"})
				return
			}
			log.Errorf("Failed to update namespace with id %d. %v", ns.ID, err)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Fail to update namespace"})
			return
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
					ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
						Status: server_structs.RespFailed,
						Msg:    "Registration was updated but could not be submitted for review"})
					return
				}
			}
		}
	}
}

// Get one namespace by id.
// Admin can see any namespace detail while non-admin can only see his/her namespace
//
// GET /namesapces/:id
func getNamespace(ctx *gin.Context) {
	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		log.Error("Failed to get user groups: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to get user groups"})
		return
	}
	idStr := ctx.Param("id")
	accessToken := ctx.Query("access_token")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		// Handle the error if id is not a valid integer
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid ID format. ID must a non-zero integer"})
		return
	}
	exists, err := registrationExistsById(id)
	if err != nil {
		log.Error("Error checking if namespace exists: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error checking if namespace exists"})
		return
	}
	if !exists {
		log.Errorf("Namespace not found for id: %d", id)
		ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Namespace not found"})
		return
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
		return
	}

	// A non-owner can't view the registration unless they present an access
	// token signed by the private key matching the registration's public key,
	// which lets the key holder fill out the rest of an unowned registration.
	if !isAdmin && !belongsTo && accessToken == "" {
		log.Errorf("Access denied from user %s for namespace with id=%d", user, id)
		ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "You do not have permissions to access this namespace registration. Check the id or if you own the namespace"})
		return
	}

	ns, err := getRegistrationById(id)
	if err != nil {
		log.Error("Error getting namespace: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error getting namespace"})
		return
	}

	// If non-admin user accesses a namespace with user_id != user but with access_token
	if !isAdmin && !belongsTo && accessToken != "" {
		jwks, err := jwk.Parse([]byte(ns.Pubkey))
		if err != nil {
			log.Errorf("Error parsing the public key of the namespace %s with ID %d: %v", ns.Prefix, ns.ID, err)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Error parsing the public key of the namespace %s with ID %d: %v", ns.Prefix, ns.ID, err),
			})
			return
		}

		scopeValidator := token_scopes.CreateScopeValidator([]token_scopes.TokenScope{token_scopes.Registry_EditRegistration}, false)
		if _, err := token.VerifyWithKeyset(accessToken, jwks, jwt.WithValidator(scopeValidator)); err != nil {
			log.Errorf("Failed to verify access token for namespace %q (ID %d) by user %q: %v", ns.Prefix, ns.ID, user, err)
			ctx.JSON(http.StatusForbidden,
				server_structs.SimpleApiResp{
					Status: server_structs.RespFailed,
					Msg:    fmt.Sprint("Invalid access token: ", err),
				})
			return
		}
	}

	users, err := lookupRegistrationUsers([]server_structs.AdminMetadata{ns.AdminMetadata}, userId, isAdmin)
	if err != nil {
		log.Errorf("Failed to name the users of namespace %q (ID %d): %v", ns.Prefix, ns.ID, err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error getting namespace"})
		return
	}
	ctx.JSON(http.StatusOK, registrationGetResponse{Registration: *ns, RegistrationUsers: users[0]})
}

// Claim an unowned registration: after verifying the access token minted by
// the registering server against the registration's public key, bind the
// registration to the logged-in user. The stable Pelican user ID is recorded
// as the owner; a session without one is refused (403). Re-claiming a
// registration the caller already owns succeeds idempotently.
//
// POST /namespaces/:id/claim?access_token=<token>
func claimNamespace(ctx *gin.Context) {
	accessToken := ctx.Query("access_token")
	user, userId, _, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		log.Error("Failed to get user groups: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to get user groups"})
		return
	}
	if user == "" {
		ctx.JSON(http.StatusUnauthorized, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "You need to login to perform this action"})
		return
	}
	// The owner is recorded as the immutable Pelican user ID; a session
	// without one (e.g. the CLI admin token) cannot take ownership.
	if userId == "" {
		ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Claiming a registration requires a session with a Pelican user ID; log in through the web interface"})
		return
	}
	idStr := ctx.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid ID format. ID must a positive integer"})
		return
	}
	if accessToken == "" {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "An access_token generated by the registered server is required to claim a registration"})
		return
	}
	ns, err := getRegistrationById(id)
	if err != nil {
		if errors.Is(err, errRegistrationNotFound) {
			ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Namespace not found"})
			return
		}
		log.Error("Error getting namespace: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error getting namespace"})
		return
	}
	if ns.AdminMetadata.UserID != "" {
		if ns.AdminMetadata.UserID == userId {
			// Idempotent: the caller already owns this registration
			ctx.JSON(http.StatusOK, server_structs.SimpleApiResp{
				Status: server_structs.RespOK,
				Msg:    "success",
			})
			return
		}
		ctx.JSON(http.StatusConflict, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "This registration has already been claimed. Contact the current owner or a federation administrator to transfer it"})
		return
	}

	// Possession of a token signed by the registration's private key is the
	// proof that the caller operates the registered server.
	jwks, err := jwk.Parse([]byte(ns.Pubkey))
	if err != nil {
		log.Errorf("Error parsing the public key of the namespace %s with ID %d: %v", ns.Prefix, ns.ID, err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprintf("Error parsing the public key of the namespace %s with ID %d: %v", ns.Prefix, ns.ID, err),
		})
		return
	}
	scopeValidator := token_scopes.CreateScopeValidator([]token_scopes.TokenScope{token_scopes.Registry_EditRegistration}, false)
	if _, err := token.VerifyWithKeyset(accessToken, jwks, jwt.WithValidator(scopeValidator)); err != nil {
		log.Errorf("Failed to verify access token to claim namespace %q (ID %d) by user %q: %v", ns.Prefix, ns.ID, user, err)
		ctx.JSON(http.StatusForbidden,
			server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprint("Invalid access token: ", err),
			})
		return
	}

	if err := claimRegistration(id, userId); err != nil {
		if errors.Is(err, errRegistrationAlreadyOwned) {
			// Lost a race with a concurrent claim between the pre-check
			// above and the guarded write.
			ctx.JSON(http.StatusConflict, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "This registration has already been claimed. Contact the current owner or a federation administrator to transfer it"})
			return
		}
		log.Errorf("Failed to set the owner of registration %d to %s: %v", id, userId, err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to claim the registration"})
		return
	}
	ctx.JSON(http.StatusOK, server_structs.SimpleApiResp{
		Status: server_structs.RespOK,
		Msg:    "success",
	})
}

// createRegistrationOwnershipInviteReq is the body for
// POST /namespaces/:id/ownership-invites. ExpiresIn is a Go duration
// string; absent or empty defaults to 7 days. The link is always
// single-use — ownership transfer is a one-shot operation.
type createRegistrationOwnershipInviteReq struct {
	ExpiresIn string `json:"expiresIn,omitempty"`
}

// createRegistrationOwnershipInviteRes mirrors the collection-ownership
// invite response shape so the frontend's link displayer can consume it
// without a kind-specific adapter.
type createRegistrationOwnershipInviteRes struct {
	ID          string    `json:"id"`
	InviteToken string    `json:"inviteToken"`
	ExpiresAt   time.Time `json:"expiresAt"`
	IsSingleUse bool      `json:"isSingleUse"`
}

// maxOwnershipInviteExpiry caps how long an ownership-transfer invite stays
// redeemable, keeping it from becoming effectively permanent.
const maxOwnershipInviteExpiry = 30 * 24 * time.Hour

// Mint a single-use invite that, when redeemed by an authenticated user,
// transfers ownership of the registration to that user. Only the current
// owner or a registry admin may mint one.
//
// POST /namespaces/:id/ownership-invites
func createRegistrationOwnershipInvite(ctx *gin.Context) {
	user, userId, groups, err := web_ui.GetUserGroups(ctx)
	if err != nil {
		log.Error("Failed to get user groups: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to get user groups"})
		return
	}
	if user == "" {
		ctx.JSON(http.StatusUnauthorized, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "You need to login to perform this action"})
		return
	}
	idStr := ctx.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid ID format. ID must a positive integer"})
		return
	}
	exists, err := registrationExistsById(id)
	if err != nil {
		log.Error("Error checking if namespace exists: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error checking if namespace exists"})
		return
	}
	if !exists {
		ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Namespace not found"})
		return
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
		return
	}
	if !isAdmin && !belongsTo {
		ctx.JSON(http.StatusForbidden, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Only the owner of a registration or an admin can transfer its ownership"})
		return
	}

	req := createRegistrationOwnershipInviteReq{}
	if ctx.Request.ContentLength > 0 {
		if err := ctx.ShouldBindJSON(&req); err != nil {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "Invalid request body: " + err.Error()})
			return
		}
	}
	expiry := 7 * 24 * time.Hour
	if req.ExpiresIn != "" {
		d, parseErr := time.ParseDuration(req.ExpiresIn)
		if parseErr != nil {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    fmt.Sprintf("Invalid expiresIn (Go duration): %v", parseErr)})
			return
		}
		if d <= 0 || d > maxOwnershipInviteExpiry {
			ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    "expiresIn must be positive and at most 720h (30 days)"})
			return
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
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to mint ownership invite"})
		return
	}
	ctx.JSON(http.StatusCreated, createRegistrationOwnershipInviteRes{
		ID:          link.ID,
		InviteToken: plaintext,
		ExpiresAt:   link.ExpiresAt,
		IsSingleUse: link.IsSingleUse,
	})
}

func updateNamespaceStatus(ctx *gin.Context, status server_structs.RegistrationStatus) {
	approverID := ctx.GetString("UserId")
	idStr := ctx.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		// Handle the error if id is not a valid integer
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid ID format. ID must a non-zero integer"})
		return
	}
	exists, err := registrationExistsById(id)
	if err != nil {
		log.Error("Error checking if namespace exists: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error checking if namespace exists"})
		return
	}
	if !exists {
		log.Errorf("Namespace not found for id: %d", id)
		ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Namespace not found"})
		return
	}

	if err = updateRegistrationStatusById(id, status, approverID); err != nil {
		log.Error("Error updating namespace status by ID:", id, " to status:", status)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to update namespace"})
		return
	}
	ctx.JSON(http.StatusOK,
		server_structs.SimpleApiResp{
			Status: server_structs.RespOK,
			Msg:    "success",
		})
}

func getNamespaceJWKS(ctx *gin.Context) {
	idStr := ctx.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		// Handle the error if id is not a valid integer
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid ID format. ID must a non-zero integer"})
		return
	}
	found, err := registrationExistsById(id)
	if err != nil {
		log.Errorf("Failed to check if namespace exists with id %d. %v", id, err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprint("Error checking id:", err)})
		return
	}
	if !found {
		ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Namespace not found"})
		return
	}
	jwks, err := getRegistrationJwksById(id)
	if err != nil {
		log.Errorf("Failed to get namespace jwks by id %d. %v", id, err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    fmt.Sprint("Error getting jwks by id:", err)})
		return
	}
	// This is a human-facing UI download, so name the attachment; sanitize
	// best-effort so one malformed stored key does not fail the download. If
	// every stored key is unpublishable, fail loudly rather than hand back an
	// empty key file that looks like a successful download.
	pub, err := publicJWKSForServing(jwks)
	if err != nil {
		log.Errorf("Refusing to serve JWKS for namespace id %d: %v", id, err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "server has no publishable keys for this namespace"})
		return
	}
	server_utils.WriteJWKS(ctx, pub, fmt.Sprintf("public-key-server-%v.jwks", id))
}

func deleteNamespace(ctx *gin.Context) {
	idStr := ctx.Param("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		// Handle the error if id is not a valid integer
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid ID format. ID must a non-zero integer"})
		return
	}
	exists, err := registrationExistsById(id)
	if err != nil {
		log.Error("Error checking if namespace exists: ", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error checking if namespace exists"})
		return
	}
	if !exists {
		log.Errorf("Namespace not found for id: %d", id)
		ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Namespace not found"})
		return
	}
	err = deleteRegistrationByID(id)
	if err != nil {
		log.Errorf("Error deleting the namespace: %v", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error deleting the namespace"})
	}
	ctx.JSON(http.StatusOK,
		server_structs.SimpleApiResp{
			Status: server_structs.RespOK,
			Msg:    "success",
		})
}

func listServersHandler(ctx *gin.Context) {
	servers, err := listServers()
	if err != nil {
		log.Error(err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to list servers"})
		return
	}
	ctx.JSON(http.StatusOK, servers)
}

func getServerHandler(ctx *gin.Context) {
	serverID := ctx.Param("id")
	if serverID == "" {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid server ID. ID cannot be empty"})
		return
	}

	server, err := getServerByID(serverID)
	if err != nil {
		log.Error(err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to get server"})
		return
	}

	// Check if server was found (empty ID indicates not found)
	if server.ID == "" {
		ctx.JSON(http.StatusNotFound, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Server not found"})
		return
	}

	ctx.JSON(http.StatusOK, server)
}

func deleteServerHandler(ctx *gin.Context) {
	serverID := ctx.Param("id")
	if serverID == "" {
		ctx.JSON(http.StatusBadRequest, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Invalid server ID. ID cannot be empty"})
		return
	}

	err := deleteServerByID(serverID)
	if err != nil {
		log.Errorf("Error deleting the server: %v", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Error deleting the server: " + err.Error()})
		return
	}
	ctx.JSON(http.StatusOK,
		server_structs.SimpleApiResp{
			Status: server_structs.RespOK,
			Msg:    "success",
		})
}

func listInstitutions(ctx *gin.Context) {
	institutions := []registrationFieldOption{}
	if err := param.Registry_Institutions.Unmarshal(&institutions); err != nil {
		log.Error("Fail to read server configuration of institutions", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Fail to read server configuration of institutions"})
		return
	}

	if len(institutions) != 0 {
		ctx.JSON(http.StatusOK, institutions)
		return
	}

	instUrl := param.Registry_InstitutionsUrl.GetString()
	instUrlTTL := param.Registry_InstitutionsUrlReloadMinutes.GetDuration()

	if instUrl != "" {
		institutions, err := getCachedOptions(instUrl, instUrlTTL)
		if err != nil {
			log.Error(err)
			ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    err.Error(),
			})
			return
		}
		ctx.JSON(http.StatusOK, institutions)
	} else {
		log.Error("Server didn't configure Registry.Institutions and Registry.InstitutionsUrl")
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Server didn't configure Registry.Institutions and Registry.InstitutionsUrl",
		})
	}
}

func listTopologyNamespaces(ctx *gin.Context) {
	nss, err := getTopologyNamespaces()
	if err != nil {
		log.Errorf("failed to get all namespaces from the topology: %v", err)
		ctx.JSON(http.StatusInternalServerError, server_structs.SimpleApiResp{
			Status: server_structs.RespFailed,
			Msg:    "Failed to get namespaces from topology"})
		return
	}
	ctx.JSON(http.StatusOK, nss)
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
		registryWebAPI.GET("/namespaces", listNamespaces)
		registryWebAPI.OPTIONS("/namespaces", web_ui.AuthHandler, getNamespaceRegFields)
		registryWebAPI.POST("/namespaces", web_ui.AuthHandler, func(ctx *gin.Context) {
			createUpdateNamespace(ctx, false)
		})

		registryWebAPI.GET("/namespaces/user", web_ui.AuthHandler, listNamespacesForUser)

		registryWebAPI.GET("/namespaces/:id", web_ui.AuthHandler, getNamespace)
		registryWebAPI.PUT("/namespaces/:id", web_ui.AuthHandler, func(ctx *gin.Context) {
			createUpdateNamespace(ctx, true)
		})
		registryWebAPI.DELETE("/namespaces/:id", web_ui.AuthHandler, web_ui.AdminAuthHandler, deleteNamespace)
		registryWebAPI.GET("/namespaces/:id/pubkey", getNamespaceJWKS)
		registryWebAPI.POST("/namespaces/:id/claim", web_ui.AuthHandler, claimNamespace)
		registryWebAPI.POST("/namespaces/:id/ownership-invites", web_ui.AuthHandler, createRegistrationOwnershipInvite)
		registryWebAPI.PATCH("/namespaces/:id/approve", web_ui.AuthHandler, web_ui.AdminAuthHandler, func(ctx *gin.Context) {
			updateNamespaceStatus(ctx, server_structs.RegApproved)
		})
		registryWebAPI.PATCH("/namespaces/:id/deny", web_ui.AuthHandler, web_ui.AdminAuthHandler, func(ctx *gin.Context) {
			updateNamespaceStatus(ctx, server_structs.RegDenied)
		})
	}
	{
		registryWebAPI.GET("/servers", listServersHandler)
		registryWebAPI.GET("/servers/:id", getServerHandler)
		registryWebAPI.DELETE("/servers/:id", web_ui.AuthHandler, web_ui.AdminAuthHandler, deleteServerHandler)
		// If you want to CREATE/PUT a server, just use the namespaces endpoint
	}
	{
		registryWebAPI.GET("/topology", listTopologyNamespaces)
	}
	{
		registryWebAPI.GET("/institutions", web_ui.AuthHandler, listInstitutions)
	}
	return nil
}
