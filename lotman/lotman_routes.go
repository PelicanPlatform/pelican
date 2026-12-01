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

package lotman

// HTTP contract of the /api/v1.0/lots/* surface. The handlers (and
// RegisterLotsAPI, which mounts these routes) only build on Linux, but the
// declarations live here, without build tags, so the generated OpenAPI
// document is the same on every platform.

import (
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/pelicanplatform/pelican/httpapi"
	"github.com/pelicanplatform/pelican/server_structs"
)

// The routes are mounted only by the Linux RegisterLotsAPI; referencing them
// here keeps the `unused` linter quiet on the platforms where they are
// declared (for the spec) but never served.
var _ = []any{
	lotsListRoute, lotsCreateRoute, lotsListByPathRoute, lotsCapacityRoute,
	lotsGetRoute, lotsPatchRoute, lotsDeleteRoute, lotsReclaimRoute,
	lotsChildrenRoute, lotsUsageRoute, lotsPolicyRoute,
}

const lotsAuthNote = "Authorized by a server-admin `login` cookie (which satisfies every lot scope) or by a bearer token " +
	"carrying the operation's lot scope from an issuer allowed to manage the lot."

// lotsAuthErrors are the statuses the lot authorization helpers can answer with.
var lotsAuthErrors = []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError}

func lotsErrors(statuses ...int) httpapi.Option {
	return httpapi.Errors(append(statuses, lotsAuthErrors...)...)
}

type lotNameInput struct {
	LotName string `path:"lotName" doc:"Lot (reservation) name"`
}

type listLotsInput struct {
	Recursive string `query:"recursive" doc:"Include all descendants of root (boolean, default true)"`
	Owner     string `query:"owner" doc:"Restrict to lots whose owner equals this issuer URL"`
}

type getLotInput struct {
	LotName   string `path:"lotName" doc:"Lot (reservation) name"`
	Recursive string `query:"recursive" doc:"Include descendant aggregation (boolean, default false)"`
}

type lotsByPathInput struct {
	Path             string `query:"path" doc:"Path to look up (required)"`
	Recursive        string `query:"recursive" doc:"Include lots whose paths are recursive descendants (boolean, default false)"`
	IncludeReclaimed string `query:"includeReclaimed" doc:"Include lots already marked reclaimed (boolean, default false)"`
	FromMs           string `query:"fromMs" doc:"Start of the time window in milliseconds since the epoch (integer); 0 or omitted means now"`
	ToMs             string `query:"toMs" doc:"End of the time window in milliseconds since the epoch (integer); values not after fromMs mean fromMs+1"`
}

type lotsCapacityInput struct {
	Path   string `query:"path" doc:"Path whose owning lot's capacity should be queried (required)"`
	FromMs string `query:"fromMs" doc:"Start of the time window in milliseconds since the epoch (integer); 0 or omitted means now"`
	ToMs   string `query:"toMs" doc:"End of the time window in milliseconds since the epoch (integer); values not after fromMs mean fromMs+1"`
}

type lotUsageInput struct {
	LotName             string `path:"lotName" doc:"Lot (reservation) name"`
	DedicatedGB         string `query:"dedicatedGB" doc:"Set to false to omit the dedicatedGB axis (default true)"`
	OpportunisticGB     string `query:"opportunisticGB" doc:"Set to false to omit the opportunisticGB axis (default true)"`
	TotalGB             string `query:"totalGB" doc:"Set to false to omit the totalGB axis (default true)"`
	NumObjects          string `query:"numObjects" doc:"Set to false to omit the numObjects axis (default true)"`
	GBBeingWritten      string `query:"gbBeingWritten" doc:"Set to false to omit the gbBeingWritten axis (default true)"`
	ObjectsBeingWritten string `query:"objectsBeingWritten" doc:"Set to false to omit the objectsBeingWritten axis (default true)"`
}

var lotsListRoute = httpapi.Define[listLotsInput, httpapi.Response[LotListResponse]](huma.Operation{
	OperationID: "lotsList",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/lots",
	Tags:        []string{httpapi.TagLots},
	Summary:     "List all lots",
	Description: "Returns the names of every lot under the synthetic root, optionally only those whose owner matches `owner`. " +
		"Requires the `lot.read` scope on the root lot.\n\n" + lotsAuthNote,
}, httpapi.AuthRequired(), lotsErrors(http.StatusBadRequest))

var lotsCreateRoute = httpapi.Define[struct{}, httpapi.Response[Reservation]](huma.Operation{
	OperationID: "lotsCreate",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/lots",
	Tags:        []string{httpapi.TagLots},
	Summary:     "Create a new lot reservation",
	Description: "Creates a lot under the parent determined by its (single) path. Owner is derived from the auth context " +
		"(namespace issuer for bearer tokens, federation issuer for admin cookies); Parents are derived from the path. " +
		"Management policy attributes the caller omits are filled with defaults, except `dedicatedGB`, which is required. " +
		"If lotName is omitted, the server mints a UUID-v4 reservation identifier.\n\n" + lotsAuthNote,
	DefaultStatus: http.StatusCreated,
}, httpapi.AuthRequired(), lotsErrors(http.StatusBadRequest), httpapi.RequestBody[CreateLotRequest](true))

var lotsListByPathRoute = httpapi.Define[lotsByPathInput, httpapi.Response[[]Reservation]](huma.Operation{
	OperationID: "lotsListByPath",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/lots/by-path",
	Tags:        []string{httpapi.TagLots},
	Summary:     "List lot reservations covering a filesystem path",
	Description: "Returns the reservations that own (or contain) `path` during the requested time window. " +
		"Authorization is checked against the path (`lot.read`), so namespace owners can query their own paths.\n\n" + lotsAuthNote,
}, httpapi.AuthRequired(), lotsErrors(http.StatusBadRequest))

var lotsCapacityRoute = httpapi.Define[lotsCapacityInput, httpapi.Response[AvailableCapacityResponse]](huma.Operation{
	OperationID: "lotsGetCapacity",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/lots/by-path/capacity",
	Tags:        []string{httpapi.TagLots},
	Summary:     "Get available capacity for a filesystem path",
	Description: "Public endpoint. Reports the remaining capacity of the lot covering `path` (numeric fields only).",
}, httpapi.Errors(http.StatusBadRequest, http.StatusNotFound, http.StatusInternalServerError))

var lotsGetRoute = httpapi.Define[getLotInput, httpapi.Response[Reservation]](huma.Operation{
	OperationID: "lotsGet",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/lots/{lotName}",
	Tags:        []string{httpapi.TagLots},
	Summary:     "Get a lot reservation by name",
	Description: "Requires the `lot.read` scope.\n\n" + lotsAuthNote,
}, httpapi.AuthRequired(), lotsErrors(http.StatusBadRequest))

var lotsPatchRoute = httpapi.Define[lotNameInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "lotsPatch",
	Method:      http.MethodPatch,
	Path:        "/api/v1.0/lots/{lotName}",
	Tags:        []string{httpapi.TagLots},
	Summary:     "Modify a lot's MPA and/or parent attributions",
	Description: "Updates management policy attributes or parent attributions of an existing reservation; the body must include " +
		"at least one of them. When MPA timestamps change, the resulting record must satisfy " +
		"creationTime < expirationTime <= deletionTime. Requires the `lot.modify` scope.\n\n" + lotsAuthNote,
}, httpapi.AuthRequired(), lotsErrors(http.StatusBadRequest), httpapi.RequestBody[PatchLotRequest](true))

var lotsDeleteRoute = httpapi.Define[lotNameInput, httpapi.Response[server_structs.SimpleApiResp]](huma.Operation{
	OperationID: "lotsDelete",
	Method:      http.MethodDelete,
	Path:        "/api/v1.0/lots/{lotName}",
	Tags:        []string{httpapi.TagLots},
	Summary:     "Delete a lot reservation",
	Description: "Deletes the lot and all its descendants. Requires the `lot.delete` scope.\n\n" + lotsAuthNote,
}, httpapi.AuthRequired(), lotsErrors(http.StatusBadRequest))

var lotsReclaimRoute = httpapi.Define[lotNameInput, httpapi.Response[ReclaimLotResponse]](huma.Operation{
	OperationID: "lotsReclaim",
	Method:      http.MethodPost,
	Path:        "/api/v1.0/lots/{lotName}/reclaim",
	Tags:        []string{httpapi.TagLots},
	Summary:     "Mark a lot as reclaimed",
	Description: "Records a reclamation event against the lot at the server's current wall-clock time, without removing " +
		"the lot record. The timestamp is always stamped by the server; only `reason` is read from the optional body. " +
		"Requires the `lot.reclaim` scope.\n\n" + lotsAuthNote,
}, httpapi.AuthRequired(), lotsErrors(http.StatusBadRequest), httpapi.RequestBody[ReclaimLotRequest](false))

var lotsChildrenRoute = httpapi.Define[getLotInput, httpapi.Response[LotChildrenResponse]](huma.Operation{
	OperationID: "lotsListChildren",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/lots/{lotName}/children",
	Tags:        []string{httpapi.TagLots},
	Summary:     "List child lots of a lot",
	Description: "With `recursive`, all descendants are included. Requires the `lot.read` scope.\n\n" + lotsAuthNote,
}, httpapi.AuthRequired(), lotsErrors(http.StatusBadRequest))

var lotsUsageRoute = httpapi.Define[lotUsageInput, httpapi.Response[LotUsageResponse]](huma.Operation{
	OperationID: "lotsGetUsage",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/lots/{lotName}/usage",
	Tags:        []string{httpapi.TagLots},
	Summary:     "Get the lot's current usage on each MPA axis",
	Description: "Every axis is reported unless its query flag is `false`; an axis whose values are all zero is omitted. " +
		"Requires the `lot.read` scope.\n\n" + lotsAuthNote,
}, httpapi.AuthRequired(), lotsErrors(http.StatusBadRequest))

var lotsPolicyRoute = httpapi.Define[lotNameInput, httpapi.Response[LotPolicyResponse]](huma.Operation{
	OperationID: "lotsGetPolicy",
	Method:      http.MethodGet,
	Path:        "/api/v1.0/lots/{lotName}/policy",
	Tags:        []string{httpapi.TagLots},
	Summary:     "Get the binding policy for a lot",
	Description: "Returns, per MPA axis, the most restrictive value across the lot and its ancestors and the lot it comes from. " +
		"Requires the `lot.read` scope.\n\n" + lotsAuthNote,
}, httpapi.AuthRequired(), lotsErrors(http.StatusBadRequest))
