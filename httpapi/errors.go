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

package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/pelicanplatform/pelican/server_structs"
)

// APIError is the standard Pelican error response. It serializes exactly as
// server_structs.SimpleApiResp: {"status": "error", "msg": "..."}.
type APIError struct {
	httpStatus int
	server_structs.SimpleApiResp
}

func (e *APIError) Error() string { return e.Msg }

// GetStatus implements huma.StatusError.
func (e *APIError) GetStatus() int { return e.httpStatus }

// Error returns an error that a Mount handler can return to send
// `{"status": "error", "msg": msg}` with the given HTTP status. It is the
// equivalent of
//
//	ctx.JSON(status, server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: msg})
func Error(status int, msg string) error {
	return &APIError{
		httpStatus:    status,
		SimpleApiResp: server_structs.SimpleApiResp{Status: server_structs.RespFailed, Msg: msg},
	}
}

// Errorf is Error with fmt.Sprintf formatting.
func Errorf(status int, format string, args ...any) error {
	return Error(status, fmt.Sprintf(format, args...))
}

// BodyError is an error whose JSON body is an arbitrary value, for the few
// endpoints whose error responses are not shaped like SimpleApiResp (for
// example OAuth-style `{"error": ..., "error_description": ...}`). Document
// the body with ResponseBody.
type BodyError struct {
	httpStatus int
	body       any
}

// ErrorWithBody returns an error that sends body, marshaled as JSON, with
// the given HTTP status.
func ErrorWithBody(status int, body any) error {
	return &BodyError{httpStatus: status, body: body}
}

func (e *BodyError) Error() string {
	b, _ := json.Marshal(e.body)
	return string(b)
}

// GetStatus implements huma.StatusError.
func (e *BodyError) GetStatus() int { return e.httpStatus }

// MarshalJSON sends the wrapped body.
func (e *BodyError) MarshalJSON() ([]byte, error) { return json.Marshal(e.body) }

func init() {
	// Errors Huma raises itself (for example a failure to marshal a
	// response) use the same envelope as handler errors.
	huma.NewError = func(status int, msg string, errs ...error) huma.StatusError {
		parts := make([]string, 0, len(errs)+1)
		if msg != "" {
			parts = append(parts, msg)
		}
		for _, err := range errs {
			if err != nil {
				parts = append(parts, err.Error())
			}
		}
		return &APIError{
			httpStatus: status,
			SimpleApiResp: server_structs.SimpleApiResp{
				Status: server_structs.RespFailed,
				Msg:    strings.Join(parts, ": "),
			},
		}
	}
}

var _ huma.StatusError = (*APIError)(nil)
var _ huma.StatusError = (*BodyError)(nil)

// IsAPIError reports whether err is (or wraps) an APIError with the given
// HTTP status. It is mostly useful in tests.
func IsAPIError(err error, status int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.httpStatus == status
}
