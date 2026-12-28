/***************************************************************
 *
 * Copyright (C) 2026, Morgridge Institute for Research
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

package client

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pelicanplatform/pelican/error_codes"
)

// Make a mock net timeout error
type timeoutError struct {
	msg string
}

func (e *timeoutError) Error() string   { return e.msg }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return false }

// TestErrorAccum tests simple adding and removing from the accumulator
func TestErrorAccum(t *testing.T) {
	te := NewTransferErrors()
	// Case 1: cache with http
	err := errors.New("error1")
	err2 := errors.New("error2")
	te.AddError(err)
	te.AddError(err2)

	errStr := te.UserError()
	assert.Regexp(t, `Attempt\ \#2:\ error2\ \(0s\ elapsed,\ [0-9]+m?s\ since\ start\);\ Attempt\ \#1:\ error1\ \([0-9]+m?s\ since\ start\)`, errStr)

}

// TestErrorsRetryableFalse tests that errors are not retryable
func TestErrorsRetryableFalse(t *testing.T) {
	te := NewTransferErrors()

	// Now add a non-retryable error
	te.AddError(errors.New("Non retryable error"))
	assert.False(t, te.AllErrorsRetryable(), "ErrorsRetryable should be false")
	te.resetErrors()

	// Test wrapped dirListingNotSupportedError (all dirListingNotSupportedErrors are wrapped in production)
	listingErr := &dirListingNotSupportedError{
		Err: errors.New("405: object listings are not supported by the discovered origin"),
	}
	te.AddError(error_codes.NewSpecificationError(listingErr))
	assert.False(t, te.AllErrorsRetryable(), "Wrapped dirListingNotSupportedError should not be retryable")
	te.resetErrors()

	// Test PermissionDeniedError with valid token that was rejected (not retryable)
	pdeValidButRejected := &PermissionDeniedError{expired: false}
	te.AddError(error_codes.NewAuthorizationError(pdeValidButRejected))
	assert.False(t, te.AllErrorsRetryable(), "PermissionDeniedError with valid but rejected token should not be retryable")
	te.resetErrors()

	// Test PermissionDeniedError with no token sent (not retryable via this path - noToken=false, expired=false)
	pdeNoTokenFalse := &PermissionDeniedError{noToken: false}
	te.AddError(error_codes.NewAuthorizationError(pdeNoTokenFalse))
	assert.False(t, te.AllErrorsRetryable(), "PermissionDeniedError with noToken=false should not be retryable")
	te.resetErrors()

}

// TestErrorsRetryableTrue tests that errors are retryable
func TestErrorsRetryableTrue(t *testing.T) {
	te := NewTransferErrors()

	// Test wrapped errors (these are always wrapped in production)
	te.AddError(error_codes.NewTransfer_SlowTransferError(&SlowTransferError{}))
	assert.True(t, te.AllErrorsRetryable(), "Wrapped SlowTransferError should be retryable")
	te.resetErrors()

	te.AddError(error_codes.NewTransfer_HeaderTimeoutError(&HeaderTimeoutError{}))
	assert.True(t, te.AllErrorsRetryable(), "Wrapped HeaderTimeoutError should be retryable")
	te.resetErrors()

	te.AddError(error_codes.NewTransfer_StoppedTransferError(&StoppedTransferError{}))
	assert.True(t, te.AllErrorsRetryable(), "Wrapped StoppedTransferError should be retryable")
	te.resetErrors()

	te.AddError(error_codes.NewTransferError(&UnexpectedEOFError{}))
	assert.True(t, te.AllErrorsRetryable(), "Wrapped UnexpectedEOFError should be retryable")
	te.resetErrors()

	// Test PermissionDeniedError with expired token (retryable - will get new token)
	pdeExpired := &PermissionDeniedError{expired: true}
	te.AddError(error_codes.NewAuthorizationError(pdeExpired))
	assert.True(t, te.AllErrorsRetryable(), "PermissionDeniedError with expired token should be retryable")
	te.resetErrors()

	// Test PermissionDeniedError with no token sent (retryable)
	pdeNoToken := &PermissionDeniedError{noToken: true}
	te.AddError(error_codes.NewAuthorizationError(pdeNoToken))
	assert.True(t, te.AllErrorsRetryable(), "PermissionDeniedError with no token sent should be retryable")
	te.resetErrors()

	// Test wrapped ConnectionSetupError (all ConnectionSetupErrors are wrapped in production)
	te.AddError(error_codes.NewContact_ConnectionSetupError(&ConnectionSetupError{}))
	assert.True(t, te.AllErrorsRetryable(), "Wrapped ConnectionSetupError should be retryable")
	te.resetErrors()

	te.AddError(error_codes.NewContact_ConnectionSetupError(&ConnectionSetupError{}))
	assert.True(t, te.AllErrorsRetryable(), "Wrapped ConnectionSetupError should be retryable")
	te.resetErrors()

	// Test wrapped allocateMemoryError (all allocateMemoryErrors are wrapped in production)
	te.AddError(error_codes.NewTransferError(&allocateMemoryError{}))
	assert.True(t, te.AllErrorsRetryable(), "Wrapped allocateMemoryError should be retryable")
	te.resetErrors()

	// Test wrapped NetworkResetError (all NetworkResetErrors are wrapped in production)
	te.AddError(error_codes.NewContact_ConnectionResetError(&NetworkResetError{}))
	assert.True(t, te.AllErrorsRetryable(), "Wrapped NetworkResetError should be retryable")
	te.resetErrors()

	te.AddError(&timeoutError{msg: "test timeout error"})
	assert.True(t, te.AllErrorsRetryable(), "ErrorsRetryable should be true")
	te.resetErrors()

	// Test tls.AlertError - direct (not wrapped)
	alertErr := tls.AlertError(42) // 42 = bad_certificate alert
	te.AddError(alertErr)
	assert.True(t, te.AllErrorsRetryable(), "tls.AlertError should be retryable")
	te.resetErrors()

	// Test tls.AlertError wrapped in ConnectionSetupError (production scenario)
	cse := &ConnectionSetupError{Err: alertErr}
	te.AddError(cse)
	assert.True(t, te.AllErrorsRetryable(), "ConnectionSetupError containing tls.AlertError should be retryable")
	te.resetErrors()

}

// An HttpErrResp that carries no PelicanError is judged by its status alone:
// a server error or a gateway's is worth trying again, and a refusal is not.
func TestBareHttpErrRespRetryable(t *testing.T) {
	for _, tc := range []struct {
		code      int
		retryable bool
	}{
		{http.StatusInternalServerError, true},
		{http.StatusBadGateway, true},
		{http.StatusServiceUnavailable, true},
		{http.StatusGatewayTimeout, true},
		{http.StatusNotFound, false},
		{http.StatusBadRequest, false},
	} {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			sce := StatusCodeError(tc.code)
			err := &HttpErrResp{Code: tc.code, Str: fmt.Sprintf("request failed (%d)", tc.code), Err: &sce}
			var pe *error_codes.PelicanError
			assert.False(t, errors.As(err, &pe), "the legacy checks see only an error without a PelicanError")
			assert.Equal(t, tc.retryable, IsRetryable(err))
			assert.Equal(t, tc.retryable, ShouldRetry(err))
			te := NewTransferErrors()
			te.AddError(err)
			assert.Equal(t, tc.retryable, ShouldRetry(te))
		})
	}
}
