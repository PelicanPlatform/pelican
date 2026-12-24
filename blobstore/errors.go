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

package blobstore

import (
	"errors"
	"net/http"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"gocloud.dev/gcerrors"
)

// IsNotFound reports whether an error from a blob operation means the object
// is absent, as opposed to a failure.
//
// gocloud.dev's own classification covers the documented S3 error codes, but
// its S3 driver classifies by API error code alone.  A HeadObject against a
// missing key, and several S3-compatible services in general, answer with a
// bare 404 that the SDK surfaces as a generic HTTP response error with no
// parseable code -- and gocloud reports that as Unknown.  Treating it as a
// failure turns "absent" into a hard error: deletes stop being idempotent,
// a stat cannot answer "does not exist", and anything reconciling a bucket
// against a database can never settle the entry it is checking.
//
// gocloud's errors keep the underlying cause reachable through Unwrap, which
// is what lets the S3-specific checks below run on them.
func IsNotFound(err error) bool {
	if err == nil {
		return false
	}
	return gcerrors.Code(err) == gcerrors.NotFound || isS3NotFound(err)
}

// isS3NotFound recognises the S3 error shapes that mean "absent", inspecting
// the HTTP status rather than matching error text so a provider that phrases
// its errors differently cannot slip through.
func isS3NotFound(err error) bool {
	var noKey *s3types.NoSuchKey
	var notFound *s3types.NotFound
	if errors.As(err, &noKey) || errors.As(err, &notFound) {
		return true
	}
	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) {
		return respErr.HTTPStatusCode() == http.StatusNotFound
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NoSuchKey", "NotFound", "404":
			return true
		}
	}
	return false
}

// IsArchived reports whether an error from reading an object means the object
// exists but is in an archive storage class, so its data cannot be read until
// it is restored.
//
// S3 answers a GET of an object in the GLACIER or DEEP_ARCHIVE class (or an
// Intelligent-Tiering archive tier) that has not been restored with
// InvalidObjectState, and Versity's gateway does the same for an object whose
// data ScoutAM has moved to tape.  gocloud classifies that code as Unknown, so
// without this check the condition is indistinguishable from a failure.
func IsArchived(err error) bool {
	if err == nil {
		return false
	}
	var invalidState *s3types.InvalidObjectState
	if errors.As(err, &invalidState) {
		return true
	}
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == "InvalidObjectState"
}

// IsRestoreInProgress reports whether a RestoreObject failed only because a
// restore of the object is already under way.
func IsRestoreInProgress(err error) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == "RestoreAlreadyInProgress"
}

// IsAccessDenied reports whether S3 refused a request for want of permission.
// S3 says this of an object that does not exist, too, to a caller who may not
// list the bucket.
func IsAccessDenied(err error) bool {
	var respErr *awshttp.ResponseError
	return errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusForbidden && !IsCredentialProblem(err)
}

// IsCredentialProblem reports whether S3 refused a request because of the
// credentials or the clock of whoever made it, which says nothing about the
// object asked for.  Only an error with a body can say so: a failed HeadObject
// has none.
func IsCredentialProblem(err error) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.ErrorCode() {
	case "ExpiredToken", "ExpiredTokenException", "InvalidAccessKeyId", "InvalidToken",
		"RequestExpired", "RequestTimeTooSkewed", "SignatureDoesNotMatch", "TokenRefreshRequired":
		return true
	}
	return false
}

// IsTransient reports whether an S3 failure may succeed if retried: the
// service was unreachable, overloaded or failed internally.  An operation the
// service does not implement is not transient.
func IsTransient(err error) bool {
	if err == nil {
		return false
	}
	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) {
		code := respErr.HTTPStatusCode()
		// The SDK reports a request that got no answer at all, because the
		// service could not be reached or the request ran out of time, as a
		// response with no status.
		return code == 0 || code == http.StatusTooManyRequests ||
			code >= http.StatusInternalServerError && code != http.StatusNotImplemented
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorFault() == smithy.FaultServer
	}
	// No answer from the service at all.
	return true
}

// HTTPResponse returns the status and headers of the HTTP answer behind a
// failed blob operation, when the failure was an answer from the store
// rather than, say, a dropped connection.  Only the S3 driver keeps them.
func HTTPResponse(err error) (status int, header http.Header, ok bool) {
	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) && respErr.Response != nil && respErr.Response.Response != nil {
		return respErr.HTTPStatusCode(), respErr.Response.Header, true
	}
	return 0, nil, false
}
