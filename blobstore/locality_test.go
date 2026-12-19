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
	"context"
	"testing"

	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gocloud.dev/blob/memblob"

	"github.com/pelicanplatform/pelican/archive"
)

// TestS3Locality pins how S3 metadata reads as locality, for AWS itself and
// for the shapes Versity's gateway produces in front of ScoutAM.
func TestS3Locality(t *testing.T) {
	const restored = `ongoing-request="false", expiry-date="Fri, 21 Dec 2012 00:00:00 GMT"`
	const versityOnline = `ongoing-request="false", expiry-date="Fri, 2 Dec 2050 00:00:00 GMT"`

	tests := []struct {
		name string
		obj  s3Object
		want archive.Locality
	}{
		{"standard", s3Object{size: 10}, archive.LocalityOnline},
		{"explicit STANDARD", s3Object{storageClass: "STANDARD", size: 10}, archive.LocalityOnline},
		{"zero-length standard", s3Object{}, archive.LocalityEmpty},
		{"instant retrieval reads directly", s3Object{storageClass: "GLACIER_IR", size: 10}, archive.LocalityOnline},
		{"glacier, never restored", s3Object{storageClass: "GLACIER", size: 10}, archive.LocalityNearline},
		{"deep archive, never restored", s3Object{storageClass: "DEEP_ARCHIVE", size: 10}, archive.LocalityNearline},
		{"glacier, restore in progress", s3Object{storageClass: "GLACIER", restore: `ongoing-request="true"`, size: 10}, archive.LocalityNearline},
		{"glacier, restored", s3Object{storageClass: "GLACIER", restore: restored, size: 10}, archive.LocalityOnlineNearline},
		{"glacier, read succeeded", s3Object{storageClass: "GLACIER", size: 10, readable: true}, archive.LocalityOnlineNearline},
		{"zero-length glacier is still archived", s3Object{storageClass: "GLACIER"}, archive.LocalityNearline},
		{"intelligent tiering, archive tier", s3Object{storageClass: "INTELLIGENT_TIERING", archiveStatus: s3types.ArchiveStatusArchiveAccess, size: 10}, archive.LocalityNearline},
		{"intelligent tiering, deep archive tier", s3Object{storageClass: "INTELLIGENT_TIERING", archiveStatus: s3types.ArchiveStatusDeepArchiveAccess, size: 10}, archive.LocalityNearline},
		{"intelligent tiering, frequent tier", s3Object{storageClass: "INTELLIGENT_TIERING", size: 10}, archive.LocalityOnline},

		// Versity reports an offline object as GLACIER with an empty restore
		// header, one being staged as ongoing, and a staged one as STANDARD
		// with a far-future expiry.
		{"versity offline", s3Object{storageClass: "GLACIER", size: 10}, archive.LocalityNearline},
		{"versity staging", s3Object{storageClass: "GLACIER", restore: `ongoing-request="true"`, size: 10}, archive.LocalityNearline},
		{"versity online", s3Object{storageClass: "STANDARD", restore: versityOnline, size: 10}, archive.LocalityOnline},

		// A finished restore names its expiry; one without is not finished.
		{"restore header without expiry", s3Object{storageClass: "GLACIER", restore: `ongoing-request="false"`, size: 10}, archive.LocalityNearline},
		{"garbled restore header", s3Object{storageClass: "GLACIER", restore: `nonsense`, size: 10}, archive.LocalityNearline},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, s3Locality(tt.obj))
		})
	}
}

// TestLocalityNotReportedOffS3 checks that a driver with no notion of archive
// tiers reports nothing, rather than claiming its objects are online.
func TestLocalityNotReportedOffS3(t *testing.T) {
	ctx := context.Background()
	bucket := memblob.OpenBucket(nil)
	defer bucket.Close()
	require.NoError(t, bucket.WriteAll(ctx, "obj", []byte("data"), nil))

	attrs, err := bucket.Attributes(ctx, "obj")
	require.NoError(t, err)
	assert.False(t, AttributesLocality(attrs).Known())

	r, err := bucket.NewReader(ctx, "obj", nil)
	require.NoError(t, err)
	defer r.Close()
	assert.False(t, ReaderLocality(r).Known())

	assert.False(t, AttributesLocality(nil).Known())
	assert.False(t, ReaderLocality(nil).Known())
}
