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
	"net/http"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"gocloud.dev/blob"

	"github.com/pelicanplatform/pelican/archive"
)

// AttributesLocality reports where an object's data is, from the result of a
// metadata lookup.  It returns the zero Locality -- "not reported" -- for a
// bucket whose driver says nothing about archive tiers, which today is every
// driver but S3.
func AttributesLocality(attrs *blob.Attributes) archive.Locality {
	if attrs == nil {
		return archive.Locality{}
	}
	var head s3.HeadObjectOutput
	if !attrs.As(&head) {
		return archive.Locality{}
	}
	head.ContentLength = &attrs.Size
	return HeadLocality(&head)
}

// HeadLocality reports where an object's data is, from S3's answer to a
// HeadObject.
func HeadLocality(head *s3.HeadObjectOutput) archive.Locality {
	if head == nil {
		return archive.Locality{}
	}
	var size int64
	if head.ContentLength != nil {
		size = *head.ContentLength
	}
	return s3Locality(s3Object{
		storageClass:  string(head.StorageClass),
		archiveStatus: head.ArchiveStatus,
		restore:       deref(head.Restore),
		size:          size,
	})
}

// RestoredUntil is when the online copy that a restore made of an object
// expires, from S3's answer to a HeadObject.  It is zero when there is no such
// copy, as for an object that is online in its own right.
func RestoredUntil(head *s3.HeadObjectOutput) time.Time {
	if head == nil {
		return time.Time{}
	}
	restore := deref(head.Restore)
	if !restoreCompleted(restore) {
		return time.Time{}
	}
	t, err := http.ParseTime(restoreExpiryRe.FindStringSubmatch(restore)[1])
	if err != nil {
		return time.Time{}
	}
	return t
}

// RestoreInProgress reports whether S3 is restoring an object, from its
// answer to a HeadObject.
func RestoreInProgress(head *s3.HeadObjectOutput) bool {
	if head == nil {
		return false
	}
	m := restoreOngoingRe.FindStringSubmatch(deref(head.Restore))
	return m != nil && m[1] == "true"
}

// ReaderLocality reports where an object's data is, given that a reader for it
// has been opened.  The open succeeding is itself evidence: the object is
// online, whatever its storage class says.
func ReaderLocality(r *blob.Reader) archive.Locality {
	if r == nil {
		return archive.Locality{}
	}
	var get s3.GetObjectOutput
	if !r.As(&get) {
		return archive.Locality{}
	}
	return s3Locality(s3Object{
		storageClass: string(get.StorageClass),
		restore:      deref(get.Restore),
		size:         r.Size(),
		readable:     true,
	})
}

// s3Object is what S3 says about one object, gathered from a HeadObject or
// GetObject response.
type s3Object struct {
	storageClass  string
	archiveStatus s3types.ArchiveStatus
	// restore is the x-amz-restore header, empty when absent.
	restore string
	size    int64
	// readable is true when a GetObject for the object succeeded.
	readable bool
}

// s3Locality interprets an object's S3 metadata.
//
// An object is archived when its storage class is one whose data must be
// restored before it can be read -- GLACIER and DEEP_ARCHIVE -- or when
// Intelligent-Tiering has moved it into one of its archive tiers.  GLACIER_IR
// is excluded: Instant Retrieval objects are read with a plain GET.
//
// An archived object is online as well when a restore has finished and its
// restored copy has not yet expired, which S3 reports as
//
//	x-amz-restore: ongoing-request="false", expiry-date="..."
//
// Versity's gateway in front of ScoutAM speaks the same dialect: an object
// whose data is only on tape reports GLACIER with no restore header, or with
// ongoing-request="true" while it is being staged, and a GET of it fails with
// InvalidObjectState.  Once staged, Versity reports the object as STANDARD,
// which reads as online -- correctly, though it hides that a tape copy also
// exists, which Versity does not surface.
func s3Locality(o s3Object) archive.Locality {
	archived := isArchiveClass(o.storageClass) ||
		o.archiveStatus == s3types.ArchiveStatusArchiveAccess ||
		o.archiveStatus == s3types.ArchiveStatusDeepArchiveAccess
	if !archived {
		if o.size == 0 {
			return archive.LocalityEmpty
		}
		return archive.LocalityOnline
	}
	if o.readable || restoreCompleted(o.restore) {
		return archive.LocalityOnlineNearline
	}
	return archive.LocalityNearline
}

// isArchiveClass reports whether objects of an S3 storage class must be
// restored before they can be read.
func isArchiveClass(class string) bool {
	switch s3types.StorageClass(class) {
	case s3types.StorageClassGlacier, s3types.StorageClassDeepArchive:
		return true
	}
	return false
}

var (
	restoreOngoingRe = regexp.MustCompile(`ongoing-request\s*=\s*"(true|false)"`)
	restoreExpiryRe  = regexp.MustCompile(`expiry-date\s*=\s*"([^"]+)"`)
)

// restoreCompleted reports whether an x-amz-restore header describes a
// finished restore whose copy is still present.  A finished restore always
// names the date its copy expires; an ongoing one, or the empty value Versity
// sends for an object that has never been staged, does not.
func restoreCompleted(restore string) bool {
	m := restoreOngoingRe.FindStringSubmatch(restore)
	return m != nil && m[1] == "false" && restoreExpiryRe.MatchString(restore)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
