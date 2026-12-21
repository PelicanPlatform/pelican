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

package origin_archive

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/blobstore"
	"github.com/pelicanplatform/pelican/server_utils"
)

// S3API is the part of the S3 client the S3 backend uses.
type S3API interface {
	HeadObject(ctx context.Context, in *s3.HeadObjectInput, opts ...func(*s3.Options)) (*s3.HeadObjectOutput, error)
	RestoreObject(ctx context.Context, in *s3.RestoreObjectInput, opts ...func(*s3.Options)) (*s3.RestoreObjectOutput, error)
	ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, opts ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
}

// S3Backend recalls objects from S3's archive storage classes, and from
// services that speak the same dialect, such as Versity's gateway in front
// of a tape system.
//
// S3 has no batch restore short of S3 Batch Operations, so a batch is a
// RestoreObject per object, and there is nothing to refer back to: progress
// is read from each object's metadata.  A restore cannot be cancelled, and
// its copy expires by itself after the number of days the restore asked for.
type S3Backend struct {
	client  S3API
	bucket  string
	prefix  string
	tier    s3types.Tier
	allowed map[s3types.Tier]bool
}

const (
	// s3Concurrency bounds the requests one batch or status check makes
	// at once.
	s3Concurrency = 16
	// s3RequestTimeout bounds one request, so that a request S3 never
	// answers costs only its own object, not the batch or status check it
	// is part of.
	s3RequestTimeout = time.Minute
	// restoreSlack is added to a pin's lifetime before it is rounded up
	// to the days a restore asks for, since the pin starts only when the
	// service notices the restore has finished.
	restoreSlack = time.Hour
)

// s3Tiers names the restore tiers in the case S3 expects.
var s3Tiers = map[string]s3types.Tier{
	"bulk":      s3types.TierBulk,
	"standard":  s3types.TierStandard,
	"expedited": s3types.TierExpedited,
}

func parseTier(name string) (s3types.Tier, error) {
	t, ok := s3Tiers[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return "", fmt.Errorf("%w: unknown S3 restore tier %q (want Bulk, Standard or Expedited)", ErrInvalidHint, name)
	}
	return t, nil
}

// timedS3 gives each request to S3 a time limit.  A request that runs out of
// time fails as one S3 never answered, which is taken as a failure that may
// pass.
type timedS3 struct {
	S3API
	timeout time.Duration
}

func (c timedS3) HeadObject(ctx context.Context, in *s3.HeadObjectInput, opts ...func(*s3.Options)) (*s3.HeadObjectOutput, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.S3API.HeadObject(ctx, in, opts...)
}

func (c timedS3) RestoreObject(ctx context.Context, in *s3.RestoreObjectInput, opts ...func(*s3.Options)) (*s3.RestoreObjectOutput, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.S3API.RestoreObject(ctx, in, opts...)
}

func (c timedS3) ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, opts ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.S3API.ListObjectsV2(ctx, in, opts...)
}

// NewS3Backend returns a backend over bucket, with every path below prefix.
// The default restore tier is Bulk, the cheapest; only the default may be
// requested unless cfg allows others.
func NewS3Backend(client S3API, bucket, prefix string, cfg server_utils.OriginExportArchiveS3) (*S3Backend, error) {
	b := &S3Backend{
		client:  timedS3{S3API: client, timeout: s3RequestTimeout},
		bucket:  bucket,
		prefix:  strings.Trim(prefix, "/"),
		tier:    s3types.TierBulk,
		allowed: map[s3types.Tier]bool{},
	}
	if b.prefix != "" {
		b.prefix += "/"
	}
	if cfg.RestoreTier != "" {
		t, err := parseTier(cfg.RestoreTier)
		if err != nil {
			return nil, err
		}
		b.tier = t
	}
	b.allowed[b.tier] = true
	for _, name := range cfg.AllowedRestoreTiers {
		t, err := parseTier(name)
		if err != nil {
			return nil, err
		}
		b.allowed[t] = true
	}
	return b, nil
}

func (b *S3Backend) key(p string) string {
	return b.prefix + strings.TrimPrefix(p, "/")
}

// Capabilities implements Backend.
func (b *S3Backend) Capabilities() Capabilities {
	return Capabilities{RecallLasts: func(pinLifetime time.Duration) time.Duration {
		return time.Duration(restoreDays(int64(pinLifetime/time.Second))) * 24 * time.Hour
	}}
}

// Stat implements Backend.  A path with no object but with objects below it
// is a directory.
func (b *S3Backend) Stat(ctx context.Context, p string) (ObjectInfo, error) {
	key := b.key(p)
	if key == "" {
		return ObjectInfo{IsDir: true}, nil
	}
	head, headErr := b.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &b.bucket, Key: &key})
	if headErr == nil {
		return ObjectInfo{
			Size:        aws.ToInt64(head.ContentLength),
			Locality:    blobstore.HeadLocality(head),
			OnlineUntil: blobstore.RestoredUntil(head),
		}, nil
	}
	if blobstore.IsTransient(headErr) {
		return ObjectInfo{}, unavailable(headErr)
	}
	// If S3 refused the HeadObject rather than failing to find the object,
	// the listing is also what says why, since a HeadObject's error has no
	// body.
	dir := strings.TrimSuffix(key, "/") + "/"
	list, err := b.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:  &b.bucket,
		Prefix:  &dir,
		MaxKeys: aws.Int32(1),
	})
	switch {
	case err == nil && len(list.Contents)+len(list.CommonPrefixes) > 0:
		return ObjectInfo{IsDir: true}, nil
	case err != nil && (blobstore.IsTransient(err) || blobstore.IsCredentialProblem(err)):
		return ObjectInfo{}, unavailable(err)
	case blobstore.IsNotFound(headErr):
		return ObjectInfo{}, fmt.Errorf("%s: %w", p, fs.ErrNotExist)
	}
	return ObjectInfo{}, errors.New(clientMessage(p, headErr))
}

// unavailable marks an error as one that may pass.
func unavailable(err error) error {
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// clientMessage explains to a client why S3 refused something to do with an
// object.  S3's own words, which can name the bucket and the origin's account,
// go to the log.
func clientMessage(p string, err error) string {
	log.Warnf("Archive service: S3 refused a request about %s: %v", p, err)
	switch {
	case blobstore.IsNotFound(err):
		return "no such object"
	case blobstore.IsAccessDenied(err):
		return "the archive denied the origin access to the object, which may not exist"
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) && apiErr.ErrorCode() != "" {
		return "the archive refused the request: " + apiErr.ErrorCode()
	}
	return "the archive refused the request"
}

// ValidateHints implements Backend.
func (b *S3Backend) ValidateHints(hints map[string]string) error {
	name, ok := hints[HintRestoreTier]
	if !ok {
		return nil
	}
	t, err := parseTier(name)
	if err != nil {
		return err
	}
	if !b.allowed[t] {
		return fmt.Errorf("%w: the %s restore tier is not allowed on this export", ErrInvalidHint, t)
	}
	return nil
}

// restoreDays is how many days a restore must keep its copy for a pin of the
// given lifetime.
func restoreDays(lifetimeSeconds int64) int32 {
	lifetime := time.Duration(lifetimeSeconds)*time.Second + restoreSlack
	days := int64(math.Ceil(lifetime.Hours() / 24))
	return int32(min(max(days, 1), math.MaxInt32))
}

// SubmitRecalls implements Backend.  An object S3 refuses for good -- it is
// gone, or a restore of it cannot be asked for -- is refused; one that hit a
// failure that may pass, such as throttling, is declined for now, so that the
// service submits it again without counting an attempt.
func (b *S3Backend) SubmitRecalls(ctx context.Context, batch []RecallSpec) (string, []RecallStatus, error) {
	refused := make([]*RecallStatus, len(batch))
	transient := make([]error, len(batch))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(s3Concurrency)
	for i, spec := range batch {
		g.Go(func() error {
			msg, err := b.restore(gctx, spec)
			switch {
			case msg != "":
				refused[i] = &RecallStatus{Path: spec.Path, Progress: RecallFailed, Error: msg}
			case err != nil:
				transient[i] = err
			}
			return nil
		})
	}
	_ = g.Wait()
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}

	var out []RecallStatus
	failures := 0
	var firstErr error
	for i := range batch {
		if refused[i] != nil {
			out = append(out, *refused[i])
		}
		if transient[i] != nil {
			out = append(out, RecallStatus{Path: batch[i].Path, Progress: RecallUnknown})
			failures++
			if firstErr == nil {
				firstErr = transient[i]
			}
		}
	}
	if failures == len(batch) {
		// Nothing got through: most likely the service is down.  Report
		// it, so the batch is tried again without counting an attempt.
		return "", nil, fmt.Errorf("no restore of %d objects was accepted: %w", len(batch), firstErr)
	}
	if failures > 0 {
		log.Warnf("Archive service: S3 did not accept the restores of %d of %d objects, which will be tried again: %v",
			failures, len(batch), firstErr)
	}
	return "s3", out, nil
}

// restore asks S3 to restore one object.  It returns a message when the
// recall should be refused, or an error when it may succeed later.
func (b *S3Backend) restore(ctx context.Context, spec RecallSpec) (string, error) {
	key := b.key(spec.Path)
	head, err := b.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &b.bucket, Key: &key})
	switch {
	case err == nil:
	case blobstore.IsNotFound(err):
		return clientMessage(spec.Path, err), nil
	case blobstore.IsTransient(err):
		return "", err
	default:
		// Refused, without saying why.  Asking for the restore anyway gets
		// an answer that does.
		head = &s3.HeadObjectOutput{}
	}

	tier := b.tier
	if name, ok := spec.Hints[HintRestoreTier]; ok {
		if tier, err = parseTier(name); err != nil {
			return err.Error(), nil
		}
	}
	req := &s3types.RestoreRequest{}
	if head.StorageClass == s3types.StorageClassIntelligentTiering {
		// An Intelligent-Tiering restore moves the object back to an
		// access tier for good, so it takes no lifetime, and it offers
		// no expedited retrieval.
		if tier == s3types.TierExpedited {
			return "Expedited restores are not available for Intelligent-Tiering objects", nil
		}
	} else {
		req.Days = aws.Int32(restoreDays(spec.PinLifetimeSeconds))
	}
	req.GlacierJobParameters = &s3types.GlacierJobParameters{Tier: tier}

	_, err = b.client.RestoreObject(ctx, &s3.RestoreObjectInput{Bucket: &b.bucket, Key: &key, RestoreRequest: req})
	switch {
	case err == nil, blobstore.IsRestoreInProgress(err):
		return "", nil
	case blobstore.IsArchived(err):
		// InvalidObjectState: the object is not in a class that needs
		// restoring, most likely because it moved since it was looked
		// at.  The status check will find it online, or not.
		return "", nil
	case blobstore.IsTransient(err), blobstore.IsCredentialProblem(err):
		return "", err
	default:
		return clientMessage(spec.Path, err), nil
	}
}

// RecallStatus implements Backend, reading each object's metadata.
func (b *S3Backend) RecallStatus(ctx context.Context, _ string, paths []string) ([]RecallStatus, error) {
	out := make([]RecallStatus, len(paths))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(s3Concurrency)
	for i, p := range paths {
		g.Go(func() error {
			head, err := b.client.HeadObject(gctx, &s3.HeadObjectInput{Bucket: &b.bucket, Key: aws.String(b.key(p))})
			switch {
			case err == nil:
			case blobstore.IsNotFound(err):
				out[i] = RecallStatus{Path: p, Progress: RecallFailed, Error: "object removed during recall"}
				return nil
			case blobstore.IsTransient(err):
				out[i] = RecallStatus{Path: p, Progress: RecallUnknown}
				return nil
			default:
				// Submitting it again will find out why, and fail it if
				// it should fail.
				out[i] = RecallStatus{Path: p, Progress: RecallStopped, Error: clientMessage(p, err)}
				return nil
			}
			switch {
			case blobstore.HeadLocality(head).Online:
				out[i] = RecallStatus{Path: p, Progress: RecallOnline, OnlineUntil: blobstore.RestoredUntil(head)}
			case blobstore.RestoreInProgress(head):
				out[i] = RecallStatus{Path: p, Progress: RecallInProgress}
			default:
				out[i] = RecallStatus{Path: p, Progress: RecallStopped}
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return out, nil
}

// CancelRecalls implements Backend; S3 cannot stop a restore.
func (b *S3Backend) CancelRecalls(context.Context, string, []string) error { return nil }

// Release implements Backend; a restored copy expires by itself.
func (b *S3Backend) Release(context.Context, []string) error { return nil }
