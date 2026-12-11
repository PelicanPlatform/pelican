/***************************************************************
 *
 * Copyright (C) 2024, Pelican Project, Morgridge Institute for Research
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

package config

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"sync"
	"sync/atomic"

	"github.com/go-kit/log/term"
	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/writer"

	"github.com/pelicanplatform/pelican/param"
)

type (
	// syncWriter wraps an io.Writer to make writes thread-safe
	syncWriter struct {
		mu     sync.Mutex
		writer io.Writer
	}

	RegexpFilter struct {
		Regexp *regexp.Regexp
		Name   string
		Levels []log.Level
		Fire   func(*log.Entry) error
	}

	// A logrus hook that carries a list of regexp-based "filters".
	// If any of the filters matches the incoming log line, the corresponding
	// callback is invoked.
	RegexpFilterHook struct {
		filters atomic.Pointer[[]*RegexpFilter]
	}

	// A logrus hook that censors the contents of the logs.
	// If any of the log messages matches one of the regexps, then the corresponding
	// expansions are made.
	//
	// Intended to be used to censor or transform logs
	regexpTransformHook struct {
		hook     atomic.Pointer[writer.Hook]
		regex    atomic.Pointer[regexp.Regexp]
		template string
	}
)

var (
	globalFilters      RegexpFilterHook
	addedGlobalFilters bool
	globalTransformMu  sync.Mutex // Protects globalTransform, addedGlobalFilters, and related setup/teardown

	bearerTokenRegexStr string = `(?P<prefix>Bearer%20)?(?P<header>ey[A-Za-z0-9_=-]{18,})[.](?P<payload>ey[A-Za-z0-9_=-]{18,})[.]([A-Za-z0-9_=-]{64,})`

	globalTransform *regexpTransformHook

	// Guards the one-time formatter setup. SetLogging is reachable
	// concurrently -- the runtime log-level API calls it per request -- so
	// the "have we done this yet" flag cannot be a plain bool.
	formatterOnce sync.Once

	// effectiveLogLevel is the fast-path cache for GetEffectiveLogLevel.
	// shouldBuffer reads it on every incoming log line, so answering the
	// query must stay a single atomic load: it cannot take
	// globalTransformMu or walk the transform hook's LogLevels slice, which
	// is what the level would otherwise have to be derived from. Keeping
	// that true is the job of every level-changing site -- SetLogging
	// (called by the param-callback registered via RegisterLoggingCallback),
	// initFilterLogging, and ResetGlobalLoggingHooks -- each of which writes
	// the new level here.
	effectiveLogLevel atomic.Uint32
)

func (sw *syncWriter) Write(p []byte) (n int, err error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.writer.Write(p)
}

// ensureThreadSafeWriter wraps writers that are not inherently thread-safe (like bytes.Buffer)
// with a syncWriter to protect concurrent access. Files and os.Stderr/os.Stdout are thread-safe
// and don't need wrapping.
func ensureThreadSafeWriter(w io.Writer) io.Writer {
	// Check if already wrapped
	if _, ok := w.(*syncWriter); ok {
		return w
	}

	// Files (including os.Stderr, os.Stdout) are thread-safe
	if _, ok := w.(*os.File); ok {
		return w
	}

	// io.Discard is thread-safe
	if w == io.Discard {
		return w
	}

	// For bytes.Buffer and other potentially unsafe writers, wrap them
	if _, ok := w.(*bytes.Buffer); ok {
		return &syncWriter{writer: w}
	}

	// Default: assume unsafe and wrap
	return &syncWriter{writer: w}
}

func init() {
	globalTransform = &regexpTransformHook{
		template: "$prefix$header.$payload.REDACTED",
	}
	initialHook := &writer.Hook{
		Writer:    os.Stderr,
		LogLevels: log.AllLevels,
	}
	globalTransform.hook.Store(initialHook)
	initialRegex := regexp.MustCompile(bearerTokenRegexStr)
	globalTransform.regex.Store(initialRegex)
	// Seed the effective-level cache with logrus's boot default (info)
	// so GetEffectiveLogLevel returns something sane between package
	// init and the first SetLogging call.
	effectiveLogLevel.Store(uint32(log.GetLevel()))
}

func (fh *RegexpFilterHook) Levels() []log.Level {
	return log.AllLevels
}

func (rt *regexpTransformHook) Levels() []log.Level {
	hook := rt.hook.Load()
	if hook == nil {
		return log.AllLevels
	}
	return hook.LogLevels
}

// Process a single log entry coming from logrus; iterate through the
// internal list of regexp filters and invoke any callbacks for regexps
// that match the entry.Message.
func (fh *RegexpFilterHook) Fire(entry *log.Entry) (err error) {
	filters := fh.filters.Load()
	for _, filter := range *filters {
		if filter.Regexp.MatchString(entry.Message) {
			curErr := filter.Fire(entry)
			if curErr != nil && err == nil {
				err = curErr
			}
		}
	}
	return
}

// Process a single log entry, updating it as necessary
func (rt *regexpTransformHook) Fire(entry *log.Entry) (err error) {
	// Use atomic loads for lock-free access on hot path
	hook := rt.hook.Load()
	if hook == nil {
		return nil
	}

	// Skip if writer is io.Discard (test mode)
	if hook.Writer == io.Discard {
		return nil
	}

	redactEntryInPlace(entry)
	return hook.Fire(entry)
}

// macaroonAuthzRegex matches a macaroon passed as an ?authz= query parameter,
// as dCache accepts one and a cache tiering to dCache hands one out.  A v1
// macaroon, the kind dCache issues, starts with a four-hex-digit packet length
// that base64-encodes as "MDA"; it is not a JWT, so the bearer-token pattern
// does not catch it.
var macaroonAuthzRegex = regexp.MustCompile(`(authz=)MDA[A-Za-z0-9_-]{16,}={0,2}`)

// credentialRegex is CensorCredentials' own copy of the bearer-token pattern.
// DisableLoggingCensor does not clear it.
var credentialRegex = regexp.MustCompile(bearerTokenRegexStr)

// CensorCredentials returns text with the signature of each JWT that
// bearerTokenRegexStr matches, and each macaroon that macaroonAuthzRegex
// matches, replaced by "REDACTED".  DisableLoggingCensor does not affect it.
//
// It leaves a JWT whose signature is shorter than 64 characters unchanged,
// because it uses the log censor's pattern, which requires that length.  An
// ES256 signature, such as a federation token's, has 86 characters and is
// replaced.  An HS256 signature has 43 and is not.
//
// Use it on text that leaves the process outside the log, such as an error
// message sent to a client.
func CensorCredentials(text string) string {
	return censor(credentialRegex, text, globalTransform.template)
}

// censor applies the bearer-token transform and then redacts macaroons.
func censor(regex *regexp.Regexp, s, template string) string {
	return macaroonAuthzRegex.ReplaceAllString(regex.ReplaceAllString(s, template), "${1}REDACTED")
}

// redactEntryInPlace censors credentials in an entry's message and "url"
// field. Mutating the caller's entry is what makes the censor effective for
// logrus's own output path: this hook owns the writer, so every consumer
// downstream of it sees the censored text.
//
// Any consumer that reads an entry WITHOUT going through this hook -- a hook
// registered ahead of this one, or one that formats the entry itself -- sees
// the raw credential and must call redactEntryCopy instead. Hook order is not
// a durable guarantee: SetLogging rebuilds the hook set and re-appends the
// global hooks last, so a hook installed earlier stays ahead of this one.
func redactEntryInPlace(entry *log.Entry) {
	regex := globalTransform.regex.Load()
	if regex == nil {
		return
	}
	entry.Message = censor(regex, entry.Message, globalTransform.template)
	for key, value := range entry.Data {
		if key != "url" {
			continue
		}
		if s, ok := value.(string); ok {
			entry.Data[key] = censor(regex, s, globalTransform.template)
		}
	}
}

// redactEntryCopy returns a censored copy of entry, leaving the caller's entry
// untouched so hooks that run later still observe what logrus handed them.
// The copy is shallow apart from Data, which is cloned only when it holds a
// field the censor rewrites.
//
// Callers that format an entry into storage a user can read back -- rather
// than into the writer redactEntryInPlace already covers -- must route it
// through here first.
func redactEntryCopy(entry *log.Entry) *log.Entry {
	regex := globalTransform.regex.Load()
	if regex == nil {
		return entry
	}
	template := globalTransform.template

	message := censor(regex, entry.Message, template)
	// Rewrite "url" only when the censor actually changes it, so the common
	// case (no credential in the entry) allocates nothing.
	var data log.Fields
	if raw, ok := entry.Data["url"].(string); ok {
		if censored := censor(regex, raw, template); censored != raw {
			data = make(log.Fields, len(entry.Data))
			for k, v := range entry.Data {
				data[k] = v
			}
			data["url"] = censored
		}
	}
	if message == entry.Message && data == nil {
		return entry
	}

	dup := *entry
	dup.Message = message
	if data != nil {
		dup.Data = data
	}
	// The formatter writes into Buffer when it is non-nil; that buffer belongs
	// to logrus's own write path and must not be shared with a copy.
	dup.Buffer = nil
	return &dup
}

func initFilterLogging() {
	// Our filters may want to see every log message, even those that
	// are not otherwise printed.  Have the log levels printed via a hook
	// (instead of the typical output mechanism) so we can crank up the
	// global log.
	filters := make([]*RegexpFilter, 0)
	globalFilters.filters.Store(&filters)

	// On the FIRST init pass, log.GetLevel() reflects the operator's
	// configured level. On subsequent passes (unit-test reinit, config
	// reload paths that re-enter this function) it reflects the pinned
	// TraceLevel we set below -- reading it then would clobber the
	// effective-level cache with Trace and cause the log buffer to
	// silently capture trace lines the operator never asked for.
	// Guard the cache update behind the same first-time-only gate that
	// installs the hooks.
	configLevel := log.GetLevel()
	log.SetLevel(log.TraceLevel)
	hookLevel := make([]log.Level, 0)
	for _, lvl := range log.AllLevels {
		if lvl <= configLevel {
			hookLevel = append(hookLevel, lvl)
		}
	}

	// Unit tests may initialize the server multiple times; avoid configuring
	// the global logging multiple times
	globalTransformMu.Lock()
	if !addedGlobalFilters {
		addedGlobalFilters = true
		effectiveLogLevel.Store(uint32(configLevel))
		globalTransformMu.Unlock()
		// Set the writer to what logrus has
		newHook := &writer.Hook{
			Writer:    ensureThreadSafeWriter(log.StandardLogger().Out),
			LogLevels: hookLevel,
		}
		globalTransform.hook.Store(newHook)
		log.AddHook(&globalFilters)
		log.SetOutput(io.Discard)
		log.AddHook(globalTransform)
	} else {
		// Reset the regular expression.  This is done to reduce jitter in the memory
		// stress test; as this is called for each unit test run, this reduces the chance
		// prior unit tests affect this one.
		newRegex := regexp.MustCompile(bearerTokenRegexStr)
		globalTransform.regex.Store(newRegex)
		globalTransformMu.Unlock()
	}
}

// ResetGlobalLoggingHooks resets the global logging hooks and flags for testing.
// This should be called by test_utils.SetupTestLogging to ensure clean test state.
func ResetGlobalLoggingHooks() {
	globalTransformMu.Lock()
	defer globalTransformMu.Unlock()
	addedGlobalFilters = false
	if globalTransform != nil {
		newHook := &writer.Hook{
			Writer:    ensureThreadSafeWriter(io.Discard),
			LogLevels: log.AllLevels,
		}
		globalTransform.hook.Store(newHook)
	}
	// The hook was just widened back to AllLevels, so anything through
	// TraceLevel is now nominally "effective". Match that in the cache
	// so GetEffectiveLogLevel doesn't return a stale narrower level from
	// the previous test.
	effectiveLogLevel.Store(uint32(log.TraceLevel))
}

func AddFilter(newFilter *RegexpFilter) {
	filters := globalFilters.filters.Load()
	var newFilters []*RegexpFilter
	if filters == nil {
		newFilters = make([]*RegexpFilter, 0)
	} else {
		newFilters = *filters
	}
	newFilters = append(newFilters, newFilter)
	globalFilters.filters.Store(&newFilters)
}

func RemoveFilter(name string) {
	filters := *globalFilters.filters.Load()
	result := make([]*RegexpFilter, 0)
	for _, filter := range filters {
		if filter.Name != name {
			result = append(result, filter)
		}
	}
	globalFilters.filters.Store(&result)
}

func SetLogging(logLevel log.Level) {
	// Update the fast-path cache first so any log-buffer Fire that fires
	// mid-reconfiguration reads at worst a slightly-early-but-still-valid
	// value rather than a stale one from before this call.
	effectiveLogLevel.Store(uint32(logLevel))

	// Only configure the formatter once to preserve formatting across log level changes
	formatterOnce.Do(func() {
		textFormatter := log.TextFormatter{}
		textFormatter.DisableLevelTruncation = true
		textFormatter.FullTimestamp = true
		// Since we redirect log.Out to io.Discard, logrus will treat the output as non-terminal
		// and won't format logs with color. Here we bypass logrus check by forcing the color
		// and provide our check. Note that when calling SetLogging, io.Out hasn't been changed yet.
		textFormatter.ForceColors = term.IsTerminal(log.StandardLogger().Out)
		log.SetFormatter(&textFormatter)
	})

	// When global filters are active, we use hook-based filtering instead of logrus's
	// internal level filtering. We set logrus to TraceLevel (the most permissive) so
	// that ALL log messages pass through to our hooks; the hooks then filter based on
	// the user's configured level via hookLevel. This approach allows our RegexpFilterHook
	// to see all messages regardless of the configured output level.
	globalTransformMu.Lock()
	if addedGlobalFilters {
		log.SetLevel(log.TraceLevel)
		hookLevel := make([]log.Level, 0, len(log.AllLevels))

		// Atomically get current hooks
		emptyHooks := log.LevelHooks{}
		currentHooks := log.StandardLogger().ReplaceHooks(emptyHooks)

		// Build new hooks map, removing our global hooks
		newHooks := log.LevelHooks{}
		for _, lvl := range log.AllLevels {
			originalHooks := currentHooks[lvl]
			newHooks[lvl] = make([]log.Hook, 0, len(originalHooks))
			for _, hook := range originalHooks {
				if hook != &globalFilters && hook != globalTransform {
					newHooks[lvl] = append(newHooks[lvl], hook)
				}
			}
			if lvl <= logLevel {
				hookLevel = append(hookLevel, lvl)
			}
		}

		// Update hook with new log levels
		currentHook := globalTransform.hook.Load()
		newHook := &writer.Hook{
			Writer:    ensureThreadSafeWriter(currentHook.Writer),
			LogLevels: hookLevel,
		}
		globalTransform.hook.Store(newHook)

		// Add globalFilters at ALL levels so it can see every message for regex-based filtering
		for _, lvl := range log.AllLevels {
			newHooks[lvl] = append(newHooks[lvl], &globalFilters)
		}
		// Add globalTransform only at hookLevel — writer.Hook.Fire() writes unconditionally,
		// so registering at all levels would leak trace/debug messages to the output.
		for _, lvl := range hookLevel {
			newHooks[lvl] = append(newHooks[lvl], globalTransform)
		}
		globalTransformMu.Unlock()

		// Atomically replace all hooks
		log.StandardLogger().ReplaceHooks(newHooks)
	} else {
		globalTransformMu.Unlock()
		log.SetLevel(logLevel)
	}
}

// GetEffectiveLogLevel returns the effective log level -- the level the
// operator asked for, as opposed to logrus's internal log.GetLevel()
// which is pinned to TraceLevel whenever the hook-based filter tree is
// active (so hooks see every entry). The value is served from an atomic
// cache updated by SetLogging, initFilterLogging, and
// ResetGlobalLoggingHooks; the hot path (LogRingBuffer.shouldBuffer,
// invoked on every entry) is therefore a single atomic load with no
// mutex contention or slice walk.
func GetEffectiveLogLevel() log.Level {
	return log.Level(effectiveLogLevel.Load())
}

// Disable the logging censor functionality
//
// Provided so we can disable the censoring in unit tests;
// otherwise, it should not be used
func DisableLoggingCensor() {
	globalTransform.regex.Store(nil)
}

// RegisterLoggingCallback registers a callback with the param module
// to update logging configuration when Logging.Level changes.
func RegisterLoggingCallback() {
	param.RegisterCallback("logging", func(oldConfig, newConfig *param.Config) {
		if oldConfig == nil || newConfig == nil {
			return
		}

		oldLevel, oldErr := log.ParseLevel(oldConfig.Logging.Level)
		newLevel, newErr := log.ParseLevel(newConfig.Logging.Level)
		if newErr != nil {
			log.Errorf("Failed to parse new log level %q: %v", newConfig.Logging.Level, newErr)
			return
		}
		// Apply changes whenever the parsed level differs (case-insensitive) or old level failed to parse.
		if oldErr != nil || oldLevel != newLevel {
			log.Infof("Updating log level from %s to %s", oldConfig.Logging.Level, newConfig.Logging.Level)
			SetLogging(newLevel)
		}
	})
}
