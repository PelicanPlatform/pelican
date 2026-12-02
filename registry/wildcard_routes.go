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
	"strings"

	"github.com/gin-gonic/gin"
)

// Namespace prefixes contain slashes, so Gin's ":param" can't capture them,
// and Gin refuses any other route for the same method next to a catch-all.
// The registry API therefore serves GET and DELETE under /api/v1.0/registry
// through one /*wildcard catch-all route each, and dispatchWildcard picks
// the endpoint and adds the "prefix" path parameter for it.
//
// See https://github.com/PelicanPlatform/pelican/issues/566

// wildcardRoute is one endpoint served through a catch-all route.
type wildcardRoute struct {
	// match reports whether the sub-path (the catch-all value) belongs to
	// this route, and the namespace prefix in it.
	match   func(subPath string) (prefix string, ok bool)
	handler gin.HandlerFunc
}

// endsWith matches sub-paths that end in suffix. The prefix is everything
// before the suffix, as is: possibly empty, and not cleaned.
func endsWith(suffix string, handler gin.HandlerFunc) wildcardRoute {
	return wildcardRoute{
		match: func(subPath string) (string, bool) {
			if !strings.HasSuffix(subPath, suffix) {
				return "", false
			}
			return strings.TrimSuffix(subPath, suffix), true
		},
		handler: handler,
	}
}

// exactly matches the one sub-path path, for an endpoint that is not about
// a namespace. The prefix is empty.
func exactly(path string, handler gin.HandlerFunc) wildcardRoute {
	return wildcardRoute{
		match: func(subPath string) (string, bool) {
			return "", subPath == path
		},
		handler: handler,
	}
}

// under matches sub-paths below dir, such as "/server": those that start
// with dir followed by a slash. The prefix is everything after dir, starting
// with that slash, as is: not cleaned.
func under(dir string, handler gin.HandlerFunc) wildcardRoute {
	return wildcardRoute{
		match: func(subPath string) (string, bool) {
			if !strings.HasPrefix(subPath, dir+"/") {
				return "", false
			}
			return strings.TrimPrefix(subPath, dir), true
		},
		handler: handler,
	}
}

// registryGetWildcard serves GET /api/v1.0/registry/*wildcard.
//
// Origins and caches of other Pelican versions call these URLs, so the
// matching must not change, including its quirks (pinned by
// TestRegistryWildcardDispatch):
//   - The routes are tried in order, and the order matters in one place:
//     the suffix routes come before /server/, so
//     /server/x/.well-known/issuer.jwks is the JWKS of the prefix /server/x.
//     No sub-path ends in two of the suffixes, so their order among
//     themselves does not matter.
//   - /namespaces/advertised is the only exact sub-path, and no other
//     route matches it, so its place in the order does not matter either.
//     Registering /namespaces is refused, so it can't hide a namespace.
//   - Every sub-path under /server/ goes to the server lookup rather than
//     the namespace lookup, so a namespace registered under /server/ can't
//     be read by prefix.
//   - Any sub-path ending in /caches/allowedPrefixes returns the allowed
//     prefixes, whatever comes before it.
//   - Only the namespace lookup cleans the prefix (see getNamespaceHandler).
var registryGetWildcard = dispatchWildcard(getNamespaceHandler,
	endsWith("/.well-known/issuer.jwks", getNamespaceIssuerJWKSHandler),
	endsWith("/.well-known/openid-configuration", getNamespaceOpenIDConfigHandler),
	exactly("/namespaces/advertised", getAdvertisedNamespacesHandler),
	endsWith("/caches/allowedPrefixes", getAllowedPrefixesForCachesHandler),
	under("/server", getServerByPrefixHandler),
)

// registryDeleteWildcard serves DELETE /api/v1.0/registry/*wildcard: every
// sub-path is the prefix of a registration to delete.
var registryDeleteWildcard = dispatchWildcard(deleteNamespaceHandler)

// dispatchWildcard serves a /*wildcard catch-all route. It calls the handler
// of the first route that matches the sub-path, or otherwise, with the whole
// sub-path as the prefix, if none does. Either way the prefix is set as the
// "prefix" path parameter, so the handler reads it with ctx.Param as it
// would on a regular route.
func dispatchWildcard(otherwise gin.HandlerFunc, routes ...wildcardRoute) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		subPath := ctx.Param("wildcard")
		handler, prefix := otherwise, subPath
		for _, route := range routes {
			if p, ok := route.match(subPath); ok {
				handler, prefix = route.handler, p
				break
			}
		}
		ctx.Params = append(ctx.Params, gin.Param{Key: "prefix", Value: prefix})
		handler(ctx)
	}
}
