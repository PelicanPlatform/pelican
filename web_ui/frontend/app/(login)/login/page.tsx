/***************************************************************
 *
 * Copyright (C) 2023, Pelican Project, Morgridge Institute for Research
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

'use client';

import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';

import LoginPanel from '../components/LoginPanel';

// safeSameOriginPath validates a candidate returnURL and returns a
// same-origin, path-only destination that is safe to hand to
// window.location.href — or null if the candidate isn't safe.
//
// It parses the candidate against the current origin and requires the
// resolved origin to match ours, which rejects:
//   - absolute URLs to another site ("https://evil.example"),
//   - protocol-relative "//host" and the "/\host" backslash variant that
//     browsers normalize into a protocol-relative URL (open redirect),
//   - "javascript:" URLs, which parse to an opaque (non-matching) origin
//     (DOM-XSS via a script-scheme navigation).
//
// Crucially it returns only the parsed URL's path components
// (pathname+search+hash), never the raw attacker-controlled string, so
// the navigation sink can never receive a scheme or a foreign host. That
// closes both the open-redirect and the client-side-XSS vectors.
const safeSameOriginPath = (raw: string): string | null => {
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) {
    return null;
  }
  try {
    const parsed = new URL(raw, window.location.origin);
    if (parsed.origin !== window.location.origin) {
      return null;
    }
    return parsed.pathname + parsed.search + parsed.hash;
  } catch {
    return null;
  }
};

export default function Home() {
  const router = useRouter();
  const [returnUrl, setReturnUrl] = useState<string | undefined>(undefined);

  useEffect(() => {
    setReturnUrl(getReturnUrl(window.location.href) || undefined);
  }, []);

  const onLogin = () => {
    const returnUrl = getReturnUrl(window.location.href);

    // If the returnUrl is going to the Pelican web app use the app router.
    // The router applies basePath ("/view") on its own, so strip it here.
    if (returnUrl && returnUrl.includes('/view')) {
      router.push(returnUrl.replace(`/view`, '') || '/');
    } else {
      // Otherwise it's a path outside the SPA route table, so use a full
      // navigation — but only to a validated same-origin path. safePath
      // is either the sanitized path-only destination or null; when
      // null we fall back to the landing page rather than navigating to
      // an attacker-controlled value. Use an absolute path for the
      // fallback: relative hrefs to router.push behave inconsistently
      // with Next's basePath (a non-admin with no returnURL appeared to
      // "go nowhere" otherwise).
      const safePath = returnUrl ? safeSameOriginPath(returnUrl) : null;
      if (safePath) {
        window.location.href = safePath;
      } else {
        router.push('/');
      }
    }
  };

  return (
    <LoginPanel
      description={'Administer your Pelican Platform'}
      returnUrl={returnUrl}
      onLogin={onLogin}
    />
  );
}

const getReturnUrl = (url: string) => {
  const currentUrl = new URL(url);
  return (
    currentUrl.searchParams.get('returnURL') ||
    currentUrl.searchParams.get('nextUrl')
  );
};
