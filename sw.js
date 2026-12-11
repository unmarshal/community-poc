// Hash-pinned shell (including proxeny-core-wasm) and ZK artifact delivery.
// Every in-scope navigation serves the verified pinned shell, headers are rebuilt from
// a fixed Content-Type allowlist, and unpinned ./artifacts/ URLs fail closed (503).
// Dynamic config (community.json, bootstrap.json) and API routes stay strictly network-only.
const SHELL = 'proxeny-shell-b2ff1128';
const ZK_CACHE = 'proxeny-zk-v1';
const KEEP_CACHES = new Set([SHELL, ZK_CACHE]);

const RAW_SHELL_ENTRIES = {
  "./": {
    "sha256": "3f63bb531df7b1ea7ff04172a4a1a417850e145beec7cd09ebb705c23ae94dec",
    "contentType": "text/html; charset=utf-8"
  },
  "./icon-192.png": {
    "sha256": "c518d3c47658b8c7d28735e543a09ffa84789dc22c06c489d5b694550c1551f1",
    "contentType": "image/png"
  },
  "./icon-512.png": {
    "sha256": "44f2026f3493460709efc4d7f512e1a60ac92e0be9ea5d3df35e85cb572e5ede",
    "contentType": "image/png"
  },
  "./index.html": {
    "sha256": "3f63bb531df7b1ea7ff04172a4a1a417850e145beec7cd09ebb705c23ae94dec",
    "contentType": "text/html; charset=utf-8"
  },
  "./manifest.webmanifest": {
    "sha256": "8cd3c09478859669c22b0a449885532d71cb4018fc56e3dd9dbaf887c3ba6f37",
    "contentType": "application/manifest+json"
  },
  "./member.js": {
    "sha256": "ef0897bb98e5b7b95fc62283b8eede343d9224075dd9f8d41f33d3b60652b7a0",
    "contentType": "text/javascript; charset=utf-8"
  },
  "./proxeny-core-wasm-a48d9468a1b1dfb2.wasm": {
    "sha256": "a48d9468a1b1dfb2f208124671bb988ce2c423cd8fe00cebf16d40a53e56f1b0",
    "contentType": "application/wasm"
  },
  "./style.css": {
    "sha256": "7a566c7099f1bd3d506dea56460e6a26a4d0d407ddc2e006290d5b2b9f50e02e",
    "contentType": "text/css; charset=utf-8"
  },
  "./theme/fonts/ibm-plex-mono-400.woff2": {
    "sha256": "08949f728dc52d528e69b1667d15c89a5686a4ee9a296ff90983985f99c380f7",
    "contentType": "font/woff2"
  },
  "./theme/fonts/ibm-plex-mono-500.woff2": {
    "sha256": "01d285447409c8a588692162439a038b8cbd7871309ee20267b0d2d91c6e8e22",
    "contentType": "font/woff2"
  },
  "./theme/fonts/OFL-IBMPlexMono.txt": {
    "sha256": "7e6b2818edbd8f6a01ae80641cc8f16a51080d08fb4e532be3a0b6f74adb07da",
    "contentType": "text/plain; charset=utf-8"
  },
  "./theme/fonts/OFL-ProxenySerif.txt": {
    "sha256": "a1a3c6ec30e6b99a8dfc44b5e729efeb9d34fe3b231d7dff9435abc7bbdfde32",
    "contentType": "text/plain; charset=utf-8"
  },
  "./theme/fonts/proxeny-serif-italic.woff2": {
    "sha256": "290c2588ec202fe7d45859ec0ecef0801f5401c430d61de5a62fb1f5b1f10042",
    "contentType": "font/woff2"
  },
  "./theme/fonts/proxeny-serif-roman.woff2": {
    "sha256": "933a2deb1d74ed45f1a0aba209f94f62c415e216c06b4c7c54aaeae3d826d963",
    "contentType": "font/woff2"
  },
  "./theme/tokens.css": {
    "sha256": "9c7d7a3ae14832594635e3e1055ff57de948937b99c894b02e50be2af9489b8d",
    "contentType": "text/css; charset=utf-8"
  }
};
const RAW_ZK_ENTRIES = {
  "./artifacts/ban_chunk_gate-03cc2421fc362048.wasm": {
    "sha256": "03cc2421fc3620485022b12c5561c16b070c336caf3046640361b4bea5581a63",
    "contentType": "application/wasm"
  },
  "./artifacts/ban_chunk_gate-33ba625ddb989250.zkey": {
    "sha256": "33ba625ddb989250e8dc512cb8794e5f484bbd126ca10455b652a6575ce1ecc0",
    "contentType": "application/octet-stream"
  },
  "./artifacts/claim_gate-7b3918ccb3c1cd90.zkey": {
    "sha256": "7b3918ccb3c1cd900b08222d4a69a5c5da506532bba5baad910c8899efba2500",
    "contentType": "application/octet-stream"
  },
  "./artifacts/claim_gate-b8c81aa057b1b7a5.wasm": {
    "sha256": "b8c81aa057b1b7a5326b5a56037bf6032dd5694589345473c7a81579439ec74e",
    "contentType": "application/wasm"
  },
  "./artifacts/join_gate-0b4ff64e78ff3f25.zkey": {
    "sha256": "0b4ff64e78ff3f257c85dd540d5fd782b56716f755196e21afb701acab61fc6d",
    "contentType": "application/octet-stream"
  },
  "./artifacts/join_gate-ec02105704ac7127.wasm": {
    "sha256": "ec02105704ac712794b9138aaa83322a3347681c425d13bf0c762e186efc644b",
    "contentType": "application/wasm"
  },
  "./artifacts/semaphore-16-06df31461d17db86.wasm": {
    "sha256": "06df31461d17db86897fc234f0e6e5f5e2f6add1b8c821b5c6ae75030b3e0d7c",
    "contentType": "application/wasm"
  },
  "./artifacts/semaphore-16-948763c7315a337b.zkey": {
    "sha256": "948763c7315a337b7722c0344a28af4be66fbbc618474d6dbe9036e799d1a3b5",
    "contentType": "application/octet-stream"
  }
};

const scopeUrl = new URL(self.registration.scope);
const rootShellUrl = new URL('./', scopeUrl).href;
const communityJsonUrl = new URL('./community.json', scopeUrl).href;
const bootstrapJsonUrl = new URL('./bootstrap.json', scopeUrl).href;

function assertPinnedShellEntry(path, entry) {
  if (path.endsWith('.wasm') && entry.contentType !== 'application/wasm') {
    throw new Error('Pinned WASM asset must use application/wasm Content-Type');
  }
  return entry;
}

const shellEntries = new Map(
  Object.entries(RAW_SHELL_ENTRIES).map(([path, entry]) => [
    new URL(path, scopeUrl).href,
    assertPinnedShellEntry(path, entry),
  ]),
);

const zkEntries = new Map(
  Object.entries(RAW_ZK_ENTRIES).map(([path, entry]) => [new URL(path, scopeUrl).href, entry]),
);

async function sha256Hex(buffer) {
  const hash = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(hash);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function pinnedResponse(buffer, contentType) {
  return new Response(buffer, {
    status: 200,
    statusText: 'OK',
    headers: {
      'Content-Type': contentType,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    },
  });
}

async function verifyResponse(response, expectedSha256, contentType) {
  if (!response || !response.ok || response.status !== 200 || response.redirected || response.type === 'opaque') {
    throw new Error('Invalid or untrusted HTTP response for pinned asset');
  }
  const buffer = await response.arrayBuffer();
  const actual = await sha256Hex(buffer);
  if (actual !== expectedSha256) {
    throw new Error('SHA-256 mismatch for pinned asset');
  }
  return pinnedResponse(buffer, contentType);
}

function failClosedResponse() {
  return new Response('Integrity verification failed', {
    status: 503,
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}

async function serveVerifiedCacheFirst(cacheName, cacheKeyUrl, entry, fetchOptions) {
  try {
    const cache = await caches.open(cacheName);
    const cached = await cache.match(cacheKeyUrl);
    if (cached) {
      const buffer = await cached.clone().arrayBuffer();
      if (await sha256Hex(buffer) === entry.sha256) {
        return pinnedResponse(buffer, entry.contentType);
      }
      await cache.delete(cacheKeyUrl);
    }
    const response = await fetch(cacheKeyUrl, fetchOptions);
    const verified = await verifyResponse(response, entry.sha256, entry.contentType);
    await cache.put(cacheKeyUrl, verified.clone());
    return verified;
  } catch {
    return failClosedResponse();
  }
}

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(SHELL);
    await Promise.all([...shellEntries.entries()].map(async ([url, entry]) => {
      const response = await fetch(url, { cache: 'no-cache' });
      const verified = await verifyResponse(response, entry.sha256, entry.contentType);
      await cache.put(url, verified);
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const cacheNames = await caches.keys();
    await Promise.all(
      cacheNames.filter(name => !KEEP_CACHES.has(name)).map(name => caches.delete(name)),
    );
    const zkCache = await caches.open(ZK_CACHE);
    const entries = await zkCache.keys();
    await Promise.all(
      entries.filter(req => !zkEntries.has(req.url)).map(req => zkCache.delete(req)),
    );
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', event => {
  const request = event.request;
  const reqUrl = new URL(request.url);
  if (reqUrl.origin !== scopeUrl.origin || !reqUrl.pathname.startsWith(scopeUrl.pathname)) {
    return;
  }

  // Handle in-scope navigations BEFORE method checks so POST navigations cannot
  // bypass the pinned shell and nested paths cannot resolve unpinned relative assets.
  if (request.mode === 'navigate') {
    if (request.method !== 'GET') {
      event.respondWith(
        new Response('Method Not Allowed', {
          status: 405,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        }),
      );
      return;
    }
    const relativePath = reqUrl.pathname.slice(scopeUrl.pathname.length);
    if (relativePath.includes('/')) {
      event.respondWith(Response.redirect(rootShellUrl, 302));
      return;
    }
    const rootEntry = shellEntries.get(rootShellUrl);
    if (!rootEntry) {
      event.respondWith(failClosedResponse());
      return;
    }
    event.respondWith(
      serveVerifiedCacheFirst(SHELL, rootShellUrl, rootEntry, { cache: 'no-cache' }),
    );
    return;
  }

  if (request.method !== 'GET') {
    event.respondWith(failClosedResponse());
    return;
  }

  const cleanUrl = new URL(reqUrl.href);
  cleanUrl.hash = '';
  const pathOnlyHref = cleanUrl.origin + cleanUrl.pathname;
  const hasRangeHeader = Boolean(request.headers?.get?.('range'));

  if (pathOnlyHref === communityJsonUrl || pathOnlyHref === bootstrapJsonUrl) {
    if (cleanUrl.search || hasRangeHeader) {
      event.respondWith(failClosedResponse());
    }
    return;
  }

  if (zkEntries.has(pathOnlyHref)) {
    if (cleanUrl.search || hasRangeHeader) {
      event.respondWith(failClosedResponse());
      return;
    }
    event.respondWith(serveVerifiedCacheFirst(ZK_CACHE, pathOnlyHref, zkEntries.get(pathOnlyHref)));
    return;
  }

  if (shellEntries.has(pathOnlyHref)) {
    if (cleanUrl.search || hasRangeHeader) {
      event.respondWith(failClosedResponse());
      return;
    }
    event.respondWith(
      serveVerifiedCacheFirst(SHELL, pathOnlyHref, shellEntries.get(pathOnlyHref), { cache: 'no-cache' }),
    );
    return;
  }

  // Deny by default for every unpinned in-scope resource (e.g. ./ARTIFACTS/*, ./%61rtifacts/*, /deep/member.js).
  event.respondWith(failClosedResponse());
});
