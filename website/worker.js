import INDEX_HTML from "./index.html";
import LOGO_SVG from "../assets/logo.svg";

const SITE_ORIGIN = "https://leakguard.andacbasaran.com";
const GITHUB_REPO = "Andacbasaran/LeakGuard";
const GITHUB_BRANCH = "main";
const APP_VERSION = "1.0.0";
const RELEASES_FALLBACK_URL = `https://github.com/${GITHUB_REPO}/releases/latest`;

let cachedReleaseAssets = null;
let cachedReleaseAtMs = 0;
const RELEASE_CACHE_TTL_MS = 5 * 60 * 1000;

function githubApiHeaders(env, accept) {
  const headers = {
    Accept: accept,
    "User-Agent": "LeakGuard-Cloudflare-Worker",
  };
  if (env && typeof env.GITHUB_TOKEN === "string" && env.GITHUB_TOKEN.trim()) {
    headers.Authorization = `Bearer ${env.GITHUB_TOKEN.trim()}`;
  }
  return headers;
}

function versionedDownloadFallbacks() {
  const base = `https://github.com/${GITHUB_REPO}/releases/download/v${APP_VERSION}`;
  return {
    windowsExeUrl: `${base}/LeakGuard-v${APP_VERSION}-Windows-x64.exe`,
    windowsZipUrl: `${base}/LeakGuard-v${APP_VERSION}-Windows-x64.zip`,
    macosArm64Url: `${base}/LeakGuard-v${APP_VERSION}-macOS-arm64.tar.gz`,
    macosX64Url: `${base}/LeakGuard-v${APP_VERSION}-macOS-x86_64.tar.gz`,
    linuxX64Url: `${base}/LeakGuard-v${APP_VERSION}-Linux-x86_64.tar.gz`,
    linuxArm64Url: `${base}/LeakGuard-v${APP_VERSION}-Linux-aarch64.tar.gz`,
    checksumsUrl: `${base}/SHA256SUMS.txt`,
  };
}

async function getLatestReleaseAssetUrls(env) {
  const now = Date.now();
  if (cachedReleaseAssets && now - cachedReleaseAtMs < RELEASE_CACHE_TTL_MS) {
    return cachedReleaseAssets;
  }
  const result = versionedDownloadFallbacks();
  try {
    const resp = await fetch(`https://api.github.com/repos/${GITHUB_REPO}/releases/latest`, {
      headers: githubApiHeaders(env, "application/vnd.github+json"),
      cf: { cacheEverything: true, cacheTtl: 300 },
    });
    if (resp.ok) {
      const release = await resp.json();
      const assets = Array.isArray(release?.assets) ? release.assets : [];
      const find = (re) => assets.find((a) => re.test(a?.name || ""))?.browser_download_url;

      result.windowsExeUrl = find(/Windows-x64\.exe$/i) || result.windowsExeUrl;
      result.windowsZipUrl = find(/Windows-x64\.zip$/i) || result.windowsZipUrl;
      result.macosArm64Url = find(/macOS-arm64\.tar\.gz$/i) || result.macosArm64Url;
      result.macosX64Url = find(/macOS-x86_64\.tar\.gz$/i) || result.macosX64Url;
      result.linuxX64Url = find(/Linux-x86_64\.tar\.gz$/i) || result.linuxX64Url;
      result.linuxArm64Url = find(/Linux-aarch64\.tar\.gz$/i) || result.linuxArm64Url;
      result.checksumsUrl = find(/SHA256SUMS\.txt$/i) || result.checksumsUrl;

      cachedReleaseAssets = result;
      cachedReleaseAtMs = now;
    }
  } catch (_) {
    // Keep deterministic fallback URLs
  }
  return result;
}

function withSecurityHeaders(headersInit = {}) {
  const headers = new Headers(headersInit);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("X-Frame-Options", "SAMEORIGIN");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://cloudflareinsights.com; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
  );
  return headers;
}

function redirectWithSecurity(targetUrl) {
  return new Response(null, {
    status: 302,
    headers: withSecurityHeaders({ Location: targetUrl, "Cache-Control": "no-store" }),
  });
}

export default {
  async fetch(request, env) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: withSecurityHeaders({ Allow: "GET, HEAD" }),
      });
    }
    const isHead = request.method === "HEAD";
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/" || path === "/index.html") {
      return new Response(isHead ? null : INDEX_HTML, {
        headers: withSecurityHeaders({
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        }),
      });
    }

    if (path === "/favicon.svg" || path === "/assets/logo.svg") {
      return new Response(isHead ? null : LOGO_SVG, {
        headers: withSecurityHeaders({
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
        }),
      });
    }

    if (path === "/install.sh") {
      const rawUrl = `https://raw.githubusercontent.com/${GITHUB_REPO}/${GITHUB_BRANCH}/scripts/install.sh`;
      const upstream = await fetch(rawUrl, { cf: { cacheEverything: true, cacheTtl: 600 } });
      if (upstream.ok) {
        return new Response(isHead ? null : upstream.body, {
          headers: withSecurityHeaders({
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "public, max-age=600",
          }),
        });
      }
    }

    if (path === "/robots.txt") {
      return new Response(isHead ? null : `User-agent: *\nAllow: /\nSitemap: ${SITE_ORIGIN}/sitemap.xml\n`, {
        headers: withSecurityHeaders({ "Content-Type": "text/plain; charset=utf-8" }),
      });
    }

    if (path === "/sitemap.xml") {
      const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${SITE_ORIGIN}/</loc></url></urlset>`;
      return new Response(isHead ? null : xml, {
        headers: withSecurityHeaders({ "Content-Type": "application/xml; charset=utf-8" }),
      });
    }

    if (path.startsWith("/downloads/")) {
      const assets = await getLatestReleaseAssetUrls(env);
      const map = {
        "/downloads/LeakGuard.exe": assets.windowsExeUrl,
        "/downloads/LeakGuard-Windows.zip": assets.windowsZipUrl,
        "/downloads/LeakGuard-macOS-arm64.tar.gz": assets.macosArm64Url,
        "/downloads/LeakGuard-macOS-x86_64.tar.gz": assets.macosX64Url,
        "/downloads/LeakGuard-Linux-x86_64.tar.gz": assets.linuxX64Url,
        "/downloads/LeakGuard-Linux-aarch64.tar.gz": assets.linuxArm64Url,
        "/downloads/SHA256SUMS.txt": assets.checksumsUrl,
      };
      const target = map[path] || RELEASES_FALLBACK_URL;
      return redirectWithSecurity(target);
    }

    return new Response(isHead ? null : "Not Found", { status: 404, headers: withSecurityHeaders() });
  },
};
