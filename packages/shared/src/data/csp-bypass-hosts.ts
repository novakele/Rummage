/**
 * Hosts whose presence in a CSP `script-src` allowlist defeats the policy:
 * they serve JSONP endpoints or Angular/AngularJS, either of which lets an
 * attacker execute arbitrary script despite the allowlist.
 *
 * Curated from Google CSP Evaluator's allowlist_bypasses lists
 * (github.com/google/csp-evaluator, Apache-2.0, © Google LLC — jsonp.ts and
 * angular.ts). Host-level digest of the highest-value entries, not the full
 * 123-URL set. Matched case-insensitively against the host of each script-src
 * source.
 */

/** Always a bypass if allow-listed in script-src. */
export const BYPASS_HOSTS: ReadonlySet<string> = new Set([
  // Google JSONP / open redirectors
  "ajax.googleapis.com",
  "www.googleapis.com",
  "maps.googleapis.com",
  "translate.googleapis.com",
  "cbks0.googleapis.com",
  "mt1.googleapis.com",
  "accounts.google.com",
  "clients1.google.com",
  "cse.google.com",
  "translate.google.com",
  "maps.google.com",
  "www.google.com",
  "books.google.com",
  "pagead2.googlesyndication.com",
  "securepubads.g.doubleclick.net",
  "googleads.g.doubleclick.net",
  "partner.googleadservices.com",
  "www.youtube.com",
  "gdata.youtube.com",
  // Social JSONP
  "publish.twitter.com",
  "syndication.twitter.com",
  "cdn.syndication.twimg.com",
  "api.facebook.com",
  "www.facebook.com",
  "graph.facebook.com",
  "api.vk.com",
  "yandex.ru",
  "mc.yandex.ru",
  "api.instagram.com",
  "api.flickr.com",
  "vimeo.com",
  "fast.wistia.com",
  "m.addthis.com",
  "www.sharethis.com",
  "api.mixpanel.com",
  "widgets.pinterest.com",
  "query.yahooapis.com",
  "api.map.baidu.com",
  "nominatim.openstreetmap.org",
  "dev.virtualearth.net",
  // Angular / AngularJS hosts (CSP bypass via the framework)
  "gstatic.com",
  "www.gstatic.com",
  "yandex.st",
  "yastatic.net",
  "cdnjs.cloudflare.com",
  "cdn.jsdelivr.net",
  "oss.maxcdn.com",
  "cdn.shopify.com",
  "raw.githubusercontent.com",
  "dl.dropboxusercontent.com",
  "static.tumblr.com",
  "storage.googleapis.com",
  "twitter.github.io",
  "www.adobe.com",
  "cdn.bootcss.com",
  "cdn.walkme.com",
  "services.amazon.com",
]);

/** A bypass only when `'unsafe-eval'` is ALSO present in the directive. */
export const NEEDS_EVAL_HOSTS: ReadonlySet<string> = new Set([
  "googletagmanager.com",
  "www.googletagmanager.com",
  "www.googleadservices.com",
  "google-analytics.com",
  "ssl.google-analytics.com",
  "www.google-analytics.com",
]);
