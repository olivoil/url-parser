
0.0.3 / 2026-12-26
==================

 * fix hostname parsing differentials against WHATWG URL (reported by Muhammad Suharto / owleaf):
   - treat backslash (`\`) as a host/path delimiter for special schemes (`http:`, `https:`, `ws:`, `wss:`, `ftp:`, `file:`) and protocol-relative URLs
   - strip ASCII tab, CR, and LF characters prior to parsing and reject remaining control characters in hostnames
   - validate port syntax and range (`0`-`65535`), throwing `TypeError` on invalid or out-of-range ports
   - normalize hex, octal, decimal, shorthand, and trailing-dot IPv4 hostnames per WHATWG URL §3.5
   - percent-decode special-scheme hostnames and reject forbidden host code points
 * replace broken `git://` `tldjs` dependency with `tldts` and update `punycode`

0.0.2 / 2014-07-07
==================

 * make URLs with `file:` protocols domainless
 * add test verifying `javascript:` urls do not have a domain/hostname.
 * add history.md
 * update README.md

0.0.1 / 2014-07-03
==================

 * fork node-url and add support for domain/subdomain
