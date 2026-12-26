// Copyright Joyent, Inc. and other Node contributors.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the
// "Software"), to deal in the Software without restriction, including
// without limitation the rights to use, copy, modify, merge, publish,
// distribute, sublicense, and/or sell copies of the Software, and to permit
// persons to whom the Software is furnished to do so, subject to the
// following conditions:
//
// The above copyright notice and this permission notice shall be included
// in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
// MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN
// NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
// DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
// OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
// USE OR OTHER DEALINGS IN THE SOFTWARE.

var punycode = require('punycode/');
var tld = require('tldts');

exports.parse = urlParse;
exports.resolve = urlResolve;
exports.resolveObject = urlResolveObject;
exports.format = urlFormat;

exports.Url = Url;

function Url() {
  this.protocol = null;
  this.slashes = null;
  this.auth = null;
  this.host = null;
  this.port = null;
  this.hostname = null;
  this.hash = null;
  this.search = null;
  this.query = null;
  this.pathname = null;
  this.path = null;
  this.href = null;
  this.domain = null;
  this.subdomain = null;
}

// Reference: RFC 3986, RFC 1808, RFC 2396

// define these here so at least they only have to be
// compiled once on the first module load.
var protocolPattern = /^([a-z0-9.+-]+:)/i,

    // RFC 2396: characters reserved for delimiting URLs.
    // We actually just auto-escape these.
    delims = ['<', '>', '"', '`', ' ', '\r', '\n', '\t'],

    // RFC 2396: characters not allowed for various reasons.
    unwise = ['{', '}', '|', '\\', '^', '`'].concat(delims),

    // Allowed by RFCs, but cause of XSS attacks.  Always escape these.
    autoEscape = ['\''].concat(unwise),
    // Characters that are never ever allowed in a hostname.
    // Note that any invalid chars are also handled, but these
    // are the ones that are *expected* to be seen, so we fast-path
    // them.
    nonHostChars = ['%', '/', '?', ';', '#'].concat(autoEscape),
    specialNonHostChars = ['/', '?', ';', '#'].concat(autoEscape),
    hostEndingChars = ['/', '?', '#'],
    specialHostEndingChars = ['/', '\\', '?', '#'],
    forbiddenHostChars = /[\x00-\x20\x7f#%/:<>?@\[\\\]^|]/,
    controlChars = /[\x00-\x1f\x7f]/,
    idnaDotPattern = /[\u3002\uff0e\uff61]/g,
    hostnameMaxLen = 255,
    hostnamePartPattern = /^[a-z0-9A-Z_-]{0,63}$/,
    hostnamePartStart = /^([a-z0-9A-Z_-]{0,63})(.*)$/,
    // protocols that can allow "unsafe" and "unwise" chars.
    unsafeProtocol = {
      'javascript': true,
      'javascript:': true
    },
    // protocols that never have a hostname.
    hostlessProtocol = {
      'javascript': true,
      'javascript:': true
    },
    domainlessProtocol = {
      'file': true,
      'file:': true
    },
    // WHATWG URL Standard special schemes where '\' acts as '/'
    // and hostnames undergo percent-decoding and IPv4 normalization.
    specialProtocol = {
      'http': true,
      'https': true,
      'ws': true,
      'wss': true,
      'ftp': true,
      'file': true,
      'http:': true,
      'https:': true,
      'ws:': true,
      'wss:': true,
      'ftp:': true,
      'file:': true
    },
    // protocols that always contain a // bit.
    slashedProtocol = {
      'http': true,
      'https': true,
      'ws': true,
      'wss': true,
      'ftp': true,
      'gopher': true,
      'file': true,
      'http:': true,
      'https:': true,
      'ws:': true,
      'wss:': true,
      'ftp:': true,
      'gopher:': true,
      'file:': true
    },
    querystring = require('querystring');

function urlParse(url, parseQueryString, slashesDenoteHost) {
  if (url && isObject(url) && url instanceof Url) return url;

  var u = new Url;
  u.parse(url, parseQueryString, slashesDenoteHost);
  return u;
}

Url.prototype.toJSON = function(){
  return {
    protocol: this.protocol,
    slashes: this.slashes,
    auth: this.auth,
    host: this.host,
    port: this.port,
    hostname: this.hostname,
    hash: this.hash,
    search: this.search,
    query: this.query,
    pathname: this.pathname,
    path: this.path,
    href: this.href,
    domain: this.domain,
    subdomain: this.subdomain
  }
}

Url.prototype.parse = function(url, parseQueryString, slashesDenoteHost) {
  if (!isString(url)) {
    throw new TypeError("Parameter 'url' must be a string, not " + typeof url);
  }

  var rest = url;

  // Strip leading/trailing C0 control characters and whitespace (WHATWG URL §4.3).
  rest = rest.replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, '').trim();

  // Strip all ASCII tab (0x09), LF (0x0A), and CR (0x0D) from the input
  // (WHATWG URL §4.3) so tabs/newlines cannot truncate or split hostnames.
  rest = rest.replace(/[\t\r\n]/g, '');

  var proto = protocolPattern.exec(rest);
  var lowerProto;
  if (proto) {
    proto = proto[0];
    lowerProto = proto.toLowerCase();
    this.protocol = lowerProto;
    rest = rest.substr(proto.length);
  }

  var isSpecialProto = !!(proto && specialProtocol[lowerProto]);

  // figure out if it's got a host
  // user@server is *always* interpreted as a hostname, and url
  // resolution will treat //foo/bar as host=foo,path=bar because that's
  // how the browser resolves relative URLs.
  if (slashesDenoteHost || proto || rest.match(/^\/\/[^@\/\\]+@[^@\/\\]+/)) {
    var slashes = isSpecialProto ?
        /^[\/\\]{2}/.test(rest) :
        rest.substr(0, 2) === '//';
    if (slashes && !(proto && hostlessProtocol[lowerProto])) {
      rest = rest.substr(2);
      this.slashes = true;
    }
  }

  var isSpecialAuthority = isSpecialProto || (!proto && slashes);

  if (!hostlessProtocol[lowerProto] &&
      (slashes || (proto && !slashedProtocol[lowerProto]))) {

    // there's a hostname.
    // the first instance of /, ?, or # (and \ for special/slashed schemes) ends the host.
    //
    // If there is an @ in the hostname, then non-host chars *are* allowed
    // to the left of the last @ sign, unless some host-ending character
    // comes *before* the @-sign.
    // URLs are obnoxious.
    //
    // ex:
    // http://a@b@c/ => user:a@b host:c
    // http://a@b?@c => user:a host:c path:/?@c

    // find the first instance of any hostEndingChars
    var endingChars = isSpecialAuthority ? specialHostEndingChars : hostEndingChars;
    var hostEnd = -1;
    for (var i = 0; i < endingChars.length; i++) {
      var hec = rest.indexOf(endingChars[i]);
      if (hec !== -1 && (hostEnd === -1 || hec < hostEnd))
        hostEnd = hec;
    }

    // at this point, either we have an explicit point where the
    // auth portion cannot go past, or the last @ char is the decider.
    var auth, atSign;
    if (hostEnd === -1) {
      // atSign can be anywhere.
      atSign = rest.lastIndexOf('@');
    } else {
      // atSign must be in auth portion.
      // http://a@b/c@d => host:b auth:a path:/c@d
      atSign = rest.lastIndexOf('@', hostEnd);
    }

    // Now we have a portion which is definitely the auth.
    // Pull that off.
    if (atSign !== -1) {
      auth = rest.slice(0, atSign);
      rest = rest.slice(atSign + 1);
      try {
        this.auth = decodeURIComponent(auth);
      } catch (e) {
        this.auth = auth;
      }
    }

    // the host is the remaining to the left of the first non-host char
    var hostStopChars = isSpecialAuthority ? specialNonHostChars : nonHostChars;
    hostEnd = -1;
    for (var i = 0; i < hostStopChars.length; i++) {
      var hec = rest.indexOf(hostStopChars[i]);
      if (hec !== -1 && (hostEnd === -1 || hec < hostEnd))
        hostEnd = hec;
    }
    // if we still have not hit it, then the entire thing is a host.
    if (hostEnd === -1)
      hostEnd = rest.length;

    this.host = rest.slice(0, hostEnd);
    rest = rest.slice(hostEnd);

    // pull out port (validates port syntax and 0-65535 range).
    this.parseHost();

    // we've indicated that there is a hostname,
    // so even if it's empty, it has to be present.
    this.hostname = this.hostname || '';

    // if hostname begins with [ and ends with ]
    // assume that it's an IPv6 address.
    var ipv6Hostname = this.hostname[0] === '[' &&
        this.hostname[this.hostname.length - 1] === ']';

    // Reject control characters in hostname (tabs/CR/LF were stripped above).
    if (controlChars.test(this.hostname)) {
      throw new TypeError('Invalid host: ' + this.hostname);
    }

    if (!ipv6Hostname) {
      if (this.hostname.indexOf('[') !== -1 || this.hostname.indexOf(']') !== -1) {
        throw new TypeError('Invalid host: ' + this.hostname);
      }

      // For special/slashed authorities, percent-decode hostname before validation
      // and reject forbidden host code points (WHATWG URL §3.5).
      if (isSpecialAuthority && this.hostname.indexOf('%') !== -1) {
        var decodedHost;
        try {
          decodedHost = decodeURIComponent(this.hostname);
        } catch (e) {
          throw new TypeError('Invalid host: ' + this.hostname);
        }
        if (forbiddenHostChars.test(decodedHost)) {
          throw new TypeError('Invalid host: ' + this.hostname);
        }
        this.hostname = decodedHost;
      }

      // Normalize RFC 3490 / IDNA dot equivalents to ASCII '.'.
      if (idnaDotPattern.test(this.hostname)) {
        this.hostname = this.hostname.replace(idnaDotPattern, '.');
      }
    }

    var isIPv4 = false;
    if (!ipv6Hostname && isSpecialAuthority && this.hostname &&
        endsInANumber(this.hostname)) {
      this.hostname = parseIPv4(this.hostname);
      isIPv4 = true;
    }

    // validate a little.
    if (!ipv6Hostname && !isIPv4) {
      var hostparts = this.hostname.split(/\./);
      for (var i = 0, l = hostparts.length; i < l; i++) {
        var part = hostparts[i];
        if (!part) continue;
        if (!part.match(hostnamePartPattern)) {
          var newpart = '';
          for (var j = 0, k = part.length; j < k; j++) {
            if (part.charCodeAt(j) > 127) {
              // we replace non-ASCII char with a temporary placeholder
              // we need this to make sure size of hostname is not
              // broken by replacing non-ASCII by nothing
              newpart += 'x';
            } else {
              newpart += part[j];
            }
          }
          // we test again with ASCII char only
          if (!newpart.match(hostnamePartPattern)) {
            var validParts = hostparts.slice(0, i);
            var notHost = hostparts.slice(i + 1);
            var bit = part.match(hostnamePartStart);
            if (bit) {
              validParts.push(bit[1]);
              notHost.unshift(bit[2]);
            }
            if (notHost.length) {
              rest = '/' + notHost.join('.') + rest;
            }
            this.hostname = validParts.join('.');
            break;
          }
        }
      }
    }

    if (this.hostname.length > hostnameMaxLen) {
      this.hostname = '';
    } else {
      // hostnames are always lower case.
      this.hostname = this.hostname.toLowerCase();
    }

    if (!ipv6Hostname && !isIPv4) {
      // IDNA Support: Returns a puny coded representation of "domain".
      // It only converts the part of the domain name that
      // has non ASCII characters. I.e. it dosent matter if
      // you call it with a domain that already is in ASCII.
      var domainArray = this.hostname.split('.');
      var newOut = [];
      for (var i = 0; i < domainArray.length; ++i) {
        var s = domainArray[i];
        newOut.push(s.match(/[^A-Za-z0-9_-]/) ?
            'xn--' + punycode.encode(s) : s);
      }
      this.hostname = newOut.join('.');
    }

    var p = this.port ? ':' + this.port : '';
    var h = this.hostname || '';
    this.host = h + p;
    this.href += this.host;

    // strip [ and ] from the hostname
    // the host field still retains them, though
    if (ipv6Hostname) {
      this.hostname = this.hostname.substr(1, this.hostname.length - 2);
      if (rest[0] !== '/') {
        rest = '/' + rest;
      }
    }
  }

  // For special/slashed authorities, normalize '\' to '/' in the path portion
  // (before '?' and '#'), matching WHATWG URL path parsing.
  if (isSpecialAuthority && rest) {
    var pathEnd = rest.length;
    var qIdx = rest.indexOf('?');
    var hIdx = rest.indexOf('#');
    if (qIdx !== -1 && qIdx < pathEnd) pathEnd = qIdx;
    if (hIdx !== -1 && hIdx < pathEnd) pathEnd = hIdx;
    if (pathEnd > 0) {
      var pathPart = rest.slice(0, pathEnd);
      if (pathPart.indexOf('\\') !== -1) {
        rest = pathPart.replace(/\\/g, '/') + rest.slice(pathEnd);
      }
    }
  }

  // now rest is set to the post-host stuff.
  // chop off any delim chars.
  if (!unsafeProtocol[lowerProto]) {

    // First, make 100% sure that any "autoEscape" chars get
    // escaped, even if encodeURIComponent doesn't think they
    // need to be.
    for (var i = 0, l = autoEscape.length; i < l; i++) {
      var ae = autoEscape[i];
      var esc = encodeURIComponent(ae);
      if (esc === ae) {
        esc = escape(ae);
      }
      rest = rest.split(ae).join(esc);
    }
  }


  // chop off from the tail first.
  var hash = rest.indexOf('#');
  if (hash !== -1) {
    // got a fragment string.
    this.hash = rest.substr(hash);
    rest = rest.slice(0, hash);
  }
  var qm = rest.indexOf('?');
  if (qm !== -1) {
    this.search = rest.substr(qm);
    this.query = rest.substr(qm + 1);
    if (parseQueryString) {
      this.query = querystring.parse(this.query);
    }
    rest = rest.slice(0, qm);
  } else if (parseQueryString) {
    // no query string, but parseQueryString still requested
    this.search = '';
    this.query = {};
  }
  if (rest) this.pathname = rest;
  if (slashedProtocol[lowerProto] &&
      this.hostname && !this.pathname) {
    this.pathname = '/';
  }

  //to support http.request
  if (this.pathname || this.search) {
    var p = this.pathname || '';
    var s = this.search || '';
    this.path = p + s;
  }

  this.parseDomain();

  // finally, reconstruct the href based on what has been validated.
  this.href = this.format();

  return this;
};

// format a parsed object into a url string
function urlFormat(obj) {
  // ensure it's an object, and not a string url.
  // If it's an obj, this is a no-op.
  // this way, you can call url_format() on strings
  // to clean up potentially wonky urls.
  if (isString(obj)) obj = urlParse(obj);
  if (!(obj instanceof Url)) return Url.prototype.format.call(obj);
  return obj.format();
}

Url.prototype.format = function() {
  var auth = this.auth || '';
  if (auth) {
    auth = encodeURIComponent(auth);
    auth = auth.replace(/%3A/i, ':');
    auth += '@';
  }

  var protocol = this.protocol || '',
      pathname = this.pathname || '',
      hash = this.hash || '',
      host = false,
      query = '';

  if (this.host) {
    host = auth + this.host;
  } else if (this.hostname) {
    host = auth + (this.hostname.indexOf(':') === -1 ?
        this.hostname :
        '[' + this.hostname + ']');
    if (this.port) {
      host += ':' + this.port;
    }
  }

  if (this.query &&
      isObject(this.query) &&
      Object.keys(this.query).length) {
    query = querystring.stringify(this.query);
  }

  var search = this.search || (query && ('?' + query)) || '';

  if (protocol && protocol.substr(-1) !== ':') protocol += ':';

  // only the slashedProtocols get the //.  Not mailto:, xmpp:, etc.
  // unless they had them to begin with.
  if (this.slashes ||
      (!protocol || slashedProtocol[protocol]) && host !== false) {
    host = '//' + (host || '');
    if (pathname && pathname.charAt(0) !== '/') pathname = '/' + pathname;
  } else if (!host) {
    host = '';
  }

  if (hash && hash.charAt(0) !== '#') hash = '#' + hash;
  if (search && search.charAt(0) !== '?') search = '?' + search;

  pathname = pathname.replace(/[?#]/g, function(match) {
    return encodeURIComponent(match);
  });
  search = search.replace('#', '%23');

  return protocol + host + pathname + search + hash;
};

function urlResolve(source, relative) {
  return urlParse(source, false, true).resolve(relative);
}

Url.prototype.resolve = function(relative) {
  return this.resolveObject(urlParse(relative, false, true)).format();
};

function urlResolveObject(source, relative) {
  if (!source) return relative;
  return urlParse(source, false, true).resolveObject(relative);
}

Url.prototype.resolveObject = function(relative) {
  if (isString(relative)) {
    var rel = new Url();
    rel.parse(relative, false, true);
    relative = rel;
  }

  var result = new Url();
  Object.keys(this).forEach(function(k) {
    result[k] = this[k];
  }, this);

  // hash is always overridden, no matter what.
  // even href="" will remove it.
  result.hash = relative.hash;

  // if the relative url is empty, then there's nothing left to do here.
  if (relative.href === '') {
    result.href = result.format();
    return result;
  }

  // hrefs like //foo/bar always cut to the protocol.
  if (relative.slashes && !relative.protocol) {
    // take everything except the protocol from relative
    Object.keys(relative).forEach(function(k) {
      if (k !== 'protocol')
        result[k] = relative[k];
    });

    //urlParse appends trailing / to urls like http://www.example.com
    if (slashedProtocol[result.protocol] &&
        result.hostname && !result.pathname) {
      result.path = result.pathname = '/';
    }

    result.parseDomain();
    result.href = result.format();
    return result;
  }

  if (relative.protocol && relative.protocol !== result.protocol) {
    // if it's a known url protocol, then changing
    // the protocol does weird things
    // first, if it's not file:, then we MUST have a host,
    // and if there was a path
    // to begin with, then we MUST have a path.
    // if it is file:, then the host is dropped,
    // because that's known to be hostless.
    // anything else is assumed to be absolute.
    if (!slashedProtocol[relative.protocol]) {
      Object.keys(relative).forEach(function(k) {
        result[k] = relative[k];
      });
      result.parseDomain();
      result.href = result.format();
      return result;
    }

    result.protocol = relative.protocol;
    if (!relative.host && !hostlessProtocol[relative.protocol]) {
      var relPath = (relative.pathname || '').split('/');
      while (relPath.length && !(relative.host = relPath.shift()));
      if (!relative.host) relative.host = '';
      if (!relative.hostname) relative.hostname = '';
      if (relPath[0] !== '') relPath.unshift('');
      if (relPath.length < 2) relPath.unshift('');
      result.pathname = relPath.join('/');
    } else {
      result.pathname = relative.pathname;
    }
    result.search = relative.search;
    result.query = relative.query;
    result.host = relative.host || '';
    result.auth = relative.auth;
    result.hostname = relative.hostname || relative.host;
    result.port = relative.port;
    // to support http.request
    if (result.pathname || result.search) {
      var p = result.pathname || '';
      var s = result.search || '';
      result.path = p + s;
    }
    result.slashes = result.slashes || relative.slashes;

    result.parseDomain();
    result.href = result.format();
    return result;
  }

  var isSourceAbs = (result.pathname && result.pathname.charAt(0) === '/'),
      isRelAbs = (
          relative.host ||
          relative.pathname && relative.pathname.charAt(0) === '/'
      ),
      mustEndAbs = (isRelAbs || isSourceAbs ||
                    (result.host && relative.pathname)),
      removeAllDots = mustEndAbs,
      srcPath = result.pathname && result.pathname.split('/') || [],
      relPath = relative.pathname && relative.pathname.split('/') || [],
      psychotic = result.protocol && !slashedProtocol[result.protocol];

  // if the url is a non-slashed url, then relative
  // links like ../.. should be able
  // to crawl up to the hostname, as well.  This is strange.
  // result.protocol has already been set by now.
  // Later on, put the first path part into the host field.
  if (psychotic) {
    result.hostname = '';
    result.port = null;
    if (result.host) {
      if (srcPath[0] === '') srcPath[0] = result.host;
      else srcPath.unshift(result.host);
    }
    result.host = '';
    if (relative.protocol) {
      relative.hostname = null;
      relative.port = null;
      if (relative.host) {
        if (relPath[0] === '') relPath[0] = relative.host;
        else relPath.unshift(relative.host);
      }
      relative.host = null;
    }
    mustEndAbs = mustEndAbs && (relPath[0] === '' || srcPath[0] === '');
  }

  if (isRelAbs) {
    // it's absolute.
    result.host = (relative.host || relative.host === '') ?
                  relative.host : result.host;
    result.hostname = (relative.hostname || relative.hostname === '') ?
                      relative.hostname : result.hostname;
    result.search = relative.search;
    result.query = relative.query;
    srcPath = relPath;
    // fall through to the dot-handling below.
  } else if (relPath.length) {
    // it's relative
    // throw away the existing file, and take the new path instead.
    if (!srcPath) srcPath = [];
    srcPath.pop();
    srcPath = srcPath.concat(relPath);
    result.search = relative.search;
    result.query = relative.query;
  } else if (!isNullOrUndefined(relative.search)) {
    // just pull out the search.
    // like href='?foo'.
    // Put this after the other two cases because it simplifies the booleans
    if (psychotic) {
      result.hostname = result.host = srcPath.shift();
      //occationaly the auth can get stuck only in host
      //this especialy happens in cases like
      //url.resolveObject('mailto:local1@domain1', 'local2@domain2')
      var authInHost = result.host && result.host.indexOf('@') > 0 ?
                       result.host.split('@') : false;
      if (authInHost) {
        result.auth = authInHost.shift();
        result.host = result.hostname = authInHost.shift();
      }
    }
    result.search = relative.search;
    result.query = relative.query;
    //to support http.request
    if (!isNull(result.pathname) || !isNull(result.search)) {
      result.path = (result.pathname ? result.pathname : '') +
                    (result.search ? result.search : '');
    }

    result.parseDomain();
    result.href = result.format();
    return result;
  }

  if (!srcPath.length) {
    // no path at all.  easy.
    // we've already handled the other stuff above.
    result.pathname = null;
    //to support http.request
    if (result.search) {
      result.path = '/' + result.search;
    } else {
      result.path = null;
    }
    result.parseDomain();
    result.href = result.format();
    return result;
  }

  // if a url ENDs in . or .., then it must get a trailing slash.
  // however, if it ends in anything else non-slashy,
  // then it must NOT get a trailing slash.
  var last = srcPath.slice(-1)[0];
  var hasTrailingSlash = (
      (result.host || relative.host) && (last === '.' || last === '..') ||
      last === '');

  // strip single dots, resolve double dots to parent dir
  // if the path tries to go above the root, `up` ends up > 0
  var up = 0;
  for (var i = srcPath.length; i >= 0; i--) {
    last = srcPath[i];
    if (last == '.') {
      srcPath.splice(i, 1);
    } else if (last === '..') {
      srcPath.splice(i, 1);
      up++;
    } else if (up) {
      srcPath.splice(i, 1);
      up--;
    }
  }

  // if the path is allowed to go above the root, restore leading ..s
  if (!mustEndAbs && !removeAllDots) {
    for (; up--; up) {
      srcPath.unshift('..');
    }
  }

  if (mustEndAbs && srcPath[0] !== '' &&
      (!srcPath[0] || srcPath[0].charAt(0) !== '/')) {
    srcPath.unshift('');
  }

  if (hasTrailingSlash && (srcPath.join('/').substr(-1) !== '/')) {
    srcPath.push('');
  }

  var isAbsolute = srcPath[0] === '' ||
      (srcPath[0] && srcPath[0].charAt(0) === '/');

  // put the host back
  if (psychotic) {
    result.hostname = result.host = isAbsolute ? '' :
                                    srcPath.length ? srcPath.shift() : '';
    //occationaly the auth can get stuck only in host
    //this especialy happens in cases like
    //url.resolveObject('mailto:local1@domain1', 'local2@domain2')
    var authInHost = result.host && result.host.indexOf('@') > 0 ?
                     result.host.split('@') : false;
    if (authInHost) {
      result.auth = authInHost.shift();
      result.host = result.hostname = authInHost.shift();
    }
  }

  mustEndAbs = mustEndAbs || (result.host && srcPath.length);

  if (mustEndAbs && !isAbsolute) {
    srcPath.unshift('');
  }

  if (!srcPath.length) {
    result.pathname = null;
    result.path = null;
  } else {
    result.pathname = srcPath.join('/');
  }

  //to support request.http
  if (!isNull(result.pathname) || !isNull(result.search)) {
    result.path = (result.pathname ? result.pathname : '') +
                  (result.search ? result.search : '');
  }
  result.auth = relative.auth || result.auth;
  result.slashes = result.slashes || relative.slashes;
  result.parseDomain();
  result.href = result.format();
  return result;
};

Url.prototype.parseDomain = function(){
  if (this.hostname && !domainlessProtocol[this.protocol] &&
      this.hostname.indexOf(':') === -1 &&
      this.hostname.indexOf('..') === -1) {
    var parsed = tld.parse(this.hostname, {
      validateHostname: false,
      allowPrivateDomains: true
    });

    this.domain = (!parsed.isIp && parsed.domain) ? parsed.domain : null;
    this.subdomain = (!parsed.isIp && parsed.subdomain) ? parsed.subdomain : null;
  } else {
    this.domain = null;
    this.subdomain = null;
  }
};

function parsePort(portStr) {
  if (!/^[0-9]+$/.test(portStr)) {
    throw new TypeError('Invalid port: ' + portStr);
  }
  var portNum = Number(portStr);
  if (!isFinite(portNum) || portNum < 0 || portNum > 65535) {
    throw new TypeError('Invalid port: ' + portStr);
  }
  return String(portNum);
}

Url.prototype.parseHost = function() {
  var host = this.host;
  if (!host) return;

  if (host[0] === '[') {
    var closeBracket = host.indexOf(']');
    if (closeBracket === -1) {
      throw new TypeError('Invalid host: ' + host);
    }
    var after = host.slice(closeBracket + 1);
    if (after) {
      if (after[0] !== ':') {
        throw new TypeError('Invalid host: ' + host);
      }
      var ipv6Port = after.slice(1);
      if (ipv6Port !== '') {
        this.port = parsePort(ipv6Port);
      }
    }
    this.hostname = host.slice(0, closeBracket + 1);
    return;
  }

  var colon = host.indexOf(':');
  if (colon !== -1) {
    var portStr = host.slice(colon + 1);
    if (portStr !== '') {
      this.port = parsePort(portStr);
    }
    host = host.slice(0, colon);
  }
  if (host) this.hostname = host;
};

// WHATWG URL Standard §3.5: IPv4 number parser.
// Returns non-negative integer, or null on failure.
function parseIPv4Number(input) {
  if (input === '') return null;
  var radix = 10;
  if (input.length >= 2 && input[0] === '0' &&
      (input[1] === 'x' || input[1] === 'X')) {
    input = input.slice(2);
    radix = 16;
  } else if (input.length >= 2 && input[0] === '0') {
    input = input.slice(1);
    radix = 8;
  }
  if (input === '') return 0;
  var pattern = radix === 16 ? /^[0-9a-fA-F]+$/ :
                radix === 8  ? /^[0-7]+$/ :
                               /^[0-9]+$/;
  if (!pattern.test(input)) return null;
  return parseInt(input, radix);
}

// WHATWG URL Standard §3.5: ends in a number checker.
function endsInANumber(input) {
  var parts = input.split('.');
  if (parts[parts.length - 1] === '') {
    if (parts.length === 1) return false;
    parts.pop();
  }
  var last = parts[parts.length - 1];
  if (last === '') return false;
  if (/^[0-9]+$/.test(last)) return true;
  if (/^0[xX][0-9a-fA-F]*$/.test(last)) return true;
  return false;
}

// WHATWG URL Standard §3.5: IPv4 parser and serializer.
function parseIPv4(input) {
  var parts = input.split('.');
  if (parts[parts.length - 1] === '') {
    if (parts.length > 1) parts.pop();
  }
  if (parts.length > 4) {
    throw new TypeError('Invalid IPv4 address: ' + input);
  }
  var numbers = [];
  for (var i = 0; i < parts.length; i++) {
    var n = parseIPv4Number(parts[i]);
    if (n === null) {
      throw new TypeError('Invalid IPv4 address: ' + input);
    }
    numbers.push(n);
  }
  for (var i = 0; i < numbers.length - 1; i++) {
    if (numbers[i] > 255) {
      throw new TypeError('Invalid IPv4 address: ' + input);
    }
  }
  var lastNum = numbers[numbers.length - 1];
  var maxLast = Math.pow(256, 5 - numbers.length);
  if (lastNum >= maxLast) {
    throw new TypeError('Invalid IPv4 address: ' + input);
  }
  var ipv4 = numbers.pop();
  for (var i = 0; i < numbers.length; i++) {
    ipv4 += numbers[i] * Math.pow(256, 3 - i);
  }
  var output = [];
  for (var i = 0; i < 4; i++) {
    output.unshift(String(ipv4 % 256));
    ipv4 = Math.floor(ipv4 / 256);
  }
  return output.join('.');
}

function isString(arg) {
  return typeof arg === "string";
}

function isObject(arg) {
  return typeof arg === 'object' && arg !== null;
}

function isNull(arg) {
  return arg === null;
}
function isNullOrUndefined(arg) {
  return  arg == null;
}
