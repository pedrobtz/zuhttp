#include "zuh_redact.h"
#include "zuh_headers.h"   /* zuh_ascii_ncasecmp */
#include <string.h>

/* §42.1 defaults. */
static const char *const k_headers[] = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    /* Cloud object stores (#368): session tokens, customer-supplied encryption
     * keys, and the authorization for a copy's source. */
    "x-amz-security-token",
    "x-amz-s3session-token",
    "x-amz-server-side-encryption-customer-key",
    "x-amz-copy-source-server-side-encryption-customer-key",
    "x-goog-encryption-key",
    "x-goog-copy-source-encryption-key",
    "x-ms-encryption-key",
    "x-ms-copy-source-authorization",
    NULL
};

/* Matching is exact and case-insensitive (in_list compares full length), so
 * "token" here does NOT redact "page_token" or "next_token" — a pagination
 * cursor stays readable, which is what makes including the bare name safe.
 *
 * The list grew in S14 (D-39). Record/replay writes a cassette to DISK, where
 * a credential outlives the session and reaches version control; that is the
 * egress §42 exists for, and a list tuned for console output was too narrow
 * for it. Extending the shared policy rather than special-casing cassettes
 * keeps §42's "one policy at every egress" true — the same names are now
 * redacted in URLs, printed objects and conditions too. */
static const char *const k_params[] = {
    "access_token",
    "api_key",
    "apikey",
    "signature",
    "sig",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "refresh_token",
    "id_token",
    "private_key",
    "auth_token",
    "session_token",
    /* Presigned URLs (#368). The credential is an access key id with its
     * scope: an identifier, removed for the reason a username is. */
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    "x-amz-s3session-token",
    "x-goog-signature",
    "x-goog-credential",
    NULL
};

void zuh_redact_policy_init(zuh_redact_policy *p) {
    if (!p) return;
    p->extra_headers = NULL;
    p->extra_params  = NULL;
}

static int in_list(const char *const *list, const char *name, size_t nlen) {
    size_t i;
    if (!list) return 0;
    for (i = 0; list[i]; i++)
        if (zuh_ascii_ncasecmp(name, nlen, list[i], strlen(list[i])) == 0) return 1;
    return 0;
}

int zuh_redact_is_secret_header(const zuh_redact_policy *p,
                               const char *name, size_t nlen) {
    if (!name || nlen == 0) return 0;
    if (in_list(k_headers, name, nlen)) return 1;
    return p ? in_list(p->extra_headers, name, nlen) : 0;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int param_listed(const zuh_redact_policy *p, const char *name, size_t nlen) {
    if (in_list(k_params, name, nlen)) return 1;
    return p ? in_list(p->extra_params, name, nlen) : 0;
}

/* A parameter name is classified by what a server reads, which is its
 * percent-decoded form: "%74oken" is "token" to every server, and matching
 * the raw bytes let its value through (§42.1). Only the name is decoded, only
 * for the comparison, and only after the caller has split on '&' and '=' —
 * an encoded separator stays part of the name. A malformed escape is kept as
 * written. No secret name is long, so a name that does not fit is compared
 * raw only. */
int zuh_redact_is_secret_param(const zuh_redact_policy *p,
                              const char *name, size_t nlen) {
    char dec[128];
    size_t i, n = 0;
    if (!name || nlen == 0) return 0;
    if (param_listed(p, name, nlen)) return 1;
    if (!memchr(name, '%', nlen)) return 0;
    for (i = 0; i < nlen; i++) {
        int hi, lo;
        if (n == sizeof dec) return 0;
        if (name[i] == '%' && i + 2 < nlen &&
            (hi = hexval(name[i + 1])) >= 0 && (lo = hexval(name[i + 2])) >= 0) {
            dec[n++] = (char)(hi * 16 + lo);
            i += 2;
        } else {
            dec[n++] = name[i];
        }
    }
    return param_listed(p, dec, n);
}

/* Rewrite "a=1&token=SECRET&b=2" with secret values replaced. Separators are
 * preserved exactly, including the '&' vs ';' distinction and empty pairs, so
 * the redacted text still reads like the original.
 *
 * A '?' before the '=' starts the name again: a client-side route keeps its
 * own query in the fragment ("#/in?token=S"), where the name is "token". In a fragment, so do the
 * other characters a route is written with ("#/token=S", "#!token=S"). */
static int redact_query(const zuh_redact_policy *p, const char *q, size_t len,
                        int fragment, zuh_buffer *out) {
    size_t i = 0;
    while (i < len) {
        size_t start = i, name = i, eq = (size_t)-1, end;
        while (i < len && q[i] != '&' && q[i] != ';') {
            if (eq == (size_t)-1) {
                if (q[i] == '=') eq = i;
                else if (q[i] == '?' ||
                         (fragment && (q[i] == '/' || q[i] == '!' || q[i] == '#')))
                    name = i + 1;
            }
            i++;
        }
        end = i;
        if (eq != (size_t)-1 && zuh_redact_is_secret_param(p, q + name, eq - name)) {
            if (!zuh_buf_append(out, q + start, eq - start + 1)) return 0;  /* "name=" */
            if (!zuh_buf_append_str(out, ZUH_REDACTED)) return 0;
        } else if (end > start) {
            if (!zuh_buf_append(out, q + start, end - start)) return 0;
        }
        if (i < len) {                     /* keep the separator as written */
            if (!zuh_buf_append_byte(out, (unsigned char)q[i])) return 0;
            i++;
        }
    }
    return 1;
}

int zuh_redact_url(const zuh_redact_policy *p, const char *url, size_t len,
                  zuh_buffer *out) {
    const char *scheme_end, *auth, *auth_end, *at, *q;
    size_t i;

    if (!url || !out) return 0;

    /* Find the authority without parsing: this must work on a URL that FAILED
     * to parse, because that is precisely the URL an error message is about.
     *
     * The scheme is ANCHORED at position 0 and must match RFC 3986
     * scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ). Scanning for
     * "://" anywhere was wrong: "not a url at all :// with u:p@h" was treated
     * as scheme + authority, and the "authority" — which was ordinary text —
     * had its content deleted. Silently removing text from a diagnostic is
     * worse than not redacting it. */
    scheme_end = NULL;
    if (len > 0 && ((url[0] >= 'a' && url[0] <= 'z') || (url[0] >= 'A' && url[0] <= 'Z'))) {
        for (i = 1; i + 2 < len; i++) {
            char ch = url[i];
            if (ch == ':' && url[i + 1] == '/' && url[i + 2] == '/') {
                scheme_end = url + i + 3;
                break;
            }
            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.'))
                break;   /* not a scheme after all */
        }
    } else if (len > 1 && url[0] == '/' && url[1] == '/') {
        /* A reference without a scheme, "//u:p@h/", as Location may hold. A
         * space before the path means text that starts with two slashes. */
        for (i = 2; i < len && url[i] != '/' && url[i] != '?' && url[i] != '#'; i++)
            if (url[i] == ' ' || url[i] == '\t') break;
        if (i == len || (url[i] != ' ' && url[i] != '\t')) scheme_end = url + 2;
    }

    if (scheme_end) {
        if (!zuh_buf_append(out, url, (size_t)(scheme_end - url))) return 0;
        auth = scheme_end;
        auth_end = auth;
        while (auth_end < url + len && *auth_end != '/' && *auth_end != '?'
               && *auth_end != '#') auth_end++;
        /* The LAST '@' delimits userinfo: a '@' may legitimately appear
         * percent-decoded inside it, and taking the first would truncate. */
        at = NULL;
        for (q = auth; q < auth_end; q++) if (*q == '@') at = q;
        if (at) {
            /* §42.1: userinfo is removed outright, not replaced — a username
             * is identifying even when the password is hidden. */
            if (!zuh_buf_append(out, at + 1, (size_t)(auth_end - at - 1))) return 0;
        } else if (!zuh_buf_append(out, auth, (size_t)(auth_end - auth))) return 0;
        i = (size_t)(auth_end - url);
    } else {
        i = 0;
    }

    /* Path, then query and fragment, each with secret parameters replaced. A
     * fragment is never sent, but a server returns one in Location: OAuth's
     * implicit flow puts the access token there (#370). */
    {
        const char *rest = url + i;
        size_t rlen = len - i;
        const char *hash = (const char *)memchr(rest, '#', rlen);
        size_t before = hash ? (size_t)(hash - rest) : rlen;
        const char *qm = (const char *)memchr(rest, '?', before);
        size_t path = qm ? (size_t)(qm - rest) + 1 : before;
        if (!zuh_buf_append(out, rest, path)) return 0;
        if (qm && !redact_query(p, qm + 1, before - path, 0, out)) return 0;
        if (!hash) return 1;
        return zuh_buf_append_byte(out, (unsigned char)'#') &&
               redact_query(p, hash + 1, rlen - before - 1, 1, out);
    }
}

int zuh_redact_form_body(const zuh_redact_policy *p, const char *body, size_t len,
                        zuh_buffer *out) {
    if (!body || !out) return 0;
    return redact_query(p, body, len, 0, out);
}
