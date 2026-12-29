/* Proxied HTTPS on Network.framework, whose HTTP CONNECT functions the
 * backend looks up at run time (D-115; #356, #364, #365). No arguments and no
 * network: the proxy and the origin are loopback listeners, and what each one
 * received is what is checked.
 *
 * White-box: the backend source is included with dlsym() replaced, so a
 * function can be hidden, as it is on a macOS before 14, or made to fail. */
#include <dlfcn.h>
#include <signal.h>
#include <string.h>

static const char *const k_api[3] = {
    "nw_proxy_config_create_http_connect",
    "nw_proxy_config_set_username_and_password",
    "nw_privacy_context_add_proxy"
};
static unsigned g_hidden;        /* bit i: k_api[i] is not found */
static int g_create_fails;       /* k_api[0] is found, and returns NULL */

static void *create_null(void *endpoint, void *tls) {
    (void)endpoint; (void)tls;
    return NULL;
}

static void *test_dlsym(void *handle, const char *name) {
    int i;
    for (i = 0; i < 3; i++) {
        if (strcmp(name, k_api[i]) != 0) continue;
        if (g_hidden & (1u << i)) return NULL;
        if (i == 0 && g_create_fails) return (void *)create_null;
    }
    return dlsym(handle, name);
}
#define dlsym test_dlsym
#include "../../src/zuh_tls_nw.c"
#undef dlsym

#include "zuh_test.h"
#include <Availability.h>
#include <arpa/inet.h>
#include <netinet/in.h>

int zuh_test_fails = 0;
int zuh_test_checks = 0;
const char *zuh_test_current = "(none)";

/* The backend calls these functions through types it declares itself. An SDK
 * that declares them has the last word: a mismatch here does not compile. */
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 140000
static const nw_proxy_api k_sdk_types = {
    nw_proxy_config_create_http_connect,
    nw_proxy_config_set_username_and_password,
    nw_privacy_context_add_proxy
};
#endif

static int listen_loopback(uint16_t *port) {
    struct sockaddr_in sa;
    socklen_t len = sizeof sa;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0
        || listen(fd, 8) != 0
        || getsockname(fd, (struct sockaddr *)&sa, &len) != 0) {
        perror("nwproxy: listen");
        exit(2);
    }
    *port = ntohs(sa.sin_port);
    return fd;
}

/* Did anything connect to `fd` within `ms`? */
static int connected(int fd, int ms) {
    struct pollfd p;
    p.fd = fd; p.events = POLLIN; p.revents = 0;
    return poll(&p, 1, ms) > 0;
}

/* The proxy: 407 to the first connection, 502 to the second. */
typedef struct { int fd; int n; char head[2][1024]; } proxy_log;

static void *proxy_run(void *arg) {
    static const char *const reply[2] = {
        "HTTP/1.1 407 Proxy Authentication Required\r\n"
        "Proxy-Authenticate: Basic realm=\"zuhttp-test\"\r\n"
        "Content-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
    };
    proxy_log *l = (proxy_log *)arg;
    while (l->n < 2 && connected(l->fd, 10000)) {
        char *h = l->head[l->n];
        size_t n = 0;
        int c = accept(l->fd, NULL, NULL);
        if (c < 0) break;
        while (n + 1 < sizeof l->head[0] && read(c, h + n, 1) == 1) {
            n++;
            if (n >= 4 && memcmp(h + n - 4, "\r\n\r\n", 4) == 0) break;
        }
        (void)!write(c, reply[l->n], strlen(reply[l->n]));
        close(c);
        l->n++;
    }
    return NULL;
}

int main(void) {
    static char user[] = "user", pass[] = "s3cret", addr[] = "127.0.0.1";
    zuh_tls_config cfg;
    zuh_proxy px;
    zuh_stream *s = NULL;
    zuh_error e;
    zuh_code rc;
    uint16_t origin_port;
    int origin = listen_loopback(&origin_port), proxy;

    signal(SIGPIPE, SIG_IGN);
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 140000
    (void)k_sdk_types;
#endif
    zuh_tls_config_init(&cfg);
    zuh_proxy_init(&px);
    proxy = listen_loopback(&px.port);
    px.in_use = 1; px.host = addr; px.username = user; px.password = pass;

    ZUH_CASE("any function missing: refused, and nothing is sent anywhere (D-56)");
    /* 7 is macOS 11, and 5 is macOS 12 and 13. */
    for (g_hidden = 1; g_hidden < 8; g_hidden++) {
        zuh_error_clear(&e);
        rc = zuh_tls_dial(&s, "localhost", origin_port, &px, &cfg,
                          zuh_deadline_in(5000), NULL, &e);
        ZUH_CHECK_EQ_INT(rc, ZUH_ERR_PROXY);
        ZUH_CHECK(s == NULL);
        ZUH_CHECK(strstr(e.message, "needs macOS 14 or later") != NULL);
        ZUH_CHECK(!connected(proxy, 50));
        ZUH_CHECK(!connected(origin, 0));
    }
    g_hidden = 0;

    ZUH_CASE("no proxy object: refused, and nothing is sent anywhere (D-56)");
    g_create_fails = 1;
    zuh_error_clear(&e);
    rc = zuh_tls_dial(&s, "localhost", origin_port, &px, &cfg,
                      zuh_deadline_in(5000), NULL, &e);
    ZUH_CHECK_EQ_INT(rc, ZUH_ERR_PROXY);
    ZUH_CHECK(s == NULL);
    ZUH_CHECK(strstr(e.message, "macOS 14") == NULL);
    ZUH_CHECK(!connected(proxy, 200));
    ZUH_CHECK(!connected(origin, 0));
    g_create_fails = 0;

    ZUH_CASE("all found: CONNECT and the credentials reach the proxy (§20.3, §20.4)");
    {
        proxy_log l;
        pthread_t th;
        char want[80];
        memset(&l, 0, sizeof l);
        l.fd = proxy;
        zuh_error_clear(&e);
        if (pthread_create(&th, NULL, proxy_run, &l) != 0) return 2;
        snprintf(want, sizeof want, "CONNECT zuhttp.localhost:%u HTTP/1.1\r\n", (unsigned)origin_port);
        rc = zuh_tls_dial(&s, "zuhttp.localhost", origin_port, &px, &cfg,
                          zuh_deadline_in(10000), NULL, &e);
        pthread_join(th, NULL);
        printf("  -> %s: %s\n", zuh_code_class(rc), e.message);
        ZUH_CHECK_EQ_INT(rc, ZUH_ERR_PROXY);
        ZUH_CHECK_EQ_INT(l.n, 2);
        ZUH_CHECK(strncmp(l.head[0], want, strlen(want)) == 0);
        ZUH_CHECK(strncmp(l.head[1], want, strlen(want)) == 0);
        /* user:s3cret */
        ZUH_CHECK(strstr(l.head[1], "Proxy-Authorization: Basic dXNlcjpzM2NyZXQ=\r\n") != NULL);
        /* The proxy refused, and the origin must not be tried without it. Not
         * "localhost": Network.framework connects to loopback names and
         * addresses directly, whatever proxy it is given. */
        ZUH_CHECK(!connected(origin, 200));
    }

    {
        zuh_alloc_stats st;
        ZUH_CASE("no leaks across the run");
        zuh_alloc_stats_get(&st);
        ZUH_CHECK_EQ_INT(st.live_blocks, 0);
    }
    close(proxy);
    close(origin);
    printf("nwproxy: %d checks, %d failures\n", zuh_test_checks, zuh_test_fails);
    return zuh_test_fails ? 1 : 0;
}
