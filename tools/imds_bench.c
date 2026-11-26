// SPDX-License-Identifier: GPL-2.0
/*
 * imds_bench - latency benchmark client for CredGuard.
 *
 * One long-running process makes N requests and times each one with
 * CLOCK_MONOTONIC, then prints percentiles. This replaces the old approach of
 * starting a new curl process per request, whose process start-up time (~4 ms)
 * hid the microsecond-level cost of the agent.
 *
 * Modes
 *   v1        GET <path>                       (IMDSv1 style, one request)
 *   v2        PUT /latest/api/token + GET      (IMDSv2, token fetched every time:
 *                                               the worst case token cost)
 *   v2cached  one PUT at start, then GET with the token header each time
 *   token     PUT /latest/api/token only       (cost of the token fetch alone)
 *   rr        TCP request/response over loopback on a persistent connection,
 *             NOT to the metadata service. Measures the cost the agent adds to
 *             ordinary traffic (every send passes the send hook's early exit).
 *   open      open() + close() of an ordinary file (-P path, default
 *             /etc/hostname): what the file_open hook costs every program.
 *
 * Output: one line of key=value pairs, easy to parse from shell scripts.
 *
 * Usage: imds_bench [-m mode] [-n requests] [-w warmup] [-a addr] [-p port] [-P path]
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RESP_MAX 8192

static const char *g_addr = "169.254.169.254";
static int g_port = 80;
static const char *g_path = "/latest/meta-data/instance-id";

static double now_us(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;
	return (x > y) - (x < y);
}

/* Percentile by nearest-rank on a sorted array. */
static double pct(const double *sorted, int n, double p)
{
	int idx = (int)(p / 100.0 * n + 0.5) - 1;
	if (idx < 0) idx = 0;
	if (idx >= n) idx = n - 1;
	return sorted[idx];
}

/*
 * Open a TCP connection, send one HTTP request, read the whole reply (the mock
 * server speaks HTTP/1.0 and closes the connection). Returns the HTTP status
 * code, or -1 on error. The body is copied into body (NUL-terminated).
 */
static int http_once(const char *req, char *body, size_t bodysz)
{
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(g_port) };
	char buf[RESP_MAX];
	size_t got = 0;
	int fd, status = -1;

	if (inet_pton(AF_INET, g_addr, &sa.sin_addr) != 1)
		return -1;
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		goto out;
	if (send(fd, req, strlen(req), 0) < 0)
		goto out;
	for (;;) {
		ssize_t n = recv(fd, buf + got, sizeof(buf) - 1 - got, 0);
		if (n <= 0)
			break;
		got += n;
		if (got >= sizeof(buf) - 1)
			break;
	}
	buf[got] = '\0';
	if (sscanf(buf, "HTTP/%*s %d", &status) != 1)
		status = -1;
	if (body) {
		char *b = strstr(buf, "\r\n\r\n");
		snprintf(body, bodysz, "%s", b ? b + 4 : "");
	}
out:
	close(fd);
	return status;
}

static int get_token(char *tok, size_t toksz)
{
	char req[256];
	snprintf(req, sizeof(req),
		 "PUT /latest/api/token HTTP/1.0\r\nHost: %s\r\n"
		 "X-aws-ec2-metadata-token-ttl-seconds: 21600\r\n\r\n", g_addr);
	return http_once(req, tok, toksz) == 200 ? 0 : -1;
}

/* One timed operation for the given mode. Returns 0 on success. */
static int one_op(const char *mode, const char *cached_tok)
{
	char req[512], tok[256], body[RESP_MAX];

	if (!strcmp(mode, "open")) {
		int fd = open(g_path, O_RDONLY);
		if (fd < 0)
			return -1;
		close(fd);
		return 0;
	}
	if (!strcmp(mode, "v1")) {
		snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", g_path, g_addr);
		return http_once(req, body, sizeof(body)) == 200 ? 0 : -1;
	}
	if (!strcmp(mode, "token"))
		return get_token(tok, sizeof(tok));
	if (!strcmp(mode, "v2")) {
		if (get_token(tok, sizeof(tok)))
			return -1;
		cached_tok = tok;
	}
	/* v2 and v2cached: GET carrying the token header */
	snprintf(req, sizeof(req),
		 "GET %s HTTP/1.0\r\nHost: %s\r\nX-aws-ec2-metadata-token: %s\r\n\r\n",
		 g_path, g_addr, cached_tok);
	return http_once(req, body, sizeof(body)) == 200 ? 0 : -1;
}

/* ---- rr mode: loopback request/response on one persistent connection ---- */

static void rr_server(int lfd)
{
	char buf[64];
	int c = accept(lfd, NULL, NULL);
	if (c < 0)
		_exit(1);
	for (;;) {
		ssize_t n = recv(c, buf, sizeof(buf), MSG_WAITALL);
		if (n <= 0)
			break;
		if (send(c, buf, n, 0) != n)
			break;
	}
	_exit(0);
}

static int rr_run(int n, int warm, double *lat)
{
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t sl = sizeof(sa);
	char msg[64] = "credguard-rr-benchmark-payload";
	int one = 1, lfd, fd, i;
	pid_t child;

	lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0 || bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) || listen(lfd, 1) ||
	    getsockname(lfd, (struct sockaddr *)&sa, &sl))
		return -1;
	child = fork();
	if (child == 0)
		rr_server(lfd);
	close(lfd);

	fd = socket(AF_INET, SOCK_STREAM, 0);
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		return -1;
	for (i = 0; i < warm + n; i++) {
		double t0 = now_us();
		if (send(fd, msg, sizeof(msg), 0) != sizeof(msg) ||
		    recv(fd, msg, sizeof(msg), MSG_WAITALL) != sizeof(msg))
			return -1;
		if (i >= warm)
			lat[i - warm] = now_us() - t0;
	}
	close(fd);
	waitpid(child, NULL, 0);
	return 0;
}

static void usage(const char *p)
{
	fprintf(stderr,
		"usage: %s [-m v1|v2|v2cached|token|rr|open] [-n N] [-w warmup] [-a addr] [-p port] [-P path]\n", p);
	exit(2);
}

int main(int argc, char **argv)
{
	const char *mode = "v1";
	int n = 1000, warm = 50, errs = 0, opt, i;
	char cached[256] = "";
	double *lat, sum = 0, t_start, wall;

	while ((opt = getopt(argc, argv, "m:n:w:a:p:P:h")) != -1) {
		switch (opt) {
		case 'm': mode = optarg; break;
		case 'n': n = atoi(optarg); break;
		case 'w': warm = atoi(optarg); break;
		case 'a': g_addr = optarg; break;
		case 'p': g_port = atoi(optarg); break;
		case 'P': g_path = optarg; break;
		default: usage(argv[0]);
		}
	}
	if (n <= 0)
		usage(argv[0]);
	signal(SIGPIPE, SIG_IGN);
	if (!strcmp(mode, "open") && !strcmp(g_path, "/latest/meta-data/instance-id"))
		g_path = "/etc/hostname";
	lat = calloc(n, sizeof(*lat));
	if (!lat)
		return 1;

	t_start = now_us();
	if (!strcmp(mode, "rr")) {
		if (rr_run(n, warm, lat)) {
			fprintf(stderr, "rr benchmark failed: %s\n", strerror(errno));
			return 1;
		}
	} else {
		if (!strcmp(mode, "v2cached") && get_token(cached, sizeof(cached))) {
			fprintf(stderr, "could not get an IMDSv2 token from %s:%d\n", g_addr, g_port);
			return 1;
		}
		for (i = 0; i < warm; i++)
			one_op(mode, cached);
		t_start = now_us();
		for (i = 0; i < n; i++) {
			double t0 = now_us();
			if (one_op(mode, cached))
				errs++;
			lat[i] = now_us() - t0;
		}
	}
	wall = now_us() - t_start;

	for (i = 0; i < n; i++)
		sum += lat[i];
	qsort(lat, n, sizeof(*lat), cmp_double);
	printf("mode=%s n=%d errors=%d p50_us=%.1f p90_us=%.1f p99_us=%.1f mean_us=%.1f "
	       "min_us=%.1f max_us=%.1f ops_per_s=%.0f\n",
	       mode, n, errs, pct(lat, n, 50), pct(lat, n, 90), pct(lat, n, 99), sum / n,
	       lat[0], lat[n - 1], n / (wall / 1e6));
	free(lat);
	return errs ? 3 : 0;
}
