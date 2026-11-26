// SPDX-License-Identifier: GPL-2.0
/* Tiny JSON object builder (see json.h). */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "json.h"

static void raw(struct jbuf *j, const char *fmt, ...)
{
	va_list ap;
	if (j->len >= sizeof(j->buf) - 1)
		return;
	va_start(ap, fmt);
	int n = vsnprintf(j->buf + j->len, sizeof(j->buf) - j->len, fmt, ap);
	va_end(ap);
	if (n > 0)
		j->len += (size_t)n;
	if (j->len >= sizeof(j->buf))
		j->len = sizeof(j->buf) - 1;
}

void json_escape(const char *s, char *out, size_t outsz)
{
	static const char hex[] = "0123456789abcdef";
	size_t o = 0;
	if (outsz == 0)
		return;
	/* Copy byte by byte; only quotes, backslashes and non-printable bytes
	 * need more than one output byte. (No printf per character: this runs
	 * for every field of every alert.) */
	for (const unsigned char *p = (const unsigned char *)s; p && *p; p++) {
		if (*p == '"' || *p == '\\') {
			if (o + 2 >= outsz)
				break;
			out[o++] = '\\';
			out[o++] = (char)*p;
		} else if (*p >= 0x20 && *p < 0x7f) {
			if (o + 1 >= outsz)
				break;
			out[o++] = (char)*p;
		} else {
			if (o + 6 >= outsz)
				break;
			memcpy(out + o, "\\u00", 4);
			out[o + 4] = hex[*p >> 4];
			out[o + 5] = hex[*p & 0xf];
			o += 6;
		}
	}
	out[o] = '\0';
}

void jb_begin(struct jbuf *j)
{
	j->len = 0;
	raw(j, "{");
}

static void key(struct jbuf *j, const char *k)
{
	raw(j, "%s\"%s\":", j->len > 1 ? "," : "", k);
}

void jb_str(struct jbuf *j, const char *k, const char *val)
{
	char esc[1024];
	json_escape(val ? val : "", esc, sizeof(esc));
	key(j, k);
	raw(j, "\"%s\"", esc);
}

void jb_num(struct jbuf *j, const char *k, long long val)
{
	key(j, k);
	raw(j, "%lld", val);
}

void jb_bool(struct jbuf *j, const char *k, int val)
{
	key(j, k);
	raw(j, "%s", val ? "true" : "false");
}

void jb_end(struct jbuf *j)
{
	raw(j, "}\n");
}
