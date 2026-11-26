/* Tiny JSON object builder: one alert = one line of JSON. No allocation;
 * output longer than the buffer is cut off (alerts are far smaller). */
#ifndef CG_JSON_H
#define CG_JSON_H

#include <stddef.h>

struct jbuf {
	char buf[3072];
	size_t len;
};

void jb_begin(struct jbuf *j);                               /* "{"          */
void jb_str(struct jbuf *j, const char *key, const char *val); /* "key":"val"  (escaped) */
void jb_num(struct jbuf *j, const char *key, long long val); /* "key":123    */
void jb_bool(struct jbuf *j, const char *key, int val);      /* "key":true   */
void jb_end(struct jbuf *j);                                 /* "}\n"        */

/* Escape s into out as a JSON string body (no quotes). Exposed for tests. */
void json_escape(const char *s, char *out, size_t outsz);

#endif /* CG_JSON_H */
