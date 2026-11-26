/* minitest: a few macros for C unit tests, no external framework.
 *
 *   TEST(name) { CHECK(expr); CHECK_STR(a, b); CHECK_INT(a, b); }
 *   int main(void) { RUN(name); ...; return REPORT("suite"); }
 */
#ifndef MINITEST_H
#define MINITEST_H

#include <stdio.h>
#include <string.h>

static int mt_checks, mt_failed, mt_tests;

#define TEST(name) static void name(void)

#define CHECK(expr) do { mt_checks++; if (!(expr)) { mt_failed++; \
	printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); } } while (0)

#define CHECK_STR(got, want) do { mt_checks++; const char *g_ = (got), *w_ = (want); \
	if (strcmp(g_, w_)) { mt_failed++; \
	printf("  FAIL %s:%d: %s == \"%s\", want \"%s\"\n", __FILE__, __LINE__, #got, g_, w_); } } while (0)

#define CHECK_INT(got, want) do { mt_checks++; long long g_ = (got), w_ = (want); \
	if (g_ != w_) { mt_failed++; \
	printf("  FAIL %s:%d: %s == %lld, want %lld\n", __FILE__, __LINE__, #got, g_, w_); } } while (0)

#define RUN(name) do { mt_tests++; name(); } while (0)

#define REPORT(suite) (printf("%-14s %3d tests, %3d checks, %d failed -> %s\n", suite, mt_tests, \
	mt_checks, mt_failed, mt_failed ? "FAIL" : "ok"), mt_failed ? 1 : 0)

#endif
