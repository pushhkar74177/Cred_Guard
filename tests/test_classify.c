/* Unit tests for src/classify.c: the HTTP parser and every classification rule. */
#include <arpa/inet.h>
#include "minitest.h"
#include "classify.h"
#include "credguard.h"

static struct cg_http parse(const char *s)
{
	struct cg_http h;
	cg_parse_http(s, strlen(s), &h);
	return h;
}

TEST(http_request_line)
{
	struct cg_http h = parse("GET /latest/meta-data/instance-id HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n");
	CHECK_STR(h.method, "GET");
	CHECK_STR(h.path, "/latest/meta-data/instance-id");
	CHECK_INT(h.has_token_hdr, 0);
}

TEST(http_query_string_dropped)
{
	struct cg_http h = parse("GET /latest/meta-data/iam/security-credentials/r?x=1 HTTP/1.0\r\n");
	CHECK_STR(h.path, "/latest/meta-data/iam/security-credentials/r");
}

TEST(http_token_headers_case_insensitive)
{
	struct cg_http h = parse("GET /x HTTP/1.1\r\nx-aws-ec2-metadata-token: abc\r\n\r\n");
	CHECK_INT(h.has_token_hdr, 1);
	CHECK_INT(h.has_ttl_hdr, 0);
	h = parse("PUT /latest/api/token HTTP/1.1\r\nX-aws-ec2-metadata-token-ttl-seconds: 21600\r\n");
	CHECK_INT(h.has_ttl_hdr, 1);
	CHECK_INT(h.has_token_hdr, 0);   /* the TTL header is not the token header */
}

TEST(http_not_http)
{
	struct cg_http h;
	CHECK_INT(cg_parse_http("\x16\x03\x01 tls", 9, &h), -1);
	CHECK_INT(cg_parse_http("", 0, &h), -1);
	CHECK_INT(cg_parse_http(NULL, 5, &h), -1);
	CHECK_INT(cg_parse_http("get /lower HTTP/1.1", 19, &h), -1);  /* methods are upper case */
}

TEST(http_truncated_buffer)
{
	const char *s = "GET /latest/meta-data/iam/security-credentials/role HTTP/1.1";
	struct cg_http h;
	CHECK_INT(cg_parse_http(s, 30, &h), 0);       /* cut in the middle of the path */
	CHECK_STR(h.path, "/latest/meta-data/iam/secu");  /* 30 bytes = "GET " + 26 */
}

TEST(endpoints)
{
	CHECK_INT(cg_endpoint_of(htonl(0xA9FEA9FE)), EP_AWS_IMDS);
	CHECK_INT(cg_endpoint_of(htonl(0xA9FEAA02)), EP_ECS);
	CHECK_INT(cg_endpoint_of(htonl(0xA9FEAA17)), EP_EKS_POD);
	CHECK_INT(cg_endpoint_of(htonl(0x7F000001)), EP_NONE);
	uint8_t v6[16] = IP6_AWS_IMDS;
	CHECK_INT(cg_endpoint_of6(v6), EP_AWS_IMDS);
	uint8_t mapped[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254 };
	CHECK_INT(cg_endpoint_of6(mapped), EP_AWS_IMDS);
	mapped[15] = 1;
	CHECK_INT(cg_endpoint_of6(mapped), EP_NONE);
}

TEST(credential_paths)
{
	CHECK(cg_is_credential_path(EP_AWS_IMDS, "/latest/meta-data/iam/security-credentials/role"));
	CHECK(cg_is_credential_path(EP_AWS_IMDS, "/latest/meta-data/iam/security-credentials/"));
	CHECK(cg_is_credential_path(EP_AWS_IMDS, "/2021-07-15/meta-data/iam/security-credentials/r"));
	CHECK(cg_is_credential_path(EP_AWS_IMDS, "/latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance"));
	CHECK(!cg_is_credential_path(EP_AWS_IMDS, "/latest/meta-data/instance-id"));
	CHECK(!cg_is_credential_path(EP_AWS_IMDS, "/latest/meta-data/iam/info"));
	CHECK(cg_is_credential_path(EP_ECS, "/v2/credentials/0a1b"));
	CHECK(cg_is_credential_path(EP_EKS_POD, "/v1/credentials"));
	CHECK(!cg_is_credential_path(EP_EKS_POD, "/healthz"));
	CHECK(!cg_is_credential_path(EP_AWS_IMDS, ""));
}

TEST(classify_net_rules)
{
	struct cg_verdict v;
	struct cg_http cred = parse("GET /latest/meta-data/iam/security-credentials/r HTTP/1.1\r\n\r\n");
	struct cg_http cred2 = parse("GET /latest/meta-data/iam/security-credentials/r HTTP/1.1\r\n"
				     "X-aws-ec2-metadata-token: t\r\n\r\n");
	struct cg_http tok = parse("PUT /latest/api/token HTTP/1.1\r\nX-aws-ec2-metadata-token-ttl-seconds: 60\r\n");
	struct cg_http iid = parse("GET /latest/meta-data/instance-id HTTP/1.1\r\n\r\n");
	struct cg_http ud = parse("GET /latest/user-data HTTP/1.1\r\n\r\n");

	cg_classify_net(EP_AWS_IMDS, 0, 0, 0, &cred, &v);
	CHECK_STR(v.verdict, "ALERT"); CHECK_INT(v.severity, SEV_CRITICAL); CHECK_STR(v.imds_version, "v1");
	cg_classify_net(EP_AWS_IMDS, 0, 0, 0, &cred2, &v);
	CHECK_INT(v.severity, SEV_CRITICAL); CHECK_STR(v.imds_version, "v2");
	cg_classify_net(EP_AWS_IMDS, 0, 0, 0, &tok, &v);
	CHECK_INT(v.severity, SEV_MEDIUM); CHECK_STR(v.imds_version, "v2-token");
	cg_classify_net(EP_AWS_IMDS, 0, 0, 0, &iid, &v);
	CHECK_STR(v.verdict, "ALERT"); CHECK_INT(v.severity, SEV_LOW);
	cg_classify_net(EP_AWS_IMDS, 0, 0, 0, &ud, &v);
	CHECK_INT(v.severity, SEV_MEDIUM);
	/* trusted: ALLOW; trusted but tainted: critical alert */
	cg_classify_net(EP_AWS_IMDS, 0, 1, 0, &cred, &v);
	CHECK_STR(v.verdict, "ALLOW"); CHECK_INT(v.severity, SEV_INFO);
	cg_classify_net(EP_AWS_IMDS, 0, 1, 1, &cred, &v);
	CHECK_STR(v.verdict, "ALERT"); CHECK_INT(v.severity, SEV_CRITICAL);
	/* blocked wins over everything, also with no payload */
	cg_classify_net(EP_AWS_IMDS, 1, 0, 0, NULL, &v);
	CHECK_STR(v.verdict, "BLOCKED"); CHECK_INT(v.severity, SEV_CRITICAL);
	CHECK_STR(v.imds_version, "unknown");
	/* container endpoints */
	struct cg_http ecs = parse("GET /v2/credentials/abc HTTP/1.1\r\n\r\n");
	cg_classify_net(EP_ECS, 0, 0, 0, &ecs, &v);
	CHECK_INT(v.severity, SEV_CRITICAL); CHECK_STR(v.imds_version, "n/a");
	CHECK_STR(v.technique, "T1552.005");
}

TEST(classify_other_kinds)
{
	struct cg_verdict v;
	cg_classify_file(0, 0, &v);
	CHECK_STR(v.verdict, "ALERT"); CHECK_INT(v.severity, SEV_CRITICAL); CHECK_STR(v.technique, "T1552.001");
	cg_classify_file(1, 0, &v);
	CHECK_STR(v.verdict, "ALLOW");
	cg_classify_file(1, 1, &v);
	CHECK_STR(v.verdict, "ALERT");
	cg_classify_proc_env(0, 0, &v);
	CHECK_INT(v.severity, SEV_HIGH); CHECK_STR(v.technique, "T1003.007");
	cg_classify_proc_mem(0, 101, 0, &v);
	CHECK_INT(v.severity, SEV_HIGH); CHECK_STR(v.technique, "T1055.008");
	cg_classify_proc_mem(0, 257, 0, &v);
	CHECK_STR(v.technique, "T1003.007");
	cg_classify_proc_mem(0, 310, 1, &v);
	CHECK_STR(v.verdict, "TAMPER"); CHECK_INT(v.severity, SEV_CRITICAL);
	cg_classify_proc_mem(1, 101, 1, &v);
	CHECK_STR(v.verdict, "BLOCKED");
	CHECK_STR(cg_syscall_name(310), "process_vm_readv");
	CHECK_STR(cg_syscall_name(9999), "unknown");
}

TEST(classify_tamper)
{
	struct cg_verdict v;
	cg_classify_tamper(9, &v);
	CHECK_STR(v.verdict, "TAMPER"); CHECK_INT(v.severity, SEV_CRITICAL);
	cg_classify_tamper(19, &v);
	CHECK_INT(v.severity, SEV_CRITICAL);
	cg_classify_tamper(15, &v);
	CHECK_INT(v.severity, SEV_MEDIUM);
	cg_classify_tamper(10, &v);
	CHECK_INT(v.severity, SEV_LOW);
	cg_classify_tamper(0x10000 | 34, &v);
	CHECK_INT(v.severity, SEV_HIGH);
	CHECK_STR(cg_signal_name(9), "SIGKILL");
}

TEST(taint_and_names)
{
	char buf[128];
	cg_taint_reasons(TAINT_ENV | TAINT_PTRACE, buf, sizeof(buf));
	CHECK_STR(buf, "injection-environment memory-accessed-by-another-process");
	cg_taint_reasons(0, buf, sizeof(buf));
	CHECK_STR(buf, "");
	CHECK_STR(cg_severity_name(SEV_CRITICAL), "critical");
	CHECK_STR(cg_severity_name((enum cg_severity)42), "unknown");
	CHECK_STR(cg_endpoint_name(EP_ECS), "ecs-task-credentials");
}

int main(void)
{
	RUN(http_request_line);
	RUN(http_query_string_dropped);
	RUN(http_token_headers_case_insensitive);
	RUN(http_not_http);
	RUN(http_truncated_buffer);
	RUN(endpoints);
	RUN(credential_paths);
	RUN(classify_net_rules);
	RUN(classify_other_kinds);
	RUN(classify_tamper);
	RUN(taint_and_names);
	return REPORT("classify");
}
