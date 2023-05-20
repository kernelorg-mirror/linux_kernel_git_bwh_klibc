/*
 * inet/inet_ntop.c
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in6.h>

const char *inet_ntop(int af, const void *cp, char *buf, size_t len)
{
	size_t xlen;

	switch (af) {
	case AF_INET:
		{
			const uint8_t *bp = (const uint8_t *)
				&((const struct in_addr *)cp)->s_addr;

			xlen = snprintf(buf, len, "%u.%u.%u.%u",
					bp[0], bp[1], bp[2], bp[3]);
		}
		break;

	case AF_INET6:
		{
			const struct in6_addr *s = (const struct in6_addr *)cp;
			bool dcolon_used = false;
			size_t i;

			xlen = 0;
			i = 0;
			do {
				if (!dcolon_used && i < 7 &&
				    s->s6_addr16[i] == 0 &&
				    s->s6_addr16[i + 1] == 0) {
					do
						++i;
					while (i < 8 && s->s6_addr16[i] == 0);
					xlen += snprintf(
						buf + xlen, len - xlen, "%s",
						i == 8 ? "::" : ":");
					dcolon_used = true;
				} else {
					xlen += snprintf(
						buf + xlen, len - xlen, "%s%x",
						i == 0 ? "" : ":",
						ntohs(s->s6_addr16[i]));
					++i;
				}
			} while (i < 8 && xlen < len);
		}
		break;

	default:
		errno = EAFNOSUPPORT;
		return NULL;
	}

	if (xlen >= len) {
		errno = ENOSPC;
		return NULL;
	}

	return buf;
}
