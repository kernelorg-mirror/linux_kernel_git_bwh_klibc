/*
 * netinet/in.h
 */

#ifndef _NETINET_IN_H
#define _NETINET_IN_H

#include <sys/types.h>
#include <klibc/extern.h>
#include <stdint.h>
#include <endian.h>		/* Must be included *before* <linux/in.h> */
#include <sys/socket.h>		/* Must be included *before* <linux/in.h> */
#include <linux/in.h>

#ifndef htons
# define htons(x)	__cpu_to_be16(x)
#endif
#ifndef ntohs
# define ntohs(x)	__be16_to_cpu(x)
#endif
#ifndef htonl
# define htonl(x)	__cpu_to_be32(x)
#endif
#ifndef ntohl
# define ntohl(x)	__be32_to_cpu(x)
#endif
#ifndef htonq
# define htonq(x)	__cpu_to_be64(x)
#endif
#ifndef ntohq
# define ntohq(x)	__be64_to_cpu(x)
#endif

#define IPPORT_RESERVED	1024

#define INET_ADDRSTRLEN 16
#define INET6_ADDRSTRLEN 46

#define IN6_ARE_ADDR_EQUAL(a, b)					\
	(memcmp(&(a)->s6_addr[0], &(b)->s6_addr[0], sizeof(struct in6_addr)) == 0)
#define IN6_IS_ADDR_UNSPECIFIED(a)				\
	((a)->s6_addr32[0] == 0 && (a)->s6_addr32[1] == 0 &&	\
	 (a)->s6_addr32[2] == 0 && (a)->s6_addr32[3] == 0)
#define IN6_IS_ADDR_LOOPBACK(a)					\
	((a)->s6_addr32[0] == 0 && (a)->s6_addr32[1] == 0 &&	\
	 (a)->s6_addr32[2] == 0 && (a)->s6_addr32[3] == ntohl(1))
#define IN6_IS_ADDR_V4COMPAT(a)					\
	((a)->s6_addr32[0] == 0 && (a)->s6_addr32[1] == 0 &&	\
	 (a)->s6_addr32[2] == 0 && (a)->s6_addr32[3] != 0 &&	\
	 (a)->s6_addr32[3] != ntohl(1))
#define IN6_IS_ADDR_V4MAPPED(a)					\
	((a)->s6_addr32[0] == 0 && (a)->s6_addr32[1] == 0 &&	\
	 (a)->s6_addr32[2] == ntohl(0x0000ffff))
#define IN6_IS_ADDR_LINKLOCAL(a)	\
	(((a)->s6_addr[0] == 0xfe) && (((a)->s6_addr[1] & 0xc0) == 0x80))
#define IN6_IS_ADDR_SITELOCAL(a)	\
	(((a)->s6_addr[0] == 0xfe) && (((a)->s6_addr[1] & 0xc0) == 0xc0))

__extern int bindresvport(int sd, struct sockaddr_in *sin);

#endif				/* _NETINET_IN_H */
