/*
 * DHCPv6 (RFC 8415)
 */
#include <sys/types.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/random.h>

#include "ipconfig.h"
#include "netdev.h"
#include "dhcpv6_proto.h"
#include "dns.h"

#define HEADER_LEN		4
#define MSG_TYPE_OFF		0
#define TRANS_ID_OFF		1
#define OPTIONS_OFF		4

#define OPTION_HDR_LEN		4
#define OPTION_TYPE_OFF		0
#define OPTION_LEN_OFF		2

static uint8_t dhcpv6_common[] = {
	0, 0, 0, 0,		/* message type, transaction ID */
	0, DHCPV6_OPT_CLIENTID, 0, 18,
#define CLIENTID_OFF		8
	0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, DHCPV6_OPT_ELAPSED_TIME, 0, 2,
#define ELAPSED_TIME_OFF	30
	0, 0,
};

static const uint8_t dhcpv6_solicit_static_opts[] = {
	0, DHCPV6_OPT_IA_NA, 0, 12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, DHCPV6_OPT_ORO, 0, 4,
	0, DHCPV6_OPT_SOL_MAX_RT, 0, DHCPV6_OPT_INF_MAX_RT,
};

static uint8_t dhcpv6_request_static_opts[] = {
	0, DHCPV6_OPT_IA_NA, 0, 40, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	0, DHCPV6_OPT_IAADDR, 0, 24,
#define IAADDR_OFF		20
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, DHCPV6_OPT_ORO, 0, 14,
	0, DHCPV6_OPT_DNS_SERVERS, 0, DHCPV6_OPT_DOMAIN_LIST,
	0, DHCPV6_OPT_NIS_DOMAIN_NAME, 0, DHCPV6_OPT_CLIENT_FQDN,
	0, DHCPV6_OPT_OPT_BOOTFILE_URL, 0, DHCPV6_OPT_SOL_MAX_RT,
	0, DHCPV6_OPT_INF_MAX_RT,
};

static const struct sockaddr_in6 dhcpv6_remote_addr = {
	.sin6_family	= AF_INET6,
	.sin6_port	= __constant_htons(DHCPV6_REMOTE_PORT),
	/* All_DHCP_Relay_Agents_and_Servers (ff02::1:2) */
	.sin6_addr.s6_addr16 = {
		[0] = __constant_htons(0xff02),
		[6] = __constant_htons(1),
		[7] = __constant_htons(2),
	}
};

static inline uint16_t get_be16(const uint8_t *p)
{
	return p[0] << 8 | p[1];
}

static inline uint16_t get_be32(const uint8_t *p)
{
	return p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}

static inline void put_be16(uint8_t *p, uint16_t val)
{
	p[0] = val >> 8;
	p[1] = val & 0xff;
}

static inline void put_be32(uint8_t *p, uint32_t val)
{
	p[0] = val >> 24;
	p[1] = (val >> 16) & 0xff;
	p[2] = (val >> 8) & 0xff;
	p[3] = val & 0xff;
}

static uint64_t time_cs(const struct timespec *ts)
{
	return ts->tv_sec * 100 + ts->tv_nsec / 10000000;
}

int dhcpv6_open(struct netdev *dev)
{
	struct sockaddr_in6 sin6;
	int fd;

	fd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (fd == -1) {
		perror("socket");
		return -1;
	}

	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	sin6.sin6_port = htons(DHCPV6_LOCAL_PORT);
	sin6.sin6_scope_id = dev->ifindex;
	if (bind(fd, (struct sockaddr *)&sin6, sizeof(sin6))) {
		perror("bind");
		close(fd);
		return -1;
	}

	/* Generate random UUID for Client Identifier */
	if (getrandom(&dev->dhcpv6.client_uuid, sizeof(dev->dhcpv6.client_uuid),
		      0) < 0)
		return -1;
	dev->dhcpv6.client_uuid[6] = (dev->dhcpv6.client_uuid[6] & 0x0f) | 0x40;
	dev->dhcpv6.client_uuid[8] = (dev->dhcpv6.client_uuid[8] & 0x3f) | 0x80;

	dev->dhcpv6.start_time.tv_sec = (time_t)(-1);

	dev->socket = fd;
	return fd;
}

static int dhcpv6_send(struct netdev *dev, uint8_t msg_type,
		       const uint8_t *static_opts, size_t static_opt_len)
{
	struct sockaddr_in6 remote_addr = dhcpv6_remote_addr;
	uint8_t hostname_opt[OPTION_HDR_LEN + SYS_NMLN - 1];
	struct timespec now;
	uint64_t elapsed_time;
	struct iovec iov[4] = {
		{ dhcpv6_common,	sizeof(dhcpv6_common) },
		{ (void *)static_opts,	static_opt_len },
	};
	size_t iov_len = 2;
	struct msghdr msghdr = {
		.msg_name = &remote_addr,
		.msg_namelen = sizeof(remote_addr),
		.msg_iov = iov,
	};

	if (!IN6_IS_ADDR_UNSPECIFIED(&dev->ip_server.v6))
		remote_addr.sin6_addr = dev->ip_server.v6;
	remote_addr.sin6_scope_id = dev->ifindex;

	dhcpv6_common[MSG_TYPE_OFF] = msg_type;

	if (getrandom(dev->dhcpv6.trans_id, sizeof(dev->dhcpv6.trans_id), 0)
	    < 0)
		return -1;
	memcpy(dhcpv6_common + TRANS_ID_OFF, dev->dhcpv6.trans_id,
	       sizeof(dev->dhcpv6.trans_id));

	memcpy(dhcpv6_common + CLIENTID_OFF + 2, dev->dhcpv6.client_uuid,
	       sizeof(dev->dhcpv6.client_uuid));

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		return -1;
	elapsed_time = time_cs(&now) - time_cs(&dev->dhcpv6.start_time);
	put_be16(dhcpv6_common + ELAPSED_TIME_OFF,
		 elapsed_time <= 0xffff ? elapsed_time : 0xffff);

	if (msg_type == DHCPV6_REQUEST) {
		int len = get_be16(dev->dhcpv6.serverid_opt + OPTION_LEN_OFF);

		iov[iov_len].iov_base = dev->dhcpv6.serverid_opt;
		iov[iov_len].iov_len = OPTION_HDR_LEN + len;
		++iov_len;
	}

	if (dev->reqhostname[0]) {
		int len = strlen(dev->reqhostname);

		put_be16(hostname_opt + OPTION_TYPE_OFF, DHCPV6_OPT_CLIENT_FQDN);
		put_be16(hostname_opt + OPTION_LEN_OFF, len);
		memcpy(hostname_opt + OPTION_HDR_LEN, dev->reqhostname, len);
		iov[iov_len].iov_base = hostname_opt;
		iov[iov_len].iov_len = OPTION_HDR_LEN + len;
		++iov_len;
	}

	msghdr.msg_iovlen = iov_len;
	return sendmsg(dev->socket, &msghdr, 0);
}

static int dhcpv6_recv(struct netdev *dev, uint8_t msg_type)
{
	struct sockaddr_in6 sin6;
	socklen_t sin6_len = sizeof(sin6);
	uint8_t msg[1280 - 48];
	uint16_t opt_code, opt_len, sub_opt_code, sub_opt_len;
	ssize_t len, off, sub_off;
	bool clientid_match = false;
	const uint8_t *opt_val;
	const uint8_t *serverid_opt = NULL;
	const uint8_t *ia_opt = NULL;
	bool error_status = false;

	len = recvfrom(dev->socket, msg, sizeof(msg), 0,
		       (struct sockaddr *)&sin6, &sin6_len);
	if (len < 0)
		return len;

	if (len < HEADER_LEN)
		return 0;
	if (msg[MSG_TYPE_OFF] != msg_type ||
	    memcmp(msg + TRANS_ID_OFF, dev->dhcpv6.trans_id,
		   sizeof(dev->dhcpv6.trans_id))) {
		dprintf("dhcpv6: unexpected message type or wrong trans ID, ignoring\n");
		return 0;
	}

	for (off = OPTIONS_OFF;
	     off + OPTION_HDR_LEN <= len;
	     off += OPTION_HDR_LEN + opt_len) {
		opt_code = get_be16(msg + off + OPTION_TYPE_OFF);
		opt_len = get_be16(msg + off + OPTION_LEN_OFF);
		dprintf("dhcpv6: found option %d length %d\n",
			opt_code, opt_len);
		if (off + OPTION_HDR_LEN + opt_len > len) {
			dprintf("dhcpv6: option too long, ignoring\n");
			return 0;
		}
		opt_val = msg + off + OPTION_HDR_LEN;

		switch (opt_code) {
		case DHCPV6_OPT_CLIENTID:
			clientid_match =
				opt_len == 2 + sizeof(dev->dhcpv6.client_uuid) &&
				memcmp(opt_val, dhcpv6_common + CLIENTID_OFF,
				       2) == 0 &&
				memcmp(opt_val + 2, dev->dhcpv6.client_uuid,
				       sizeof(dev->dhcpv6.client_uuid)) == 0;
			break;

		case DHCPV6_OPT_SERVERID:
			if (!serverid_opt && opt_len >= 1 &&
			    OPTION_HDR_LEN + opt_len <=
			    sizeof(dev->dhcpv6.serverid_opt))
				serverid_opt = msg + off;
			break;

		case DHCPV6_OPT_IA_NA:
			for (sub_off = OPTION_HDR_LEN + 12;
			     sub_off + OPTION_HDR_LEN <= opt_len;
			     sub_off += OPTION_HDR_LEN + sub_opt_len) {
				sub_opt_code = get_be16(msg + off + sub_off);
				sub_opt_len = get_be16(msg + off + sub_off + 2);
				dprintf("dhcpv6: found sub-option %d length %d\n",
					sub_opt_code, sub_opt_len);
				if (sub_off + OPTION_HDR_LEN + sub_opt_len >
				    OPTION_HDR_LEN + opt_len) {
					dprintf("dhcpv6: sub-option too long, ignoring\n");
					return 0;
				}

				switch (sub_opt_code) {
				case DHCPV6_OPT_IAADDR:
					if (!ia_opt && sub_opt_len >= 24)
						ia_opt = msg + off + sub_off;
					break;
				case DHCPV6_OPT_STATUS_CODE:
					if (sub_opt_len >= 2 &&
					    get_be16(msg + off + sub_off +
						     OPTION_HDR_LEN) != 0)
						error_status = true;
					break;
				}
			}
			break;

		case DHCPV6_OPT_STATUS_CODE:
			if (opt_len >= 2 && get_be16(opt_val) != 0)
				error_status = true;
			break;

		case DHCPV6_OPT_DNS_SERVERS:
			if (opt_len >= sizeof(struct in6_addr))
				memcpy(&dev->ip_nameserver[0].v6, opt_val,
				       sizeof(struct in6_addr));
			if (opt_len >= 2 * sizeof(struct in6_addr))
				memcpy(&dev->ip_nameserver[1].v6,
				       opt_val + sizeof(struct in6_addr),
				       sizeof(struct in6_addr));
			break;

		case DHCPV6_OPT_DOMAIN_LIST:
			free(dev->domainsearch);
			dev->domainsearch = dns_list_decode(opt_val, opt_len,
							    NULL);
			break;

		case DHCPV6_OPT_NIS_DOMAIN_NAME:
			if (opt_len < sizeof(dev->nisdomainname)) {
				memcpy(dev->nisdomainname, opt_val, opt_len);
				dev->nisdomainname[opt_len] = 0;
			} else {
				dev->nisdomainname[0] = 0;
			}
			break;

		case DHCPV6_OPT_CLIENT_FQDN: {
			const char *dot = memchr(opt_val, '.', opt_len);
			size_t host_len, domain_len;

			if (dot) {
				host_len = dot - (const char *)opt_val;
				domain_len = opt_len - host_len - 1;
			} else {
				host_len = opt_len;
				domain_len = 0;
			}
			if (host_len < sizeof(dev->hostname)) {
				memcpy(dev->hostname, opt_val, host_len);
				dev->hostname[host_len] = 0;
			} else {
				dev->hostname[0] = 0;
			}
			if (domain_len &&
			    domain_len < sizeof(dev->dnsdomainname)) {
				memcpy(dev->dnsdomainname,
				       opt_val + host_len + 1, domain_len);
				dev->dnsdomainname[domain_len] = 0;
			} else {
				dev->dnsdomainname[0] = 0;
			}
			break;
		}

		case DHCPV6_OPT_OPT_BOOTFILE_URL:
			if (opt_len < sizeof(dev->filename)) {
				memcpy(dev->filename, opt_val, opt_len);
				dev->filename[opt_len] = 0;
			} else {
				dev->filename[0] = 0;
			}
			break;

		case DHCPV6_OPT_SOL_MAX_RT:
			/* TODO */
			break;

		case DHCPV6_OPT_INF_MAX_RT:
			/* TODO */
			break;
		}
	}

	if (!clientid_match) {
		dprintf("dhcpv6: wrong client ID, ignoring\n");
		return 0;
	}

	if (error_status) {
		dprintf("dhcpv6: error status code received, restarting\n");
		return -1;
	}

	if (serverid_opt && ia_opt) {
		dev->ipv6.prefered_lft = get_be32(ia_opt + OPTION_HDR_LEN + 16);
		dev->ipv6.valid_lft = get_be32(ia_opt + OPTION_HDR_LEN + 20);
		if (dev->ipv6.prefered_lft > dev->ipv6.valid_lft) {
			dprintf("dhcpv6: invalid lifetimes, ignoring\n");
			return 0;
		}
		memcpy(&dev->ip_addr.v6, ia_opt + OPTION_HDR_LEN,
		       sizeof(dev->ip_addr.v6));
		dev->ip_prefix_len = 128;

		opt_len = get_be16(serverid_opt + OPTION_LEN_OFF);
		memcpy(dev->dhcpv6.serverid_opt, serverid_opt,
		       OPTION_HDR_LEN + opt_len);

		dev->ip_server.v6 = sin6.sin6_addr;

		dprintf("dhcpv6: positive message received, continuing\n");
		return msg_type;
	}

	dprintf("dhcpv6: no server ID or no IA found, ignoring\n");
	return 0;
}

/*
 * Send a DHCPv6 solicit packet
 */
static int dhcpv6_send_solicit(struct netdev *dev)
{
	dprintf("-> dhcpv6 solicit\n");

	memset(&dev->ip_server.v6, 0, sizeof(dev->ip_server.v6));

	if (dev->dhcpv6.start_time.tv_sec == (time_t)(-1) &&
	    clock_gettime(CLOCK_MONOTONIC, &dev->dhcpv6.start_time))
		return -1;

	return dhcpv6_send(dev, DHCPV6_SOLICIT, dhcpv6_solicit_static_opts,
			   sizeof(dhcpv6_solicit_static_opts));
}

/*
 * Receive a DHCPv6 advertise packet
 */
static int dhcpv6_recv_advertise(struct netdev *dev)
{
	dprintf("<- dhcpv6 advertise\n");

	return dhcpv6_recv(dev, DHCPV6_ADVERTISE);
}

/*
 * Send a DHCPv6 request packet
 */
static int dhcpv6_send_request(struct netdev *dev)
{
	dprintf("-> dhcpv6 request\n");

	memcpy(dhcpv6_request_static_opts + IAADDR_OFF, &dev->ip_addr.v6,
	       sizeof(dev->ip_addr.v6));

	return dhcpv6_send(dev, DHCPV6_REQUEST, dhcpv6_request_static_opts,
			   sizeof(dhcpv6_request_static_opts));
}

/*
 * Receive a DHCPv6 reply packet
 */
static int dhcpv6_recv_reply(struct netdev *dev)
{
	dprintf("<- dhcpv6 reply\n");

	return dhcpv6_recv(dev, DHCPV6_REPLY);
}

static int dhcpv6_receive(struct state *s)
{
	struct netdev *dev = s->context;
	int handled = 1;

	if (s->state == DEVST_DHCPV6SOL) {
		s->restart_state = DEVST_DHCPV6SOL;
		switch (dhcpv6_recv_advertise(dev)) {
		case -1:
			s->state = DEVST_ERROR;
			break;
		case 0:
			handled = 0;
			break;
		case DHCPV6_ADVERTISE:	/* Advertisement received */
			s->state = DEVST_DHCPV6REQ;
			dhcpv6_send_request(dev);
			break;
		}
	} else {
		assert(s->state == DEVST_DHCPV6REQ);
		s->restart_state = DEVST_DHCPV6SOL;
		switch (dhcpv6_recv_reply(dev)) {
		case -1:	/* error */
			s->state = DEVST_ERROR;
			break;
		case 0:
			handled = 0;
			break;
		case DHCPV6_REPLY:	/* ACK received */
			s->state = DEVST_COMPLETE;
			dev->proto = PROTO_DHCPV6;
			break;
		case DHCPV6_DECLINE:	/* NAK received */
			s->state = DEVST_DHCPV6SOL;
			break;
		}
	}

	return handled;
}

static int dhcpv6_timeout(struct state *s)
{
	struct netdev *dev = s->context;

	s->restart_state = DEVST_DHCPV6SOL;
	if (s->state == DEVST_DHCPV6SOL) {
		return dhcpv6_send_solicit(dev);
	} else {
		assert(s->state == DEVST_DHCPV6REQ);
		return dhcpv6_send_request(dev);
	}
}

const struct state_ops dhcpv6_state_ops = {
	.get_fd	= state_get_netdev_socket,
#ifdef DEBUG
	.get_name = state_get_netdev_name,
#endif
	.receive = dhcpv6_receive,
	.timeout = dhcpv6_timeout,
	.complete = state_complete_netdev,
};
