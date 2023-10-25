#ifndef IPCONFIG_BOOTP_PROTO_H
#define IPCONFIG_BOOTP_PROTO_H

int bootp_parse(struct netdev *dev, struct bootp_hdr *hdr, uint8_t * exts,
		int extlen);
int bootp_init_if(struct netdev *dev);
extern const struct state_ops bootp_state_ops;

#endif /* IPCONFIG_BOOTP_PROTO_H */
