#ifndef IPCONFIG_SLAAC_PROTO_H
#define IPCONFIG_SLAAC_PROTO_H

struct slaac_state;

struct slaac_state *slaac_open(void);
void slaac_add_dev(struct slaac_state *, struct netdev *);
extern const struct state_ops slaac_dev_state_ops;
extern const struct state_ops slaac_nl_state_ops;

#endif /* IPCONFIG_SLAAC_PROTO_H */
