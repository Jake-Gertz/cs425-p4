#include "lab.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* ======================================================================== */
/* Byte readers                                                             */
/* ======================================================================== */

/*
 * Every multi-byte value is built one byte at a time with shifts, so the
 * byte order is a decision made here and never an accident of the machine,
 * and no read is ever unaligned. Callers check that the bytes are there.
 */

static uint16_t rd_u16_be(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[0] << 8) | (unsigned)p[1]);
}

static uint16_t rd_u16_le(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[1] << 8) | (unsigned)p[0]);
}

static uint32_t rd_u32_be(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t rd_u32_le(const uint8_t *p)
{
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[1] << 8) | (uint32_t)p[0];
}

static uint16_t rd_u16(const uint8_t *p, bool big_endian)
{
  return big_endian ? rd_u16_be(p) : rd_u16_le(p);
}

static uint32_t rd_u32(const uint8_t *p, bool big_endian)
{
  return big_endian ? rd_u32_be(p) : rd_u32_le(p);
}

/* ======================================================================== */
/* Layer 1: pcap reader                                                     */
/* ======================================================================== */

pcap_status pcap_open(pcap_reader *r, const uint8_t *data, size_t len)
{
  memset(r, 0, sizeof *r);
  r->data = data;
  r->len = len;

  // pcapng is checked first so a short pcapng file still gets the helpful
  // message, since saving as pcapng is the mistake people actually make
  if (len >= 4 && data[0] == 0x0a && data[1] == 0x0d && data[2] == 0x0d &&
      data[3] == 0x0a)
  {
    return PCAP_ERR_PCAPNG;
  }
  if (len < PCAP_FILE_HDR_LEN)
  {
    return PCAP_ERR_SHORT_HEADER;
  }

  if (rd_u32_le(data) == PCAP_MAGIC)
  {
    r->big_endian = false;
  }
  else if (rd_u32_be(data) == PCAP_MAGIC)
  {
    r->big_endian = true;
  }
  else
  {
    return PCAP_ERR_MAGIC;
  }

  r->version_major = rd_u16(data + 4, r->big_endian);
  r->version_minor = rd_u16(data + 6, r->big_endian);
  r->snaplen = rd_u32(data + 16, r->big_endian);
  r->linktype = rd_u32(data + 20, r->big_endian);

  if (r->version_major != 2)
  {
    return PCAP_ERR_VERSION;
  }
  if (r->linktype != PCAP_LINKTYPE_ETHERNET)
  {
    return PCAP_ERR_LINKTYPE;
  }

  r->offset = PCAP_FILE_HDR_LEN;
  return PCAP_OK;
}

pcap_status pcap_next(pcap_reader *r, pcap_record *rec)
{
  if (r->offset == r->len)
  {
    return PCAP_END;
  }

  // offset never passes len, so this subtraction cannot wrap
  size_t left = r->len - r->offset;
  if (left < PCAP_REC_HDR_LEN)
  {
    return PCAP_ERR_RECORD_HEADER;
  }

  const uint8_t *h = r->data + r->offset;
  rec->ts_sec = rd_u32(h, r->big_endian);
  rec->ts_usec = rd_u32(h + 4, r->big_endian);
  rec->caplen = rd_u32(h + 8, r->big_endian);
  rec->origlen = rd_u32(h + 12, r->big_endian);
  rec->data = NULL;

  if (rec->caplen > rec->origlen)
  {
    return PCAP_ERR_CAPLEN;
  }
  // compare against what is left rather than adding to offset, so a huge
  // caplen cannot overflow the sum
  if (rec->caplen > left - PCAP_REC_HDR_LEN)
  {
    return PCAP_ERR_RECORD_DATA;
  }

  rec->data = h + PCAP_REC_HDR_LEN;
  r->offset += PCAP_REC_HDR_LEN + (size_t)rec->caplen;
  r->records++;
  return PCAP_OK;
}

const char *pcap_strerror(pcap_status s)
{
  switch (s)
  {
  case PCAP_OK:
    return "ok";
  case PCAP_END:
    return "end of capture";
  case PCAP_ERR_SHORT_HEADER:
    return "file is shorter than the 24 byte pcap header";
  case PCAP_ERR_PCAPNG:
    return "this is a pcapng file, not pcap; in Wireshark use Save As "
           "\"Wireshark/tcpdump/... - pcap\"";
  case PCAP_ERR_MAGIC:
    return "not a pcap file (bad magic number)";
  case PCAP_ERR_VERSION:
    return "unsupported pcap major version (expected 2)";
  case PCAP_ERR_LINKTYPE:
    return "unsupported link type (expected 1, Ethernet)";
  case PCAP_ERR_RECORD_HEADER:
    return "record header runs past the end of the file";
  case PCAP_ERR_RECORD_DATA:
    return "record data runs past the end of the file";
  case PCAP_ERR_CAPLEN:
    return "captured length is greater than the original length";
  }
  return "unknown pcap error";
}

/* ======================================================================== */
/* Layer 2: header parsers                                                  */
/* ======================================================================== */

bool parse_ethernet(const uint8_t *buf, size_t len, eth_header *out)
{
  if (len < ETH_HDR_LEN)
  {
    return false;
  }
  memcpy(out->dst, buf, 6);
  memcpy(out->src, buf + 6, 6);
  out->ethertype = rd_u16_be(buf + 12);
  return true;
}

bool parse_arp(const uint8_t *buf, size_t len, arp_header *out)
{
  if (len < ARP_LEN)
  {
    return false;
  }
  out->htype = rd_u16_be(buf);
  out->ptype = rd_u16_be(buf + 2);
  out->hlen = buf[4];
  out->plen = buf[5];
  out->op = rd_u16_be(buf + 6);
  if (out->htype != 1 || out->ptype != ETHERTYPE_IPV4 || out->hlen != 6 ||
      out->plen != 4)
  {
    return false;
  }
  memcpy(out->sha, buf + 8, 6);
  memcpy(out->spa, buf + 14, 4);
  memcpy(out->tha, buf + 18, 6);
  memcpy(out->tpa, buf + 24, 4);
  return true;
}

bool parse_ipv4(const uint8_t *buf, size_t len, bool snapped, ipv4_header *out)
{
  if (len < IPV4_MIN_HDR_LEN)
  {
    return false;
  }
  out->version = (uint8_t)(buf[0] >> 4);
  out->ihl = (uint8_t)(buf[0] & 0x0f);
  if (out->version != 4 || out->ihl < 5)
  {
    return false;
  }
  out->header_len = (size_t)out->ihl * 4;
  if (out->header_len > len)
  {
    return false;
  }

  out->total_len = rd_u16_be(buf + 2);
  if (out->total_len < out->header_len)
  {
    return false;
  }
  // a total length past the captured bytes is only legal when the capture
  // itself cut the frame short
  if (out->total_len > len && !snapped)
  {
    return false;
  }

  out->id = rd_u16_be(buf + 4);
  out->df = (buf[6] & 0x40) != 0;
  out->mf = (buf[6] & 0x20) != 0;
  out->frag_offset = (uint16_t)(rd_u16_be(buf + 6) & 0x1fff);
  out->ttl = buf[8];
  out->protocol = buf[9];
  out->checksum = rd_u16_be(buf + 10);
  memcpy(out->src, buf + 12, 4);
  memcpy(out->dst, buf + 16, 4);
  return true;
}

bool parse_tcp(const uint8_t *buf, size_t len, tcp_header *out)
{
  if (len < TCP_MIN_HDR_LEN)
  {
    return false;
  }
  out->data_offset = (uint8_t)(buf[12] >> 4);
  if (out->data_offset < 5)
  {
    return false;
  }
  out->header_len = (size_t)out->data_offset * 4;
  if (out->header_len > len)
  {
    return false;
  }
  out->src_port = rd_u16_be(buf);
  out->dst_port = rd_u16_be(buf + 2);
  out->seq = rd_u32_be(buf + 4);
  out->ack = rd_u32_be(buf + 8);
  out->flags = buf[13];
  out->window = rd_u16_be(buf + 14);
  out->checksum = rd_u16_be(buf + 16);
  out->urgent = rd_u16_be(buf + 18);
  return true;
}

bool parse_udp(const uint8_t *buf, size_t len, size_t ip_payload_len,
               udp_header *out)
{
  if (len < UDP_HDR_LEN)
  {
    return false;
  }
  out->src_port = rd_u16_be(buf);
  out->dst_port = rd_u16_be(buf + 2);
  out->length = rd_u16_be(buf + 4);
  out->checksum = rd_u16_be(buf + 6);
  if (out->length < UDP_HDR_LEN || out->length > ip_payload_len)
  {
    return false;
  }
  return true;
}

uint32_t cksum_add(uint32_t sum, const uint8_t *buf, size_t len)
{
  size_t i = 0;
  for (; i + 1 < len; i += 2)
  {
    sum += rd_u16_be(buf + i);
  }
  // an odd trailing byte is the high half of a word padded with zero
  if (i < len)
  {
    sum += (uint32_t)buf[i] << 8;
  }
  return sum;
}

uint16_t cksum_finish(uint32_t sum)
{
  // a single fold can carry again, so keep folding until it stops
  while (sum >> 16)
  {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return (uint16_t)(~sum & 0xffffu);
}

bool ipv4_header_cksum_ok(const uint8_t *buf, size_t len)
{
  return cksum_finish(cksum_add(0, buf, len)) == 0;
}

uint16_t transport_cksum(const ipv4_header *ip, const uint8_t *seg,
                         size_t seg_len)
{
  uint8_t pseudo[12];
  memcpy(pseudo, ip->src, 4);
  memcpy(pseudo + 4, ip->dst, 4);
  pseudo[8] = 0;
  pseudo[9] = ip->protocol;
  pseudo[10] = (uint8_t)((seg_len >> 8) & 0xff);
  pseudo[11] = (uint8_t)(seg_len & 0xff);

  uint32_t sum = cksum_add(0, pseudo, sizeof pseudo);
  sum = cksum_add(sum, seg, seg_len);
  return cksum_finish(sum);
}

void format_mac(const uint8_t mac[6], char *out, size_t out_len)
{
  snprintf(out, out_len, "%02x:%02x:%02x:%02x:%02x:%02x", (unsigned)mac[0],
           (unsigned)mac[1], (unsigned)mac[2], (unsigned)mac[3],
           (unsigned)mac[4], (unsigned)mac[5]);
}

void format_ipv4(const uint8_t ip[4], char *out, size_t out_len)
{
  snprintf(out, out_len, "%u.%u.%u.%u", (unsigned)ip[0], (unsigned)ip[1],
           (unsigned)ip[2], (unsigned)ip[3]);
}

void format_tcp_flags(uint8_t flags, char *out, size_t out_len)
{
  static const struct
  {
    uint8_t bit;
    char letter;
  } order[] = {
      {TCP_FLAG_FIN, 'F'}, {TCP_FLAG_SYN, 'S'}, {TCP_FLAG_RST, 'R'},
      {TCP_FLAG_PSH, 'P'}, {TCP_FLAG_URG, 'U'}, {TCP_FLAG_ECE, 'E'},
      {TCP_FLAG_CWR, 'W'},
  };

  char tmp[TCP_FLAGS_STR_LEN];
  size_t n = 0;
  for (size_t i = 0; i < sizeof order / sizeof order[0]; i++)
  {
    if (flags & order[i].bit)
    {
      tmp[n++] = order[i].letter;
    }
  }
  if (flags & TCP_FLAG_ACK)
  {
    tmp[n++] = '.';
  }
  tmp[n] = '\0';

  snprintf(out, out_len, "%s", n == 0 ? "none" : tmp);
}

/* ======================================================================== */
/* Layer 3: decoding and reporting                                          */
/* ======================================================================== */

static void decode_arp(const uint8_t *buf, size_t len, char *line,
                       size_t line_len)
{
  arp_header arp;
  if (!parse_arp(buf, len, &arp))
  {
    snprintf(line, line_len, "malformed ARP");
    return;
  }

  char spa[IPV4_STR_LEN];
  char tpa[IPV4_STR_LEN];
  char sha[MAC_STR_LEN];
  format_ipv4(arp.spa, spa, sizeof spa);
  format_ipv4(arp.tpa, tpa, sizeof tpa);
  format_mac(arp.sha, sha, sizeof sha);

  if (arp.op == 1)
  {
    snprintf(line, line_len, "ARP request who-has %s tell %s", tpa, spa);
  }
  else if (arp.op == 2)
  {
    snprintf(line, line_len, "ARP reply %s is-at %s", spa, sha);
  }
  else
  {
    snprintf(line, line_len, "ARP op=%u", (unsigned)arp.op);
  }
}

static void fill_obs(flow_obs *obs, const ipv4_header *ip, uint16_t sport,
                     uint16_t dport)
{
  obs->valid = true;
  obs->proto = ip->protocol;
  memcpy(obs->src, ip->src, 4);
  memcpy(obs->dst, ip->dst, 4);
  obs->sport = sport;
  obs->dport = dport;
}

/*
 * seg holds avail captured bytes of a segment whose length according to the
 * IPv4 header is seg_len. avail never counts Ethernet padding.
 */
static void decode_tcp(const ipv4_header *ip, const uint8_t *seg, size_t avail,
                       size_t seg_len, const char *src, const char *dst,
                       char *line, size_t line_len, flow_obs *obs)
{
  tcp_header tcp;
  if (!parse_tcp(seg, avail, &tcp))
  {
    snprintf(line, line_len, "malformed TCP");
    return;
  }

  const char *status;
  if (avail < seg_len)
  {
    status = "partial";
  }
  else
  {
    status = transport_cksum(ip, seg, seg_len) == 0 ? "ok" : "bad";
  }

  char flags[TCP_FLAGS_STR_LEN];
  format_tcp_flags(tcp.flags, flags, sizeof flags);

  // parse_tcp guarantees header_len <= avail <= seg_len
  snprintf(line, line_len,
           "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32
           " win=%u len=%zu cksum=%s",
           src, (unsigned)tcp.src_port, dst, (unsigned)tcp.dst_port, flags,
           tcp.seq, tcp.ack, (unsigned)tcp.window, seg_len - tcp.header_len,
           status);
  fill_obs(obs, ip, tcp.src_port, tcp.dst_port);
}

static void decode_udp(const ipv4_header *ip, const uint8_t *seg, size_t avail,
                       size_t seg_len, const char *src, const char *dst,
                       char *line, size_t line_len, flow_obs *obs)
{
  udp_header udp;
  if (!parse_udp(seg, avail, seg_len, &udp))
  {
    snprintf(line, line_len, "malformed UDP");
    return;
  }

  const char *status;
  if (udp.checksum == 0)
  {
    status = "none";
  }
  else if (avail < udp.length)
  {
    status = "partial";
  }
  else
  {
    status = transport_cksum(ip, seg, udp.length) == 0 ? "ok" : "bad";
  }

  snprintf(line, line_len, "UDP %s:%u > %s:%u len=%u cksum=%s", src,
           (unsigned)udp.src_port, dst, (unsigned)udp.dst_port,
           (unsigned)udp.length - UDP_HDR_LEN, status);
  fill_obs(obs, ip, udp.src_port, udp.dst_port);
}

static void decode_ipv4(const uint8_t *buf, size_t len, bool snapped,
                        char *line, size_t line_len, flow_obs *obs)
{
  ipv4_header ip;
  if (!parse_ipv4(buf, len, snapped, &ip))
  {
    snprintf(line, line_len, "malformed IPv4");
    return;
  }

  char src[IPV4_STR_LEN];
  char dst[IPV4_STR_LEN];
  format_ipv4(ip.src, src, sizeof src);
  format_ipv4(ip.dst, dst, sizeof dst);
  unsigned proto = ip.protocol;

  if (!ipv4_header_cksum_ok(buf, ip.header_len))
  {
    snprintf(line, line_len, "IPv4 %s > %s proto=%u bad-header-cksum", src,
             dst, proto);
    return;
  }
  if (ip.mf || ip.frag_offset != 0)
  {
    snprintf(line, line_len, "IPv4 %s > %s proto=%u fragment", src, dst,
             proto);
    return;
  }
  if (proto != IPPROTO_NUM_TCP && proto != IPPROTO_NUM_UDP)
  {
    snprintf(line, line_len, "IPv4 %s > %s proto=%u", src, dst, proto);
    return;
  }

  // the transport header starts IHL * 4 bytes in, and bytes past the total
  // length are Ethernet padding
  const uint8_t *seg = buf + ip.header_len;
  size_t seg_len = (size_t)ip.total_len - ip.header_len;
  size_t avail = len - ip.header_len;
  if (avail > seg_len)
  {
    avail = seg_len;
  }

  if (proto == IPPROTO_NUM_TCP)
  {
    decode_tcp(&ip, seg, avail, seg_len, src, dst, line, line_len, obs);
  }
  else
  {
    decode_udp(&ip, seg, avail, seg_len, src, dst, line, line_len, obs);
  }
}

void decode_frame(const uint8_t *frame, size_t caplen, uint32_t origlen,
                  char *line, size_t line_len, flow_obs *obs)
{
  memset(obs, 0, sizeof *obs);

  eth_header eth;
  if (!parse_ethernet(frame, caplen, &eth))
  {
    snprintf(line, line_len, "malformed Ethernet");
    return;
  }

  const uint8_t *payload = frame + ETH_HDR_LEN;
  size_t payload_len = caplen - ETH_HDR_LEN;

  if (eth.ethertype == ETHERTYPE_ARP)
  {
    decode_arp(payload, payload_len, line, line_len);
  }
  else if (eth.ethertype == ETHERTYPE_IPV4)
  {
    decode_ipv4(payload, payload_len, caplen < origlen, line, line_len, obs);
  }
  else
  {
    snprintf(line, line_len, "Ethernet type=0x%04x", (unsigned)eth.ethertype);
  }
}

void format_elapsed(uint32_t sec0, uint32_t usec0, uint32_t sec, uint32_t usec,
                    char *out, size_t out_len)
{
  // integer microseconds, so there is no floating point rounding
  int64_t us = ((int64_t)sec - (int64_t)sec0) * 1000000 +
               ((int64_t)usec - (int64_t)usec0);
  const char *sign = "";
  if (us < 0)
  {
    sign = "-";
    us = -us;
  }
  snprintf(out, out_len, "%s%" PRId64 ".%06" PRId64, sign, us / 1000000,
           us % 1000000);
}

void flow_table_init(flow_table *t)
{
  t->items = NULL;
  t->count = 0;
  t->cap = 0;
}

static bool same_endpoint(const uint8_t a_ip[4], uint16_t a_port,
                          const uint8_t b_ip[4], uint16_t b_port)
{
  return a_port == b_port && memcmp(a_ip, b_ip, 4) == 0;
}

bool flow_table_add(flow_table *t, const flow_obs *obs, uint32_t origlen)
{
  for (size_t i = 0; i < t->count; i++)
  {
    flow *f = &t->items[i];
    if (f->proto != obs->proto)
    {
      continue;
    }
    bool forward = same_endpoint(f->a_ip, f->a_port, obs->src, obs->sport) &&
                   same_endpoint(f->b_ip, f->b_port, obs->dst, obs->dport);
    bool reverse = same_endpoint(f->a_ip, f->a_port, obs->dst, obs->dport) &&
                   same_endpoint(f->b_ip, f->b_port, obs->src, obs->sport);
    if (forward || reverse)
    {
      f->packets++;
      f->bytes += origlen;
      return true;
    }
  }

  if (t->count == t->cap)
  {
    size_t new_cap = t->cap == 0 ? 8 : t->cap * 2;
    flow *items = realloc(t->items, new_cap * sizeof *items);
    if (items == NULL) // GCOVR_EXCL_START
    {
      return false; // realloc failed, the table is left as it was
    } // GCOVR_EXCL_STOP
    t->items = items;
    t->cap = new_cap;
  }

  flow *f = &t->items[t->count++];
  f->proto = obs->proto;
  memcpy(f->a_ip, obs->src, 4);
  memcpy(f->b_ip, obs->dst, 4);
  f->a_port = obs->sport;
  f->b_port = obs->dport;
  f->packets = 1;
  f->bytes = origlen;
  return true;
}

void flow_table_print(const flow_table *t, FILE *out)
{
  for (size_t i = 0; i < t->count; i++)
  {
    const flow *f = &t->items[i];
    char a[IPV4_STR_LEN];
    char b[IPV4_STR_LEN];
    format_ipv4(f->a_ip, a, sizeof a);
    format_ipv4(f->b_ip, b, sizeof b);
    fprintf(out, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
            f->proto == IPPROTO_NUM_TCP ? "TCP" : "UDP", a,
            (unsigned)f->a_port, b, (unsigned)f->b_port, f->packets,
            f->bytes);
  }
}

void flow_table_free(flow_table *t)
{
  free(t->items);
  flow_table_init(t);
}

int run_report(const uint8_t *data, size_t len, bool summary_only, FILE *out,
               FILE *err)
{
  pcap_reader r;
  pcap_status st = pcap_open(&r, data, len);
  if (st != PCAP_OK)
  {
    fprintf(err, "myapp: file header: %s\n", pcap_strerror(st));
    return 2;
  }

  flow_table flows;
  flow_table_init(&flows);

  pcap_record rec;
  uint32_t sec0 = 0;
  uint32_t usec0 = 0;
  while ((st = pcap_next(&r, &rec)) == PCAP_OK)
  {
    if (r.records == 1)
    {
      sec0 = rec.ts_sec;
      usec0 = rec.ts_usec;
    }

    char line[LINE_LEN];
    flow_obs obs;
    decode_frame(rec.data, rec.caplen, rec.origlen, line, sizeof line, &obs);

    if (!summary_only)
    {
      char elapsed[ELAPSED_STR_LEN];
      format_elapsed(sec0, usec0, rec.ts_sec, rec.ts_usec, elapsed,
                     sizeof elapsed);
      fprintf(out, "%" PRIu32 " %s %s\n", r.records, elapsed, line);
    }

    if (obs.valid && !flow_table_add(&flows, &obs, rec.origlen))
    { // GCOVR_EXCL_START
      fprintf(err, "myapp: out of memory\n");
      flow_table_free(&flows);
      return 2;
    } // GCOVR_EXCL_STOP
  }

  if (st != PCAP_END)
  {
    // the bad record is the one after the last record handed out
    fprintf(err, "myapp: frame %" PRIu32 ": %s\n", r.records + 1,
            pcap_strerror(st));
    flow_table_free(&flows);
    return 2;
  }

  if (!summary_only)
  {
    fputc('\n', out);
  }
  flow_table_print(&flows, out);
  flow_table_free(&flows);
  return 0;
}
