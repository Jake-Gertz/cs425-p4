#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

/* ======================================================================== */
/* Fixtures                                                                 */
/* ======================================================================== */

/* Frames copied byte for byte from the course captures. */

/* day-in-the-life.pcap frame 6 */
static const uint8_t ARP_REQUEST[42] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x00, 0x16,
    0x3e, 0x1a, 0x2b, 0x3c, 0x44, 0x55, 0x02, 0x65, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x44, 0x55, 0x02, 0x01};

/* day-in-the-life.pcap frame 7, padded to 60 bytes */
static const uint8_t ARP_REPLY[60] = {
    0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f,
    0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02, 0x00, 0x22,
    0x5f, 0x4d, 0x5e, 0x6f, 0x44, 0x55, 0x02, 0x01, 0x00, 0x16, 0x3e, 0x1a,
    0x2b, 0x3c, 0x44, 0x55, 0x02, 0x65};

/* malformed.pcap frame 22: 10.0.0.1:5000 > 10.0.0.2:80 SYN */
static const uint8_t TCP_SYN[54] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06,
    0x66, 0xc7, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
    0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02,
    0x04, 0x00, 0x84, 0x07, 0x00, 0x00};

/* day-in-the-life.pcap frame 10: SYN with 12 bytes of TCP options */
static const uint8_t TCP_SYN_OPTIONS[66] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x34, 0x8a, 0x3e, 0x40, 0x00, 0x40, 0x06,
    0x7f, 0x79, 0x44, 0x55, 0x02, 0x65, 0x40, 0xe9, 0xa9, 0x69, 0xc0, 0x00,
    0x00, 0x50, 0xba, 0x6f, 0x38, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x80, 0x02,
    0xfa, 0xf0, 0x90, 0x47, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4, 0x01, 0x03,
    0x03, 0x07, 0x01, 0x01, 0x04, 0x02};

/* day-in-the-life.pcap frame 14: an ACK padded to 60 bytes */
static const uint8_t TCP_PADDED[60] = {
    0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x1f, 0x02, 0x40, 0x00, 0x76, 0x06,
    0xb4, 0xc1, 0x40, 0xe9, 0xa9, 0x69, 0x44, 0x55, 0x02, 0x65, 0x00, 0x50,
    0xc0, 0x00, 0x84, 0x0d, 0x58, 0xe2, 0xba, 0x6f, 0x38, 0x5a, 0x50, 0x10,
    0x04, 0x1a, 0xea, 0xa3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

/* malformed.pcap frame 16 with a legal UDP length: "hello" */
static const uint8_t UDP_HELLO[47] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
    0x66, 0xc3, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
    0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f};

/* day-in-the-life.pcap frame 23: IHL 7 (IPv4 options), traceroute probe */
static const uint8_t UDP_IP_OPTIONS[82] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x08, 0x00, 0x47, 0x00, 0x00, 0x44, 0x41, 0xaa, 0x00, 0x00, 0x01, 0x11,
    0x39, 0xec, 0x44, 0x55, 0x02, 0x65, 0x40, 0xe9, 0xa9, 0x69, 0x07, 0x07,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1, 0x79, 0x82, 0x9a, 0x00, 0x28,
    0xb5, 0x78, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55,
    0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f};

#define IP_OFF ETH_HDR_LEN

/* Recomputes the IPv4 header checksum after a test edits the header. */
static void fix_ipv4_cksum(uint8_t *frame)
{
  uint8_t *ip = frame + IP_OFF;
  size_t hl = (size_t)(ip[0] & 0x0f) * 4;
  ip[10] = 0;
  ip[11] = 0;
  uint16_t c = cksum_finish(cksum_add(0, ip, hl));
  ip[10] = (uint8_t)(c >> 8);
  ip[11] = (uint8_t)(c & 0xff);
}

/* Recomputes the TCP or UDP checksum after a test edits the segment. */
static void fix_l4_cksum(uint8_t *frame, size_t frame_len)
{
  ipv4_header ip;
  TEST_ASSERT_TRUE(parse_ipv4(frame + IP_OFF, frame_len - IP_OFF, false, &ip));
  uint8_t *seg = frame + IP_OFF + ip.header_len;
  size_t len = ip.total_len - ip.header_len;
  size_t off = ip.protocol == IPPROTO_NUM_TCP ? 16 : 6;
  seg[off] = 0;
  seg[off + 1] = 0;
  uint16_t c = transport_cksum(&ip, seg, len);
  seg[off] = (uint8_t)(c >> 8);
  seg[off + 1] = (uint8_t)(c & 0xff);
}

static void expect_line(const uint8_t *frame, size_t caplen, uint32_t origlen,
                        const char *expected)
{
  char line[LINE_LEN];
  flow_obs obs;
  decode_frame(frame, caplen, origlen, line, sizeof line, &obs);
  TEST_ASSERT_EQUAL_STRING(expected, line);
}

/* Builds a pcap file in memory in either byte order. */
typedef struct
{
  uint8_t buf[8192];
  size_t len;
  bool be;
} pcap_buf;

static void put_u16(pcap_buf *b, uint16_t v)
{
  if (b->be)
  {
    b->buf[b->len++] = (uint8_t)(v >> 8);
    b->buf[b->len++] = (uint8_t)(v & 0xff);
  }
  else
  {
    b->buf[b->len++] = (uint8_t)(v & 0xff);
    b->buf[b->len++] = (uint8_t)(v >> 8);
  }
}

static void put_u32(pcap_buf *b, uint32_t v)
{
  if (b->be)
  {
    put_u16(b, (uint16_t)(v >> 16));
    put_u16(b, (uint16_t)(v & 0xffff));
  }
  else
  {
    put_u16(b, (uint16_t)(v & 0xffff));
    put_u16(b, (uint16_t)(v >> 16));
  }
}

static void pb_header(pcap_buf *b, bool be, uint16_t major, uint32_t linktype)
{
  b->len = 0;
  b->be = be;
  put_u32(b, PCAP_MAGIC);
  put_u16(b, major);
  put_u16(b, 4);
  put_u32(b, 0);
  put_u32(b, 0);
  put_u32(b, 65535);
  put_u32(b, linktype);
}

static void pb_init(pcap_buf *b, bool be)
{
  pb_header(b, be, 2, PCAP_LINKTYPE_ETHERNET);
}

static void pb_record_header(pcap_buf *b, uint32_t sec, uint32_t usec,
                             uint32_t caplen, uint32_t origlen)
{
  put_u32(b, sec);
  put_u32(b, usec);
  put_u32(b, caplen);
  put_u32(b, origlen);
}

static void pb_add(pcap_buf *b, uint32_t sec, uint32_t usec,
                   const uint8_t *frame, uint32_t caplen, uint32_t origlen)
{
  pb_record_header(b, sec, usec, caplen, origlen);
  memcpy(b->buf + b->len, frame, caplen);
  b->len += caplen;
}

/* Reads everything written to a tmpfile() back as a string. */
static char *slurp(FILE *f)
{
  fflush(f);
  long size = ftell(f);
  TEST_ASSERT_TRUE(size >= 0);
  rewind(f);
  char *s = malloc((size_t)size + 1);
  TEST_ASSERT_NOT_NULL(s);
  size_t n = fread(s, 1, (size_t)size, f);
  s[n] = '\0';
  return s;
}

/* Loads a capture from the repository root, where make check runs. */
static uint8_t *load_file(const char *path, size_t *len)
{
  FILE *f = fopen(path, "rb");
  TEST_ASSERT_NOT_NULL_MESSAGE(f, path);
  fseek(f, 0, SEEK_END);
  long size = ftell(f);
  rewind(f);
  uint8_t *data = malloc((size_t)size + 1);
  TEST_ASSERT_NOT_NULL(data);
  *len = fread(data, 1, (size_t)size, f);
  fclose(f);
  return data;
}

/* Runs a capture file through run_report and returns stdout as a string. */
static char *report_file(const char *path, bool summary_only, int *status,
                         char **err_text)
{
  size_t len;
  uint8_t *data = load_file(path, &len);
  FILE *out = tmpfile();
  FILE *err = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(err);
  *status = run_report(data, len, summary_only, out, err);
  char *text = slurp(out);
  *err_text = slurp(err);
  fclose(out);
  fclose(err);
  free(data);
  return text;
}

void setUp(void)
{
}

void tearDown(void)
{
}

/* ======================================================================== */
/* Layer 1: pcap reader                                                     */
/* ======================================================================== */

static void check_one_record_file(bool be)
{
  pcap_buf b;
  pb_init(&b, be);
  pb_add(&b, 100, 250, TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN);

  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL(be, r.big_endian);
  TEST_ASSERT_EQUAL_UINT16(2, r.version_major);
  TEST_ASSERT_EQUAL_UINT16(4, r.version_minor);
  TEST_ASSERT_EQUAL_UINT32(65535, r.snaplen);
  TEST_ASSERT_EQUAL_UINT32(1, r.linktype);

  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(100, rec.ts_sec);
  TEST_ASSERT_EQUAL_UINT32(250, rec.ts_usec);
  TEST_ASSERT_EQUAL_UINT32(54, rec.caplen);
  TEST_ASSERT_EQUAL_UINT32(54, rec.origlen);
  TEST_ASSERT_EQUAL_MEMORY(TCP_SYN, rec.data, sizeof TCP_SYN);
  TEST_ASSERT_EQUAL_UINT32(1, r.records);
  TEST_ASSERT_EQUAL_INT(PCAP_END, pcap_next(&r, &rec));
}

void test_pcap_little_endian(void)
{
  check_one_record_file(false);
}

void test_pcap_big_endian(void)
{
  check_one_record_file(true);
}

void test_pcap_cut_inside_file_header(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b.buf, 7));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b.buf, 23));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b.buf, 3));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, NULL, 0));
}

void test_pcap_pcapng(void)
{
  uint8_t ng[28] = {0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0x00, 0x00, 0x00};
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_PCAPNG, pcap_open(&r, ng, sizeof ng));
  // a pcapng file cut short still gets the pcapng message
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_PCAPNG, pcap_open(&r, ng, 4));
  // only the full four byte pattern means pcapng
  ng[3] = 0x0b;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_MAGIC, pcap_open(&r, ng, sizeof ng));
  ng[2] = 0x0b;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_MAGIC, pcap_open(&r, ng, sizeof ng));
  ng[1] = 0x0b;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_MAGIC, pcap_open(&r, ng, sizeof ng));
}

void test_pcap_bad_magic(void)
{
  pcap_buf b;
  pb_init(&b, false);
  b.buf[0] = 0xd5;
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_MAGIC, pcap_open(&r, b.buf, b.len));
}

void test_pcap_bad_version(void)
{
  pcap_buf b;
  pb_header(&b, true, 3, PCAP_LINKTYPE_ETHERNET);
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_VERSION, pcap_open(&r, b.buf, b.len));
}

void test_pcap_bad_linktype(void)
{
  pcap_buf b;
  pb_header(&b, false, 2, 101);
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_LINKTYPE, pcap_open(&r, b.buf, b.len));
}

void test_pcap_no_records(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL_INT(PCAP_END, pcap_next(&r, &rec));
}

void test_pcap_cut_inside_record_header(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pb_add(&b, 1, 0, TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN);
  size_t one_record = b.len;
  pb_record_header(&b, 2, 0, 54, 54);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, one_record + 10));
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_RECORD_HEADER, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(1, r.records);
}

void test_pcap_cut_inside_record_data(void)
{
  pcap_buf b;
  pb_init(&b, true);
  pb_add(&b, 1, 0, TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len - 1));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(0, r.records);
}

void test_pcap_huge_caplen_does_not_wrap(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pb_record_header(&b, 1, 0, 0xffffffffu, 0xffffffffu);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
}

void test_pcap_caplen_greater_than_origlen(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pb_add(&b, 1, 0, TCP_SYN, sizeof TCP_SYN, 40);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_CAPLEN, pcap_next(&r, &rec));
}

void test_pcap_strerror(void)
{
  TEST_ASSERT_EQUAL_STRING("ok", pcap_strerror(PCAP_OK));
  TEST_ASSERT_EQUAL_STRING("end of capture", pcap_strerror(PCAP_END));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_SHORT_HEADER), "24"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_PCAPNG), "pcapng"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_MAGIC), "magic"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_VERSION), "version"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_LINKTYPE), "link"));
  TEST_ASSERT_NOT_NULL(
      strstr(pcap_strerror(PCAP_ERR_RECORD_HEADER), "record header"));
  TEST_ASSERT_NOT_NULL(
      strstr(pcap_strerror(PCAP_ERR_RECORD_DATA), "record data"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_CAPLEN), "captured"));
  TEST_ASSERT_EQUAL_STRING("unknown pcap error",
                           pcap_strerror((pcap_status)99));
}

/* ======================================================================== */
/* Layer 2: header parsers                                                  */
/* ======================================================================== */

void test_parse_ethernet(void)
{
  eth_header eth;
  TEST_ASSERT_TRUE(parse_ethernet(TCP_SYN, 14, &eth));
  TEST_ASSERT_EQUAL_HEX16(0x0800, eth.ethertype);
  const uint8_t dst[6] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
  const uint8_t src[6] = {0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c};
  TEST_ASSERT_EQUAL_MEMORY(dst, eth.dst, 6);
  TEST_ASSERT_EQUAL_MEMORY(src, eth.src, 6);
  TEST_ASSERT_FALSE(parse_ethernet(TCP_SYN, 13, &eth));
  TEST_ASSERT_FALSE(parse_ethernet(NULL, 0, &eth));
}

void test_parse_arp(void)
{
  arp_header arp;
  TEST_ASSERT_TRUE(parse_arp(ARP_REQUEST + 14, 28, &arp));
  TEST_ASSERT_EQUAL_UINT16(1, arp.op);
  const uint8_t spa[4] = {68, 85, 2, 101};
  const uint8_t tpa[4] = {68, 85, 2, 1};
  TEST_ASSERT_EQUAL_MEMORY(spa, arp.spa, 4);
  TEST_ASSERT_EQUAL_MEMORY(tpa, arp.tpa, 4);
  TEST_ASSERT_EQUAL_MEMORY(ARP_REQUEST + 22, arp.sha, 6);
  TEST_ASSERT_EQUAL_MEMORY(ARP_REQUEST + 32, arp.tha, 6);
}

void test_parse_arp_malformed(void)
{
  arp_header arp;
  uint8_t b[28];

  TEST_ASSERT_FALSE(parse_arp(ARP_REQUEST + 14, 27, &arp));

  memcpy(b, ARP_REQUEST + 14, sizeof b);
  b[1] = 6; // hardware type 6 (IEEE 802)
  TEST_ASSERT_FALSE(parse_arp(b, sizeof b, &arp));

  memcpy(b, ARP_REQUEST + 14, sizeof b);
  b[2] = 0x86; // protocol type 0x86dd
  b[3] = 0xdd;
  TEST_ASSERT_FALSE(parse_arp(b, sizeof b, &arp));

  memcpy(b, ARP_REQUEST + 14, sizeof b);
  b[4] = 8; // hardware address length 8
  TEST_ASSERT_FALSE(parse_arp(b, sizeof b, &arp));

  memcpy(b, ARP_REQUEST + 14, sizeof b);
  b[5] = 16; // protocol address length 16
  TEST_ASSERT_FALSE(parse_arp(b, sizeof b, &arp));
}

void test_parse_ipv4(void)
{
  ipv4_header ip;
  TEST_ASSERT_TRUE(parse_ipv4(TCP_SYN_OPTIONS + IP_OFF, 52, false, &ip));
  TEST_ASSERT_EQUAL_UINT8(4, ip.version);
  TEST_ASSERT_EQUAL_UINT8(5, ip.ihl);
  TEST_ASSERT_EQUAL_size_t(20, ip.header_len);
  TEST_ASSERT_EQUAL_UINT16(52, ip.total_len);
  TEST_ASSERT_EQUAL_HEX16(0x8a3e, ip.id);
  TEST_ASSERT_TRUE(ip.df);
  TEST_ASSERT_FALSE(ip.mf);
  TEST_ASSERT_EQUAL_UINT16(0, ip.frag_offset);
  TEST_ASSERT_EQUAL_UINT8(64, ip.ttl);
  TEST_ASSERT_EQUAL_UINT8(6, ip.protocol);
  TEST_ASSERT_EQUAL_HEX16(0x7f79, ip.checksum);
  const uint8_t src[4] = {68, 85, 2, 101};
  const uint8_t dst[4] = {64, 233, 169, 105};
  TEST_ASSERT_EQUAL_MEMORY(src, ip.src, 4);
  TEST_ASSERT_EQUAL_MEMORY(dst, ip.dst, 4);
}

void test_parse_ipv4_with_options(void)
{
  ipv4_header ip;
  TEST_ASSERT_TRUE(parse_ipv4(UDP_IP_OPTIONS + IP_OFF, 68, false, &ip));
  TEST_ASSERT_EQUAL_UINT8(7, ip.ihl);
  TEST_ASSERT_EQUAL_size_t(28, ip.header_len);
  TEST_ASSERT_EQUAL_UINT8(1, ip.ttl);
  TEST_ASSERT_TRUE(ipv4_header_cksum_ok(UDP_IP_OPTIONS + IP_OFF, 28));
}

void test_parse_ipv4_fragment_fields(void)
{
  uint8_t f[sizeof UDP_HELLO];
  ipv4_header ip;

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 6] = 0x20; // more fragments
  TEST_ASSERT_TRUE(parse_ipv4(f + IP_OFF, 33, false, &ip));
  TEST_ASSERT_TRUE(ip.mf);
  TEST_ASSERT_FALSE(ip.df);
  TEST_ASSERT_EQUAL_UINT16(0, ip.frag_offset);

  f[IP_OFF + 6] = 0x1f; // offset bits only, all set
  f[IP_OFF + 7] = 0xff;
  TEST_ASSERT_TRUE(parse_ipv4(f + IP_OFF, 33, false, &ip));
  TEST_ASSERT_FALSE(ip.mf);
  TEST_ASSERT_EQUAL_UINT16(0x1fff, ip.frag_offset);
}

void test_parse_ipv4_malformed(void)
{
  ipv4_header ip;
  uint8_t b[33];

  // fewer than 20 bytes
  TEST_ASSERT_FALSE(parse_ipv4(UDP_HELLO + IP_OFF, 19, false, &ip));

  // version 6
  memcpy(b, UDP_HELLO + IP_OFF, sizeof b);
  b[0] = 0x65;
  TEST_ASSERT_FALSE(parse_ipv4(b, sizeof b, false, &ip));

  // IHL under 5
  memcpy(b, UDP_HELLO + IP_OFF, sizeof b);
  b[0] = 0x44;
  TEST_ASSERT_FALSE(parse_ipv4(b, sizeof b, false, &ip));

  // IHL 15 (60 bytes) runs past the captured bytes
  memcpy(b, UDP_HELLO + IP_OFF, sizeof b);
  b[0] = 0x4f;
  TEST_ASSERT_FALSE(parse_ipv4(b, sizeof b, false, &ip));

  // total length shorter than the header
  memcpy(b, UDP_HELLO + IP_OFF, sizeof b);
  b[2] = 0x00;
  b[3] = 0x10;
  TEST_ASSERT_FALSE(parse_ipv4(b, sizeof b, false, &ip));
}

void test_parse_ipv4_total_length_and_snaplen(void)
{
  ipv4_header ip;
  // total length 33 with only 25 bytes captured: malformed on a full frame,
  // legal when the snaplen cut the frame short
  TEST_ASSERT_FALSE(parse_ipv4(UDP_HELLO + IP_OFF, 25, false, &ip));
  TEST_ASSERT_TRUE(parse_ipv4(UDP_HELLO + IP_OFF, 25, true, &ip));
  TEST_ASSERT_EQUAL_UINT16(33, ip.total_len);
}

void test_parse_tcp(void)
{
  tcp_header tcp;
  TEST_ASSERT_TRUE(parse_tcp(TCP_SYN_OPTIONS + 34, 32, &tcp));
  TEST_ASSERT_EQUAL_UINT16(49152, tcp.src_port);
  TEST_ASSERT_EQUAL_UINT16(80, tcp.dst_port);
  TEST_ASSERT_EQUAL_UINT32(3127851020u, tcp.seq);
  TEST_ASSERT_EQUAL_UINT32(0, tcp.ack);
  TEST_ASSERT_EQUAL_UINT8(8, tcp.data_offset);
  TEST_ASSERT_EQUAL_size_t(32, tcp.header_len);
  TEST_ASSERT_EQUAL_HEX8(TCP_FLAG_SYN, tcp.flags);
  TEST_ASSERT_EQUAL_UINT16(64240, tcp.window);
  TEST_ASSERT_EQUAL_HEX16(0x9047, tcp.checksum);
  TEST_ASSERT_EQUAL_UINT16(0, tcp.urgent);
}

void test_parse_tcp_malformed(void)
{
  tcp_header tcp;
  uint8_t b[20];

  // fewer than 20 bytes
  TEST_ASSERT_FALSE(parse_tcp(TCP_SYN + 34, 19, &tcp));

  // data offset under 5
  memcpy(b, TCP_SYN + 34, sizeof b);
  b[12] = 0x40;
  TEST_ASSERT_FALSE(parse_tcp(b, sizeof b, &tcp));

  // data offset 15 (60 bytes) runs past the 20 bytes there
  b[12] = 0xf0;
  TEST_ASSERT_FALSE(parse_tcp(b, sizeof b, &tcp));

  // options cut off: 32 byte header with only 31 bytes
  TEST_ASSERT_FALSE(parse_tcp(TCP_SYN_OPTIONS + 34, 31, &tcp));
}

void test_parse_udp(void)
{
  udp_header udp;
  TEST_ASSERT_TRUE(parse_udp(UDP_HELLO + 34, 13, 13, &udp));
  TEST_ASSERT_EQUAL_UINT16(5000, udp.src_port);
  TEST_ASSERT_EQUAL_UINT16(6000, udp.dst_port);
  TEST_ASSERT_EQUAL_UINT16(13, udp.length);
  TEST_ASSERT_EQUAL_HEX16(0x7d07, udp.checksum);
  // a UDP length shorter than the IPv4 payload is legal
  TEST_ASSERT_TRUE(parse_udp(UDP_HELLO + 34, 13, 20, &udp));
}

void test_parse_udp_malformed(void)
{
  udp_header udp;
  uint8_t b[13];

  // fewer than 8 bytes
  TEST_ASSERT_FALSE(parse_udp(UDP_HELLO + 34, 7, 13, &udp));

  // UDP length under 8
  memcpy(b, UDP_HELLO + 34, sizeof b);
  b[5] = 4;
  TEST_ASSERT_FALSE(parse_udp(b, sizeof b, 13, &udp));

  // UDP length longer than the IPv4 payload
  b[5] = 200;
  TEST_ASSERT_FALSE(parse_udp(b, sizeof b, 13, &udp));
  TEST_ASSERT_FALSE(parse_udp(UDP_HELLO + 34, 13, 12, &udp));
}

void test_cksum_rfc1071_example(void)
{
  // the worked example in RFC 1071 section 3
  const uint8_t b[8] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  uint32_t sum = cksum_add(0, b, sizeof b);
  TEST_ASSERT_EQUAL_HEX32(0x2ddf0, sum);
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~0xddf2u, cksum_finish(sum));
}

void test_cksum_odd_length(void)
{
  // the odd byte is the high half of a word: 0x0102 + 0x0300
  const uint8_t b[3] = {0x01, 0x02, 0x03};
  TEST_ASSERT_EQUAL_HEX32(0x0402, cksum_add(0, b, sizeof b));
  TEST_ASSERT_EQUAL_HEX16(0xfbfd, cksum_finish(cksum_add(0, b, sizeof b)));
  const uint8_t one[1] = {0xab};
  TEST_ASSERT_EQUAL_HEX32(0xab00, cksum_add(0, one, 1));
  TEST_ASSERT_EQUAL_HEX32(7, cksum_add(7, NULL, 0));
}

void test_cksum_carries_more_than_once(void)
{
  // 0xffff + 0xffff + 0x0001 = 0x1ffff; one fold gives 0x10000, which carries
  // again to 0x0001
  const uint8_t b[6] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x01};
  uint32_t sum = cksum_add(0, b, sizeof b);
  TEST_ASSERT_EQUAL_HEX32(0x1ffff, sum);
  TEST_ASSERT_EQUAL_HEX16(0xfffe, cksum_finish(sum));
  TEST_ASSERT_EQUAL_HEX16(0xffff, cksum_finish(0));
  TEST_ASSERT_EQUAL_HEX16(0x0000, cksum_finish(0xffff));
}

void test_ipv4_header_cksum_ok(void)
{
  TEST_ASSERT_TRUE(ipv4_header_cksum_ok(TCP_SYN + IP_OFF, 20));
  uint8_t b[20];
  memcpy(b, TCP_SYN + IP_OFF, sizeof b);
  b[8] = 0x3f; // change the TTL without fixing the checksum
  TEST_ASSERT_FALSE(ipv4_header_cksum_ok(b, sizeof b));
}

void test_transport_cksum(void)
{
  ipv4_header ip;

  TEST_ASSERT_TRUE(parse_ipv4(TCP_SYN_OPTIONS + IP_OFF, 52, false, &ip));
  TEST_ASSERT_EQUAL_HEX16(0, transport_cksum(&ip, TCP_SYN_OPTIONS + 34, 32));

  TEST_ASSERT_TRUE(parse_ipv4(UDP_HELLO + IP_OFF, 33, false, &ip));
  // 13 bytes: the checksum runs over an odd number of bytes
  TEST_ASSERT_EQUAL_HEX16(0, transport_cksum(&ip, UDP_HELLO + 34, 13));

  uint8_t seg[13];
  memcpy(seg, UDP_HELLO + 34, sizeof seg);
  seg[12] = 'O';
  TEST_ASSERT_NOT_EQUAL(0, transport_cksum(&ip, seg, sizeof seg));
}

void test_format_mac(void)
{
  char s[MAC_STR_LEN];
  const uint8_t mac[6] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
  format_mac(mac, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:5e:6f", s);
  const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  format_mac(bcast, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("ff:ff:ff:ff:ff:ff", s);
}

void test_format_ipv4(void)
{
  char s[IPV4_STR_LEN];
  const uint8_t zero[4] = {0, 0, 0, 0};
  const uint8_t bcast[4] = {255, 255, 255, 255};
  const uint8_t host[4] = {68, 85, 2, 101};
  format_ipv4(zero, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("0.0.0.0", s);
  format_ipv4(bcast, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", s);
  format_ipv4(host, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("68.85.2.101", s);
}

void test_format_tcp_flags(void)
{
  char s[TCP_FLAGS_STR_LEN];
  format_tcp_flags(0, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("none", s);
  format_tcp_flags(TCP_FLAG_SYN, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("S", s);
  format_tcp_flags(TCP_FLAG_SYN | TCP_FLAG_ACK, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("S.", s);
  format_tcp_flags(TCP_FLAG_ACK, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING(".", s);
  format_tcp_flags(TCP_FLAG_PSH | TCP_FLAG_ACK, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("P.", s);
  format_tcp_flags(TCP_FLAG_FIN | TCP_FLAG_ACK, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("F.", s);
  format_tcp_flags(TCP_FLAG_RST, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("R", s);
  format_tcp_flags(TCP_FLAG_URG, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("U", s);
  format_tcp_flags(TCP_FLAG_ECE, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("E", s);
  format_tcp_flags(TCP_FLAG_CWR, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("W", s);
  format_tcp_flags(0xff, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", s);
}

/* ======================================================================== */
/* Layer 3: decode_frame                                                    */
/* ======================================================================== */

void test_decode_ethernet(void)
{
  expect_line(TCP_SYN, 13, 13, "malformed Ethernet");

  uint8_t f[60] = {0};
  f[12] = 0x86;
  f[13] = 0xdd;
  expect_line(f, sizeof f, sizeof f, "Ethernet type=0x86dd");
  f[12] = 0x00;
  f[13] = 0x26;
  expect_line(f, sizeof f, sizeof f, "Ethernet type=0x0026");
}

void test_decode_arp(void)
{
  expect_line(ARP_REQUEST, sizeof ARP_REQUEST, sizeof ARP_REQUEST,
              "ARP request who-has 68.85.2.1 tell 68.85.2.101");
  expect_line(ARP_REPLY, sizeof ARP_REPLY, sizeof ARP_REPLY,
              "ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f");

  uint8_t f[sizeof ARP_REQUEST];
  memcpy(f, ARP_REQUEST, sizeof f);
  f[21] = 3;
  expect_line(f, sizeof f, sizeof f, "ARP op=3");

  expect_line(ARP_REQUEST, 41, 41, "malformed ARP");
  f[18] = 8; // hardware address length 8
  expect_line(f, sizeof f, sizeof f, "malformed ARP");
}

void test_decode_ipv4_lines(void)
{
  uint8_t f[sizeof UDP_HELLO];

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF] = 0x65;
  expect_line(f, sizeof f, sizeof f, "malformed IPv4");

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 11] ^= 0x01; // break the header checksum
  expect_line(f, sizeof f, sizeof f,
              "IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum");

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 6] = 0x20; // more fragments
  fix_ipv4_cksum(f);
  expect_line(f, sizeof f, sizeof f,
              "IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment");

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 7] = 0xb9; // fragment offset
  fix_ipv4_cksum(f);
  expect_line(f, sizeof f, sizeof f,
              "IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment");

  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 9] = 1; // ICMP
  fix_ipv4_cksum(f);
  expect_line(f, sizeof f, sizeof f, "IPv4 10.0.0.1 > 10.0.0.2 proto=1");

  // the header checksum is checked before the fragment fields
  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 6] = 0x20;
  expect_line(f, sizeof f, sizeof f,
              "IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum");
}

void test_decode_tcp(void)
{
  expect_line(TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN,
              "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 "
              "len=0 cksum=ok");
  expect_line(TCP_SYN_OPTIONS, sizeof TCP_SYN_OPTIONS, sizeof TCP_SYN_OPTIONS,
              "TCP 68.85.2.101:49152 > 64.233.169.105:80 [S] seq=3127851020 "
              "ack=0 win=64240 len=0 cksum=ok");
}

void test_decode_tcp_padding_is_not_payload(void)
{
  // a 60 byte frame with 6 bytes of Ethernet padding has no payload
  expect_line(TCP_PADDED, sizeof TCP_PADDED, sizeof TCP_PADDED,
              "TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] seq=2215467234 "
              "ack=3127851098 win=1050 len=0 cksum=ok");
}

void test_decode_tcp_no_flags(void)
{
  uint8_t f[sizeof TCP_SYN];
  memcpy(f, TCP_SYN, sizeof f);
  f[34 + 13] = 0;
  fix_l4_cksum(f, sizeof f);
  expect_line(f, sizeof f, sizeof f,
              "TCP 10.0.0.1:5000 > 10.0.0.2:80 [none] seq=1 ack=0 win=1024 "
              "len=0 cksum=ok");
}

void test_decode_tcp_bad_and_partial(void)
{
  // the SYN with 4 bytes of payload added
  uint8_t f[sizeof TCP_SYN + 4];
  memcpy(f, TCP_SYN, sizeof TCP_SYN);
  memcpy(f + sizeof TCP_SYN, "data", 4);
  f[IP_OFF + 3] = 44; // total length 40 + 4
  fix_ipv4_cksum(f);
  fix_l4_cksum(f, sizeof f);
  expect_line(f, sizeof f, sizeof f,
              "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 "
              "len=4 cksum=ok");

  // cut by the snaplen: the length still comes from the headers
  expect_line(f, sizeof f - 2, sizeof f,
              "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 "
              "len=4 cksum=partial");

  f[sizeof f - 1] ^= 0xff;
  expect_line(f, sizeof f, sizeof f,
              "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 "
              "len=4 cksum=bad");
}

void test_decode_tcp_malformed(void)
{
  uint8_t f[sizeof TCP_SYN];

  memcpy(f, TCP_SYN, sizeof f);
  f[34 + 12] = 0x40; // data offset 4
  expect_line(f, sizeof f, sizeof f, "malformed TCP");

  f[34 + 12] = 0xf0; // data offset 15
  expect_line(f, sizeof f, sizeof f, "malformed TCP");

  // total length 30 leaves only 10 bytes of segment
  memcpy(f, TCP_SYN, sizeof f);
  f[IP_OFF + 3] = 30;
  fix_ipv4_cksum(f);
  expect_line(f, 44, 44, "malformed TCP");

  // snaplen cut inside the TCP header
  expect_line(TCP_SYN, 40, sizeof TCP_SYN, "malformed TCP");
}

void test_decode_udp(void)
{
  expect_line(UDP_HELLO, sizeof UDP_HELLO, sizeof UDP_HELLO,
              "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok");

  // IHL 7: the UDP header starts 28 bytes into the datagram
  expect_line(UDP_IP_OPTIONS, sizeof UDP_IP_OPTIONS, sizeof UDP_IP_OPTIONS,
              "UDP 68.85.2.101:41337 > 64.233.169.105:33434 len=32 cksum=ok");

  uint8_t f[sizeof UDP_HELLO];
  memcpy(f, UDP_HELLO, sizeof f);
  f[40] = 0;
  f[41] = 0;
  expect_line(f, sizeof f, sizeof f,
              "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=none");

  memcpy(f, UDP_HELLO, sizeof f);
  f[46] = 'O';
  expect_line(f, sizeof f, sizeof f,
              "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=bad");

  expect_line(UDP_HELLO, 44, sizeof UDP_HELLO,
              "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=partial");
}

void test_decode_udp_with_padding(void)
{
  // the same datagram padded out to the 60 byte Ethernet minimum
  uint8_t f[60] = {0};
  memcpy(f, UDP_HELLO, sizeof UDP_HELLO);
  expect_line(f, sizeof f, sizeof f,
              "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok");
}

void test_decode_udp_malformed(void)
{
  uint8_t f[sizeof UDP_HELLO];

  memcpy(f, UDP_HELLO, sizeof f);
  f[39] = 4; // UDP length 4
  expect_line(f, sizeof f, sizeof f, "malformed UDP");

  f[39] = 200; // UDP length past the IPv4 payload
  expect_line(f, sizeof f, sizeof f, "malformed UDP");

  // total length 25 leaves only 5 bytes of datagram
  memcpy(f, UDP_HELLO, sizeof f);
  f[IP_OFF + 3] = 25;
  fix_ipv4_cksum(f);
  expect_line(f, 39, 39, "malformed UDP");
}

void test_decode_frame_flow_obs(void)
{
  char line[LINE_LEN];
  flow_obs obs;

  decode_frame(TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN, line, sizeof line,
               &obs);
  TEST_ASSERT_TRUE(obs.valid);
  TEST_ASSERT_EQUAL_UINT8(6, obs.proto);
  TEST_ASSERT_EQUAL_UINT16(5000, obs.sport);
  TEST_ASSERT_EQUAL_UINT16(80, obs.dport);
  const uint8_t src[4] = {10, 0, 0, 1};
  const uint8_t dst[4] = {10, 0, 0, 2};
  TEST_ASSERT_EQUAL_MEMORY(src, obs.src, 4);
  TEST_ASSERT_EQUAL_MEMORY(dst, obs.dst, 4);

  decode_frame(UDP_HELLO, sizeof UDP_HELLO, sizeof UDP_HELLO, line,
               sizeof line, &obs);
  TEST_ASSERT_TRUE(obs.valid);
  TEST_ASSERT_EQUAL_UINT8(17, obs.proto);

  // frames without a TCP or UDP line are not flows
  decode_frame(ARP_REQUEST, sizeof ARP_REQUEST, sizeof ARP_REQUEST, line,
               sizeof line, &obs);
  TEST_ASSERT_FALSE(obs.valid);
  decode_frame(TCP_SYN, 40, sizeof TCP_SYN, line, sizeof line, &obs);
  TEST_ASSERT_FALSE(obs.valid);
}

/* ======================================================================== */
/* Layer 3: time, flows and the report                                      */
/* ======================================================================== */

void test_format_elapsed(void)
{
  char s[ELAPSED_STR_LEN];
  format_elapsed(1791129600, 0, 1791129600, 0, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("0.000000", s);
  format_elapsed(1791129600, 0, 1791129600, 21101, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("0.021101", s);
  format_elapsed(1791129600, 0, 1791129601, 205236, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("1.205236", s);
  // the microseconds borrow from the seconds
  format_elapsed(10, 900000, 11, 100000, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("0.200000", s);
  // a frame stamped before the first one
  format_elapsed(10, 500, 10, 0, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("-0.000500", s);
  format_elapsed(12, 0, 10, 250000, s, sizeof s);
  TEST_ASSERT_EQUAL_STRING("-1.750000", s);
}

static flow_obs make_obs(uint8_t proto, uint8_t s_last, uint16_t sport,
                         uint8_t d_last, uint16_t dport)
{
  flow_obs o;
  memset(&o, 0, sizeof o);
  o.valid = true;
  o.proto = proto;
  o.src[0] = 10;
  o.src[3] = s_last;
  o.dst[0] = 10;
  o.dst[3] = d_last;
  o.sport = sport;
  o.dport = dport;
  return o;
}

void test_flow_table_both_directions(void)
{
  flow_table t;
  flow_table_init(&t);
  TEST_ASSERT_EQUAL_size_t(0, t.count);

  flow_obs ab = make_obs(6, 1, 5000, 2, 80);
  flow_obs ba = make_obs(6, 2, 80, 1, 5000);
  TEST_ASSERT_TRUE(flow_table_add(&t, &ab, 54));
  TEST_ASSERT_TRUE(flow_table_add(&t, &ba, 60));
  TEST_ASSERT_TRUE(flow_table_add(&t, &ab, 100));

  TEST_ASSERT_EQUAL_size_t(1, t.count);
  TEST_ASSERT_EQUAL_UINT64(3, t.items[0].packets);
  TEST_ASSERT_EQUAL_UINT64(214, t.items[0].bytes);
  // side A is the source of the first packet
  TEST_ASSERT_EQUAL_UINT8(1, t.items[0].a_ip[3]);
  TEST_ASSERT_EQUAL_UINT16(5000, t.items[0].a_port);

  flow_table_free(&t);
  TEST_ASSERT_NULL(t.items);
  TEST_ASSERT_EQUAL_size_t(0, t.count);
}

void test_flow_table_keeps_flows_apart(void)
{
  flow_table t;
  flow_table_init(&t);

  flow_obs tcp = make_obs(6, 1, 5000, 2, 80);
  flow_obs udp = make_obs(17, 1, 5000, 2, 80);
  flow_obs other_port = make_obs(6, 1, 5001, 2, 80);
  flow_obs other_host = make_obs(6, 3, 5000, 2, 80);
  flow_obs half_match = make_obs(6, 2, 80, 1, 5001);
  TEST_ASSERT_TRUE(flow_table_add(&t, &tcp, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &udp, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &other_port, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &other_host, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &half_match, 1));
  TEST_ASSERT_EQUAL_size_t(4, t.count);
  TEST_ASSERT_EQUAL_UINT64(2, t.items[2].packets);

  flow_table_free(&t);
}

void test_flow_table_grows(void)
{
  flow_table t;
  flow_table_init(&t);
  for (uint16_t i = 0; i < 20; i++)
  {
    flow_obs o = make_obs(17, 1, (uint16_t)(1000 + i), 2, 53);
    TEST_ASSERT_TRUE(flow_table_add(&t, &o, 100));
  }
  TEST_ASSERT_EQUAL_size_t(20, t.count);
  TEST_ASSERT_TRUE(t.cap >= 20);
  TEST_ASSERT_EQUAL_UINT16(1019, t.items[19].a_port);
  flow_table_free(&t);
}

void test_flow_table_print(void)
{
  flow_table t;
  flow_table_init(&t);
  flow_obs udp = make_obs(17, 1, 5000, 2, 6000);
  flow_obs tcp = make_obs(6, 1, 5000, 2, 80);
  TEST_ASSERT_TRUE(flow_table_add(&t, &udp, 47));
  TEST_ASSERT_TRUE(flow_table_add(&t, &tcp, 54));

  FILE *out = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  flow_table_print(&t, out);
  char *text = slurp(out);
  TEST_ASSERT_EQUAL_STRING(
      "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n"
      "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n",
      text);
  free(text);
  fclose(out);
  flow_table_free(&t);
}

static void build_small_capture(pcap_buf *b, bool be)
{
  pb_init(b, be);
  pb_add(b, 1000, 500000, TCP_SYN, sizeof TCP_SYN, sizeof TCP_SYN);
  pb_add(b, 1000, 600000, ARP_REQUEST, sizeof ARP_REQUEST,
         sizeof ARP_REQUEST);
  pb_add(b, 1001, 100000, UDP_HELLO, sizeof UDP_HELLO, sizeof UDP_HELLO);
}

static const char SMALL_REPORT[] =
    "1 0.000000 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 "
    "len=0 cksum=ok\n"
    "2 0.100000 ARP request who-has 68.85.2.1 tell 68.85.2.101\n"
    "3 0.600000 UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok\n"
    "\n"
    "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n"
    "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n";

static void check_report(const pcap_buf *b, bool summary_only,
                         int expected_status, const char *expected_out,
                         const char *expected_err)
{
  FILE *out = tmpfile();
  FILE *err = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(err);
  TEST_ASSERT_EQUAL_INT(expected_status,
                        run_report(b->buf, b->len, summary_only, out, err));
  char *out_text = slurp(out);
  char *err_text = slurp(err);
  TEST_ASSERT_EQUAL_STRING(expected_out, out_text);
  TEST_ASSERT_EQUAL_STRING(expected_err, err_text);
  free(out_text);
  free(err_text);
  fclose(out);
  fclose(err);
}

void test_run_report(void)
{
  pcap_buf b;
  build_small_capture(&b, false);
  check_report(&b, false, 0, SMALL_REPORT, "");
  build_small_capture(&b, true);
  check_report(&b, false, 0, SMALL_REPORT, "");
}

void test_run_report_summary_only(void)
{
  pcap_buf b;
  build_small_capture(&b, false);
  check_report(&b, true, 0,
               "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n"
               "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n",
               "");
}

void test_run_report_empty_capture(void)
{
  pcap_buf b;
  pb_init(&b, false);
  check_report(&b, false, 0, "\n", "");
}

void test_run_report_truncated_record(void)
{
  pcap_buf b;
  build_small_capture(&b, false);
  b.len -= 10;
  // frames before the problem are printed, then no summary
  check_report(
      &b, false, 2,
      "1 0.000000 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 "
      "win=1024 len=0 cksum=ok\n"
      "2 0.100000 ARP request who-has 68.85.2.1 tell 68.85.2.101\n",
      "myapp: frame 3: record data runs past the end of the file\n");
  check_report(&b, true, 2, "",
               "myapp: frame 3: record data runs past the end of the file\n");
}

void test_run_report_bad_file_header(void)
{
  pcap_buf b;
  pb_header(&b, false, 2, 101);
  check_report(&b, false, 2, "",
               "myapp: file header: unsupported link type (expected 1, "
               "Ethernet)\n");
}

/* ======================================================================== */
/* The course captures                                                      */
/* ======================================================================== */

static const char DAY_FLOWS[] =
    "UDP 0.0.0.0:68 <> 255.255.255.255:67 packets=2 bytes=684\n"
    "UDP 68.85.2.1:67 <> 255.255.255.255:68 packets=2 bytes=684\n"
    "UDP 68.85.2.101:51334 <> 68.87.71.226:53 packets=2 bytes=164\n"
    "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=13 bytes=4403\n"
    "UDP 68.85.2.101:41337 <> 64.233.169.105:33434 packets=1 bytes=82\n";

void test_capture_malformed_matches_expected(void)
{
  int status;
  char *err;
  char *out = report_file("malformed.pcap", false, &status, &err);
  size_t len;
  char *expected = (char *)load_file("malformed.txt", &len);
  expected[len] = '\0';

  TEST_ASSERT_EQUAL_INT(0, status);
  TEST_ASSERT_EQUAL_STRING(expected, out);
  TEST_ASSERT_EQUAL_STRING("", err);
  free(expected);
  free(out);
  free(err);
}

void test_capture_byte_orders_match(void)
{
  int s_le;
  int s_be;
  char *e_le;
  char *e_be;
  char *le = report_file("day-in-the-life.pcap", false, &s_le, &e_le);
  char *be = report_file("day-in-the-life-be.pcap", false, &s_be, &e_be);

  TEST_ASSERT_EQUAL_INT(0, s_le);
  TEST_ASSERT_EQUAL_INT(0, s_be);
  TEST_ASSERT_EQUAL_STRING(le, be);
  // spot checks against the stretch of the HTTP exchange in the assignment
  TEST_ASSERT_NOT_NULL(strstr(le, "7 0.021101 ARP reply 68.85.2.1 is-at "
                                  "00:22:5f:4d:5e:6f\n"));
  TEST_ASSERT_NOT_NULL(
      strstr(le, "13 0.068790 TCP 68.85.2.101:49152 > 64.233.169.105:80 [P.] "
                 "seq=3127851021 ack=2215467234 win=502 len=77 cksum=ok\n"));
  TEST_ASSERT_NOT_NULL(strstr(le, DAY_FLOWS));
  free(le);
  free(be);
  free(e_le);
  free(e_be);
}

void test_capture_summary_only(void)
{
  int status;
  char *err;
  char *out = report_file("day-in-the-life.pcap", true, &status, &err);
  TEST_ASSERT_EQUAL_INT(0, status);
  TEST_ASSERT_EQUAL_STRING(DAY_FLOWS, out);
  free(out);
  free(err);
}

void test_capture_snaplen(void)
{
  int status;
  char *err;
  char *out = report_file("snaplen.pcap", true, &status, &err);
  // original lengths, so the flows match the full capture exactly
  TEST_ASSERT_EQUAL_INT(0, status);
  TEST_ASSERT_EQUAL_STRING(DAY_FLOWS, out);
  free(out);
  free(err);

  out = report_file("snaplen.pcap", false, &status, &err);
  TEST_ASSERT_NOT_NULL(
      strstr(out, "15 0.097004 TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] "
                  "seq=2215467234 ack=3127851098 win=1050 len=1460 "
                  "cksum=partial\n"));
  free(out);
  free(err);
}

void test_capture_truncated(void)
{
  int status;
  char *err;
  char *out = report_file("truncated.pcap", false, &status, &err);
  TEST_ASSERT_EQUAL_INT(2, status);
  TEST_ASSERT_EQUAL_STRING(
      "myapp: frame 13: record data runs past the end of the file\n", err);

  // twelve frame lines and nothing after them
  size_t lines = 0;
  for (const char *p = out; *p; p++)
  {
    lines += *p == '\n';
  }
  TEST_ASSERT_EQUAL_size_t(12, lines);
  TEST_ASSERT_NULL(strstr(out, "packets="));
  free(out);
  free(err);
}

int main(void)
{
  UNITY_BEGIN();
  RUN_TEST(test_pcap_little_endian);
  RUN_TEST(test_pcap_big_endian);
  RUN_TEST(test_pcap_cut_inside_file_header);
  RUN_TEST(test_pcap_pcapng);
  RUN_TEST(test_pcap_bad_magic);
  RUN_TEST(test_pcap_bad_version);
  RUN_TEST(test_pcap_bad_linktype);
  RUN_TEST(test_pcap_no_records);
  RUN_TEST(test_pcap_cut_inside_record_header);
  RUN_TEST(test_pcap_cut_inside_record_data);
  RUN_TEST(test_pcap_huge_caplen_does_not_wrap);
  RUN_TEST(test_pcap_caplen_greater_than_origlen);
  RUN_TEST(test_pcap_strerror);

  RUN_TEST(test_parse_ethernet);
  RUN_TEST(test_parse_arp);
  RUN_TEST(test_parse_arp_malformed);
  RUN_TEST(test_parse_ipv4);
  RUN_TEST(test_parse_ipv4_with_options);
  RUN_TEST(test_parse_ipv4_fragment_fields);
  RUN_TEST(test_parse_ipv4_malformed);
  RUN_TEST(test_parse_ipv4_total_length_and_snaplen);
  RUN_TEST(test_parse_tcp);
  RUN_TEST(test_parse_tcp_malformed);
  RUN_TEST(test_parse_udp);
  RUN_TEST(test_parse_udp_malformed);
  RUN_TEST(test_cksum_rfc1071_example);
  RUN_TEST(test_cksum_odd_length);
  RUN_TEST(test_cksum_carries_more_than_once);
  RUN_TEST(test_ipv4_header_cksum_ok);
  RUN_TEST(test_transport_cksum);
  RUN_TEST(test_format_mac);
  RUN_TEST(test_format_ipv4);
  RUN_TEST(test_format_tcp_flags);

  RUN_TEST(test_decode_ethernet);
  RUN_TEST(test_decode_arp);
  RUN_TEST(test_decode_ipv4_lines);
  RUN_TEST(test_decode_tcp);
  RUN_TEST(test_decode_tcp_padding_is_not_payload);
  RUN_TEST(test_decode_tcp_no_flags);
  RUN_TEST(test_decode_tcp_bad_and_partial);
  RUN_TEST(test_decode_tcp_malformed);
  RUN_TEST(test_decode_udp);
  RUN_TEST(test_decode_udp_with_padding);
  RUN_TEST(test_decode_udp_malformed);
  RUN_TEST(test_decode_frame_flow_obs);

  RUN_TEST(test_format_elapsed);
  RUN_TEST(test_flow_table_both_directions);
  RUN_TEST(test_flow_table_keeps_flows_apart);
  RUN_TEST(test_flow_table_grows);
  RUN_TEST(test_flow_table_print);
  RUN_TEST(test_run_report);
  RUN_TEST(test_run_report_summary_only);
  RUN_TEST(test_run_report_empty_capture);
  RUN_TEST(test_run_report_truncated_record);
  RUN_TEST(test_run_report_bad_file_header);

  RUN_TEST(test_capture_malformed_matches_expected);
  RUN_TEST(test_capture_byte_orders_match);
  RUN_TEST(test_capture_summary_only);
  RUN_TEST(test_capture_snaplen);
  RUN_TEST(test_capture_truncated);
  return UNITY_END();
}
